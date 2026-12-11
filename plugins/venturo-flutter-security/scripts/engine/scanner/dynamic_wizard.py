"""Interactive 4-step Guided Dynamic Scan Wizard (1-command setup, capture & PDF)."""

from __future__ import annotations

import json
import os
import platform
import plistlib
import queue
import re
import socket
import subprocess
import sys
import threading
import time
import zipfile
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from .android_scanner import scan_apk
from .axml_decoder import extract_apk_app_label
from .common import ScanSummary
from .dynamic_scanner import iter_captured_traffic, run_dynamic_scan
from .ios_scanner import scan_ipa
from .mitm_capture import normalize_domain_entry, url_in_scope
from .progress import StepProgress
from .report_generator import (
    default_output_root,
    prompt_reveal_output,
    write_reports,
    write_summary_reports,
)
from .result_store import create_session, latest_traffic, record_session
from .tool_runners import find_executable, run_cmd

_NOISE_DOMAIN_SUFFIXES = (
    "android.com",
    "googleapis.com",
    "googlesource.com",
    "google.com",
    "goo.gl",
    "googleadservices.com",
    "gstatic.com",
    "googletagmanager.com",
    "googlesyndication.com",
    "google-analytics.com",
    "app-analytics-services.com",
    "app-analytics-services-att.com",
    "app-ads-services.com",
    "apple.com",
    "w3.org",
    "ietf.org",
    "ibm.com",
    "stackoverflow.com",
    "tensorflow.org",
    "flutter.dev",
    "dart.dev",
    "pub.dev",
    "github.com",
    "sentry.io",
    "cloudflare.com",
    "schema.org",
    "example.invalid",
)




def find_android_sdk_tool(name: str) -> Optional[str]:
    """Locate adb or Android emulator binary across macOS, Linux, and Windows."""
    hit = find_executable(name)
    if hit:
        return hit

    sdk_candidates: List[Path] = []
    for env_key in ("ANDROID_HOME", "ANDROID_SDK_ROOT"):
        val = os.environ.get(env_key, "").strip()
        if val:
            sdk_candidates.append(Path(val).expanduser())

    home = Path.home()
    sys_name = platform.system().lower()
    if sys_name == "darwin":
        sdk_candidates.append(home / "Library" / "Android" / "sdk")
    elif sys_name.startswith("win"):
        local_app = os.environ.get("LOCALAPPDATA", "")
        if local_app:
            sdk_candidates.append(Path(local_app) / "Android" / "Sdk")
        sdk_candidates.append(home / "AppData" / "Local" / "Android" / "Sdk")
    else:
        sdk_candidates.append(home / "Android" / "Sdk")

    exe_suffix = ".exe" if sys_name.startswith("win") else ""
    rel_dirs = ("platform-tools",) if name == "adb" else ("emulator", "tools")
    for sdk in sdk_candidates:
        for sub in rel_dirs:
            cand = sdk / sub / f"{name}{exe_suffix}"
            if cand.is_file():
                return str(cand)
    return None


def inspect_avd_tag(avd_name: str, avd_home: Optional[Path] = None) -> str:
    """Read tag.id from ~/.android/avd/<name>.ini -> config.ini (e.g. google_apis_playstore)."""
    base = avd_home or (Path.home() / ".android" / "avd")
    ini_file = base / f"{avd_name}.ini"
    cfg_dir = base / f"{avd_name}.avd"
    if ini_file.is_file():
        try:
            for line in ini_file.read_text(encoding="utf-8", errors="ignore").splitlines():
                if line.startswith("path="):
                    cand = Path(line.split("=", 1)[1].strip())
                    if cand.is_dir():
                        cfg_dir = cand
                        break
        except OSError:
            pass
    cfg_file = cfg_dir / "config.ini"
    if not cfg_file.is_file():
        return ""
    try:
        for line in cfg_file.read_text(encoding="utf-8", errors="ignore").splitlines():
            if line.startswith("tag.id="):
                return line.split("=", 1)[1].strip()
    except OSError:
        return ""
    return ""


def format_avd_choice(avd_name: str, idx: int, avd_home: Optional[Path] = None) -> str:
    """Format AVD menu entry highlighting Play Store non-root vs Google APIs/AOSP images."""
    tag = inspect_avd_tag(avd_name, avd_home=avd_home)
    if tag == "google_apis_playstore":
        return f"    [{idx}] {avd_name} [Google Play - non-root, disarankan image Google APIs/AOSP]"
    if tag:
        return f"    [{idx}] {avd_name} [{tag} ✓]"
    return f"    [{idx}] {avd_name}"


def _setup_adb_transparent_proxy(adb_bin: str, proxy_port: int, *, use_iptables: bool) -> List[List[str]]:
    """Configure adb reverse + global http_proxy (+ optional root iptables NAT for Dart HTTP/HTTPS)."""
    applied: List[List[str]] = []
    run_cmd([adb_bin, "reverse", f"tcp:{proxy_port}", f"tcp:{proxy_port}"], timeout=10)
    run_cmd([adb_bin, "shell", "settings", "put", "global", "http_proxy", f"127.0.0.1:{proxy_port}"], timeout=10)
    if use_iptables:
        for dport in ("80", "443"):
            add_cmd = [
                adb_bin, "shell", "iptables", "-t", "nat", "-A", "OUTPUT",
                "-p", "tcp", "--dport", dport, "-j", "DNAT", "--to-destination", f"127.0.0.1:{proxy_port}",
            ]
            rc, _, _ = run_cmd(add_cmd, timeout=10)
            if rc == 0:
                applied.append([
                    adb_bin, "shell", "iptables", "-t", "nat", "-D", "OUTPUT",
                    "-p", "tcp", "--dport", dport, "-j", "DNAT", "--to-destination", f"127.0.0.1:{proxy_port}",
                ])
    return applied


def _teardown_adb_transparent_proxy(adb_bin: str, proxy_port: int, rollback_cmds: List[List[str]]) -> None:
    """Remove any temporary adb reverse, global http_proxy, and iptables rules cleanly."""
    for cmd in rollback_cmds:
        run_cmd(cmd, timeout=10)
    run_cmd([adb_bin, "shell", "settings", "put", "global", "http_proxy", ":0"], timeout=10)
    run_cmd([adb_bin, "reverse", "--remove", f"tcp:{proxy_port}"], timeout=10)


def _ensure_mitm_ca_file(mitm_bin: str) -> Optional[Path]:
    """Return ~/.mitmproxy/mitmproxy-ca-cert.pem, generating it briefly via mitmdump if needed."""
    ca_path = Path.home() / ".mitmproxy" / "mitmproxy-ca-cert.pem"
    if ca_path.is_file():
        return ca_path
    proc = subprocess.Popen([mitm_bin, "-q", "-p", "0"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(10):
        if ca_path.is_file():
            break
        time.sleep(0.3)
    proc.terminate()
    try:
        proc.wait(timeout=3)
    except subprocess.TimeoutExpired:
        proc.kill()
    return ca_path if ca_path.is_file() else None


def extract_ios_bundle_metadata(target_path: Path) -> Tuple[str, str]:
    """Read (bundle_id, app_name) from an iOS .app folder or .ipa archive Info.plist."""
    plist_bytes: Optional[bytes] = None
    try:
        if target_path.is_dir() and target_path.suffix.lower() == ".app":
            info_p = target_path / "Info.plist"
            if info_p.is_file():
                plist_bytes = info_p.read_bytes()
        elif target_path.is_file() and target_path.suffix.lower() == ".ipa":
            with zipfile.ZipFile(target_path, "r") as zf:
                cand = next(
                    (n for n in zf.namelist() if n.startswith("Payload/") and n.endswith(".app/Info.plist") and n.count("/") == 2),
                    None,
                )
                if cand:
                    plist_bytes = zf.read(cand)
        if plist_bytes:
            info = plistlib.loads(plist_bytes)
            bid = str(info.get("CFBundleIdentifier") or "").strip()
            name = str(info.get("CFBundleDisplayName") or info.get("CFBundleName") or "").strip()
            return bid, name
    except Exception:
        pass
    return "", ""


def list_ios_simulators(xcrun_bin: str) -> List[Tuple[str, str, str]]:
    """Return available iOS Simulators as (udid, display_name, state), Booted/iPhone first."""
    rc, out, _ = run_cmd([xcrun_bin, "simctl", "list", "devices", "available", "-j"], timeout=10)
    if rc != 0 or not out.strip():
        return []
    try:
        data = json.loads(out)
    except json.JSONDecodeError:
        return []
    sims: List[Tuple[str, str, str]] = []
    for runtime, entries in (data.get("devices") or {}).items():
        if "iOS" not in runtime and "SimRuntime.iOS" not in runtime:
            continue
        ver_lbl = runtime.split(".")[-1].replace("iOS-", "iOS ").replace("-", ".")
        for dev in entries or []:
            if dev.get("isAvailable") is False:
                continue
            udid = str(dev.get("udid") or "").strip()
            name = str(dev.get("name") or "").strip()
            state = str(dev.get("state") or "Shutdown").strip()
            if udid and name:
                sims.append((udid, f"{name} ({ver_lbl})", state))
    sims.sort(key=lambda item: (item[2] != "Booted", "iPhone" not in item[1], item[1]))
    return sims


def _open_ios_simulator_app() -> None:
    """Open Apple's DeviceHub.app (macOS/Xcode 27+) or legacy Simulator.app."""
    dev_hub = Path("/Applications/Xcode.app/Contents/Applications/DeviceHub.app")
    if dev_hub.exists():
        rc, _, _ = run_cmd(["open", str(dev_hub)], timeout=10)
        if rc == 0:
            return
    for app_name in ("DeviceHub", "Simulator"):
        rc, _, _ = run_cmd(["open", "-a", app_name], timeout=10)
        if rc == 0:
            return


def _wait_for_ios_simulator_boot(xcrun_bin: str, device: str) -> bool:
    """Wait for CoreSimulator startup before opening its UI or launching an app."""
    print("  Menunggu iOS Simulator menyelesaikan boot ...")
    try:
        rc, _, err = run_cmd([xcrun_bin, "simctl", "bootstatus", device], timeout=180)
    except subprocess.TimeoutExpired:
        print("  [!] iOS Simulator belum siap setelah 180 detik. Periksa tampilan Simulator lalu jalankan wizard lagi.")
        return False
    if rc != 0:
        print(f"  [!] Boot iOS Simulator gagal: {err.strip() or 'simctl bootstatus gagal'}")
        return False
    return True


def _get_ios_app_container(xcrun_bin: str, device: str, package_name: str) -> Tuple[int, str, str]:
    """Allow CoreSimulator's app-container service to settle after boot."""
    command = [xcrun_bin, "simctl", "get_app_container", device, package_name, "app"]
    for attempt in range(3):
        try:
            return run_cmd(command, timeout=20)
        except subprocess.TimeoutExpired:
            if attempt < 2:
                print("  [..] Layanan aplikasi Simulator belum merespons; mencoba lagi ...")
                time.sleep(2)
    return 124, "", "Layanan aplikasi Simulator tidak merespons setelah tiga percobaan."


def _get_lan_ip() -> str:
    """Return host LAN IP for physical-device Wi-Fi proxy guidance without sending packets."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(("8.8.8.8", 80))
            return sock.getsockname()[0]
    except OSError:
        return "127.0.0.1"


def _ensure_wifi_validated(adb_bin: str) -> None:
    """Refresh Wi-Fi connectivity once if Android lost IS_VALIDATED while proxy was offline."""
    rc, out, _ = run_cmd([adb_bin, "shell", "dumpsys", "connectivity"], timeout=10)
    if rc == 0 and "IS_VALIDATED" in out:
        return
    run_cmd([adb_bin, "shell", "svc", "wifi", "disable"], timeout=10)
    time.sleep(1.0)
    run_cmd([adb_bin, "shell", "svc", "wifi", "enable"], timeout=10)
    time.sleep(2.5)


def extract_candidate_api_domains(urls: List[str]) -> List[str]:
    """Extract unique non-SDK hosts from discovered URLs for interactive scope selection."""
    domains: List[str] = []
    seen: set[str] = set()
    for raw in urls:
        host = (urlparse(str(raw)).hostname or "").strip().lower()
        if not host or "." not in host or host.startswith(".") or host.endswith("."):
            continue
        if any(host == s or host.endswith(f".{s}") for s in _NOISE_DOMAIN_SUFFIXES):
            continue
        if host not in seen:
            seen.add(host)
            domains.append(host)
    return sorted(domains)


def discover_static_reports(anchor_file: str | Path) -> List[dict]:
    """Find static reports from per-run sessions and the legacy layout."""
    output_root = default_output_root(anchor_file)
    if not output_root.exists():
        return []
    found: List[dict] = []
    paths = list(output_root.glob("*/report.json"))
    paths += list((output_root / "findings").glob("*/*.json"))
    paths += list((output_root / "apps").glob("*/*/static/*/findings/*.json"))
    for json_path in sorted(paths, key=lambda p: p.stat().st_mtime, reverse=True):
        try:
            data = json.loads(json_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(data, dict):
            continue
        plat = str(data.get("platform") or "").lower()
        if plat not in ("android", "ios"):
            continue
        target_path_str = str(data.get("target_path") or "")
        app_name = str(data.get("app_name") or "").strip()
        if not app_name and target_path_str:
            target_cand = Path(target_path_str).expanduser()
            if target_cand.is_file() and target_cand.suffix.lower() == ".apk":
                app_name = extract_apk_app_label(target_cand)
        found.append(
            {
                "json_path": json_path,
                "platform": plat,
                "package_name": str(data.get("package_name") or ""),
                "app_name": app_name,
                "version": str(data.get("version") or ""),
                "target_path": target_path_str,
                "domains": extract_candidate_api_domains(list(data.get("discovered_urls") or [])),
            }
        )
    return found


def is_port_in_use(port: int, host: str = "127.0.0.1") -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(0.3)
        return sock.connect_ex((host, port)) == 0


def count_captured_jsonl(jsonl_path: Path, allowed_domains: List[str]) -> Tuple[int, int]:
    """Use the same scope and input validation as the report engine."""
    total = authenticated = 0
    for record in iter_captured_traffic(jsonl_path, allowed_domains):
        total += 1
        authenticated += record.get("has_auth") is True
    return total, authenticated


def _copy_scoped_traffic(source: Path, destination: Path, allowed_domains: List[str]) -> None:
    """Carry only in-scope records into a new session, with private file permissions."""
    fd = os.open(destination, os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as outgoing:
        for record in iter_captured_traffic(source, allowed_domains):
            outgoing.write(json.dumps(record, ensure_ascii=False) + "\n")


def _prompt(
    prompt_fn: Callable[[str], str],
    message: str,
    default: str = "",
) -> str:
    suffix = f" [{default}]" if default else ""
    return prompt_fn(f"{message}{suffix}: ").strip() or default


def _prompt_yes_no(
    prompt_fn: Callable[[str], str],
    message: str,
    *,
    default_yes: bool = True,
) -> bool:
    hint = "[Y/n]" if default_yes else "[y/N]"
    ans = _prompt(prompt_fn, f"{message} {hint}", default="").lower()
    if not ans:
        return default_yes
    return ans in ("y", "ya", "yes")


def _ensure_frida_server(
    adb_bin: str,
    frida_bin: str,
) -> Tuple[bool, str]:
    """Ensure frida-server matches client version and is running as daemon on device."""
    rc_v, out_v, _ = run_cmd([frida_bin, "--version"], timeout=10)
    client_ver = out_v.strip().splitlines()[0].strip() if rc_v == 0 and out_v.strip() else ""
    if not client_ver:
        return False, "Gagal membaca versi frida client (`frida --version`)."

    # Check if already running
    rc_pid, out_pid, _ = run_cmd([adb_bin, "shell", "pidof", "frida-server"], timeout=8)
    rc_dev_v, out_dev_v, _ = run_cmd(
        [adb_bin, "shell", "/data/local/tmp/frida-server", "--version"], timeout=8
    )
    dev_ver = out_dev_v.strip().splitlines()[0].strip() if rc_dev_v == 0 and out_dev_v.strip() else ""

    if rc_pid == 0 and out_pid.strip() and (not dev_ver or dev_ver == client_ver):
        return True, f"frida-server {dev_ver or client_ver} sudah aktif (pid {out_pid.strip()})"

    if dev_ver != client_ver:
        return False, "frida-server lokal belum tersedia dengan versi yang sama seperti klien."

    # Start daemon cleanly
    run_cmd([adb_bin, "shell", "sh", "-c", "/data/local/tmp/frida-server -D >/dev/null 2>&1 &"], timeout=10)
    time.sleep(1.0)
    rc_chk, out_chk, _ = run_cmd([adb_bin, "shell", "pidof", "frida-server"], timeout=8)
    if rc_chk == 0 and out_chk.strip():
        return True, f"frida-server {client_ver} aktif (pid {out_chk.strip()})"
    return False, "frida-server belum berjalan di emulator (perlu akses root adb)."


def _emulator_has_proxy_arg(proxy_port: int) -> Optional[bool]:
    """Best-effort host process check to verify if running QEMU emulator has -http-proxy."""
    if platform.system().lower().startswith("win"):
        return None
    rc, out, _ = run_cmd(["ps", "-ax", "-o", "command="], timeout=8)
    if rc != 0:
        return None
    emu_lines = [ln for ln in out.splitlines() if "qemu-system" in ln or "/emulator" in ln]
    if not emu_lines:
        return None
    return any(f"-http-proxy" in ln and str(proxy_port) in ln for ln in emu_lines)


def _boot_emulator_with_proxy(
    emu_bin: str,
    adb_bin: str,
    avd_name: str,
    proxy_port: int,
) -> Tuple[bool, Optional[subprocess.Popen]]:
    print(f"  Menyalakan AVD '{avd_name}' dengan -http-proxy http://127.0.0.1:{proxy_port} ...")
    proc = subprocess.Popen(
        [emu_bin, "-avd", avd_name, "-http-proxy", f"http://127.0.0.1:{proxy_port}"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    deadline = time.monotonic() + 120
    command = [adb_bin, "shell", "getprop", "sys.boot_completed"]
    while (remaining := deadline - time.monotonic()) > 0:
        exit_code = proc.poll()
        if exit_code is not None:
            print(f"  [!] Emulator berhenti sebelum selesai boot (exit {exit_code}).")
            return False, proc
        try:
            rc, out, _ = run_cmd(command, timeout=min(8, remaining))
        except subprocess.TimeoutExpired:
            # ADB may be reachable before Android can answer shell commands.
            pass
        else:
            if rc == 0 and out.strip() == "1":
                return True, proc
        time.sleep(max(0, min(2, deadline - time.monotonic())))
    print("  [!] Emulator belum selesai boot dalam 120 detik. Periksa layar emulator dan status ADB.")
    return False, proc


def _drain_frida_queue(
    frida_q: queue.Queue[str],
    state: dict,
    *,
    clear_line: bool = False,
) -> None:
    while not frida_q.empty():
        ln = frida_q.get_nowait()
        if "Hook ssl_verify candidate" in ln:
            state["frida_hooked_verify"] = True
        if "ssl_verify_override=active" in ln:
            state["ssl_override_seen"] = True
        if "[flutter-sec-frida]" in ln or "Process crashed" in ln:
            prefix = f"\r{' ' * 80}\r" if clear_line else ""
            sys.stdout.write(f"{prefix}    {ln}\n")
            sys.stdout.flush()


def _capture_ios_profile(xcrun_bin, package_name, allowed_domains, out_jsonl, prompt_fn, explore_banner, logcat_out=None):
    from .ios_capture import IOSCapture, discover_service

    capture = None
    stop = threading.Event()
    errors = []
    def ticker():
        while not stop.is_set():
            try:
                capture.poll()
            except Exception:
                errors.append("Koneksi perekam HTTP terputus. Rekaman yang sudah tersimpan tetap tersedia.")
                return
            total, auth = count_captured_jsonl(out_jsonl, allowed_domains)
            print(f"\r  Trafik dalam scope terekam: {total} request ({auth} has_auth) — tekan ENTER jika selesai...", end="", flush=True)
            stop.wait(1)

    try:
        ios_start_ts = time.strftime("%Y-%m-%d %H:%M:%S")
        rc, _, _ = run_cmd([xcrun_bin, "simctl", "launch", "booted", package_name], timeout=30)
        if rc:
            print("  [!] Aplikasi gagal dibuka di Simulator.")
            return 1, None, None
        print("  Menyiapkan perekam HTTP Flutter ...", flush=True)
        capture = IOSCapture(discover_service(package_name), allowed_domains, out_jsonl)
        for attempt in range(10):
            try:
                capture.prepare()
                break
            except RuntimeError as exc:
                if "belum menyediakan HTTP profiler" not in str(exc) or attempt == 9:
                    raise
                time.sleep(2)
        print("  ✓ Perekam HTTP Flutter siap. Request dan respons dicatat langsung dari aplikasi.")
        print(explore_banner)
        worker = threading.Thread(target=ticker, daemon=True)
        worker.start()
        try:
            prompt_fn("")
        finally:
            stop.set()
            worker.join()
            print()
        if errors:
            print("  [!] " + errors[0])
            return 1, None, None
        capture.poll()
        if count_captured_jsonl(out_jsonl, allowed_domains)[0] == 0:
            print("  [!] Belum ada respons dalam scope. Buka menu yang mengambil data API, lalu rekam ulang.")
            return 1, None, None
        saved_logcat = None
        if logcat_out is not None:
            pkg_tail = package_name.split(".")[-1] or package_name
            pred = (
                f'processImagePath ENDSWITH[c] "/Runner" '
                f'OR processImagePath CONTAINS[c] "{package_name}" '
                f'OR processImagePath CONTAINS[c] "{pkg_tail}"'
            )
            try:
                rc_lc, out_lc, _ = run_cmd(
                    [xcrun_bin, "simctl", "spawn", "booted", "log", "show", "--start", ios_start_ts,
                     "--style", "compact", "--predicate", pred], timeout=20,
                )
                if rc_lc == 0 and out_lc.strip():
                    logcat_out.parent.mkdir(parents=True, exist_ok=True)
                    logcat_out.write_text(out_lc, encoding="utf-8", errors="ignore")
                    saved_logcat = logcat_out
            except (OSError, subprocess.TimeoutExpired):
                print("  [!] Audit log runtime iOS tidak tersedia pada sesi ini.")
        return 0, None, saved_logcat
    except RuntimeError as exc:
        print(f"  [!] Perekam HTTP Flutter belum siap: {exc}")
        return 1, None, None
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        print(f"  [!] Perekam HTTP Flutter gagal terhubung ({type(exc).__name__}). Coba jalankan lagi setelah aplikasi terbuka.")
        return 1, None, None
    finally:
        if capture and not capture.close():
            print("  [!] Pengaturan profiler gagal dipulihkan karena aplikasi terputus.")


def _capture_live_session(
    *,
    mitm_bin: str,
    mitm_addon: Path,
    frida_bin: Optional[str],
    frida_script: Path,
    adb_bin: Optional[str],
    pull_adb_ok: bool,
    package_name: str,
    allowed_domains: List[str],
    proxy_port: int,
    out_jsonl: Path,
    prompt_fn: Callable[[str], str],
    explore_banner: str,
    warn_on_unauth: bool = False,
    logcat_out: Optional[Path] = None,
    target_platform: str = "android",
    xcrun_bin: Optional[str] = None,
    ios_profile_ready: bool = False,
) -> Tuple[int, Optional[bool], Optional[Path]]:
    """Run mitmdump + Frida (and optional logcat) until user finishes exploration."""
    if ios_profile_ready and xcrun_bin:
        return _capture_ios_profile(
            xcrun_bin, package_name, allowed_domains, out_jsonl, prompt_fn, explore_banner, logcat_out,
        )
    mitm_env = os.environ.copy()
    for k in ("http_proxy", "https_proxy", "all_proxy", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
        val = mitm_env.get(k, "")
        if any(h in val.lower() for h in ("127.0.0.1", "localhost", "::1")):
            mitm_env.pop(k, None)
    mitm_env["MITM_SCOPE_DOMAINS"] = ",".join(allowed_domains)
    mitm_env["MITM_CAPTURE_OUT"] = str(out_jsonl)

    mitm_proc = subprocess.Popen(
        [mitm_bin, "-q", "-p", str(proxy_port), "-s", str(mitm_addon)],
        env=mitm_env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    )
    mitm_q: queue.Queue[str] = queue.Queue()
    threading.Thread(target=_drain_stream, args=(mitm_proc.stderr, mitm_q), daemon=True).start()
    frida_proc: Optional[subprocess.Popen] = None
    frida_q: queue.Queue[str] = queue.Queue()
    state = {"frida_hooked_verify": False, "ssl_override_seen": False}
    saved_logcat: Optional[Path] = None

    try:
        time.sleep(1.0)
        if mitm_proc.poll() is not None:
            err_lines = []
            while not mitm_q.empty():
                err_lines.append(mitm_q.get_nowait())
            print(f"  [!] mitmdump gagal dijalankan (exit {mitm_proc.returncode}): {' '.join(err_lines)}")
            return 1, None, None

        ios_start_ts = time.strftime("%Y-%m-%d %H:%M:%S")
        if target_platform == "ios" and xcrun_bin:
            proxy_url = f"http://127.0.0.1:{proxy_port}"
            sim_env = os.environ.copy()
            for k in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY"):
                sim_env[f"SIMCTL_CHILD_{k}"] = proxy_url
            sim_env["SIMCTL_CHILD_no_proxy"] = ""
            sim_env["SIMCTL_CHILD_NO_PROXY"] = ""
            try:
                rc_launch, _out_launch, err_launch = run_cmd(
                    [xcrun_bin, "simctl", "launch", "--terminate-running-process", "booted", package_name],
                    timeout=30, env=sim_env,
                )
            except subprocess.TimeoutExpired:
                print("  [!] Aplikasi belum siap setelah 30 detik.")
                return 1, None, None
            if rc_launch == 0:
                print(f"  ✓ Proxy mitmdump (SNI passthrough + SIMCTL_CHILD_http_proxy) aktif & app {package_name} dibuka di iOS Simulator.")
                print("    (Info: Frida tidak di-attach otomatis ke Simulator karena Debug JIT/freeRASP dapat crash; pakai Keychain CA + env proxy.)")
                print("    Penting: tetap pakai app yang dibuka wizard — menutup lalu tap icon manual dapat melewatkan proxy dart:io.")
            else:
                print("  [!] Peluncuran aplikasi gagal. Perekaman dihentikan.")
                return 1, None, None
        elif target_platform == "ios":
            print(f"  ✓ Proxy mitmdump siap di {_get_lan_ip()}:{proxy_port}. Silakan buka & jelajahi app {package_name} di iPhone Anda.")
        else:
            if adb_bin:
                _ensure_wifi_validated(adb_bin)
                if logcat_out is not None:
                    run_cmd([adb_bin, "logcat", "-c"], timeout=10)
                run_cmd([adb_bin, "shell", "am", "force-stop", package_name], timeout=10)

            if frida_bin and frida_script.exists() and pull_adb_ok:
                frida_proc = subprocess.Popen(
                    [frida_bin, "-U", "-f", package_name, "-l", str(frida_script)],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                    bufsize=1,
                )
                threading.Thread(target=_drain_stream, args=(frida_proc.stdout, frida_q), daemon=True).start()
                print("  ✓ Proxy mitmdump (SNI passthrough Google/lainnya) & Frida SSL-bypass aktif.")
            else:
                if adb_bin:
                    run_cmd([adb_bin, "shell", "monkey", "-p", package_name, "-c", "android.intent.category.LAUNCHER", "1"], timeout=10)
                print("  ✓ Proxy mitmdump (SNI passthrough Google/lainnya) dijalankan & aplikasi dibuka di emulator.")

        t_wait = time.time() + 3.0
        while time.time() < t_wait:
            _drain_frida_queue(frida_q, state, clear_line=False)
            time.sleep(0.25)

        while True:
            print(explore_banner)
            stop_evt = threading.Event()

            def _status_ticker() -> None:
                while not stop_evt.is_set():
                    _drain_frida_queue(frida_q, state, clear_line=True)
                    tot, auth_n = count_captured_jsonl(out_jsonl, allowed_domains)
                    sys.stdout.write(
                        f"\r  Trafik dalam scope terekam: {tot} request ({auth_n} has_auth) — tekan ENTER jika selesai..."
                    )
                    sys.stdout.flush()
                    stop_evt.wait(1.0)

            ticker = threading.Thread(target=_status_ticker, daemon=True)
            ticker.start()
            try:
                prompt_fn("")
            finally:
                stop_evt.set()
                ticker.join(timeout=1.0)
                _drain_frida_queue(frida_q, state, clear_line=False)
                print("")

            tot, auth_n = count_captured_jsonl(out_jsonl, allowed_domains)
            if warn_on_unauth and tot > 0 and auth_n == 0:
                again = _prompt(
                    prompt_fn,
                    "  [!] Belum ada request terautentikasi (has_auth=0). Ketik 'k' untuk kembali login/eksplorasi, atau ENTER untuk lanjut",
                    default="",
                ).lower()
                if again == "k":
                    continue
            break

        if mitm_proc.poll() is not None:
            print("  [!] Perekam HTTP berhenti sebelum eksplorasi selesai.")
            return 1, None, None

        if target_platform == "ios" and xcrun_bin and logcat_out is not None:
            pkg_tail = package_name.split(".")[-1] or package_name
            pred = (
                f'processImagePath ENDSWITH[c] "/Runner" '
                f'OR processImagePath CONTAINS[c] "{package_name}" '
                f'OR processImagePath CONTAINS[c] "{pkg_tail}"'
            )
            try:
                rc_lc, out_lc, _ = run_cmd(
                    [xcrun_bin, "simctl", "spawn", "booted", "log", "show", "--start", ios_start_ts, "--style", "compact", "--predicate", pred],
                    timeout=20,
                )
            except subprocess.TimeoutExpired:
                rc_lc, out_lc = 1, ""
                print("  [!] Pengambilan log runtime timeout.")
            if rc_lc == 0 and out_lc.strip():
                logcat_out.parent.mkdir(parents=True, exist_ok=True)
                logcat_out.write_text(out_lc, encoding="utf-8", errors="ignore")
                saved_logcat = logcat_out
        elif adb_bin and logcat_out is not None:
            rc_pid, out_pid, _ = run_cmd([adb_bin, "shell", "pidof", package_name], timeout=10)
            app_pid = out_pid.strip().split()[0] if rc_pid == 0 and out_pid.strip() else ""
            cmd_lc = [adb_bin, "logcat", "-d", f"--pid={app_pid}"] if app_pid else [adb_bin, "logcat", "-d", "-t", "500"]
            rc_lc, out_lc, _ = run_cmd(cmd_lc, timeout=15)
            if rc_lc == 0 and out_lc.strip():
                logcat_out.parent.mkdir(parents=True, exist_ok=True)
                logcat_out.write_text(out_lc, encoding="utf-8", errors="ignore")
                saved_logcat = logcat_out
    finally:
        if frida_proc is not None and frida_proc.poll() is None:
            try:
                if frida_proc.stdin:
                    frida_proc.stdin.write("exit\n")
                    frida_proc.stdin.flush()
            except OSError:
                pass
            try:
                frida_proc.wait(timeout=4)
            except subprocess.TimeoutExpired:
                frida_proc.terminate()
        if mitm_proc.poll() is None:
            mitm_proc.terminate()
            try:
                mitm_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                mitm_proc.kill()

    tot_cap, _ = count_captured_jsonl(out_jsonl, allowed_domains)
    ssl_observed: Optional[bool] = None
    if state["ssl_override_seen"]:
        ssl_observed = True
    elif state["frida_hooked_verify"] and tot_cap > 0:
        ssl_observed = False
    return 0, ssl_observed, saved_logcat


def _drain_stream(stream, q: queue.Queue[str]) -> None:
    try:
        for line in iter(stream.readline, ""):
            q.put(line.rstrip("\r\n"))
    except Exception:
        pass


def run_dynamic_wizard(
    anchor_file: str | Path,
    *,
    nuclei_template: Optional[Path] = None,
    prompt_fn: Callable[[str], str] = input,
) -> int:
    """Guide the user interactively from APK/static scan -> emulator setup -> capture -> PDF."""
    print("")
    print("=== Flutter Dynamic Security Scanner — Guided Wizard ===")
    print("Panduan step-by-step: pilih target -> siapkan emulator -> rekam HTTPS -> uji & PDF.\n")

    # ------------------------------------------------------------------
    # STEP 1: Target App, Static Scan & Allowed Domains Scope
    # ------------------------------------------------------------------
    print("[Step 1/4] Pilih Target Aplikasi & Scope Domain Staging")
    existing = discover_static_reports(anchor_file)
    selected_static: Optional[dict] = None
    apk_or_ipa_path: Optional[Path] = None

    if existing:
        print("  Hasil static scan yang ditemukan:")
        for idx, item in enumerate(existing[:8], start=1):
            pkg = item["package_name"]
            app = item["app_name"]
            disp = f"{app} ({pkg})" if app and pkg and app != pkg else (app or pkg or item["json_path"].parent.name)
            print(f"    [{idx}] {disp} ({item['platform'].upper()} v{item['version'] or '-'})")
        print("    [0] Scan APK / IPA / Simulator .app baru")
        choice = _prompt(prompt_fn, "  Pilih nomor target", default="1")
        if choice.isdigit() and 1 <= int(choice) <= min(len(existing), 8):
            selected_static = existing[int(choice) - 1]
            if selected_static.get("target_path") and Path(selected_static["target_path"]).exists():
                apk_or_ipa_path = Path(selected_static["target_path"])

    if selected_static is None:
        raw_apk = _prompt(prompt_fn, "  Path file APK / IPA / Runner.app staging (ENTER=isi manual)", default="").strip("\"'")
        if raw_apk:
            cand = Path(raw_apk).expanduser().resolve()
            if not cand.exists():
                print(f"Error: file tidak ditemukan: {cand}", file=sys.stderr)
                return 1
            apk_or_ipa_path = cand
            cand_plat = "ios" if cand.suffix.lower() in (".ipa", ".app") else "android"
            if cand.suffix.lower() == ".app":
                b_id, b_name = extract_ios_bundle_metadata(cand)
                selected_static = {
                    "json_path": None,
                    "platform": "ios",
                    "package_name": b_id,
                    "app_name": b_name,
                    "version": "",
                    "target_path": str(cand),
                    "domains": [],
                }
            elif cand.suffix.lower() in (".apk", ".ipa") and _prompt_yes_no(
                prompt_fn,
                "  Jalankan static scan cepat dulu agar package & domain API otomatis terisi?",
                default_yes=True,
            ):
                prog_st = StepProgress(enabled=True)
                s_summary = scan_ipa(cand, progress=prog_st) if cand_plat == "ios" else scan_apk(cand, progress=prog_st)
                s_session = create_session(default_output_root(anchor_file), s_summary.package_name or s_summary.app_name, cand_plat, "static")
                s_out_dir = s_session / "findings"
                s_rep = write_reports(s_summary, s_out_dir, generate_pdf=False)
                record_session(default_output_root(anchor_file), s_session, s_summary,
                               {"findings_" + name: path for name, path in s_rep.items() if name != "pdf_engine"})
                selected_static = {
                    "json_path": s_rep["json"],
                    "platform": cand_plat,
                    "package_name": s_summary.package_name,
                    "app_name": s_summary.app_name,
                    "version": s_summary.version,
                    "target_path": str(cand),
                    "domains": extract_candidate_api_domains(s_summary.discovered_urls),
                }

    target_platform = (selected_static or {}).get("platform") or (
        "ios" if apk_or_ipa_path and apk_or_ipa_path.suffix.lower() in (".ipa", ".app") else "android"
    )
    if selected_static is None and apk_or_ipa_path is None:
        plat_ans = _prompt(prompt_fn, "  Pilih platform target [1=Android, 2=iOS Simulator / iPhone]", default="1")
        if plat_ans == "2":
            target_platform = "ios"

    default_pkg = selected_static["package_name"] if selected_static else ""
    if target_platform == "ios":
        print("  Untuk Simulator, gunakan build .app yang kompatibel atau aplikasi yang sudah terpasang.")
        print("  IPA untuk iPhone dapat dipakai sebagai referensi static. Siapkan aplikasi pada iPhone sebelum sesi live.")

    pkg_label = "  Bundle ID aplikasi iOS staging" if target_platform == "ios" else "  Package ID aplikasi staging"
    package_name = _prompt(prompt_fn, pkg_label, default=default_pkg)
    if not package_name:
        print("Error: Package ID wajib diisi.", file=sys.stderr)
        return 2

    cand_domains = list((selected_static or {}).get("domains") or [])
    if not cand_domains and selected_static and existing:
        # iOS static Mach-O lacks Blutter; reuse clean API domains from sibling Android static scan of the same app
        sel_app = str(selected_static.get("app_name") or "").strip().lower()
        sel_pkg = str(selected_static.get("package_name") or "").strip().lower()
        merged: List[str] = []
        for other in existing:
            if other is selected_static:
                continue
            o_app = str(other.get("app_name") or "").strip().lower()
            o_pkg = str(other.get("package_name") or "").strip().lower()
            if (sel_app and o_app == sel_app) or (sel_pkg and o_pkg == sel_pkg):
                for d in other.get("domains") or []:
                    if d not in merged:
                        merged.append(d)
        cand_domains = merged
    allowed_domains: List[str] = []
    if cand_domains:
        print("  Domain yang terdeteksi dari static scan:")
        for idx, dom in enumerate(cand_domains[:12], start=1):
            tag = " (terlihat seperti production?)" if dom.startswith("api.") and "dev" not in dom and "stag" not in dom else ""
            print(f"    [{idx}] {dom}{tag}")
        dom_ans = _prompt(
            prompt_fn,
            "  Pilih nomor domain STAGING/DEV (pisahkan koma) atau ketik domain langsung",
            default="",
        )
        parts = [p.strip() for p in dom_ans.split(",") if p.strip()]
        for p in parts:
            dom = cand_domains[int(p) - 1] if p.isdigit() and 1 <= int(p) <= min(len(cand_domains), 12) else normalize_domain_entry(p)
            if dom and dom not in allowed_domains:
                allowed_domains.append(dom)
    else:
        raw_doms = _prompt(prompt_fn, "  Masukkan domain API staging/dev (pisahkan koma)", default="")
        allowed_domains = list(dict.fromkeys(dom for dom in (normalize_domain_entry(d) for d in raw_doms.split(",")) if dom))

    if not allowed_domains:
        print("Error: minimal 1 domain staging wajib dipilih sebagai pengaman scope.", file=sys.stderr)
        return 2

    output_root = default_output_root(anchor_file)
    prior_traffic = latest_traffic(output_root, package_name, target_platform)
    static_report_path = selected_static["json_path"] if selected_static else None

    # ------------------------------------------------------------------
    # STEP 2: Preflight Device/Emulator/Simulator, Tools, Proxy & Frida
    # ------------------------------------------------------------------
    step2_label = "iOS Simulator & Proxy" if target_platform == "ios" else "Emulator/Device Android, Proxy & Frida Server"
    print(f"\n[Step 2/4] Menyiapkan {step2_label}")
    adb_bin = find_android_sdk_tool("adb") if target_platform == "android" else None
    emu_bin = find_android_sdk_tool("emulator") if target_platform == "android" else None
    xcrun_bin = find_executable("xcrun") if target_platform == "ios" else None
    mitm_bin = find_executable("mitmdump")
    frida_bin = find_executable("frida")
    proxy_port = 8080
    booted_emu_proc: Optional[subprocess.Popen] = None

    missing_tools: List[str] = []
    if target_platform == "android" and not adb_bin:
        missing_tools.append("adb")
    if not mitm_bin:
        missing_tools.append("mitmdump")
    if target_platform == "android" and not frida_bin:
        missing_tools.append("frida")

    if missing_tools:
        print(f"  [!] Tool dynamic belum terpasang: {', '.join(missing_tools)}")
    if target_platform == "android":
        if not adb_bin:
            print("  [!] adb tetap tidak ditemukan. Hanya analisis offline / file JSONL yang bisa dijalankan.")
        if not mitm_bin:
            print("  [!] mitmdump belum terpasang (install: pipx install mitmproxy / brew install mitmproxy).")
        if not frida_bin:
            print("  [!] frida CLI belum terpasang (install: pipx install frida-tools).")

    pull_adb_ok = False
    device_ready = False
    ios_sim_ready = False
    ios_profile_ready = False
    used_reverse_proxy = False
    rollback_proxy_cmds: Optional[List[List[str]]] = None

    if target_platform == "ios":
        if not xcrun_bin:
            lan_ip = _get_lan_ip()
            print(f"  [!] iOS Simulator tidak tersedia di OS ini ({platform.system()}). Gunakan mode iPhone fisik via Wi-Fi LAN Proxy:")
            print(f"      Atur Wi-Fi HTTP Proxy iPhone ke {lan_ip}:{proxy_port} & pasang CA dari http://mitm.it")
            device_ready = bool(mitm_bin)
        else:
            rc_sim, out_sim, _ = run_cmd([xcrun_bin, "simctl", "list", "devices", "booted"], timeout=10)
            if rc_sim == 0 and "Booted" in out_sim:
                if not _wait_for_ios_simulator_boot(xcrun_bin, "booted"):
                    return 1
                ios_sim_ready = True
                device_ready = True
                print("  ✓ iOS Simulator aktif dan selesai boot")
            else:
                sims = list_ios_simulators(xcrun_bin)
                if sims:
                    print("  Belum ada iOS Simulator yang aktif. Perangkat tersedia:")
                    for idx, (_udid, s_name, s_state) in enumerate(sims[:8], start=1):
                        print(f"    [{idx}] {s_name} ({s_state})")
                    print("    [0] Pakai iPhone fisik via Wi-Fi LAN Proxy")
                    sim_ans = _prompt(prompt_fn, "  Pilih nomor iOS Simulator (atau 0 untuk iPhone fisik)", default="1")
                    if sim_ans.isdigit() and 1 <= int(sim_ans) <= min(len(sims), 8):
                        chosen_udid, chosen_name, _ = sims[int(sim_ans) - 1]
                        print(f"  Menyalakan {chosen_name} ...")
                        try:
                            rc_boot, _, err_boot = run_cmd([xcrun_bin, "simctl", "boot", chosen_udid], timeout=30)
                        except subprocess.TimeoutExpired:
                            print("  [!] Permintaan boot iOS Simulator melewati 30 detik. Periksa Simulator lalu jalankan wizard lagi.")
                            return 1
                        if rc_boot != 0:
                            print(f"  [!] Gagal menyalakan {chosen_name}: {err_boot.strip() or 'simctl boot gagal'}")
                            return 1
                        if not _wait_for_ios_simulator_boot(xcrun_bin, chosen_udid):
                            return 1
                        _open_ios_simulator_app()
                        ios_sim_ready = True
                        device_ready = True
                        print(f"  ✓ {chosen_name} siap")
                    elif sim_ans == "0":
                        lan_ip = _get_lan_ip()
                        print(f"  Mode iPhone Fisik: atur Wi-Fi HTTP Proxy iPhone ke {lan_ip}:{proxy_port} & pasang CA dari http://mitm.it")
                        device_ready = True
                else:
                    print("  [!] Tidak ada runtime iOS Simulator. Pakai iPhone fisik via Wi-Fi LAN Proxy:")
                    print(f"      Atur Wi-Fi HTTP Proxy iPhone ke {_get_lan_ip()}:{proxy_port} & pasang CA dari http://mitm.it")
                    device_ready = bool(mitm_bin)

            if ios_sim_ready:
                rc_app, app_path, app_error = _get_ios_app_container(xcrun_bin, "booted", package_name)
                if rc_app == 124:
                    print(f"  [!] {app_error}")
                    return 1
                if rc_app != 0:
                    app_cand = apk_or_ipa_path if (apk_or_ipa_path and apk_or_ipa_path.suffix.lower() == ".app") else None
                    if app_cand is None and apk_or_ipa_path and apk_or_ipa_path.suffix.lower() == ".ipa":
                        print("  [!] File .ipa (device build) tidak bisa langsung di-install ke iOS Simulator; pilih folder Runner.app (flutter build ios --simulator).")
                    if app_cand is None:
                        raw_app = _prompt(prompt_fn, f"  {package_name} belum terpasang di Simulator. Path Runner.app (kosong=lewati)", default="").strip("\"'")
                        if raw_app and Path(raw_app).expanduser().is_dir():
                            app_cand = Path(raw_app).expanduser().resolve()
                    if app_cand and _prompt_yes_no(prompt_fn, f"  Install {app_cand.name} ke iOS Simulator sekarang?", default_yes=True):
                        rc_si, _, err_si = run_cmd([xcrun_bin, "simctl", "install", "booted", str(app_cand)], timeout=90)
                        if rc_si != 0:
                            print(f"  [!] Instalasi build Simulator gagal: {err_si.strip()}")
                            return 1
                        rc_app, app_path, app_error = _get_ios_app_container(xcrun_bin, "booted", package_name)
                    if rc_app != 0:
                        print("  [!] Aplikasi dengan Bundle ID tersebut belum siap di Simulator. Periksa build .app yang dipilih.")
                        return 1
                    print(f"  ✓ {package_name} terpasang di Simulator")
                else:
                    print(f"  ✓ {package_name} sudah terpasang di iOS Simulator")

            if ios_sim_ready:
                try:
                    with (Path(app_path.strip()) / "Info.plist").open("rb") as info:
                        ios_profile_ready = "_dartVmService._tcp" in plistlib.load(info).get("NSBonjourServices", [])
                except (OSError, ValueError):
                    pass

            if ios_sim_ready and mitm_bin and not ios_profile_ready:
                ca_file = _ensure_mitm_ca_file(mitm_bin)
                if ca_file:
                    rc_ca, _, _ = run_cmd(
                        [xcrun_bin, "simctl", "keychain", "booted", "add-root-cert", str(ca_file)],
                        timeout=15,
                    )
                    if rc_ca == 0:
                        print("  ✓ Sertifikat CA mitmproxy otomatis dipasang ke iOS Simulator keychain")
    elif adb_bin:
        rc_d, out_d, _ = run_cmd([adb_bin, "devices"], timeout=10)
        connected = [
            ln.split()[0]
            for ln in out_d.splitlines()[1:]
            if ln.strip() and "\tdevice" in ln
        ] if rc_d == 0 else []

        if not connected and emu_bin:
            rc_avd, out_avd, _ = run_cmd([emu_bin, "-list-avds"], timeout=10)
            avds = [ln.strip() for ln in out_avd.splitlines() if ln.strip()] if rc_avd == 0 else []
            if avds:
                print("  Belum ada emulator aktif. AVD tersedia:")
                for idx, avd in enumerate(avds, start=1):
                    print(format_avd_choice(avd, idx))
                if _prompt_yes_no(prompt_fn, "  Nyalakan emulator otomatis dengan proxy :8080 sekarang?", default_yes=True):
                    avd_ans = _prompt(prompt_fn, "  Pilih nomor AVD", default="1")
                    avd_idx = int(avd_ans) - 1 if avd_ans.isdigit() and 1 <= int(avd_ans) <= len(avds) else 0
                    booted_ok, booted_emu_proc = _boot_emulator_with_proxy(emu_bin, adb_bin, avds[avd_idx], proxy_port)
                    device_ready = booted_ok
            else:
                print("  [!] Belum ada AVD Android di mesin ini. Buat AVD 'Google APIs' di Android Studio atau colok HP Android via USB ADB.")
        elif connected:
            device_ready = True
            has_proxy = _emulator_has_proxy_arg(proxy_port)
            if has_proxy is False:
                if emu_bin:
                    print(
                        f"  [!] Peringatan: Emulator aktif ({connected[0]}) tampak TIDAK dimulai dengan '-http-proxy http://127.0.0.1:{proxy_port}'."
                    )
                    print("      Flutter dart:io mengabaikan setting Wi-Fi proxy Android tanpa flag tersebut.")
                    if _prompt_yes_no(prompt_fn, "  Matikan & nyalakan ulang emulator dengan -http-proxy otomatis?", default_yes=False):
                        run_cmd([adb_bin, "emu", "kill"], timeout=10)
                        time.sleep(2.0)
                        rc_avd, out_avd, _ = run_cmd([emu_bin, "-list-avds"], timeout=10)
                        avds = [ln.strip() for ln in out_avd.splitlines() if ln.strip()] if rc_avd == 0 else []
                        if avds:
                            for idx, avd in enumerate(avds, start=1):
                                print(format_avd_choice(avd, idx))
                            avd_ans = _prompt(prompt_fn, "  Pilih nomor AVD", default="1")
                            avd_idx = int(avd_ans) - 1 if avd_ans.isdigit() and 1 <= int(avd_ans) <= len(avds) else 0
                            device_ready, booted_emu_proc = _boot_emulator_with_proxy(emu_bin, adb_bin, avds[avd_idx], proxy_port)
                    else:
                        used_reverse_proxy = True
                else:
                    used_reverse_proxy = True

        if device_ready:
            rc_r, out_r, err_r = run_cmd([adb_bin, "root"], timeout=15)
            root_msg = (out_r + " " + err_r).lower()
            if "cannot run as root in production builds" in root_msg:
                print(
                    "  [!] Device/emulator ini bukan build rootable (Google Play / non-root).\n"
                    "      Gunakan AVD image 'Google APIs' / 'AOSP' atau HP root untuk Frida + --pull-adb."
                )
            else:
                pull_adb_ok = True
                print("  ✓ adb root aktif")

            # Check app installed
            rc_pm, out_pm, _ = run_cmd([adb_bin, "shell", "pm", "list", "packages", package_name], timeout=10)
            if f"package:{package_name}" not in out_pm:
                if not apk_or_ipa_path:
                    raw_inst = _prompt(prompt_fn, f"  {package_name} belum terpasang. Path APK untuk install (kosong=lewati)", default="").strip("\"'")
                    if raw_inst:
                        cand_i = Path(raw_inst).expanduser().resolve()
                        if cand_i.exists():
                            apk_or_ipa_path = cand_i
                if apk_or_ipa_path and _prompt_yes_no(prompt_fn, f"  Install {apk_or_ipa_path.name} ke device sekarang?", default_yes=True):
                    rc_ins, _, err_ins = run_cmd([adb_bin, "install", "-r", str(apk_or_ipa_path)], timeout=90)
                    if rc_ins == 0:
                        print(f"  ✓ {package_name} terpasang")
                    else:
                        print(f"  [!] Gagal install APK: {err_ins.strip()}")
            else:
                print(f"  ✓ {package_name} sudah terpasang")

            if frida_bin and pull_adb_ok:
                ok_frida, msg_frida = _ensure_frida_server(adb_bin, frida_bin)
                print(f"  {'✓' if ok_frida else '[!]'} {msg_frida}")

    # ------------------------------------------------------------------
    # STEP 3: Capture Trafik HTTPS (1 Terminal: eksplorasi manual)
    # ------------------------------------------------------------------
    session = create_session(output_root, package_name, target_platform, "dynamic")
    dyn_root = session / "evidence"
    dyn_root.mkdir(parents=True, exist_ok=True)
    traffic_jsonl = dyn_root / "traffic.jsonl"
    config_path = session / "config" / "scope.json"
    print("\n[Step 3/4] Perekaman Trafik HTTPS & Eksplorasi Aplikasi")
    do_capture = True
    can_capture = device_ready and bool(mitm_bin or ios_profile_ready)
    previous_count = 0
    if prior_traffic:
        prev_total, prev_auth = count_captured_jsonl(prior_traffic, allowed_domains)
        print(f"  Rekaman sebelumnya ditemukan ({prev_total} request, {prev_auth} has_auth): {prior_traffic}")
        cap_choice = _prompt(
            prompt_fn,
            "  Pilih mode rekaman [1=Rekam sesi baru (timpa), 2=Lanjutkan tambah ke rekaman lama, 3=Pakai rekaman yang ada (skip capture)]",
            default="1",
        )
        if cap_choice == "3":
            _copy_scoped_traffic(prior_traffic, traffic_jsonl, allowed_domains)
            do_capture = False
        elif cap_choice == "2":
            _copy_scoped_traffic(prior_traffic, traffic_jsonl, allowed_domains)
            previous_count, _ = count_captured_jsonl(traffic_jsonl, allowed_domains)

    frida_script = Path(anchor_file).resolve().parent / "dynamic_scripts" / "frida" / "flutter_ssl_and_storage.js"
    mitm_addon = Path(anchor_file).resolve().parent / "scanner" / "mitm_capture.py"
    logcat_file = dyn_root / "runtime_log.txt"
    ssl_pinning_observed: Optional[bool] = None
    captured_logcat: Optional[Path] = logcat_file if logcat_file.is_file() else None

    try:
        if do_capture:
            if not can_capture or (not ios_profile_ready and not mitm_addon.is_file()):
                print("  [!] Sesi belum lengkap. Perangkat uji atau perekam HTTP belum siap.")
                return 1
            if not ios_profile_ready and is_port_in_use(proxy_port):
                print(f"  [!] Port {proxy_port} sudah dipakai. Bebaskan port lalu mulai ulang sesi.")
                return 1

            if adb_bin and used_reverse_proxy:
                rollback_proxy_cmds = _setup_adb_transparent_proxy(adb_bin, proxy_port, use_iptables=pull_adb_ok)
                extra = " + iptables NAT root (Flutter Dart)" if rollback_proxy_cmds else ""
                print(f"  ✓ Fallback adb reverse + global http_proxy 127.0.0.1:{proxy_port}{extra} siap (otomatis reset)")

            cap_rc, ssl_pinning_observed, captured_logcat = _capture_live_session(
                mitm_bin=mitm_bin,
                mitm_addon=mitm_addon,
                frida_bin=frida_bin,
                frida_script=frida_script,
                adb_bin=adb_bin,
                pull_adb_ok=pull_adb_ok,
                package_name=package_name,
                allowed_domains=allowed_domains,
                proxy_port=proxy_port,
                out_jsonl=traffic_jsonl,
                prompt_fn=prompt_fn,
                explore_banner="\n  >> Perekaman aktif. Jelajahi sendiri halaman yang ingin diuji, lalu tekan ENTER saat selesai.",
                warn_on_unauth=True,
                logcat_out=logcat_file,
                target_platform=target_platform,
                xcrun_bin=xcrun_bin if ios_sim_ready else None,
                ios_profile_ready=ios_profile_ready,
            )
            if cap_rc != 0:
                return cap_rc

        captured, authenticated = count_captured_jsonl(traffic_jsonl, allowed_domains)
        if captured == 0 or (do_capture and captured <= previous_count):
            message = "Belum ada request baru dalam scope." if do_capture else "Rekaman lama tidak berisi request dalam scope."
            print(f"  [!] Sesi belum lengkap. {message}")
            return 1

        source = "live" if do_capture else "rekaman sebelumnya"
        print(f"  Cakupan ({source}): {captured} request dalam scope, {authenticated} membawa kredensial.")
        if authenticated == 0:
            print("  [!] Cakupan terbatas: request setelah login belum terbukti.")

    finally:
        if adb_bin and rollback_proxy_cmds is not None:
            _teardown_adb_transparent_proxy(adb_bin, proxy_port, rollback_proxy_cmds)

    resolved_app_name = (
        str(selected_static.get("app_name") or "").strip() if selected_static else ""
    )
    if not resolved_app_name and apk_or_ipa_path and apk_or_ipa_path.exists():
        if apk_or_ipa_path.suffix.lower() == ".apk":
            resolved_app_name = extract_apk_app_label(apk_or_ipa_path)
        elif apk_or_ipa_path.suffix.lower() in (".ipa", ".app"):
            _, resolved_app_name = extract_ios_bundle_metadata(apk_or_ipa_path)

    cfg_payload = {
        "package_name": package_name,
        "app_name": resolved_app_name,
        "platform": target_platform,
        "allowed_domains": allowed_domains,
        "static_report_json": str(static_report_path) if static_report_path else "",
        "captured_traffic_jsonl": str(traffic_jsonl),
        "token_a": "",
        "token_b": "",
        "allow_write_replay": False,
        "notes": "Dibuat otomatis oleh Guided Dynamic Wizard. Token tetap diambil via env / runtime.",
    }
    config_path.parent.mkdir(parents=True, exist_ok=True)
    config_path.write_text(json.dumps(cfg_payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    print("\n[Step 4/4] Pengujian Keamanan, Cetak PDF")
    progress = StepProgress(enabled=True)
    summary: ScanSummary = run_dynamic_scan(
        allowed_domains=allowed_domains,
        package_name=package_name,
        app_name=resolved_app_name,
        platform=target_platform,
        captured_jsonl=traffic_jsonl if traffic_jsonl.exists() else None,
        static_report_json=static_report_path,
        pull_adb_storage=(pull_adb_ok if target_platform == "android" else False),
        pull_ios_sim_storage=(ios_sim_ready if target_platform == "ios" else False),
        token_a=os.environ.get("SCAN_TOKEN_A") or None,
        token_b=os.environ.get("SCAN_TOKEN_B") or None,
        nuclei_template=nuclei_template,
        logcat_path=captured_logcat,
        ssl_pinning_observed=ssl_pinning_observed,
        progress=progress,
    )

    findings_dir = session / "findings"
    summary_dir = session / "summary"
    with progress.step("Menyusun laporan Temuan, Summary & PDF") as st:
        reports = write_reports(summary, findings_dir, generate_pdf=True)
        sum_reports = write_summary_reports(summary, summary_dir, generate_pdf=True)
        st.done(str(reports.get("pdf_engine") or "selesai"))

    manifest = record_session(output_root, session, summary, {
        **{"findings_" + name: path for name, path in reports.items() if name != "pdf_engine"},
        **{"summary_" + name: path for name, path in sum_reports.items() if name != "pdf_engine"},
        "traffic": traffic_jsonl, "runtime_log": captured_logcat,
        "config": config_path,
    })

    counts = summary.counts_by_severity()
    print(f"\nDynamic scan selesai: {summary.package_name or package_name} ({summary.platform})")
    print(
        f"Temuan -> HIGH: {counts['HIGH']}, MEDIUM: {counts['MEDIUM']}, "
        f"LOW: {counts['LOW']}, INFO: {counts['INFO']}"
    )
    print(f"Manifest sesi    : {manifest}")
    print(f"Config Tersimpan : {config_path}")
    print(f"PDF Temuan       : {reports.get('pdf') or reports.get('html')}")
    print(f"PDF Summary      : {sum_reports.get('pdf') or sum_reports.get('html')}")
    prompt_reveal_output(reports, enabled=True)
    if device_ready and adb_bin:
        print(
            "Catatan: Jika emulator memakai '-http-proxy http://127.0.0.1:8080' dan sesi capture sudah berakhir, "
            "matikan/restart emulator secara normal bila ingin memakai internet app tanpa proxy."
        )
        if _prompt_yes_no(prompt_fn, "Matikan emulator ber-proxy sekarang?", default_yes=False):
            run_cmd([adb_bin, "emu", "kill"], timeout=10)
    return 0
