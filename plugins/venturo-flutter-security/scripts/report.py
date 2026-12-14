"""Local adapter: expose typed counts and trusted rule descriptions only."""
import argparse
from collections import Counter
import json
import re
import socket
import zipfile
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from uuid import uuid4

ENGINE = Path(__file__).resolve().parent / "engine"
LEVELS = ("HIGH", "MEDIUM", "LOW", "INFO")


def new_session():
    sys.path.insert(0, str(ENGINE))
    from scanner.report_generator import default_output_root

    session = default_output_root(__file__) / uuid4().hex
    session.mkdir(mode=0o700)
    return session


def run_engine(session, script, args):
    diagnostic = session / "engine-error.log"
    with diagnostic.open("wb") as stderr:
        result = subprocess.run(
            [sys.executable, str(ENGINE / script), *args],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=stderr,
        )
    if result.returncode:
        raise SystemExit(
            f"Engine {script} gagal (exit {result.returncode}). "
            f"Periksa log secara lokal: {diagnostic}"
        )
    diagnostic.unlink()


REPORT_EXTENSIONS = {"json": ".json", "html": ".html", "md": ".md", "pdf": ".pdf"}


def report_files(path, manifest_files):
    """Expose only existing report artifacts within the session folder."""
    session = path.parent.resolve()
    artifacts = {}
    categories = ("findings", "summary") if manifest_files is not None else ("findings",)
    for category in categories:
        for kind, suffix in REPORT_EXTENSIONS.items():
            key = f"{category}_{kind}"
            filename = manifest_files.get(key) if manifest_files is not None else path.with_suffix(suffix).name
            if not isinstance(filename, str) or not filename:
                continue
            artifact = (session / filename).resolve()
            if artifact.is_relative_to(session) and artifact.suffix == suffix and artifact.is_file():
                artifacts[key] = str(artifact)
    return artifacts


def summarize(path, analyze):
    if path.name == "manifest.json":
        manifest_files = json.loads(path.read_text(encoding="utf-8"))["files"]
        if not isinstance(manifest_files, dict):
            raise ValueError()
        artifacts = report_files(path, manifest_files)
        report = artifacts.get("findings_json") or artifacts.get("summary_json")
        if report is None:
            raise ValueError()
        data = json.loads(Path(report).read_text(encoding="utf-8"))
        artifacts["manifest"] = str(path.resolve())
    else:
        data = json.loads(path.read_text(encoding="utf-8"))
        artifacts = report_files(path, None)
    counts = {level: data["severity_counts"][level] for level in LEVELS}
    if any(type(n) is not int or n < 0 for n in counts.values()):
        raise ValueError()
    result = {"severity_counts": counts, "artifacts": artifacts}
    if data.get("platform") in ("dynamic-ios", "dynamic-android"):
        stats = data.get("metadata", {}).get("dynamic_stats", {})
        n = stats.get("captured_requests")
        result["captured_requests"] = n if type(n) is int and n >= 0 else None
        if data.get("metadata", {}).get("scan_mode") == "http-coverage":
            framework = data["metadata"].get("framework")
            result.update(framework=framework if framework in ("Flutter", "Flutter tidak terdeteksi") else "Belum diketahui",
                          platform=data["platform"], package_name=data.get("package_name"),
                          app_name=data.get("app_name"), version=data.get("version"),
                          scoped_connects=stats.get("scoped_connects"),
                          tls_client_failures=stats.get("tls_client_failures"),
                          session_status=stats.get("session_status"),
                          cleanup_warnings=stats.get("cleanup_warnings", []),
                          coverage="observed" if n else "unverified")
        auth_n = stats.get("captured_auth_requests")
        result["captured_auth_requests"] = auth_n if type(auth_n) is int and auth_n >= 0 else None
        if data.get("metadata", {}).get("scan_mode") == "runtime-log":
            result["mode"] = "runtime-log"
    if analyze:
        patterns = json.loads((ENGINE / "rules/patterns.json").read_text())
        catalog = {r["id"]: r for group in patterns.values() if isinstance(group, list)
                   for r in group if isinstance(r, dict) and "id" in r}
        catalog["DYN-RUNTIME-LOGCAT-SECRET"] = {"recommendation": "Hapus pencatatan kredensial pada log aplikasi."}
        occurrences = Counter(f.get("rule_id") for f in data["findings"])
        result["rules"] = [{"id": rid, "count": occurrences[rid],
                            "guidance": rule.get("recommendation", "")}
                           for rid, rule in catalog.items() if rid in occurrences]
        result["uncatalogued_findings"] = sum(n for rid, n in occurrences.items() if rid not in catalog)
    return result


def scan(path):
    if path.suffix.lower() not in (".apk", ".ipa") or not path.is_file():
        raise ValueError()
    session = new_session()
    run_engine(session, "scan.py", ["--quiet", "--no-prompt", "--no-pdf",
               "--mobsf-url", "", "--out", str(session), "--", str(path)])
    return summarize_generated_report(session)


def dynamic(path):
    if path.suffix.lower() != ".json" or not path.is_file():
        raise ValueError()
    config = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(config.get("allowed_domains"), list) or not config["allowed_domains"]:
        raise ValueError()
    session = new_session()
    run_engine(session, "dynamic_scan.py", ["--config", str(path),
               "--no-prompt", "--no-pdf", "--quiet", "--out", str(session)])
    return summarize_generated_report(session)


def summarize_generated_report(session):
    report, = session.glob("*.json")
    # Use generated names in the handoff. Original filenames may contain app data.
    for suffix in (".json", ".md", ".html"):
        report.with_suffix(suffix).rename(session / ("report" + suffix))
    result = summarize(session / "report.json", False)
    return {**result, "report": str(session / "report.json"), "html": str(session / "report.html")}


def audit_log(path, platform, scope_domain=None, visited_pages=()):
    if path.suffix.lower() not in (".log", ".txt") or not path.is_file():
        raise ValueError()
    sys.path.insert(0, str(ENGINE))
    from scanner.common import ScanSummary
    from scanner.dynamic_scanner import audit_runtime_logcat
    from scanner.report_generator import write_reports

    summary = ScanSummary(platform="dynamic-" + platform, target_path="", app_name="Runtime Log Audit")
    summary.metadata["scan_mode"] = "runtime-log"
    if scope_domain:
        summary.metadata["allowed_domains"] = [scope_domain]
    if visited_pages:
        summary.metadata["ui_pages_visited"] = list(dict.fromkeys(visited_pages))
    summary.metadata["dynamic_stats"] = {
        "captured_requests": 0,
        "captured_auth_requests": 0,
        "auth_replay_requests": 0,
        "logcat_audit": "audit log lokal saja",
    }
    summary.tools_used.append("runtime-log-audit")
    audit_runtime_logcat(path.read_text(encoding="utf-8", errors="replace"),
                        summary, set(), source_label="runtime log")
    session = new_session()
    reports = write_reports(summary, session, generate_pdf=False)
    result = summarize(reports["json"], False)
    return {**result, "visited_page_count": len(summary.metadata.get("ui_pages_visited", [])),
            "report": str(reports["json"]), "html": str(reports["html"])}


def boot_android_avd(name, port=8080):
    adb = android_adb()
    from scanner.dynamic_wizard import find_android_sdk_tool, _boot_emulator_with_proxy
    emulator = find_android_sdk_tool("emulator")
    if not emulator:
        raise SystemExit("Android Emulator belum tersedia.")
    avds = subprocess.run([emulator, "-list-avds"], capture_output=True, text=True,
                          check=True, timeout=10).stdout.splitlines()
    if not name:
        return {"avds": avds}
    if name not in avds:
        raise SystemExit("AVD pilihan tidak tersedia.")
    if android_devices()["devices"]:
        raise SystemExit("Boot ini memakai ADB default. Tutup emulator uji atau lepas perangkat ADB lain dahulu.")
    ready, proc = _boot_emulator_with_proxy(emulator, adb, name, port)
    if not ready:
        if proc and proc.poll() is None:
            proc.terminate()
        raise SystemExit("Boot emulator dengan proxy gagal.")
    return {"avd": name, "device": android_devices()["selected_device"], "startup_proxy": True}


def apk_has_flutter(apk):
    with zipfile.ZipFile(apk) as archive:
        return any(entry.startswith("assets/flutter_assets/") or
                   entry.rsplit("/", 1)[-1] in {"libflutter.so", "libapp.so"}
                   for entry in archive.namelist())


def capture_android_http(package, domain, device, startup_proxy=False, port=8080):
    if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+", package):
        raise SystemExit("Package ID Android tidak valid.")
    from http_live.session import capture
    if not device or not re.fullmatch(r"emulator-\d+", device):
        raise SystemExit("Pilih serial emulator dari daftar perangkat Android.")
    adb = android_adb()
    installed = subprocess.run([adb, "-s", device, "shell", "pm", "path", package],
                               capture_output=True, text=True, timeout=10)
    if installed.returncode or not installed.stdout.startswith("package:"):
        raise SystemExit("Aplikasi belum tersedia pada emulator pilihan.")
    from scanner.common import ScanSummary
    from scanner.report_generator import write_reports
    from scanner.axml_decoder import extract_apk_app_label
    from scanner.common import format_app_version
    paths = [line.removeprefix("package:") for line in installed.stdout.splitlines()
             if line.startswith("package:")]
    base = next((path for path in paths if path.endswith("/base.apk")), paths[0])
    name = ""
    framework = "Flutter tidak terdeteksi"
    with TemporaryDirectory() as temp:
        apk = Path(temp) / "component.apk"
        for path in [base, *(part for part in paths if part != base)]:
            pull = subprocess.run([adb, "-s", device, "pull", path, str(apk)],
                                  capture_output=True, timeout=120)
            if pull.returncode:
                framework = "Belum diketahui"
                continue
            if path == base:
                name = extract_apk_app_label(apk)
            try:
                if apk_has_flutter(apk):
                    framework = "Flutter"
                    break
            except (OSError, zipfile.BadZipFile):
                framework = "Belum diketahui"
    info = subprocess.run([adb, "-s", device, "shell", "dumpsys", "package", package],
                          capture_output=True, text=True, timeout=15, check=True).stdout
    version_name = re.search(r"(?m)^\s*versionName=(\S+)", info)
    version_code = re.search(r"(?m)^\s*versionCode=(\d+)", info)
    version = format_app_version(version_name[1] if version_name else "",
                                 version_code[1] if version_code else "")
    if framework == "Flutter" and not startup_proxy:
        raise SystemExit("Untuk Flutter, boot AVD dengan proxy lalu jalankan capture dengan --startup-proxy.")
    session = new_session()
    stats = capture(adb, device, domain, session, startup_proxy=startup_proxy, port=port)
    summary = ScanSummary(platform="dynamic-android", target_path="", app_name=name or package, version=version,
                          package_name=package, is_flutter=framework == "Flutter")
    summary.metadata.update(scan_mode="http-coverage", framework=framework, allowed_domains=[domain],
                            device=device, dynamic_stats=stats)
    reports = write_reports(summary, session, generate_pdf=False)
    return summarize(reports["json"], False)


def android_adb():
    sys.path.insert(0, str(ENGINE))
    from scanner.dynamic_wizard import find_android_sdk_tool

    adb = find_android_sdk_tool("adb")
    if not adb:
        raise SystemExit("ADB belum tersedia. Siapkan Android Platform-Tools.")
    return adb


def android_devices(device=None, port=8080):
    """List connected system devices and report proxy readiness without changing settings."""
    adb = android_adb()
    result = subprocess.run([adb, "devices", "-l"], capture_output=True, text=True, timeout=8)
    if result.returncode:
        raise SystemExit("Daftar perangkat Android tidak tersedia dari ADB.")
    devices = []
    for line in result.stdout.splitlines():
        fields = line.split()
        if len(fields) < 2 or fields[0] == "List" or fields[0].startswith("*"):
            continue
        serial, state = fields[:2]
        model = next((field.removeprefix("model:") for field in fields[2:] if field.startswith("model:")), None)
        devices.append({
            "serial": serial, "state": state, "model": model,
            "kind": "emulator" if serial.startswith("emulator-") else "device",
        })
    ready = [item["serial"] for item in devices if item["state"] == "device"]
    if device and device not in ready:
        raise SystemExit("Serial Android yang dipilih tidak siap di ADB.")
    selected = device or (ready[0] if len(ready) == 1 else None)

    try:
        with socket.create_connection(("127.0.0.1", port), timeout=1):
            proxy_listener = True
    except OSError:
        proxy_listener = False

    global_proxy_configured = None
    if selected:
        proxy = subprocess.run(
            [adb, "-s", selected, "shell", "settings", "get", "global", "http_proxy"],
            capture_output=True, text=True, timeout=8,
        )
        if proxy.returncode == 0:
            global_proxy_configured = proxy.stdout.strip() not in ("", "null", ":0")
    return {
        "devices": devices,
        "selected_device": selected,
        "proxy_listener": proxy_listener,
        "proxy_port": port,
        "android_global_proxy_configured": global_proxy_configured,
    }


def audit_live_android(package, device=None, visited_pages=()):
    """Collect logs from a running app until the user finishes exploring."""
    if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+", package):
        raise SystemExit("Berikan package ID Android yang valid.")
    if not sys.stdin.isatty():
        raise SystemExit("Audit live membutuhkan terminal interaktif agar bisa menunggu pengguna.")

    adb = android_adb()
    command = [adb, "-s", device] if device else [adb]
    target = subprocess.run(command + ["get-state"], capture_output=True, text=True, timeout=8)
    if target.returncode != 0 or target.stdout.strip() != "device":
        raise SystemExit("ADB belum terhubung ke perangkat yang siap. Pilih serial bila ada beberapa perangkat.")
    process = subprocess.run(
        command + ["shell", "pidof", "-s", package], capture_output=True, text=True, timeout=8
    )
    pid = process.stdout.strip()
    if process.returncode != 0 or not pid.isascii() or not pid.isdecimal():
        raise SystemExit("Aplikasi belum berjalan. Buka aplikasi pada perangkat uji dan coba lagi.")

    with TemporaryDirectory(prefix="flutter-runtime-") as directory:
        log_path = Path(directory) / "runtime.log"
        with log_path.open("wb") as output:
            recorder = subprocess.Popen(
                command + ["logcat", f"--pid={pid}", "-T", "1"],
                stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.DEVNULL,
            )
            try:
                if recorder.poll() is not None:
                    raise SystemExit("Perekam log gagal dimulai. Periksa koneksi ADB.")
                input("Perekaman log runtime aktif. Jelajahi aplikasi lalu tekan Enter saat selesai. ")
                if recorder.poll() is not None:
                    raise SystemExit("Perekaman log terputus sebelum sesi selesai. Periksa koneksi ADB.")
            except (EOFError, KeyboardInterrupt):
                raise SystemExit("Audit live dibatalkan.") from None
            finally:
                if recorder.poll() is None:
                    recorder.terminate()
                    try:
                        recorder.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        recorder.kill()
                        recorder.wait()
        # A relaunched app gets a new PID and is outside the original capture.
        process = subprocess.run(
            command + ["shell", "pidof", "-s", package], capture_output=True, text=True, timeout=8
        )
        if process.returncode != 0 or process.stdout.strip() != pid:
            raise SystemExit("Proses aplikasi berubah saat sesi berjalan. Ulangi audit setelah aplikasi siap.")
        with log_path.open(encoding="utf-8", errors="replace") as records:
            line_count = sum(bool(line.strip()) for line in records)
        if not line_count:
            raise SystemExit("Sesi belum lengkap. Tidak ada baris log aplikasi yang terekam.")
        result = audit_log(log_path, "android", visited_pages=visited_pages)
        return {**result, "captured_log_lines": line_count}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=("scan", "dynamic", "summary", "analyze", "runtime-android", "runtime-ios", "runtime-android-live", "android-http-live", "android-devices", "android-boot"), default="summary")
    parser.add_argument("--scope-domain", help="Domain yang dibatasi untuk audit runtime log.")
    parser.add_argument("--visited-page", action="append", default=[], help="Menu yang benar-benar dibuka dalam sesi runtime.")
    parser.add_argument("--device", help="Serial ADB untuk audit live atau diagnostik Android.")
    parser.add_argument("path", nargs="?", help="Path berkas atau package ID untuk audit live Android.")
    parser.add_argument("--startup-proxy", action="store_true")
    parser.add_argument("--proxy-port", type=int, default=8080)
    args = parser.parse_args()
    if not 1 <= args.proxy_port <= 65535:
        parser.error("--proxy-port harus antara 1 dan 65535.")
    try:
        if args.mode == "android-boot":
            print(json.dumps(boot_android_avd(args.path, args.proxy_port)))
            return
        if args.mode == "android-devices":
            result = android_devices(args.device, args.proxy_port)
            print(json.dumps(result, ensure_ascii=False))
            return
        if args.path is None:
            parser.error("Path berkas atau package ID diperlukan.")
        if args.mode == "android-http-live":
            print(json.dumps(capture_android_http(args.path, args.scope_domain, args.device, args.startup_proxy, args.proxy_port)))
            return
        if args.mode == "runtime-android-live":
            print(json.dumps(audit_live_android(args.path, args.device, args.visited_page), ensure_ascii=False))
            return
        path = Path(args.path).expanduser().resolve()
        if args.mode == "scan":
            result = scan(path)
        elif args.mode == "dynamic":
            result = dynamic(path)
        elif args.mode.startswith("runtime-"):
            result = audit_log(path, args.mode.removeprefix("runtime-"), args.scope_domain, args.visited_page)
        else:
            result = summarize(path, args.mode == "analyze")
    except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.SubprocessError):
        parser.exit(1, "Gagal memproses input. Periksa format, izin file, dan instalasi engine lokal.\n")
    print(json.dumps(result, ensure_ascii=False))


if __name__ == "__main__":
    main()
