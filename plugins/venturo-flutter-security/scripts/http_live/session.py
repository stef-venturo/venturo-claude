"""Passive, domain-scoped HTTP coverage for an Android staging emulator."""
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import shutil
import subprocess
import threading


def verify_startup_proxy(adb, device, port):
    """Match the selected emulator's AVD and the exact host proxy argument."""
    avd = subprocess.run([adb, "-s", device, "emu", "avd", "name"], capture_output=True,
                         text=True, timeout=8, check=True).stdout.splitlines()
    processes = subprocess.run(["ps", "-ax", "-o", "command="], capture_output=True,
                               text=True, timeout=8, check=True).stdout.splitlines()
    candidates = []
    for command in processes:
        if not avd or avd[0] not in command:
            continue
        try:
            args = shlex.split(command)
        except ValueError:
            continue
        if not args or not Path(args[0]).name.startswith(("qemu-system-", "emulator")):
            continue
        if any(args[index:index + 2] == ["-avd", avd[0]] for index in range(len(args))):
            candidates.append(args)
    expected = ["-http-proxy", f"http://127.0.0.1:{port}"]
    if len(candidates) != 1 or not any(
        candidates[0][index:index + 2] == expected for index in range(len(candidates[0]))
    ):
        raise SystemExit(f"Proxy boot emulator belum terverifikasi pada port {port}. Boot ulang AVD dengan port yang sama.")


def capture(adb, device, domain, session, *, startup_proxy=False, port=8080):
    if not re.fullmatch(r"emulator-\d+", device or ""):
        raise SystemExit("Pilih serial emulator Android yang tersedia.")
    domain = (domain or "").lower().rstrip(".")
    label = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    if len(domain) > 253 or not re.fullmatch(rf"{label}(?:\.{label})+", domain):
        raise SystemExit("Masukkan hostname API staging, tanpa skema atau path.")
    if startup_proxy:
        verify_startup_proxy(adb, device, port)
    mitm = shutil.which("mitmdump")
    if not mitm:
        raise SystemExit("Perekaman HTTP membutuhkan mitmdump pada PATH.")

    def settings(*args):
        return subprocess.run([adb, "-s", device, "shell", "settings", *args],
                              capture_output=True, text=True, timeout=10, check=True).stdout.strip()

    reverse_port = None
    previous = settings("get", "global", "http_proxy")
    if previous not in ("null", "", ":0"):
        raise SystemExit("Emulator memakai proxy lain. Pilih emulator uji khusus.")
    scope = rf"(?i)^{re.escape(domain)}:([0-9]+)$"
    command = [mitm, "-q", "--listen-host", "127.0.0.1", "--listen-port", str(port),
               "--allow-hosts", scope, "--allow-hosts", r"^venturo-probe\.invalid:80$", "--set", "flow_detail=0", "--set", "connection_strategy=lazy",
               "-s", str(Path(__file__).with_name("counter.py"))]
    probe_token = secrets.token_hex(16)
    proxy = subprocess.Popen(command, env={**os.environ, "VENTURO_HTTP_DOMAIN": domain,
                                              "VENTURO_PROBE": probe_token},
                             stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, text=True, errors="replace")
    ready = threading.Event()
    count = 0
    connects = 0
    tls_failures = 0
    diagnostic = "Periksa mitmdump dan konfigurasi perekam."
    last_startup_line = ""
    status = "interrupted"
    cleanup_warnings = []
    checkpoint = session / "capture-status.json"

    def stats():
        return {"captured_requests": count, "scoped_connects": connects,
                "tls_client_failures": tls_failures, "session_status": status,
                "cleanup_warnings": cleanup_warnings}

    def save_checkpoint():
        temporary = checkpoint.with_suffix(".tmp")
        temporary.write_text(json.dumps(stats()), encoding="utf-8")
        temporary.replace(checkpoint)

    def read_events():
        nonlocal count, connects, tls_failures, diagnostic, last_startup_line
        for line in proxy.stdout:
            event = line.strip()
            if event == "READY":
                ready.set()
            elif event == "CONNECT":
                connects += 1
                if connects == 1:
                    print("Koneksi HTTPS ke domain terdeteksi. Menunggu request HTTP.", flush=True)
            elif event == "TLS_CLIENT_FAILED":
                tls_failures += 1
                print(f"Handshake TLS klien gagal dalam scope: {tls_failures}", flush=True)
            elif "address already in use" in line.lower():
                diagnostic = f"Port {port} sedang dipakai."
            elif "error in script" in line.lower():
                diagnostic = "Addon mitmdump gagal dimuat."
            elif event == "REQUEST":
                count += 1
                print(f"Request dalam scope: {count}", flush=True)
            elif not ready.is_set() and event:
                last_startup_line = event[-2000:]
            if event in ("READY", "CONNECT", "TLS_CLIENT_FAILED", "REQUEST"):
                save_checkpoint()

    reader = threading.Thread(target=read_events, daemon=True)
    reader.start()
    stop = session / "selesai"
    changed = False
    try:
        if not ready.wait(8) or proxy.poll() is not None:
            if proxy.poll() is not None:
                reader.join(timeout=1)
            if last_startup_line:
                diagnostic_path = session / "proxy-startup.log"
                diagnostic_path.write_text(last_startup_line + "\n", encoding="utf-8")
                diagnostic += f" Detail startup lokal: {diagnostic_path}"
            raise SystemExit(f"Proxy gagal dimulai. {diagnostic}")
        forward = subprocess.run([adb, "-s", device, "reverse", "tcp:0", f"tcp:{port}"],
                                 check=True, capture_output=True, text=True, timeout=10)
        reverse_port = int(forward.stdout.strip())
        address = f"127.0.0.1:{reverse_port}"
        if not startup_proxy and previous != address:
            changed = True
            settings("put", "global", "http_proxy", address)
        if not startup_proxy and settings("get", "global", "http_proxy") != address:
            raise SystemExit("Proxy emulator belum terpasang.")
        probe = subprocess.run(
            [adb, "-s", device, "shell",
             r"(printf 'GET http://venturo-probe.invalid/ HTTP/1.1\r\nHost: venturo-probe.invalid\r\nConnection: close\r\n\r\n'; sleep 1)"
             f" | toybox nc -w 4 127.0.0.1 {reverse_port}"],
            capture_output=True, timeout=8,
        )
        if probe_token.encode("ascii") not in probe.stdout:
            raise SystemExit(f"Uji koneksi emulator ke perekam gagal. Periksa ADB reverse ke port {port}.")
        if startup_proxy:
            print("Argumen proxy boot terverifikasi. Uji lokal melalui ADB reverse berhasil.", flush=True)
        print(f"Perekam siap. Buka aplikasi. Scope: {domain}. Request dalam scope: 0. "
              f"Penanda selesai: {stop}", flush=True)
        while not stop.exists():
            try:
                proxy.wait(timeout=0.5)
            except subprocess.TimeoutExpired:
                continue
            print("Perekam terputus. Menyimpan hasil parsial.", flush=True)
            break
        else:
            if proxy.poll() is None:
                status = "completed"
    except KeyboardInterrupt:
        print("Sesi dihentikan. Menyimpan hasil parsial.", flush=True)
    finally:
        try:
            if changed and settings("get", "global", "http_proxy") == address:
                settings("put", "global", "http_proxy", ":0")
                if previous in ("null", ""):
                    settings("delete", "global", "http_proxy")
        except (OSError, subprocess.SubprocessError):
            cleanup_warnings.append("Pengaturan proxy Android belum berhasil dipulihkan.")
        finally:
            if proxy.poll() is None:
                proxy.terminate()
            try:
                proxy.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proxy.kill()
                proxy.wait()
            reader.join()
            proxy.stdout.close()
            stop.unlink(missing_ok=True)
            if reverse_port is not None:
                try:
                    subprocess.run([adb, "-s", device, "reverse", "--remove", f"tcp:{reverse_port}"],
                                   check=True, capture_output=True, timeout=10)
                except (OSError, subprocess.SubprocessError):
                    cleanup_warnings.append("ADB reverse belum berhasil dilepas.")
    save_checkpoint()
    return stats()
