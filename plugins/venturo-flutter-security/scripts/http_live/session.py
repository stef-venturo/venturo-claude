"""Passive, domain-scoped HTTP coverage for an Android staging emulator."""
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import threading


def capture(adb, device, domain, session, *, startup_proxy=False, port=8080):
    if not re.fullmatch(r"emulator-\d+", device or ""):
        raise SystemExit("Pilih serial emulator Android yang tersedia.")
    domain = (domain or "").lower().rstrip(".")
    label = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    if len(domain) > 253 or not re.fullmatch(rf"{label}(?:\.{label})+", domain):
        raise SystemExit("Masukkan hostname API staging, tanpa skema atau path.")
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

    def read_events():
        nonlocal count, connects, tls_failures, diagnostic
        for line in proxy.stdout:
            if line.strip() == "READY":
                ready.set()
            elif line.strip() == "CONNECT":
                connects += 1
                if connects == 1:
                    print("Koneksi HTTPS ke domain terdeteksi. Menunggu request HTTP.", flush=True)
            elif line.strip() == "TLS_CLIENT_FAILED":
                tls_failures += 1
                print(f"Handshake TLS klien gagal dalam scope: {tls_failures}", flush=True)
            elif "address already in use" in line.lower():
                diagnostic = f"Port {port} sedang dipakai."
            elif "error in script" in line.lower():
                diagnostic = "Addon mitmdump gagal dimuat."
            elif line.strip() == "REQUEST":
                count += 1
                print(f"Request dalam scope: {count}", flush=True)

    reader = threading.Thread(target=read_events, daemon=True)
    reader.start()
    stop = session / "selesai"
    changed = False
    try:
        if not ready.wait(8) or proxy.poll() is not None:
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
        print(f"Perekam siap. Buka aplikasi. Scope: {domain}. Request dalam scope: 0. "
              f"Penanda selesai: {stop}", flush=True)
        while not stop.exists():
            try:
                proxy.wait(timeout=0.5)
            except subprocess.TimeoutExpired:
                continue
            raise SystemExit("Koneksi perekam terputus sebelum sesi selesai.")
    finally:
        try:
            if changed and settings("get", "global", "http_proxy") == address:
                settings("put", "global", "http_proxy", ":0")
                if previous in ("null", ""):
                    settings("delete", "global", "http_proxy")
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
                subprocess.run([adb, "-s", device, "reverse", "--remove", f"tcp:{reverse_port}"],
                               check=True, capture_output=True, timeout=10)
    return {"captured_requests": count, "scoped_connects": connects, "tls_client_failures": tls_failures}
