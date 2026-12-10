#!/usr/bin/env python3
"""Cross-platform environment checker & install guide (Windows / macOS / Linux)."""

from __future__ import annotations

import argparse
import importlib.util
import io
import os
import platform
import shutil
import stat
import subprocess
import sys
import urllib.request
import venv
import zipfile
from pathlib import Path
from typing import Dict, List, Optional, Tuple


def managed_tools_root() -> Path:
    """Return user-local tools directory for auto-installed dynamic dependencies."""
    return Path.home() / ".flutter-sec-scanner"


def _detect_os_key() -> str:
    sys_name = platform.system().lower()
    if sys_name.startswith("win"):
        return "windows"
    if sys_name == "darwin":
        return "macos"
    return "linux"


def find_tool(name: str, env_var: Optional[str] = None) -> Optional[str]:
    """Locate an external CLI binary via env override, PATH, managed venv, or user-bin directories."""
    if env_var:
        raw = os.environ.get(env_var, "").strip()
        if raw and Path(raw).expanduser().exists():
            return str(Path(raw).expanduser())
    found = shutil.which(name)
    if found:
        return found
    home = Path.home()
    root = managed_tools_root()
    venv_bin = root / "tools-venv" / ("Scripts" if os.name == "nt" else "bin")
    candidates = (".exe", ".cmd", "") if os.name == "nt" else ("",)
    search_dirs = (
        venv_bin,
        root / "platform-tools",
        home / ".local" / "bin",
        home / ".maestro" / "bin",
        home / "go" / "bin",
    )
    for directory in search_dirs:
        for suffix in candidates:
            path = directory / f"{name}{suffix}"
            if path.is_file() and (os.name == "nt" or os.access(path, os.X_OK)):
                return str(path)
    return None


_find_tool = find_tool


def _find_pdf_engine(os_key: str) -> Optional[str]:
    if importlib.util.find_spec("weasyprint") is not None:
        return "weasyprint (Python)"

    candidates = [
        "google-chrome",
        "chromium",
        "chromium-browser",
        "chrome",
        "msedge",
    ]
    for cmd in candidates:
        hit = shutil.which(cmd)
        if hit:
            return hit

    extra_paths: List[Path] = []
    if os_key == "macos":
        extra_paths.extend(
            [
                Path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"),
                Path("/Applications/Chromium.app/Contents/MacOS/Chromium"),
                Path("/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge"),
            ]
        )
    elif os_key == "windows":
        for root_env in ("PROGRAMFILES", "PROGRAMFILES(X86)", "LOCALAPPDATA"):
            base = os.environ.get(root_env)
            if not base:
                continue
            extra_paths.extend(
                [
                    Path(base) / "Google/Chrome/Application/chrome.exe",
                    Path(base) / "Microsoft/Edge/Application/msedge.exe",
                ]
            )

    for p in extra_paths:
        if p.exists():
            return str(p)
    return None


# (tool_name, env_var, group, hints_by_os)
_OPTIONAL_TOOLS: List[Tuple[str, Optional[str], str, Dict[str, str]]] = [
    (
        "jadx",
        "JADX_PATH",
        "Static & Dart AOT (Disarankan)",
        {
            "windows": "winget install Skylot.jadx  (atau scoop install jadx)",
            "macos": "brew install jadx",
            "linux": "Unduh rilis jadx di GitHub atau install via package manager distro",
        },
    ),
    (
        "semgrep",
        None,
        "Static & Dart AOT (Disarankan)",
        {
            "windows": "pipx install semgrep  (atau gunakan WSL/Docker)",
            "macos": "brew install semgrep  (atau pipx install semgrep)",
            "linux": "pipx install semgrep  (atau pip install semgrep)",
        },
    ),
    (
        "gitleaks",
        None,
        "Static & Dart AOT (Disarankan)",
        {
            "windows": "winget install Gitleaks.Gitleaks  (atau scoop install gitleaks)",
            "macos": "brew install gitleaks",
            "linux": "Unduh binary rilis gitleaks atau snap/apt sesuai distro",
        },
    ),
    (
        "blutter",
        "BLUTTER_PATH",
        "Static & Dart AOT (Disarankan)",
        {
            "windows": "git clone https://github.com/worawit/blutter (set BLUTTER_PATH=C:\\path\\blutter.py)",
            "macos": "git clone https://github.com/worawit/blutter (atau set BLUTTER_PATH=/path/blutter.py)",
            "linux": "git clone https://github.com/worawit/blutter (atau set BLUTTER_PATH=/path/blutter.py)",
        },
    ),
    (
        "apksigner",
        None,
        "Static & Dart AOT (Disarankan)",
        {
            "windows": "Android Studio SDK Build-Tools (tambahkan build-tools ke PATH)",
            "macos": "brew install android-commandlinetools (Android SDK build-tools)",
            "linux": "sudo apt install apksigner  (atau Android SDK build-tools)",
        },
    ),
    (
        "apktool",
        None,
        "Static & Dart AOT (Disarankan)",
        {
            "windows": "scoop install apktool / choco install apktool",
            "macos": "brew install apktool",
            "linux": "sudo apt install apktool",
        },
    ),
    (
        "adb",
        None,
        "Dynamic / Staging Testing (Opsional)",
        {
            "windows": "winget install Google.PlatformTools",
            "macos": "brew install --cask android-platform-tools",
            "linux": "sudo apt install android-tools-adb",
        },
    ),
    (
        "frida",
        None,
        "Dynamic / Staging Testing (Opsional)",
        {
            "windows": "pip install frida-tools",
            "macos": "pipx install frida-tools",
            "linux": "pipx install frida-tools",
        },
    ),
    (
        "mitmdump",
        None,
        "Dynamic / Staging Testing (Opsional)",
        {
            "windows": "winget install mitmproxy.mitmproxy  (atau pipx install mitmproxy)",
            "macos": "brew install mitmproxy",
            "linux": "pipx install mitmproxy  (atau sudo apt install mitmproxy)",
        },
    ),
    (
        "nuclei",
        None,
        "Dynamic / Staging Testing (Opsional)",
        {
            "windows": "winget install ProjectDiscovery.Nuclei  (atau scoop install nuclei)",
            "macos": "brew install nuclei",
            "linux": "go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest",
        },
    ),
    (
        "maestro",
        None,
        "Dynamic / Staging Testing (Opsional)",
        {
            "windows": "Jalankan via WSL2: curl -Ls https://get.maestro.mobile.dev | bash",
            "macos": "curl -Ls 'https://get.maestro.mobile.dev' | bash",
            "linux": "curl -Ls 'https://get.maestro.mobile.dev' | bash",
        },
    ),
    (
        "docker",
        None,
        "Dynamic / Staging Testing (Opsional)",
        {
            "windows": "winget install Docker.DockerDesktop  (untuk MobSF lokal opsional)",
            "macos": "brew install --cask docker  (untuk MobSF lokal opsional)",
            "linux": "sudo apt install docker.io  (untuk MobSF lokal opsional)",
        },
    ),
]


def platform_tools_download_url(os_key: Optional[str] = None) -> str:
    """Return official Google Android SDK Platform-Tools download URL for current OS."""
    key = os_key or _detect_os_key()
    slug = {"macos": "darwin", "windows": "windows", "linux": "linux"}.get(key, "linux")
    return f"https://dl.google.com/android/repository/platform-tools-latest-{slug}.zip"


def install_adb_platform_tools(dest_root: Optional[Path] = None) -> Tuple[bool, str]:
    """Download and extract official Android SDK Platform-Tools (adb) into managed user dir."""
    root = dest_root or managed_tools_root()
    url = platform_tools_download_url()
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "flutter-sec-scanner/1.0"})
        with urllib.request.urlopen(req, timeout=120) as resp:
            zip_bytes = resp.read()
        with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
            resolved_root = root.resolve()
            for info in zf.infolist():
                rel = Path(info.filename)
                if rel.is_absolute() or ".." in rel.parts:
                    raise ValueError(f"Unsafe zip member path: {info.filename}")
                target = (resolved_root / rel).resolve()
                if resolved_root not in target.parents and target != resolved_root:
                    raise ValueError(f"Zip path escapes root: {info.filename}")
                if info.is_dir():
                    target.mkdir(parents=True, exist_ok=True)
                else:
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(zf.read(info.filename))
                    if os.name != "nt":
                        mode = (info.external_attr >> 16) & 0o777
                        if mode or target.name in ("adb", "fastboot", "etc1tool", "hprof-conv", "sqlite3"):
                            target.chmod((mode or 0o755) | stat.S_IXUSR)
        adb_name = "adb.exe" if os.name == "nt" else "adb"
        adb_path = root / "platform-tools" / adb_name
        if adb_path.is_file():
            return True, f"adb terpasang di {adb_path}"
        return False, "ekstraksi platform-tools selesai tetapi binary adb tidak ditemukan"
    except Exception as exc:
        return False, f"gagal mengunduh platform-tools: {exc}"


def install_python_dynamic_tools(
    packages: List[str],
    venv_dir: Optional[Path] = None,
) -> Tuple[bool, str]:
    """Install mitmproxy / frida-tools into an isolated managed virtualenv."""
    clean_pkgs = [p.strip() for p in packages if p and p.strip()]
    if not clean_pkgs:
        return True, "tidak ada paket Python yang perlu dipasang"
    vdir = venv_dir or (managed_tools_root() / "tools-venv")
    pip_bin = vdir / ("Scripts" if os.name == "nt" else "bin") / ("pip.exe" if os.name == "nt" else "pip")
    py_bin = vdir / ("Scripts" if os.name == "nt" else "bin") / ("python.exe" if os.name == "nt" else "python")
    try:
        if not py_bin.is_file():
            vdir.parent.mkdir(parents=True, exist_ok=True)
            venv.create(vdir, with_pip=True)
        cmd = [str(pip_bin), "install", "--upgrade", *clean_pkgs] if pip_bin.is_file() else [
            str(py_bin), "-m", "pip", "install", "--upgrade", *clean_pkgs
        ]
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
        if res.returncode == 0:
            return True, f"{', '.join(clean_pkgs)} terpasang di {vdir}"
        err = (res.stderr or res.stdout or "").strip().splitlines()
        tail = err[-1] if err else f"exit {res.returncode}"
        return False, f"pip install gagal: {tail}"
    except Exception as exc:
        return False, f"gagal memasang {', '.join(clean_pkgs)}: {exc}"


def install_dynamic_tools(
    *,
    need_adb: bool = True,
    need_mitm: bool = True,
    need_frida: bool = True,
) -> Tuple[bool, List[str]]:
    """Install missing dynamic CLI dependencies (adb, mitmproxy, frida-tools) into ~/.flutter-sec-scanner."""
    notes: List[str] = []
    all_ok = True
    if need_adb and not find_tool("adb"):
        print("  -> Mengunduh Android Platform-Tools (adb) resmi dari Google ...")
        ok_adb, msg_adb = install_adb_platform_tools()
        notes.append(msg_adb)
        all_ok = all_ok and ok_adb

    py_pkgs: List[str] = []
    if need_mitm and not find_tool("mitmdump"):
        py_pkgs.append("mitmproxy")
    if need_frida and not find_tool("frida"):
        py_pkgs.append("frida-tools")
    if py_pkgs:
        print(f"  -> Memasang {', '.join(py_pkgs)} ke {managed_tools_root() / 'tools-venv'} ...")
        ok_py, msg_py = install_python_dynamic_tools(py_pkgs)
        notes.append(msg_py)
        all_ok = all_ok and ok_py
    return all_ok, notes


def configure_utf8_stdio() -> None:
    """Ensure UTF-8 console output on Windows/Linux/macOS without failing on legacy codepages."""
    for stream in (sys.stdout, sys.stderr):
        reconf = getattr(stream, "reconfigure", None)
        if callable(reconf):
            try:
                reconf(encoding="utf-8", errors="replace")
            except OSError:
                pass


def run_environment_check() -> int:
    """Print cross-platform readiness report for core and optional tools."""
    configure_utf8_stdio()
    os_key = _detect_os_key()
    os_label = {"windows": "Windows", "macos": "macOS", "linux": "Linux"}[os_key]

    print(f"=== Flutter Security Scanner — Environment Check ({os_label}) ===")
    print("")
    print("-- Core Lintas Platform (Android APK & iOS IPA) --")
    print(f"[OK]       {'python':12s} -> {sys.executable} ({platform.python_version()})")

    has_lief = importlib.util.find_spec("lief") is not None
    if has_lief:
        print(f"[OK]       {'python:lief':12s} -> terpasang (audit Mach-O iOS lintas platform)")
    else:
        print(
            f"[OPTIONAL] {'python:lief':12s} -> belum terpasang (fallback pure-Python aktif; "
            "disarankan: pip install lief)"
        )

    pdf_engine = _find_pdf_engine(os_key)
    if pdf_engine:
        print(f"[OK]       {'pdf-engine':12s} -> {pdf_engine}")
    else:
        pdf_hint = {
            "windows": "Install Google Chrome / Edge atau pip install weasyprint",
            "macos": "Install Google Chrome atau pip install weasyprint",
            "linux": "sudo apt install chromium  atau pip install weasyprint",
        }[os_key]
        print(f"[OPTIONAL] {'pdf-engine':12s} -> {pdf_hint}")

    if os_key == "macos":
        for mac_tool in ("codesign", "otool"):
            hit = _find_tool(mac_tool)
            tag = "[OK]      " if hit else "[OPTIONAL]"
            detail = hit or "xcode-select --install"
            print(f"{tag} {mac_tool:12s} -> {detail}")

    current_group = ""
    for name, env_var, group, hints in _OPTIONAL_TOOLS:
        if group != current_group:
            current_group = group
            print("")
            print(f"-- {group} --")
        hit = _find_tool(name, env_var)
        if hit:
            print(f"[OK]       {name:12s} -> {hit}")
        else:
            print(f"[OPTIONAL] {name:12s} -> {hints[os_key]}")

    return 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Environment checker & dynamic tools installer.")
    parser.add_argument(
        "--install-dynamic-tools",
        action="store_true",
        help="Otomatis unduh & pasang adb, mitmproxy (mitmdump), dan frida-tools yang belum ada ke ~/.flutter-sec-scanner.",
    )
    args = parser.parse_args()
    if args.install_dynamic_tools:
        configure_utf8_stdio()
        ok, notes = install_dynamic_tools()
        for n in notes:
            print(f"  {'✓' if ok else '[!]'} {n}")
        print("")
    raise SystemExit(run_environment_check())
