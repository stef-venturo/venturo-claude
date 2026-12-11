#!/usr/bin/env python3
"""Cross-platform environment checker & install guide (Windows / macOS / Linux)."""

from __future__ import annotations

import importlib.util
import os
import platform
import shutil
import sys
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
            "windows": "pipx install semgrep via WSL",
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
]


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
    raise SystemExit(run_environment_check())
