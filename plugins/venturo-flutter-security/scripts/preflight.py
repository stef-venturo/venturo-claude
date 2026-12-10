"""Check optional local tools for static APK and IPA scanning."""

from __future__ import annotations

import argparse
import importlib.util
import json
import platform
import sys
from pathlib import Path

ENGINE = Path(__file__).resolve().parent / "engine"
sys.path.insert(0, str(ENGINE))
from setup_tools import find_tool  # noqa: E402


def _os_name() -> str:
    system = platform.system().lower()
    return "macos" if system == "darwin" else "windows" if system == "windows" else "linux"


HINTS = {
    "lief": "python3 -m pip install lief",
    "jadx": {"macos": "brew install jadx", "windows": "winget install Skylot.jadx", "linux": "Install JADX dari package manager"},
    "semgrep": {"macos": "brew install semgrep", "windows": "pip install semgrep", "linux": "pip install semgrep"},
    "gitleaks": {"macos": "brew install gitleaks", "windows": "winget install Gitleaks.Gitleaks", "linux": "Install Gitleaks dari package manager"},
    "blutter": "Set BLUTTER_PATH ke blutter.py atau pasang Blutter secara lokal",
    "apksigner": "Pasang Android SDK Build-Tools dan tambahkan apksigner ke PATH",
}


def _hint(name: str) -> str:
    hint = HINTS[name]
    return hint.get(_os_name(), hint["linux"]) if isinstance(hint, dict) else hint


def check(platform_name: str) -> dict:
    """Report missing optional tools without reading the app or blocking the scan."""
    tools = {
        "android": ("gitleaks", "jadx", "semgrep", "blutter", "apksigner"),
        "ios": ("gitleaks", "lief"),
    }
    overrides = {"blutter": "BLUTTER_PATH", "jadx": "JADX_PATH"}
    missing = []
    for name in tools[platform_name]:
        if name == "lief":
            available = importlib.util.find_spec("lief") is not None
        else:
            available = find_tool(name, overrides.get(name)) is not None
        if not available:
            missing.append({"tool": name, "install": _hint(name)})
    return {"missing_optional": missing}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--platform", choices=("android", "ios"), required=True)
    args = parser.parse_args()
    print(json.dumps(check(args.platform), ensure_ascii=False))


if __name__ == "__main__":
    main()
