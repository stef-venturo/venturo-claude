"""Offline SwiftPM advisory check, independent of the IPA score."""
from __future__ import annotations

import argparse
import json
import subprocess
from pathlib import Path


def _pin_counts(lock: Path) -> tuple[int, int]:
    data = json.loads(lock.read_text(encoding="utf-8"))
    pins = data["object"]["pins"] if data.get("version") == 1 else data["pins"]
    if not isinstance(pins, list) or not pins:
        raise ValueError("Package.resolved tidak memuat pin.")
    unversioned = 0
    for pin in pins:
        state = pin["state"]
        version = state.get("version")
        if state.get("branch") or not isinstance(version, str) or not version.strip():
            unversioned += 1
    return len(pins), unversioned


def scan(lock: Path) -> dict:
    if lock.name != "Package.resolved" or not lock.is_file():
        return {"ran": False, "reason": "Pilih berkas Package.resolved yang tersedia."}
    try:
        total, unversioned = _pin_counts(lock)
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return {"ran": False, "reason": "Isi Package.resolved tidak dapat diperiksa."}
    if unversioned == total:
        return {"ran": False, "complete": False, "unchecked_pins": unversioned,
                "reason": "Pin branch atau revisi tanpa versi rilis tidak tercakup OSV SwiftURL."}
    command = ["osv-scanner", "scan", "source", "--offline", "--all-packages",
               "--format", "json", "--lockfile", str(lock.resolve())]
    try:
        run = subprocess.run(command, capture_output=True, timeout=120)
    except (OSError, subprocess.TimeoutExpired):
        return {"ran": False, "reason": "OSV-Scanner v2 tidak dapat dijalankan atau melewati batas waktu."}
    if run.returncode not in (0, 1):
        return {"ran": False, "reason": "Periksa isi Package.resolved dan database offline SwiftURL.",
                "exit_code": run.returncode}
    result = _results(run)
    if result["ran"]:
        checked = min(total - unversioned, result["packages"])
        unchecked = total - checked
        result.update(packages=checked, complete=unchecked == 0, unchecked_pins=unchecked)
        if unchecked:
            result["reason"] = "Sebagian pin tidak dapat diperiksa sebagai versi rilis SwiftURL."
    return result


def _results(run: subprocess.CompletedProcess) -> dict:
    try:
        packages = [p for result in json.loads(run.stdout)["results"] for p in result["packages"]
                    if p["package"]["ecosystem"] == "SwiftURL" and p["package"].get("version")]
        matches = [{"package": p["package"]["name"], "version": p["package"]["version"],
                    "advisories": [v["id"] for v in p["vulnerabilities"]]}
                   for p in packages if p.get("vulnerabilities")]
    except (ValueError, KeyError, TypeError, AttributeError):
        return {"ran": False, "reason": "Keluaran OSV-Scanner tidak dapat dibaca."}
    if not packages or (run.returncode == 1 and not matches):
        return {"ran": False, "reason": "Hasil pemeriksaan paket Swift tidak lengkap."}
    return {"ran": True, "packages": len(packages), "matches": matches}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("lock", type=Path, metavar="Package.resolved")
    result = scan(parser.parse_args().lock)
    print(json.dumps(result, indent=2))
    return int(bool(result["matches"])) if result["ran"] and result["complete"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
