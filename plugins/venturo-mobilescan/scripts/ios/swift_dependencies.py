"""Offline SwiftPM advisory check, independent of the IPA score."""
from __future__ import annotations

import argparse
import json
import subprocess
from contextlib import ExitStack
from pathlib import Path
from tempfile import TemporaryDirectory


def _pin_counts(pins: list) -> tuple[int, int]:
    if not isinstance(pins, list) or not pins:
        raise ValueError("Package.resolved tidak memuat pin.")
    unversioned = 0
    for pin in pins:
        state = pin["state"]
        version = state.get("version")
        if state.get("branch") or not isinstance(version, str) or not version.strip():
            unversioned += 1
    return len(pins), unversioned


def _normalize_v1(pins: list) -> dict:
    return {"version": 2, "pins": [
        {"identity": pin["package"].lower(), "kind": "remoteSourceControl",
         "location": pin["repositoryURL"], "state": pin["state"]}
        for pin in pins
    ]}


def scan(lock: Path) -> dict:
    if lock.name != "Package.resolved" or not lock.is_file():
        return {"ran": False, "reason": "Pilih berkas Package.resolved yang tersedia."}
    try:
        data = json.loads(lock.read_text(encoding="utf-8"))
        legacy = data.get("version") == 1
        pins = data["object"]["pins"] if legacy else data["pins"]
        total, unversioned = _pin_counts(pins)
        normalized = _normalize_v1(pins) if legacy and unversioned < total else None
    except OSError:
        return {"ran": False, "reason": "Package.resolved tidak dapat dibaca. Periksa izin berkas."}
    except (ValueError, KeyError, TypeError, AttributeError):
        return {"ran": False, "reason": "Package.resolved harus berupa JSON SwiftPM yang valid dan memuat pin."}
    if unversioned == total:
        return {"ran": False, "complete": False, "unchecked_pins": unversioned,
                "reason": "Pin branch atau revisi tanpa versi rilis tidak tercakup OSV SwiftURL."}
    result = _scan_with_osv(lock, normalized)
    if not result["ran"]:
        return result
    checked = min(total - unversioned, result["packages"])
    unchecked = total - checked
    result.update(packages=checked, complete=unchecked == 0, unchecked_pins=unchecked)
    if unchecked and unchecked == unversioned:
        result["reason"] = "Pin branch atau revisi tanpa versi rilis tidak tercakup OSV SwiftURL."
    elif unchecked:
        result["reason"] = "OSV-Scanner tidak mengembalikan hasil untuk semua pin versi rilis."
    return result


def _scan_with_osv(lock: Path, normalized: dict | None) -> dict:
    try:
        with ExitStack() as stack:
            scan_lock = lock.resolve()
            if normalized is not None:
                # OSV-Scanner expects the v2 schema. Leave the project's lockfile intact.
                scan_lock = Path(stack.enter_context(TemporaryDirectory())) / lock.name
                scan_lock.write_text(json.dumps(normalized), encoding="utf-8")
            command = ["osv-scanner", "scan", "source", "--offline", "--all-packages",
                       "--format", "json", "--lockfile", str(scan_lock)]
            run = subprocess.run(command, capture_output=True, timeout=120)
    except subprocess.TimeoutExpired:
        return {"ran": False, "reason": "OSV-Scanner melewati batas waktu pemeriksaan 120 detik."}
    except OSError:
        return {"ran": False, "reason": "Pemeriksaan tidak dapat dimulai. Periksa OSV-Scanner v2 di PATH dan izin berkas."}
    if run.returncode not in (0, 1):
        reason = "OSV-Scanner gagal memeriksa pin SwiftPM."
        # Use a fixed diagnostic so stderr paths and dependency details stay out of JSON.
        if b"could not load db for swifturl ecosystem" in (run.stderr or b"").lower():
            reason = "Database SwiftURL offline tidak tersedia atau rusak. Siapkan ulang cache OSV-Scanner."
        return {"ran": False, "reason": reason, "exit_code": run.returncode}
    return _results(run)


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
