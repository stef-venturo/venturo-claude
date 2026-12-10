"""Local, per-run result layout and a small searchable index."""

from __future__ import annotations

import json
import re
import secrets
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from .common import ScanSummary


def _slug(value: str) -> str:
    return re.sub(r"[^a-zA-Z0-9._-]+", "_", value).strip("._-") or "unknown-app"


def create_session(output_root: Path, package_name: str, platform: str, scan_type: str) -> Path:
    """Create an isolated directory so repeat scans never overwrite earlier evidence."""
    if scan_type not in ("static", "dynamic"):
        raise ValueError("scan_type must be static or dynamic")
    platform_name = platform.removeprefix("dynamic-").lower()
    run_id = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(3)
    session = output_root / "apps" / _slug(package_name) / _slug(platform_name) / scan_type / run_id
    session.mkdir(parents=True, exist_ok=False)
    return session


def latest_traffic(output_root: Path, package_name: str, platform: str) -> Optional[Path]:
    """Find a previous wizard capture, including the legacy flat layout."""
    app = _slug(package_name)
    plat = _slug(platform.removeprefix("dynamic-").lower())
    candidates = list((output_root / "apps" / app / plat / "dynamic").glob("*/evidence/traffic.jsonl"))
    candidates.append(output_root / "dynamic" / f"{re.sub(r'[^a-zA-Z0-9_-]+', '_', package_name).strip('_')}_traffic.jsonl")
    existing = [path for path in candidates if path.is_file()]
    return max(existing, key=lambda path: path.stat().st_mtime) if existing else None


def record_session(output_root: Path, session: Path, summary: ScanSummary, files: dict[str, Optional[Path]]) -> Path:
    """Write a secret-free manifest and rebuild the local index from manifests."""
    relative_files = {}
    for name, path in files.items():
        if path is None:
            continue
        resolved = Path(path).resolve()
        if resolved.is_relative_to(session.resolve()) and resolved.is_file():
            relative_files[name] = resolved.relative_to(session.resolve()).as_posix()
    manifest = {
        "schema_version": 1,
        "session_id": session.name,
        "created_at_utc": datetime.now(timezone.utc).isoformat(),
        "package_name": summary.package_name,
        "app_name": summary.app_name,
        "platform": summary.platform,
        "scan_type": "dynamic" if summary.platform.startswith("dynamic-") else "static",
        "severity_counts": summary.counts_by_severity(),
        "files": relative_files,
    }
    manifest_path = session / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    entries = []
    for item in (output_root / "apps").glob("*/*/*/*/manifest.json"):
        try:
            data = json.loads(item.read_text(encoding="utf-8"))
            data["session_path"] = item.parent.relative_to(output_root).as_posix()
            entries.append(data)
        except (OSError, ValueError):
            continue
    entries.sort(key=lambda item: item.get("created_at_utc", ""), reverse=True)
    (output_root / "index.json").write_text(json.dumps(entries, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return manifest_path
