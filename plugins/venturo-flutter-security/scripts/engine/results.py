#!/usr/bin/env python3
"""List scanner result sessions without opening raw traffic or credentials."""

from __future__ import annotations

import argparse
import json

from scanner.report_generator import default_output_root


def main() -> int:
    parser = argparse.ArgumentParser(description="Daftar hasil scan lokal per aplikasi dan sesi.")
    parser.add_argument("--package", help="Filter package/bundle ID.")
    parser.add_argument("--latest", action="store_true", help="Tampilkan sesi terbaru saja.")
    args = parser.parse_args()
    root = default_output_root(__file__)
    index = root / "index.json"
    entries = json.loads(index.read_text(encoding="utf-8")) if index.is_file() else []
    if args.package:
        entries = [item for item in entries if item.get("package_name") == args.package]
    if args.latest:
        entries = entries[:1]
    if not entries:
        print("Belum ada hasil sesi baru. Hasil lama tetap tersedia di output/findings dan output/summary.")
        return 0
    for item in entries:
        session = root / item["session_path"]
        counts = item.get("severity_counts") or {}
        print(f"{item.get('created_at_utc', '')[:19]}  {item.get('app_name') or item.get('package_name')}  "
              f"{item.get('platform')}  {item.get('scan_type')}  "
              f"H:{counts.get('HIGH', 0)} M:{counts.get('MEDIUM', 0)} L:{counts.get('LOW', 0)}")
        print(f"  Folder  {session}")
        for name in ("findings_pdf", "summary_pdf"):
            if name in item.get("files", {}):
                print(f"  {name.replace('_', ' ').title()}  {session / item['files'][name]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
