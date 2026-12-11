#!/usr/bin/env python3
"""In-house deterministic Dynamic & API Security Scanner CLI (100% Non-AI)."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import List

from scanner.dynamic_scanner import run_dynamic_scan
from scanner.dynamic_wizard import run_dynamic_wizard
from scanner.progress import StepProgress
from scanner.report_generator import (
    default_output_root,
    prompt_reveal_output,
    write_reports,
    write_summary_reports,
)
from scanner.result_store import create_session, record_session
from setup_tools import configure_utf8_stdio

DEFAULT_NUCLEI_RULES = Path(__file__).resolve().parent / "rules" / "nuclei_flutter_api.yaml"


def _write_sample_config(dest: Path) -> None:
    sample = {
        "package_name": "id.example.staging",
        "platform": "android",
        "allowed_domains": [
            "staging-api.example.id",
            "staging-proj-default-rtdb.asia-southeast1.firebasedatabase.app",
        ],
        "static_report_json": "./output/apps/id.example.staging/android/static/<sesi>/findings/Nama App (Android).json",
        "captured_traffic_jsonl": "./output/dynamic/captured_traffic.jsonl",
        "token_a": "",
        "token_b": "",
        "allow_write_replay": False,
        "notes": "Isi allowed_domains hanya dengan domain staging/QA yang memiliki izin resmi.",
    }
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(json.dumps(sample, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def main() -> int:
    configure_utf8_stdio()
    parser = argparse.ArgumentParser(
        description="Dynamic & API Security Scanner (100% Non-AI, Staging Berizin)."
    )
    parser.add_argument(
        "--init-config",
        metavar="PATH",
        help="Buat file contoh konfigurasi scope dynamic (mis. dynamic_scope.json).",
    )
    parser.add_argument("-c", "--config", help="Path ke file JSON konfigurasi scope dynamic.")
    parser.add_argument(
        "--allow-domain",
        action="append",
        default=[],
        help="Domain staging yang diizinkan (bisa diulang, wajib minimal 1 jika tanpa config).",
    )
    parser.add_argument("--package", default="", help="Package / Bundle ID aplikasi staging.")
    parser.add_argument("--platform", default=None, choices=["android", "ios"])
    parser.add_argument("--traffic", help="Path ke captured_traffic.jsonl hasil mitmdump.")
    parser.add_argument("--static-report", help="Path ke report.json hasil static scan.")
    parser.add_argument("--storage-dir", help="Path folder local storage hasil pull manual.")
    parser.add_argument("--logcat", help="Path ke file runtime adb logcat (.txt) untuk audit kebocoran token/JWT.")
    parser.add_argument("--pull-adb", action="store_true", help="Tarik shared_prefs via adb (butuh emulator root/debuggable).")
    parser.add_argument(
        "--pull-ios-sim",
        action="store_true",
        help="Tarik NSUserDefaults .plist & storage app dari iOS Simulator via xcrun simctl.",
    )
    parser.add_argument(
        "--sim-udid",
        default="booted",
        help="UDID iOS Simulator target untuk --pull-ios-sim (default: booted).",
    )
    parser.add_argument("--token-a", default=os.environ.get("SCAN_TOKEN_A"), help="Bearer token Akun Test A.")
    parser.add_argument("--token-b", default=os.environ.get("SCAN_TOKEN_B"), help="Bearer token Akun Test B (uji IDOR).")
    parser.add_argument("--allow-write-replay", action="store_true", help="Izinkan replay method non-GET (hati-hati!).")
    parser.add_argument("--insecure", action="store_true", help="Lewati verifikasi sertifikat TLS saat replay (mis. self-signed staging).")
    parser.add_argument(
        "--wizard",
        action="store_true",
        help="Jalankan wizard interaktif step-by-step (juga aktif otomatis jika tanpa argumen di terminal).",
    )
    parser.add_argument("-o", "--out", default=None, help="Direktori output laporan.")
    parser.add_argument(
        "--summary",
        action="store_true",
        help="Buat laporan ringkas profil keamanan & cakupan dalam subfolder summary pada sesi baru.",
    )
    parser.add_argument("--no-pdf", action="store_true", help="Lewati pembuatan report.pdf.")
    parser.add_argument("--no-prompt", action="store_true", help="Lewati tawaran buka Finder / File Explorer setelah scan.")
    parser.add_argument("-q", "--quiet", action="store_true", help="Sembunyikan indikator loading.")

    args = parser.parse_args()

    if args.init_config:
        dest = Path(args.init_config).expanduser().resolve()
        _write_sample_config(dest)
        print(f"Contoh konfigurasi scope dynamic dibuat di: {dest}")
        return 0

    if args.wizard or (
        not args.config
        and not args.allow_domain
        and not args.no_prompt
        and sys.stdin.isatty()
    ):
        if not sys.stdin.isatty():
            print("Sesi live memerlukan terminal interaktif.", file=sys.stderr)
            return 2
        try:
            return run_dynamic_wizard(
                __file__,
                nuclei_template=DEFAULT_NUCLEI_RULES if DEFAULT_NUCLEI_RULES.exists() else None,
            )
        except (EOFError, KeyboardInterrupt):
            print("\nSesi live dibatalkan.", file=sys.stderr)
            return 130
        except (OSError, subprocess.TimeoutExpired):
            print("Sesi live terhenti karena tool lokal gagal berjalan atau timeout.", file=sys.stderr)
            return 1

    cfg: dict = {}
    if args.config:
        cfg_path = Path(args.config).expanduser().resolve()
        if not cfg_path.exists():
            print(f"Error: file config tidak ditemukan: {cfg_path}", file=sys.stderr)
            return 1
        cfg = json.loads(cfg_path.read_text(encoding="utf-8"))

    allowed_domains: List[str] = list(cfg.get("allowed_domains", [])) + list(args.allow_domain or [])
    if not allowed_domains:
        print(
            "Error: wajib menentukan minimal 1 --allow-domain atau allowed_domains di --config (pengaman scope).",
            file=sys.stderr,
        )
        return 2

    package_name = args.package or str(cfg.get("package_name", ""))
    app_name = str(cfg.get("app_name", ""))
    platform = args.platform or str(cfg.get("platform") or "android")
    traffic_path = Path(args.traffic or cfg["captured_traffic_jsonl"]).expanduser().resolve() if (args.traffic or cfg.get("captured_traffic_jsonl")) else None
    static_path = Path(args.static_report or cfg["static_report_json"]).expanduser().resolve() if (args.static_report or cfg.get("static_report_json")) else None
    storage_path = Path(args.storage_dir).expanduser().resolve() if args.storage_dir else None
    logcat_path = Path(args.logcat).expanduser().resolve() if args.logcat else None

    progress = StepProgress(enabled=not args.quiet)
    if not args.quiet:
        print(f"Memulai dynamic scan (scope: {', '.join(allowed_domains)})")

    summary = run_dynamic_scan(
        allowed_domains=allowed_domains,
        package_name=package_name,
        app_name=app_name,
        platform=platform,
        captured_jsonl=traffic_path,
        static_report_json=static_path,
        storage_dir=storage_path,
        logcat_path=logcat_path,
        pull_adb_storage=args.pull_adb,
        pull_ios_sim_storage=args.pull_ios_sim,
        sim_udid=args.sim_udid,
        token_a=args.token_a or cfg.get("token_a") or None,
        token_b=args.token_b or cfg.get("token_b") or None,
        allow_write_replay=bool(args.allow_write_replay or cfg.get("allow_write_replay", False)),
        verify_tls=not args.insecure,
        nuclei_template=DEFAULT_NUCLEI_RULES if DEFAULT_NUCLEI_RULES.exists() else None,
        progress=progress,
    )

    category = "summary" if args.summary else "findings"
    output_root = default_output_root(__file__)
    session = None if args.out else create_session(output_root, package_name or app_name, platform, "dynamic")
    out_dir = Path(args.out).expanduser().resolve() if args.out else session / category

    step_label = (
        "Menyusun ringkasan profil & lampiran teknis"
        if args.summary
        else ("Menyusun laporan & mencetak PDF" if not args.no_pdf else "Menyusun laporan")
    )
    with progress.step(step_label) as st:
        writer = write_summary_reports if args.summary else write_reports
        reports = writer(summary, out_dir, generate_pdf=not args.no_pdf)
        if reports.get("pdf"):
            st.done(str(reports.get("pdf_engine") or "pdf"))
        else:
            st.done("selesai")
    if session:
        record_session(output_root, session, summary, {f"{category}_{name}": path for name, path in reports.items() if name != "pdf_engine"})

    counts = summary.counts_by_severity()
    if not args.quiet:
        print("")
    print(f"Dynamic scan selesai: {summary.package_name or 'staging'} ({summary.platform})")
    print(
        f"Temuan -> HIGH: {counts['HIGH']}, MEDIUM: {counts['MEDIUM']}, "
        f"LOW: {counts['LOW']}, INFO: {counts['INFO']}"
    )
    print(f"Laporan Markdown : {reports['md']}")
    print(f"Laporan JSON     : {reports['json']}")
    print(f"Laporan HTML     : {reports['html']}")
    if reports.get("pdf"):
        print(f"Laporan PDF      : {reports['pdf']} ({reports.get('pdf_engine')})")
    prompt_reveal_output(reports, enabled=not args.no_prompt)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
