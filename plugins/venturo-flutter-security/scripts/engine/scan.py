#!/usr/bin/env python3
"""In-house deterministic Flutter Security Scanner CLI (100% Non-AI)."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from scanner.android_scanner import scan_apk
from scanner.ios_scanner import scan_ipa
from scanner.progress import StepProgress
from scanner.report_generator import (
    default_output_root,
    load_summary_from_json,
    prompt_reveal_output,
    write_reports,
    write_summary_reports,
)
from scanner.result_store import create_session, record_session
from setup_tools import configure_utf8_stdio, run_environment_check


def run_doctor() -> int:
    return run_environment_check()


def main() -> int:
    configure_utf8_stdio()
    parser = argparse.ArgumentParser(
        description="Static & Dart AOT Security Scanner untuk aplikasi Flutter APK / IPA."
    )
    parser.add_argument(
        "target",
        nargs="?",
        help="Path ke file .apk, .ipa, atau .json hasil scan sebelumnya.",
    )
    parser.add_argument(
        "-o",
        "--out",
        default=None,
        help="Direktori output laporan (default: output/apps/<package>/<platform>/static/<sesi>/)",
    )
    parser.add_argument(
        "--work-dir",
        default=None,
        help="Simpan hasil ekstrak/decompile ke folder ini untuk inspeksi manual lanjutan.",
    )
    parser.add_argument(
        "--mobsf-url",
        default=os.environ.get("MOBSF_URL"),
        help="URL MobSF lokal opsional (mis. http://127.0.0.1:8000)",
    )
    parser.add_argument(
        "--mobsf-key",
        default=os.environ.get("MOBSF_API_KEY"),
        help="API key MobSF lokal (atau set env MOBSF_API_KEY)",
    )
    parser.add_argument(
        "--no-pdf",
        action="store_true",
        help="Lewati pembuatan otomatis report.pdf (hanya hasilkan Markdown, JSON, dan HTML).",
    )
    parser.add_argument(
        "--summary",
        action="store_true",
        help="Hasilkan laporan summary/profil teknis saja tanpa daftar temuan (subfolder summary pada sesi baru).",
    )
    parser.add_argument(
        "--fail-on",
        choices=["high", "medium", "low"],
        default=None,
        help="Kembalikan exit code 1 jika ada temuan >= level severity ini (untuk CI/CD).",
    )
    parser.add_argument(
        "--stdout-json",
        action="store_true",
        help="Cetak isi laporan JSON ke stdout dan sembunyikan output teks biasa (untuk CI/CD).",
    )
    parser.add_argument(
        "--no-prompt",
        action="store_true",
        help="Lewati pertanyaan interaktif (termasuk tawaran buka Finder / File Explorer setelah scan).",
    )
    parser.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        help="Sembunyikan indikator loading/progress selama scan berlangsung.",
    )
    parser.add_argument(
        "--doctor",
        action="store_true",
        help="Cek kesiapan Python, dependensi, dan tool lokal (Windows/macOS/Linux).",
    )

    args = parser.parse_args()

    if args.doctor:
        return run_doctor()

    if not args.target:
        if sys.stdin.isatty() and not args.stdout_json:
            try:
                raw_target = input("Path file .apk, .ipa, atau .json: ").strip().strip("\"'")
            except EOFError:
                raw_target = ""
            if not raw_target:
                parser.print_help()
                return 2
            args.target = raw_target
            if not args.summary and not args.no_prompt and Path(raw_target).suffix.lower() != ".json":
                try:
                    mode_ans = input("Mode laporan [1=Temuan (default), 2=Summary tanpa temuan]: ").strip()
                except EOFError:
                    mode_ans = ""
                if mode_ans == "2":
                    args.summary = True
            if not args.no_pdf:
                try:
                    pdf_ans = input("Buat laporan PDF juga? [Y/n]: ").strip().lower()
                except EOFError:
                    pdf_ans = ""
                if pdf_ans in ("n", "no", "tidak"):
                    args.no_pdf = True
        else:
            parser.print_help()
            return 2

    target_path = Path(args.target).expanduser().resolve()
    if not target_path.exists() or not target_path.is_file():
        print(f"Error: file target tidak ditemukan: {target_path}", file=sys.stderr)
        return 1

    ext = target_path.suffix.lower()
    work_dir = Path(args.work_dir).expanduser().resolve() if args.work_dir else None
    quiet_mode = args.quiet or args.stdout_json
    progress = StepProgress(enabled=not quiet_mode)
    cached_profile = None
    summary_mode = args.summary

    if ext == ".json":
        summary, cached_profile = load_summary_from_json(target_path)
        summary_mode = True
    elif ext == ".apk":
        if not quiet_mode:
            print(f"Memulai scan: {target_path.name}")
        summary = scan_apk(
            target_path,
            work_dir=work_dir,
            mobsf_url=args.mobsf_url,
            mobsf_key=args.mobsf_key,
            progress=progress,
        )
    elif ext == ".ipa":
        if not quiet_mode:
            print(f"Memulai scan: {target_path.name}")
        summary = scan_ipa(
            target_path,
            work_dir=work_dir,
            mobsf_url=args.mobsf_url,
            mobsf_key=args.mobsf_key,
            progress=progress,
        )
    else:
        print(f"Error: ekstensi '{ext}' belum didukung (gunakan .apk, .ipa, atau .json).", file=sys.stderr)
        return 1

    category = "summary" if summary_mode else "findings"
    output_root = default_output_root(__file__)
    session = None if args.out else create_session(output_root, summary.package_name or summary.app_name, summary.platform, "static")
    out_dir = Path(args.out).expanduser().resolve() if args.out else session / category

    step_label = (
        f"Menyusun {category} & mencetak PDF"
        if not args.no_pdf
        else f"Menyusun {category}"
    )
    with progress.step(step_label) as st:
        if summary_mode:
            reports = write_summary_reports(
                summary,
                out_dir,
                generate_pdf=not args.no_pdf,
                core_profile=cached_profile,
            )
        else:
            reports = write_reports(summary, out_dir, generate_pdf=not args.no_pdf)
        if reports.get("pdf"):
            st.done(str(reports.get("pdf_engine") or "pdf"))
        else:
            st.done("selesai")
    if session:
        record_session(output_root, session, summary, {f"{category}_{name}": path for name, path in reports.items() if name != "pdf_engine"})
    counts = summary.counts_by_severity()

    exit_code = 0
    if args.fail_on:
        sev_rank = {"high": 3, "medium": 2, "low": 1}
        threshold = sev_rank[args.fail_on]
        if any(sev_rank.get(f.severity.lower(), 0) >= threshold for f in summary.findings):
            exit_code = 1

    if args.stdout_json:
        print(Path(reports["json"]).read_text(encoding="utf-8").rstrip())
        return exit_code

    if not quiet_mode:
        print("")
    mode_tag = "Summary" if summary_mode else "Scan Temuan"
    print(f"{mode_tag} selesai: {summary.package_name or target_path.name} ({summary.platform})")
    print(f"Terdeteksi Flutter: {'Ya' if summary.is_flutter else 'Tidak'}")
    print(
        f"Temuan -> HIGH: {counts['HIGH']}, MEDIUM: {counts['MEDIUM']}, "
        f"LOW: {counts['LOW']}, INFO: {counts['INFO']}"
    )
    print(f"URL terekstrak: {len(summary.discovered_urls)}")
    print(f"Laporan Markdown : {reports['md']}")
    print(f"Laporan JSON     : {reports['json']}")
    print(f"Laporan HTML     : {reports['html']}")
    if reports.get("pdf"):
        print(f"Laporan PDF      : {reports['pdf']} ({reports.get('pdf_engine')})")
    elif not args.no_pdf:
        print("Laporan PDF      : Dilewati (Chrome headless / WeasyPrint tidak ditemukan)")
    prompt_reveal_output(reports, enabled=not args.no_prompt)
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
