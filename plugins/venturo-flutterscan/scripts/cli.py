#!/usr/bin/env python3
"""flutterscan — satu CLI: interaktif (tanpa argumen) / parametrik (untuk CI/CD).

  flutterscan                      # wizard tanya-jawab
  flutterscan app.apk              # non-interaktif
  flutterscan app.apk --fail-under 70   # CI: exit 1 bila skor < 70
  flutterscan --source ~/proj/app  # scan kebocoran secret dari repo (riwayat git + file)
  flutterscan --selfcheck

Bagian dari plugin venturo-flutterscan: STATIK saja (tanpa uji dinamis/AI).
Pesan status ke stderr; stdout hanya berisi hasil (ringkasan, atau JSON/HTML dgn --stdout).
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import flutterscan as fscan  # noqa: E402  (classifier)
import render as rnd         # noqa: E402  (renderer)

VERSION = "0.2"
# gitleaks: env eksplisit menang, selain itu cari di PATH (instalasi normal brew/distro)
GITLEAKS = Path(os.environ.get("FLUTTERSCAN_GITLEAKS") or shutil.which("gitleaks") or "gitleaks")
# Mode lengkap (Blutter) dicopot 11 Des 2026: di 24 APK uji tak mengubah satu pun temuan
# high/medium/low, tapi bisa memakan >12 GB RAM dan menjalankan fork pihak ketiga.
REMOVED_FLAGS = ("-f", "--full", "-b", "--blutter-out", "--force-blutter")


def status(msg: str) -> None:
    """Pesan progres/degrade → stderr, supaya stdout (--stdout) tetap JSON/HTML murni."""
    print(msg, file=sys.stderr)

EPILOG = """\
contoh:
  flutterscan                              wizard interaktif (pilih APK dari daftar/menu)
  flutterscan app.apk                      scan (file di folder ini)
  flutterscan ~/proj/build/app.apk         APK di folder lain — kasih path saja
  flutterscan "/path/with spaces/app.apk"  path berspasi → pakai tanda kutip
  flutterscan ./folder/                    folder berisi APK (dipilih bila cuma satu)
  flutterscan app.apk --format json --stdout | jq .summary.score   # untuk CI/integrasi
  flutterscan app.apk --fail-under 70 --quiet                      # gate CI (exit 1 bila kurang)

output: findings-<App>.json + report-<App>.html (default di folder APK; ubah dgn -o).
path APK boleh relatif atau absolut, dari folder mana pun.
"""


def find_apks(root: Path, depth: int = 2) -> list[Path]:
    """Cari *.apk di dalam `root` sampai kedalaman `depth` (root bisa file apk itu sendiri)."""
    root = root.expanduser()
    if root.is_file():
        return [root] if root.suffix.lower() == ".apk" else []
    if not root.is_dir():
        return []
    out = []
    for p in sorted(root.rglob("*.apk")):
        try:
            if len(p.relative_to(root).parts) <= depth:
                out.append(p)
        except ValueError:
            pass
    return out


def detect_apk(apk: Path) -> dict:
    """flutter = ada libflutter.so; re_able = ada libapp.so (AOT rilis, kode Dart terbaca).
    Build Flutter DEBUG punya libflutter.so tanpa libapp.so → flutter tapi kode Dart tak terbaca."""
    names = set()
    try:
        with zipfile.ZipFile(apk) as z:
            names = {n.rsplit("/", 1)[-1] for n in z.namelist()}
    except (OSError, zipfile.BadZipFile):
        pass
    return {"flutter": "libflutter.so" in names, "re_able": "libapp.so" in names}


def gitleaks_status(requested: bool, binary_exists: bool) -> dict:
    """Status JUJUR scan secret → data di report, biar '0 secret' tak disalahartikan 'aman'.
    ran=False artinya scanner TAK jalan (bukan bersih)."""
    if not requested:
        return {"requested": False, "ran": False, "reason": "dinonaktifkan (--no-gitleaks)"}
    if not binary_exists:
        return {"requested": True, "ran": False, "reason": f"biner gitleaks tak ditemukan ({GITLEAKS}); pasang gitleaks atau set FLUTTERSCAN_GITLEAKS"}
    return {"requested": True, "ran": True, "reason": None}


def run_scan(apk: Path, use_gitleaks: bool, quiet: bool) -> dict:
    facts = fscan.apk_facts(str(apk))
    re_facts = fscan.mine_strings(str(apk))   # {} bila tak ada libapp.so (build debug / native)
    secrets = []
    gl_status = gitleaks_status(bool(use_gitleaks), GITLEAKS.is_file())
    if gl_status["ran"]:
        try:
            secrets = fscan.run_gitleaks(str(apk), str(GITLEAKS))
        except fscan.GitleaksSkipped as e:   # jujur: tak selesai != 0 secret
            gl_status = {"requested": True, "ran": False, "reason": str(e)}
            if not quiet:
                status(f"  (gitleaks dilewati — {e}; temuan lain tetap jalan)")
    elif use_gitleaks and not quiet:
        status(f"  (gitleaks dilewati — {gl_status['reason']})")
    F = fscan.Findings()
    fscan.apply_rules(facts, re_facts, secrets, F)
    report = fscan.build(str(apk), facts, re_facts, F)
    report.setdefault("scan_meta", {})["gitleaks"] = gl_status
    return report


def write_outputs(report: dict, apk: Path, out_dir: Path, fmt: str) -> dict:
    base = apk.stem.replace(" ", "_")
    out_dir.mkdir(parents=True, exist_ok=True)
    paths = {}
    if fmt in ("json", "both"):
        p = out_dir / f"findings-{base}.json"
        p.write_text(json.dumps(report, indent=1, ensure_ascii=False), encoding="utf-8")
        paths["json"] = p
    if fmt in ("html", "both"):
        p = out_dir / f"report-{base}.html"
        p.write_text(rnd.render(report), encoding="utf-8")
        paths["html"] = p
    return paths


def print_summary(report: dict, paths: dict) -> None:
    s = report["summary"]
    c = s["counts"]
    score_str = f"skor {s['score']}/100" if s.get("score") is not None else "skor — (di luar cakupan: native)"
    print(f"\n  {report['target'].get('package', '?')}  |  {score_str}")
    print(f"  high {c['high']}  medium {c['medium']}  low {c['low']}  info {c['info']}"
          f"  |  baik {s.get('good', 0)}")
    for m in report.get("must_check") or []:
        print(f"  WAJIB CEK {m['id']}: {m['title']}")
    for k, p in paths.items():
        print(f"  {k:8}: {p}")
    if "html" in paths:
        print("  -> buka di browser; Ctrl-P → Save as PDF")


# ---------- doctor: tool apa yang ada → kemampuan apa yang terbuka ----------

REQUIRED_PY = ("androguard", "lxml", "loguru")
MIN_PY = (3, 9)


def _tool_version(cmd: list[str]) -> str:
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=10).stdout.strip()
        return out.splitlines()[0] if out else "?"
    except (OSError, subprocess.SubprocessError):
        return "?"


def _check_python() -> tuple[bool, str, str]:
    import importlib.metadata as md
    import importlib.util as iu
    missing = [m for m in REQUIRED_PY if iu.find_spec(m) is None]
    py = ".".join(map(str, sys.version_info[:3]))
    if sys.version_info[:2] < MIN_PY or missing:
        why = f"Python {py}" + (f", kurang: {', '.join(missing)}" if missing else " (butuh >= 3.9)")
        return False, why, ('python3 -m venv ~/.venturo/flutterscan-venv && ~/.venturo/flutterscan-venv/bin/pip '
                            'install "androguard==4.1.4" lxml loguru  (path ini dipakai otomatis; lokasi lain: set FLUTTERSCAN_PY)')
    return True, f"Python {py}, androguard {md.version('androguard')}, lxml, loguru", ""


def doctor() -> int:
    """Seperti `flutter doctor`: cek tool, tampilkan kemampuan yang terbuka. Exit 1 hanya
    kalau yang WAJIB kurang; tool opsional yang absen cuma menutup kemampuan terkait."""
    gl_ok = GITLEAKS.is_file()
    checks = [
        ("wajib", "scan APK statik", _check_python()),
        ("opsional", "secret di APK + scan kebocoran source/riwayat git",
         (gl_ok and bool(shutil.which("git")),
          f"gitleaks {_tool_version([str(GITLEAKS), 'version'])}, git" if gl_ok
          else "gitleaks tidak ditemukan", "" if gl_ok else
          "pasang gitleaks (brew/paket distro/rilis GitHub); dicari di PATH atau FLUTTERSCAN_GITLEAKS")),
    ]
    print("\nflutterscan doctor")
    for level, unlocks, (ok, detail, hint) in checks:
        print(f"[{'✓' if ok else '✗' if level == 'wajib' else '!'}] {unlocks}  ({level})")
        print(f"    {detail}")
        if hint:
            print(f"    cara: {hint}")
    active = sum(1 for _, _, (ok, _, _) in checks if ok)
    print(f"{active} dari {len(checks)} kemampuan aktif.")
    return 0 if checks[0][2][0] else 1


# ---------- mode interaktif ----------

def ask(prompt: str, default: str = "") -> str:
    suffix = f" [{default}]" if default else ""
    try:
        val = input(f"{prompt}{suffix}: ").strip()
    except EOFError:
        return default
    return val or default


def resolve_apk_interactive() -> Path | None:
    """Pilih APK: nomor dari daftar, path file, atau direktori (menelusuri isinya). None=batal."""
    search = Path.cwd()
    while True:
        apks = find_apks(search, depth=2)
        if apks:
            print(f"\nAPK di {search}:")
            for i, p in enumerate(apks, 1):
                try:
                    show = p.relative_to(search)
                except ValueError:
                    show = p
                print(f"  {i}) {show}")
            hint = "nomor / path APK / folder (kosong=batal)"
        else:
            print(f"\n(tak ada .apk di {search})")
            hint = "path APK / folder (kosong=batal)"
        raw = ask(hint).strip().strip('"').strip("'")
        if not raw:
            return None
        if raw.isdigit() and apks:
            n = int(raw)
            if 1 <= n <= len(apks):
                return apks[n - 1]
            print("  ! nomor di luar daftar")
            continue
        p = Path(raw).expanduser()
        if p.is_file() and p.suffix.lower() == ".apk":
            return p
        if p.is_dir():
            search = p  # telusuri folder ini
            continue
        print(f"  ! bukan APK/folder: {p}")


def wizard() -> int:
    print("flutterscan — mode interaktif (Enter = default)")
    apk = resolve_apk_interactive()
    if apk is None:
        print("  (batal)")
        return 1
    d = detect_apk(apk)
    kind = ("app Flutter rilis (libapp.so, kode Dart terbaca)" if d["re_able"]
            else "app Flutter DEBUG (tanpa libapp.so, kode Dart tak terbaca)" if d["flutter"]
            else "BUKAN Flutter (native)")
    print(f"  Terdeteksi: {kind}")
    use_gl = ask("Scan secret dgn gitleaks?", "y").lower().startswith("y")
    out_dir = Path(ask("Folder output", str(apk.parent))).expanduser()
    print("\nMemindai…")
    report = run_scan(apk, use_gl, quiet=False)
    paths = write_outputs(report, apk, out_dir, "both")
    print_summary(report, paths)
    if ask("Buka laporan di browser?", "n").lower().startswith("y"):
        open_in_browser(paths.get("html"))
    return 0


def open_in_browser(html: Path | None) -> None:
    if not html:
        return
    # webbrowser (stdlib) lintas-OS: Linux(xdg-open)/mac(open)/Windows(start).
    import webbrowser
    try:
        webbrowser.open(html.resolve().as_uri())
    except Exception:
        pass


def run_source(repo: Path, a: argparse.Namespace) -> int:
    """Scan kebocoran dari repo. Nilai secret tak pernah ada di output (lihat source_scan)."""
    import source_scan
    if not (repo / "pubspec.yaml").is_file():
        print(f"pubspec.yaml tak ada di {repo}; tunjuk folder app Flutter (yang berisi pubspec.yaml)",
              file=sys.stderr)
        return 2
    try:
        rep = source_scan.scan(repo, GITLEAKS)
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as e:
        print(f"scan source gagal: {e}", file=sys.stderr)
        return 2
    out = json.dumps(rep, indent=1, ensure_ascii=False)
    if a.stdout:
        sys.stdout.write(out + "\n")
    else:
        out_dir = Path(a.out_dir).expanduser() if a.out_dir else Path.cwd()
        out_dir.mkdir(parents=True, exist_ok=True)
        dest = out_dir / f"source-{Path(rep['repo']).name}.json"
        dest.write_text(out)
        print(f"json : {dest}")
    if not a.quiet:
        gl = rep["gitleaks"]
        if gl["ran"]:
            status(f"  riwayat git: {len(rep['history'])} temuan, file sekarang (tanpa yang di-ignore git): "
                   f"{len(rep['working_tree'])} temuan")
        else:
            status(f"  gitleaks dilewati: {gl['reason']}")
        status(f"  file kredensial ter-commit: {len(rep['credential_files'])}")
    return 0


# ---------- entrypoint ----------

def main() -> int:
    ap = argparse.ArgumentParser(
        prog="flutterscan", description="Scan statis APK Flutter (non-AI) → findings.json + report.html.",
        epilog=EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("apk", nargs="?", metavar="APK|FOLDER",
                    help="path APK (relatif/absolut, folder mana pun), atau folder berisi APK; "
                         "kosong = mode interaktif")
    ap.add_argument("--no-gitleaks", action="store_true", help="lewati scan secret gitleaks")
    ap.add_argument("-o", "--out-dir", metavar="DIR", help="folder output (default: folder APK)")
    ap.add_argument("--format", choices=["both", "json", "html"], default="both", help="output yang ditulis (default: both)")
    ap.add_argument("--stdout", action="store_true",
                    help="cetak hasil ke stdout (bukan file) untuk pipeline; --format json|html (default json)")
    ap.add_argument("--fail-under", type=int, metavar="N", help="exit 1 bila skor < N (gate CI/CD)")
    ap.add_argument("-q", "--quiet", action="store_true", help="output minimal (ringkasan ke stderr)")
    ap.add_argument("--open", action="store_true", help="buka laporan HTML di browser setelah selesai")
    ap.add_argument("--source", metavar="REPO",
                    help="scan kebocoran dari repo Flutter (gitleaks --redact riwayat+file, file kredensial ter-commit)")
    ap.add_argument("--selfcheck", action="store_true", help="tes aturan classifier + renderer, tanpa APK")
    ap.add_argument("-V", "--version", action="version", version=f"flutterscan {VERSION}")
    old = [x for x in sys.argv[1:] if x.split("=", 1)[0] in REMOVED_FLAGS]
    if old:   # jangan gagal dgn "unrecognized arguments" yang membingungkan
        print(f"{old[0]}: mode lengkap (Blutter) sudah dihapus. Jalankan tanpa flag itu; "
              "scan biasa sudah mencakup semua temuan keamanan.", file=sys.stderr)
        return 2
    a = ap.parse_args()

    if a.selfcheck:
        fscan._selfcheck()
        rnd._selfcheck()
        # gitleaks_status JUJUR: diminta tapi biner absen → ran=False (bukan "0 secret = aman")
        assert gitleaks_status(True, False)["ran"] is False, "gitleaks absen harus ran=False"
        assert gitleaks_status(True, False)["reason"], "alasan skip harus ada"
        assert gitleaks_status(True, True) == {"requested": True, "ran": True, "reason": None}, "ada biner harus ran"
        assert gitleaks_status(False, True)["ran"] is False, "--no-gitleaks harus ran=False"
        import source_scan
        source_scan._selfcheck(GITLEAKS)
        print("cli selfcheck OK")
        return doctor()

    if a.source:
        return run_source(Path(a.source).expanduser(), a)

    if not a.apk:
        if sys.stdin.isatty():
            return wizard()
        ap.error("APK wajib di mode non-interaktif. Contoh: flutterscan app.apk  (lihat --help)")

    # arg bisa file APK atau folder berisi APK
    target = Path(a.apk).expanduser()
    if target.is_dir():
        found = find_apks(target, depth=2)
        if not found:
            print(f"Tak ada .apk di folder: {target}", file=sys.stderr)
            return 2
        if len(found) > 1:
            print(f"Ada {len(found)} APK di {target} — sebutkan salah satu:", file=sys.stderr)
            for p in found:
                print(f"  {p}", file=sys.stderr)
            return 2
        apk = found[0]
    else:
        apk = target
    if not apk.is_file():
        print(f"APK tak ditemukan: {apk}  (cek path; folder lain pun boleh asal path benar)", file=sys.stderr)
        return 2

    report = run_scan(apk, not a.no_gitleaks, a.quiet)


    if a.stdout:  # pipeline: hasil ke stdout, ringkasan ke stderr
        fmt = a.format if a.format in ("json", "html") else "json"
        out = (json.dumps(report, indent=1, ensure_ascii=False) if fmt == "json"
               else rnd.render(report))
        sys.stdout.write(out + ("\n" if not out.endswith("\n") else ""))
        if not a.quiet:
            s = report["summary"]
            sc = f"skor {s['score']}/100" if s.get("score") is not None else "di luar cakupan (native)"
            print(f"[flutterscan] {report['target'].get('package','?')} {sc}", file=sys.stderr)
    else:
        out_dir = Path(a.out_dir).expanduser() if a.out_dir else apk.parent
        paths = write_outputs(report, apk, out_dir, a.format)
        if not a.quiet:
            print_summary(report, paths)
        if a.open:
            open_in_browser(paths.get("html"))

    score = report["summary"]["score"]
    if a.fail_under is not None:
        if score is None:   # native/di luar cakupan → gate dilewati, bukan crash (regresi P4 CTO)
            print(f"[flutterscan] --fail-under dilewati: {apk.name} di luar cakupan (native, tak diberi skor)",
                  file=sys.stderr)
        elif score < a.fail_under:
            print(f"GAGAL: skor {score} < ambang {a.fail_under}", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
