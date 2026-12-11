#!/usr/bin/env python3
"""flutterscan — satu CLI: interaktif (tanpa argumen) / parametrik (untuk CI/CD).

  flutterscan                      # wizard tanya-jawab
  flutterscan app.apk              # cepat, non-interaktif
  flutterscan app.apk --full       # + Blutter (RE) otomatis
  flutterscan app.apk -b out_dir   # pakai output Blutter yang sudah ada
  flutterscan app.apk --fail-under 70   # CI: exit 1 bila skor < 70
  flutterscan --source ~/proj/app  # scan kebocoran secret dari repo (riwayat git + file)
  flutterscan --selfcheck

Bagian dari plugin venturo-flutterscan: STATIK saja (tanpa uji dinamis/AI).
Pesan status ke stderr; stdout hanya berisi hasil (ringkasan, atau JSON/HTML dgn --stdout).
"""
from __future__ import annotations

import argparse
import hashlib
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
BLUTTER_WORK = Path(os.environ.get("BLUTTER_WORK", Path.home() / ".venturo" / "blutter-work"))
BLUTTER_TIMEOUT = int(os.environ.get("FLUTTERSCAN_BLUTTER_TIMEOUT", "900"))  # detik; anti-hang


def status(msg: str) -> None:
    """Pesan progres/degrade → stderr, supaya stdout (--stdout) tetap JSON/HTML murni."""
    print(msg, file=sys.stderr)

EPILOG = """\
contoh:
  flutterscan                              wizard interaktif (pilih APK dari daftar/menu)
  flutterscan app.apk                      scan cepat (file di folder ini)
  flutterscan ~/proj/build/app.apk         APK di folder lain — kasih path saja
  flutterscan "/path/with spaces/app.apk"  path berspasi → pakai tanda kutip
  flutterscan ./folder/                    folder berisi APK (dipilih bila cuma satu)
  flutterscan app.apk --full               + Blutter (RE): kripto/endpoint/obfuscation
  flutterscan app.apk -b out_app           pakai output Blutter yang sudah ada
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
    """flutter = ada libflutter.so; re_able = ada libapp.so (AOT rilis; Blutter hanya jalan di sini).
    Build Flutter DEBUG punya libflutter.so tanpa libapp.so → flutter tapi tak bisa di-RE."""
    names = set()
    try:
        with zipfile.ZipFile(apk) as z:
            names = {n.rsplit("/", 1)[-1] for n in z.namelist()}
    except (OSError, zipfile.BadZipFile):
        pass
    return {"flutter": "libflutter.so" in names, "re_able": "libapp.so" in names}


def _sha256(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def ensure_blutter(apk: Path, force: bool, quiet: bool) -> Path | None:
    """Blutter (via blutter-apk.sh) → direktori output. Cache dikunci ke HASH ISI APK:
    APK identik → pakai ulang; APK berubah (update) → bongkar ulang otomatis. None bila gagal."""
    base = apk.stem.replace(" ", "_")
    out = BLUTTER_WORK / f"out_{base}"
    digest = _sha256(apk)[:16]
    marker = out / ".apk_sha256"
    same_apk = (out / "pp.txt").exists() and marker.exists() and marker.read_text().strip() == digest
    if same_apk and not force:
        if not quiet:
            status(f"  Blutter: APK identik dengan hasil sebelumnya → pakai ulang ({out})")
        return out
    script = HERE / "blutter-apk.sh"
    if not script.exists():
        print(f"  ! blutter-apk.sh tak ada di {HERE}", file=sys.stderr)
        return None
    if out.exists():
        if not quiet:
            why = "dipaksa (--force-blutter)" if force else \
                  ("APK berubah sejak terakhir" if marker.exists() else "hasil lama tanpa penanda hash")
            status(f"  Blutter: {why} → bongkar ulang (buang hasil lama)")
        shutil.rmtree(out, ignore_errors=True)
    elif not quiet:
        status("  Blutter: membongkar APK (bisa beberapa menit)…")
    try:
        r = subprocess.run([str(script), str(apk), str(out)],
                           stdout=(subprocess.DEVNULL if quiet else sys.stderr),
                           env={**os.environ, "FLUTTERSCAN_INTERNAL": "1"},
                           timeout=BLUTTER_TIMEOUT)
    except subprocess.TimeoutExpired:
        print(f"  ! Blutter melewati batas waktu {BLUTTER_TIMEOUT}s (libapp.so mungkin rusak) → dilewati", file=sys.stderr)
        shutil.rmtree(out, ignore_errors=True)
        return None
    if r.returncode == 0 and (out / "pp.txt").exists():
        try:
            marker.write_text(digest)
        except OSError:
            pass
        return out
    return None


def gitleaks_status(requested: bool, binary_exists: bool) -> dict:
    """Status JUJUR scan secret → data di report, biar '0 secret' tak disalahartikan 'aman'.
    ran=False artinya scanner TAK jalan (bukan bersih)."""
    if not requested:
        return {"requested": False, "ran": False, "reason": "dinonaktifkan (--no-gitleaks)"}
    if not binary_exists:
        return {"requested": True, "ran": False, "reason": f"biner gitleaks tak ditemukan ({GITLEAKS}); pasang gitleaks atau set FLUTTERSCAN_GITLEAKS"}
    return {"requested": True, "ran": True, "reason": None}


def run_scan(apk: Path, blutter_out: Path | None, use_gitleaks: bool, quiet: bool) -> dict:
    facts = fscan.apk_facts(str(apk))
    re_facts = fscan.mine_blutter(str(blutter_out)) if blutter_out else {}
    # Fallback deterministik: Blutter gagal/skip (mis. versi Dart belum didukung) atau tak
    # hasilkan sinyal teks → ambil dari string mentah libapp.so. Tool tetap dapat
    # endpoint/host/pinning/crypto-lib tanpa gantung Blutter (version-proof).
    if not re_facts.get("hosts") and not re_facts.get("endpoints"):
        sf = fscan.mine_strings(str(apk))
        if sf:
            re_facts = {**sf, **re_facts}   # fakta Blutter (bila ada) menang utk key terisi
            if not quiet and sf.get("re_source") == "strings":
                status("  RE: Blutter tak tersedia → fallback string libapp.so (endpoint/host/pinning tetap jalan)")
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


def _check_blutter() -> tuple[bool, str, str]:
    need = [BLUTTER_WORK / "venv/bin/python", BLUTTER_WORK / "blutter/blutter.py"]
    missing = [str(p.relative_to(BLUTTER_WORK)) for p in need if not p.exists()]
    if need[0].exists() and subprocess.run([str(need[0]), "-c", "import elftools, requests"],
                                           capture_output=True).returncode != 0:
        missing.append("pyelftools/requests di venv (install setengah jadi)")
    local_cap = any((BLUTTER_WORK / d).is_dir() for d in ("capstone-prefix/lib64", "capstone-prefix/lib"))
    sys_cap = subprocess.run(["pkg-config", "--atleast-version=5", "capstone"],
                             capture_output=True).returncode == 0 if shutil.which("pkg-config") else False
    if not (local_cap or sys_cap):
        missing.append("capstone >= 5")
    if not shutil.which("unzip"):
        missing.append("unzip (perintah sistem)")
    if missing:
        return False, f"BLUTTER_WORK={BLUTTER_WORK} kurang: {', '.join(missing)}", \
            f"bash {HERE / 'setup-blutter.sh'}  (tanpa sudo; paket sistem yang kurang dicetak perintahnya)"
    return True, f"BLUTTER_WORK={BLUTTER_WORK}", ""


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
        ("tambahan", "--full: daftar endpoint lengkap + kepastian obfuscation",
         _check_blutter()),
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
    kind = ("app Flutter rilis (libapp.so — bisa RE)" if d["re_able"]
            else "app Flutter DEBUG (libflutter.so, tanpa libapp.so — tak bisa RE)" if d["flutter"]
            else "BUKAN Flutter (native)")
    print(f"  Terdeteksi: {kind}")
    blutter_out = None
    if d["re_able"]:
        mode = ask("Mode scan — [1] lengkap (Blutter RE, lebih lama) / [2] cepat", "1")
        if mode == "1":
            print("  Menjalankan Blutter (bisa beberapa menit)…")
            blutter_out = ensure_blutter(apk, force=False, quiet=False)
            if blutter_out is None:
                print("  ! Blutter gagal — lanjut mode cepat.")
    else:
        print("  -> mode cepat (Blutter butuh libapp.so / build rilis).")
    use_gl = ask("Scan secret dgn gitleaks?", "y").lower().startswith("y")
    out_dir = Path(ask("Folder output", str(apk.parent))).expanduser()
    print("\nMemindai…")
    report = run_scan(apk, blutter_out, use_gl, quiet=False)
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
    ap.add_argument("-f", "--full", action="store_true", help="jalankan Blutter (RE) otomatis — kripto/endpoint/obfuscation")
    ap.add_argument("-b", "--blutter-out", metavar="DIR", help="pakai direktori output Blutter yang sudah ada")
    ap.add_argument("--force-blutter", action="store_true", help="paksa Blutter ulang walau hasil ada")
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
    a = ap.parse_args()

    if a.selfcheck:
        fscan._selfcheck()
        rnd._selfcheck()
        import list_endpoints as le
        le._selfcheck()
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

    blutter_out = Path(a.blutter_out).expanduser() if a.blutter_out else None
    if blutter_out and not blutter_out.is_dir():
        print(f"blutter-out bukan direktori: {blutter_out}", file=sys.stderr)
        return 2
    if a.full and not blutter_out:
        if not detect_apk(apk)["re_able"]:
            if not a.quiet:
                status("  (tak ada libapp.so — --full dilewati; butuh build Flutter rilis)")
        else:
            blutter_out = ensure_blutter(apk, a.force_blutter, a.quiet)
            if blutter_out is None and not a.quiet:
                status("  (Blutter gagal — lanjut tanpa RE)")

    report = run_scan(apk, blutter_out, not a.no_gitleaks, a.quiet)

    # peta endpoint statis → tabel di laporan
    try:
        import list_endpoints as le
        ep = report.get("endpoints") or {}
        report.setdefault("endpoints", {})["map"] = le.map_for_report(ep.get("paths"), ep.get("hosts"))
    except Exception as e:  # noqa: BLE001 — peta gagal jangan gagalkan laporan
        print(f"  ! peta endpoint gagal: {e}", file=sys.stderr)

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
