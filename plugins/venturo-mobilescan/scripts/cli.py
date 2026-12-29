#!/usr/bin/env python3
"""mobilescan — satu CLI: interaktif (tanpa argumen) / parametrik (untuk CI/CD).

  mobilescan                      # wizard tanya-jawab
  mobilescan app.apk              # non-interaktif
  mobilescan app.apk --fail-under 70   # CI: exit 1 bila skor < 70
  mobilescan --source ~/proj/app  # scan kebocoran secret dari repo (riwayat git + file)
  mobilescan --selfcheck

Bagian dari plugin venturo-mobilescan: STATIK saja (tanpa uji dinamis/AI).
Pesan status ke stderr; stdout hanya berisi hasil (ringkasan, atau JSON/HTML dgn --stdout).
"""
from __future__ import annotations

import argparse
import errno
import json
import os
import re
import shutil
import subprocess
import sys
import zipfile
import zlib
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import mobilescan as fscan  # noqa: E402  (classifier)
import gitleaks_run  # noqa: E402
from ios.common import public  # noqa: E402
import render as rnd         # noqa: E402  (renderer)
from doctor import check_python, doctor, ios_ready  # noqa: E402  (cek tool di mesin)

PLUGIN_JSON = HERE.parent / ".claude-plugin" / "plugin.json"


def plugin_version() -> str:
    """Versi dari plugin.json (satu sumber, ikut naik bersama rilis plugin). Tak terbaca = "?"."""
    try:
        return str(json.loads(PLUGIN_JSON.read_text(encoding="utf-8"))["version"])
    except (OSError, ValueError, KeyError, TypeError):
        return "?"


VERSION = plugin_version()
EXIT_IOS_LIMITED = 3
EXIT_CODE_LIMITED = 3   # --fail-under: target tak diberi skor (kode app tak terbaca / lintas platform)
# gitleaks: env eksplisit menang, selain itu cari di PATH (instalasi normal brew/distro)
GITLEAKS = Path(os.environ.get("MOBILESCAN_GITLEAKS") or shutil.which("gitleaks") or "gitleaks")


def status(msg: str) -> None:
    """Pesan progres/degrade → stderr, supaya stdout (--stdout) tetap JSON/HTML murni."""
    print(msg, file=sys.stderr)

EPILOG = """\
contoh:
  mobilescan                              wizard interaktif (pilih APK dari daftar/menu)
  mobilescan app.apk                      scan APK Android (file di folder ini)
  mobilescan app.ipa                      scan IPA iOS (statis) — laporan & skor satu format
  mobilescan ~/proj/build/app.apk         APK di folder lain — kasih path saja
  mobilescan "/path/with spaces/app.apk"  path berspasi → pakai tanda kutip
  mobilescan ./folder/                    folder berisi APK (dipilih bila cuma satu)
  mobilescan app.apk --format json --stdout | jq .summary.score   # untuk CI/integrasi
  mobilescan app.apk --fail-under 70 --quiet                      # gate CI (exit 1 bila kurang)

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
        return {"requested": True, "ran": False, "reason": f"biner gitleaks tak ditemukan ({GITLEAKS}); pasang gitleaks atau set MOBILESCAN_GITLEAKS"}
    return {"requested": True, "ran": True, "reason": None}


def run_scan(apk: Path, use_gitleaks: bool, quiet: bool) -> dict:
    try:
        facts = fscan.apk_facts(str(apk))
    except Exception as e:   # pesan androguard bisa memuat potongan isi manifest: cukup jenis errornya
        raise RuntimeError(f"APK tak bisa dibaca androguard ({type(e).__name__})") from None
    # Flutter: string libapp.so ({} bila build debug). Android native: kode Kotlin/Java dari DEX.
    re_facts = fscan.mine_strings(str(apk)) if facts.get("is_flutter") else fscan.mine_dex(str(apk), facts.get("package"))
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
    if gl_status.get("ran"):
        gl_status = {**gl_status, "not_scanned": list(gitleaks_run.NOT_SCANNED)}
    report.setdefault("scan_meta", {})["gitleaks"] = gl_status
    return report


def _base(apk: Path) -> str:
    return apk.stem.replace(" ", "_")


def report_path(apk: Path, out_dir: Path, fmt: str) -> Path:
    """File laporan yang dicatat di riwayat: HTML bila ditulis, selain itu JSON."""
    return out_dir / (f"findings-{_base(apk)}.json" if fmt == "json" else f"report-{_base(apk)}.html")


def remember(kind: str, report: dict, items: list[dict], who: tuple[str | None, str | None],
             where: Path | str) -> dict:
    """Catat scan di riwayat lokal (~/.venturo, bukan repo) + pasang perbandingannya di report["previous_scan"].
    `who` = (app/paket, nama tampilan). Bukan report["history"]: key itu milik secret riwayat git di laporan source."""
    import history
    app, name = who
    e = history.entry(kind, app or name or "app", name, (report.get("summary") or {}).get("score"), items, str(where))
    report["previous_scan"] = history.record({**e, "gitleaks_skipped": gitleaks_skipped(report),
                                              "gitleaks_ids": [x["id"] for x in items if history.is_gitleaks(x)],
                                              "moved_ids": sorted(set(_moved_ids(kind, report)) - {x["id"] for x in items}),
                                              "legacy_ids": {x["id"]: x["legacy_id"] for x in items if x.get("legacy_id")},
                                              "no_mark_ids": [x["id"] for x in items if x.get("no_mark")]})
    return report["previous_scan"]


def _moved_ids(kind: str, report: dict) -> list[str]:
    """ID secret monorepo yang kini di luar folder app: dikenali riwayat, tak dicatat "beres".
    Yang juga masih temuan app (pernah masuk folder app) tak dianggap pindah (lihat remember).
    Gabungan memakai M-ID (rumus sama dengan merge), source memakai ID asal."""
    import history
    if kind == "gabungan":
        return [history.stable_id("M", x["category"], x["location"], x["title"], x["id"])
                for x in _outside_secrets(report.get("source") or {})]
    return [x["id"] for x in _outside_secrets(report)]


def gitleaks_skipped(report: dict) -> bool:
    """Gitleaks tak jalan di scan ini (APK/IPA: scan_meta, source: gitleaks, gabungan: salah satunya):
    secret lama jadi "belum dicek ulang", BUKAN beres."""
    src, apk = report.get("source") or {}, report.get("apk") or {}
    states = (report.get("gitleaks"), (report.get("scan_meta") or {}).get("gitleaks"),
              src.get("gitleaks"), (apk.get("scan_meta") or {}).get("gitleaks"))
    return any(st is not None and not st.get("ran") for st in states)


def remember_app(kind: str, report: dict, artifact: Path, where: Path | str) -> dict:
    """APK/IPA: temuan non-positif; app = paket/bundle ID, cadangan nama app lalu nama file."""
    t = report.get("target") or {}
    return remember(kind, report, [x for x in report["findings"] if not x.get("positive")],
                    (t.get("package") or t.get("app_name") or artifact.stem, t.get("app_name")), where)


MINUTE_STAMP = len("YYYY-MM-DDTHH:MM")


def history_line(diff: dict | None) -> str | None:
    if not diff or not diff.get("previous"):
        return None
    unchecked = (f" ({len(diff['unchecked'])} di antaranya belum dicek ulang, scan secret tidak jalan atau tidak lengkap)"
                 if diff.get("unchecked") else "")
    return (f"dibanding scan {diff['previous'][:MINUTE_STAMP].replace('T', ' ')}: {len(diff['new'])} baru, "
            f"{len(diff['fixed'])} beres, {len(diff['still'])} masih ada{unchecked}")


def write_outputs(report: dict, apk: Path, out_dir: Path, fmt: str) -> dict:
    base = _base(apk)
    out_dir.mkdir(parents=True, exist_ok=True)
    paths = {}
    if fmt in ("json", "both"):
        p = out_dir / f"findings-{base}.json"
        p.write_text(to_json(report), encoding="utf-8")
        paths["json"] = p
    if fmt in ("html", "both"):
        p = out_dir / f"report-{base}.html"
        p.write_text(rnd.render(report), encoding="utf-8")
        paths["html"] = p
    return paths


def print_summary(report: dict, paths: dict) -> None:
    s = report["summary"]
    c = s["counts"]
    score_str = f"skor {s['score']}/100" if s.get("score") is not None else f"skor — (tak dinilai: {unscored_reason(s)})"
    if report["target"].get("platform") == "ios" and report["scan_meta"]["code_limited"]:
        score_str += " (cakupan kode terbatas)"
    print(f"\n  {report['target'].get('package', '?')}  |  {score_str}")
    print(f"  critical {c.get('critical', 0)}  high {c['high']}  medium {c['medium']}  low {c['low']}  info {c['info']}"
          f"  |  baik {s.get('good', 0)}")
    for m in report.get("must_check") or []:
        print(f"  WAJIB CEK {m['id']}: {m['title']}")
    if history_line(report.get("previous_scan")):
        print(f"  {history_line(report['previous_scan'])}")
    for k, p in paths.items():
        print(f"  {k:8}: {p}")
    if "html" in paths:
        print("  -> buka di browser; Ctrl-P → Save as PDF")


SOURCE_DEFAULT_FORMAT = "json"   # keputusan 14 Des: laporan HTML/PDF source hanya bila user memintanya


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
    print("mobilescan — mode interaktif (Enter = default)")
    apk = resolve_apk_interactive()
    if apk is None:
        print("  (batal)")
        return 1
    d = detect_apk(apk)
    kind = ("app Flutter rilis (libapp.so, kode Dart terbaca)" if d["re_able"]
            else "app Flutter DEBUG (tanpa libapp.so, kode Dart tak terbaca)" if d["flutter"]
            else "Android native (kode Kotlin/Java dibaca dari DEX)")
    print(f"  Terdeteksi: {kind}")
    use_gl = ask("Scan secret dgn gitleaks?", "y").lower().startswith("y")
    out_dir = Path(ask("Folder output", str(apk.parent))).expanduser()
    print("\nMemindai…")
    report = run_scan(apk, use_gl, quiet=False)
    remember_app("apk", report, apk, report_path(apk, out_dir, "both"))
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


def scan_source(repo: Path, use_gitleaks: bool = True) -> dict | None:
    """Secret (gitleaks riwayat + file), konfigurasi Android, library. None = gagal (pesan ke stderr).
    Nilai secret tak pernah ada di output (lihat source_scan)."""
    import osv
    import source_config
    import source_scan
    flutter = (repo / "pubspec.yaml").is_file()
    project = None if flutter else _gradle_project(repo)
    if not flutter and project is None:
        return None
    try:
        rep = source_scan.scan(repo, GITLEAKS, use_gitleaks, project)
    except (OSError, ValueError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as e:
        print(f"scan source gagal: {e}", file=sys.stderr)
        return None
    if flutter:
        rep["config"] = source_config.scan(repo)   # manifest/NSC/gradle: aturan + CVSS sama dengan scan APK
        rep["libraries"] = osv.scan(repo)          # pubspec.lock vs DB OSV lokal; tanpa jaringan
        return rep
    rep["config"] = (source_config.scan(project.root, project.app_module) if project.app_module
                     else {"found": False, "reason": LIBRARY_REPO_REASON})
    rep["libraries"] = osv.scan_gradle(project)   # library Gradle vs DB OSV Maven lokal; tanpa jaringan
    return rep


LIB_COVERAGE = {"direct": "hanya library langsung, tanpa gradle.lockfile library turunan tidak dicek",
                "lockfile": "lengkap dari gradle.lockfile"}
LIBRARY_REPO_REASON = ("repo library Android (tanpa modul com.android.application): yang dicek hanya secret "
                       "dan file kredensial; konfigurasi app dicek di repo app yang memakainya")


def _git_toplevel(repo: Path) -> Path | None:
    """Root git repo (batas atas mencari settings.gradle); None = bukan repo git."""
    r = subprocess.run(["git", "-C", str(repo), "rev-parse", "--show-toplevel"], capture_output=True,
                       encoding="utf-8", errors="surrogateescape")   # nama folder bukan UTF-8 tetap bisa dibuka
    return Path(r.stdout.strip()) if r.returncode == 0 and r.stdout.strip() else None


def _gradle_project(repo: Path):
    """Project Gradle untuk --source repo native. None = sudah dilaporkan ke stderr (bukan repo / perlu pilih)."""
    import gradle_project
    try:
        # batas atas settings.gradle: root git; bukan repo git = folder yang ditunjuk saja (jangan naik ke ~ atau /).
        # Root Gradle bernama android/: folder induknya dicek (pubspec.yaml / package.json lintas platform).
        project = gradle_project.detect(repo, _git_toplevel(repo) or repo)
    except (gradle_project.ChooseModule, gradle_project.NotNativeRepo) as e:
        print(str(e), file=sys.stderr)
        return None
    except OSError as e:
        print(f"repo Gradle tak bisa dibaca: {e}", file=sys.stderr)
        return None
    if project is None:
        print(f"{repo} bukan repo Flutter (pubspec.yaml) atau repo Android Gradle (settings.gradle + modul "
              "com.android.application / com.android.library)", file=sys.stderr)
    return project


def to_json(data) -> str:
    """Satu-satunya jalan laporan/riwayat jadi teks JSON."""
    # tanpa SecretHash (cukup untuk ID di dalam program) + jaring pengaman teks berbentuk key/token
    return json.dumps(public(data, drop_internal=True), indent=1, ensure_ascii=False)


def write_report(data: dict, html: str | None, stem: Path, fmt: str, stdout: bool) -> None:
    """Tulis JSON dan/atau HTML. HTML hanya bila fmt meminta (laporan atas permintaan user)."""
    if stdout:
        sys.stdout.write(html if fmt == "html" and html else to_json(data) + "\n")
        return
    stem.parent.mkdir(parents=True, exist_ok=True)
    # bukan with_suffix: nama berversi (`combined-app-1.2.0`) akan terpotong jadi `combined-app-1.2`
    json_path, html_path = (stem.parent / (stem.name + ext) for ext in (".json", ".html"))
    if fmt in ("json", "both"):
        json_path.write_text(to_json(data), encoding="utf-8")
        print(f"json : {json_path}")
    if fmt in ("html", "both") and html:
        html_path.write_text(html, encoding="utf-8")
        print(f"html : {html_path}  (buka di browser; Ctrl-P -> Save as PDF)")


REPORT_AUDIENCE = {"gabungan": "untuk tim: APK + repo, satu daftar perbaikan",
                   "apk": "aman dibagikan ke luar: hanya app yang dirilis",
                   "source": "untuk tim: secret repo/riwayat git, konfigurasi, library"}


def _slug(comb: dict) -> str:
    """Nama file laporan dari nama app; nama non-Latin jatuh ke nama paket supaya file app lain tak tertimpa."""
    for name in ((comb["apk"].get("target") or {}).get("app_name"), comb.get("package")):
        slug = re.sub(r"[^a-z0-9]+", "-", (name or "").lower()).strip("-")
        if slug:
            return slug
    return "app"


def report_set(comb: dict) -> dict[str, str]:
    """Tiga laporan HTML dari satu scan gabungan: gabungan, APK saja, source saja."""
    import render_source
    return {"gabungan": render_source.render_combined(comb), "apk": rnd.render(comb["apk"]),
            # judul seragam: nama app dari APK (label di source bisa @string yang tak terbaca)
            "source": render_source.render_source({**comb["source"], "config": {
                **(comb["source"].get("config") or {}),
                "app_label": (comb["apk"].get("target") or {}).get("app_name")}})}


def run_combined(apk_report: dict, apk: Path, repo: Path, a: argparse.Namespace) -> int:
    """APK + source jadi satu laporan (merge deterministik). Skor dari APK."""
    import merge
    import version_match
    status("  scan source (secret riwayat git + konfigurasi + library), bisa beberapa menit di repo besar ...")
    src = scan_source(repo, not a.no_gitleaks)
    if src is None:
        return 2
    comb = merge.merge(apk_report, src)
    native = bool(src.get("gradle"))
    comb["version"] = version_match.version_check(Path(src["repo"]) if native else repo,
                                                 (apk_report.get("target") or {}).get("version_name"),
                                                 (src.get("config") or {}).get("version_name"), native)
    fmt = a.format or SOURCE_DEFAULT_FORMAT
    out_dir = Path(a.out_dir).expanduser() if a.out_dir else apk.parent
    remember("gabungan", comb, comb["merged"], (comb["package"] or comb["application_id"],
             (apk_report.get("target") or {}).get("app_name")), _combined_record_path(comb, apk, out_dir, fmt, a.stdout))
    if a.stdout:
        _write_combined_stdout(comb, fmt)
    else:
        _write_combined_files(comb, apk, out_dir, fmt)
        if not a.quiet:
            print_combined_summary(comb)
    return fail_under_gate(comb["summary"]["score"], a.fail_under, apk.name, comb["summary"].get("unscored_reason"))


def _combined_record_path(comb: dict, apk: Path, out_dir: Path, fmt: str, stdout: bool) -> Path | str:
    """Laporan gabungan yang dicatat di riwayat: HTML bila diminta, selain itu JSON."""
    if stdout:
        return "(stdout)"
    return out_dir / (f"laporan-{_slug(comb)}-gabungan.html" if fmt in ("html", "both") else f"combined-{apk.stem}.json")


def _write_combined_stdout(comb: dict, fmt: str) -> None:
    import render_source
    sys.stdout.write(render_source.render_combined(comb) if fmt == "html"
                     else to_json(comb) + "\n")


def _write_combined_files(comb: dict, apk: Path, out_dir: Path, fmt: str) -> None:
    write_report(comb, None, out_dir / f"combined-{apk.stem}", "json", False)   # selalu: bahan olahan Claude
    if fmt in ("html", "both"):
        # laporan atas permintaan: 3 sekaligus supaya bisa dibagikan sesuai pembaca
        for kind, html in report_set(comb).items():
            dest = out_dir / f"laporan-{_slug(comb)}-{kind}.html"
            dest.write_text(html, encoding="utf-8")
            print(f"html : {dest}  ({REPORT_AUDIENCE[kind]})")


def secret_skipped_line(gl: dict) -> str | None:
    """Ringkasan scan source: secret tak dicek (penuh); None = gitleaks jalan dan riwayat git terbaca."""
    if gl.get("ran"):
        return None
    what = "riwayat git TIDAK terbaca utuh" if gl.get("history_unread") else "gitleaks dilewati"
    return f"  {what}: {gl.get('reason')}"


def print_combined_summary(comb: dict) -> None:
    s = comb["summary"]
    status(f"  skor APK {s['score']}  |  " + "  ".join(f"{k} {v}" for k, v in s["counts"].items())
           + f"  |  keduanya {s['by_origin']['keduanya']}, APK saja {s['by_origin']['apk']}, "
           f"source saja {s['by_origin']['source']}")
    if skipped := secret_skipped_line(comb["source"].get("gitleaks") or {}):
        status(f"{skipped} (source)")
    if outside_app_line(comb["source"]):
        status(outside_app_line(comb["source"]))
    if history_line(comb.get("previous_scan")):
        status(f"  {history_line(comb['previous_scan'])}")
    if comb["package_match"] is False:
        status(f"  PERINGATAN: paket APK {comb['package']} beda dengan repo {comb['application_id']}")


def outside_app_line(src: dict) -> str | None:
    """Monorepo: ringkasan temuan di luar folder app (tidak masuk daftar temuan app, tidak ikut APK)."""
    import merge
    import render_source
    out = src.get("outside_app")
    if not out:
        return None
    secrets = f"{len(merge.secret_items(out))} secret" if "history" in out else "secret tidak dicek"
    if render_source.outside_history_cut(src):
        secrets += " (riwayat git terpotong: clone dangkal, commit lama tidak dicek)"
    if (src.get("gitleaks") or {}).get("history_unread"):
        secrets += " (riwayat git tidak terbaca utuh)"
    return (f"  di luar folder app {public(out['app_dir'])} (tidak dihitung, tidak ikut APK): "
            f"{secrets}, {len(out.get('credential_files') or [])} file kredensial")


UNSCORED_DEFAULT = "alasan tidak tercantum dalam laporan"


def unscored_reason(summary: dict) -> str:
    """Gunakan alasan dari pemindai bila tersedia."""
    return summary.get("unscored_reason") or UNSCORED_DEFAULT


def fail_under_gate(score: int | None, threshold: int | None, name: str, reason: str | None = None) -> int:
    """1 bila skor di bawah ambang, EXIT_CODE_LIMITED bila target tak diberi skor (tak bisa dibuktikan lolos)."""
    if threshold is None:
        return 0
    if score is None:
        print(f"GAGAL: {name} tak diberi skor ({reason or UNSCORED_DEFAULT})", file=sys.stderr)
        return EXIT_CODE_LIMITED
    if score < threshold:
        print(f"GAGAL: skor {score} < ambang {threshold}", file=sys.stderr)
        return 1
    return 0


def scan_mode(apk_arg: str | None, source_arg: str | None) -> str:
    """APK + repo -> satu laporan gabungan; selain itu sesuai yang tersedia."""
    if apk_arg and source_arg:
        return "combined"
    return "source" if source_arg else "apk"


def run_source(repo: Path, a: argparse.Namespace) -> int:
    import render_source
    rep = scan_source(repo, not a.no_gitleaks)
    if rep is None:
        return 2
    fmt = a.format or SOURCE_DEFAULT_FORMAT
    out_dir = Path(a.out_dir).expanduser() if a.out_dir else Path.cwd()
    stem = out_dir / f"source-{Path(rep['repo']).name}"
    cfg = rep.get("config") or {}
    remember("source", rep, _source_items(rep), (cfg.get("application_id") or Path(rep["repo"]).name,
             cfg.get("app_label")), "(stdout)" if a.stdout else _source_record_path(stem, fmt))
    html = render_source.render_source(rep) if fmt in ("html", "both") else None
    write_report(rep, html, stem, fmt, a.stdout)
    if not a.quiet:
        print_source_summary(rep)
    return 0


def _outside_secrets(rep: dict) -> list[dict]:
    """Secret monorepo di luar folder app: bukan temuan app, tapi ID-nya dikenali riwayat supaya
    berpindah ke luar app tidak tercatat sebagai "beres" (masih ter-commit)."""
    import merge
    return merge.secret_items(rep["outside_app"]) if rep.get("outside_app") else []


def _source_items(rep: dict) -> list[dict]:
    """Temuan scan source yang dicatat di riwayat: secret di folder app, konfigurasi, library."""
    import merge
    cfg = rep.get("config") or {}
    return merge.secret_items(rep) + (cfg.get("findings") or []) + merge.library_items(rep.get("libraries") or {})


def _source_record_path(stem: Path, fmt: str) -> Path:
    return stem.parent / (stem.name + (".html" if fmt in ("html", "both") else ".json"))


def print_source_summary(rep: dict) -> None:
    gl = rep["gitleaks"]
    if skipped := secret_skipped_line(gl):
        status(skipped)
    if "history" in rep:   # gitleaks jalan, termasuk saat riwayat git tak terbaca utuh
        status(f"  riwayat git: {len(rep['history'])} temuan, file sekarang (tanpa yang di-ignore git): "
               f"{len(rep['working_tree'])} temuan")
    status("  file kredensial ter-commit: " + ("tidak dicek (bukan repo git)" if rep.get("git") is False
                                                 else str(len(rep["credential_files"]))))
    if outside_app_line(rep):
        status(outside_app_line(rep))
    cfg = rep["config"]
    status(f"  konfigurasi Android: {len(cfg['findings'])} temuan, {len(cfg['uncertain'])} tak pasti"
           if cfg["found"] else f"  konfigurasi Android dilewati: {cfg['reason']}")
    lib = rep["libraries"]
    status(f"  library: {len(lib['findings'])} celah dikenal dari {lib['checked']} paket"
           + (f" ({LIB_COVERAGE[lib['coverage']]})" if lib.get("coverage") else "")
           + (f", {len(lib['uncertain'])} library tidak dicek (versi tak pasti / baris tak dikenali)" if lib.get("uncertain") else "")
           + (f"  PERINGATAN: {lib['warning']}" if lib.get("warning") else "")
           if lib["ran"] else f"  library TIDAK dicek: {lib['reason']}")
    if history_line(rep.get("previous_scan")):
        status(f"  {history_line(rep['previous_scan'])}")


def run_ios(ipa: Path, a: argparse.Namespace) -> int:
    """Scan IPA iOS statis → laporan satu format (render + skor yang sama dengan APK)."""
    if a.source is not None:
        status("Scan IPA tidak mendukung --source. Jalankan scan IPA dan scan --source secara terpisah.")
        return 2
    ok, detail, hint = ios_ready()
    if not ok:   # cek di depan: tanpa cvss scan baru error di tengah, begitu ketemu secret
        print(f"Scan IPA iOS butuh lib Python yang belum terpasang ({detail}).\ncara: {hint}", file=sys.stderr)
        return 2
    import ios_bridge
    from ios._tools import StepProgress

    if not a.quiet:
        status(f"  scan iOS (IPA) — Info.plist, entitlements, Mach-O dan aset — {ipa.name} ...")
    try:
        report = ios_bridge.scan(ipa, use_gitleaks=not a.no_gitleaks,
                                 progress=StepProgress(None if a.quiet else status))
    except MemoryError:
        print(f"IPA tak bisa dipindai: {ipa}. Memori tidak cukup untuk menyelesaikan scan.", file=sys.stderr)
        return 2
    except OSError as e:
        reason = str(e)
        if e.errno == errno.ENOSPC:
            reason = "Ruang disk tidak cukup. Kosongkan ruang untuk ekstraksi IPA."
        print(f"IPA tak bisa dipindai: {ipa}. {reason}", file=sys.stderr)
        return 2
    except (zipfile.BadZipFile, zlib.error, EOFError, ValueError) as e:
        print(f"IPA tak bisa dipindai: {ipa} ({e}). Pastikan file .ipa utuh dan hasil export Xcode.",
              file=sys.stderr)
        return 2
    deliver("ipa", report, ipa, a)
    result = fail_under_gate(report["summary"]["score"], a.fail_under, ipa.name)
    if a.fail_under is not None and report["scan_meta"]["code_limited"]:
        print(f"GAGAL: cakupan analisis kode iOS terbatas untuk {ipa.name}. Periksa scan_meta di laporan.",
              file=sys.stderr)
        return result or EXIT_IOS_LIMITED
    return result


def deliver(kind: str, report: dict, artifact: Path, a: argparse.Namespace) -> None:
    """Hasil scan APK/IPA: catat di riwayat, lalu ke stdout (pipeline) atau ke file laporan + ringkasan."""
    out_dir = Path(a.out_dir).expanduser() if a.out_dir else artifact.parent
    remember_app(kind, report, artifact, "(stdout)" if a.stdout else report_path(artifact, out_dir, a.format or "both"))
    if a.stdout:
        write_stdout(report, a.format)
        return
    paths = write_outputs(report, artifact, out_dir, a.format or "both")
    if not a.quiet:
        print_summary(report, paths)
    if a.open:
        open_in_browser(paths.get("html"))


def write_stdout(report: dict, fmt_arg: str | None) -> None:
    """--stdout: JSON (bawaan) atau HTML; selalu diakhiri baris baru."""
    fmt = fmt_arg if fmt_arg in ("json", "html") else "json"
    out = rnd.render(report) if fmt == "html" else to_json(report)
    sys.stdout.write(out + ("\n" if not out.endswith("\n") else ""))


# ---------- entrypoint ----------

def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="mobilescan", description="Scan statis Android (APK) dan iOS (IPA) → findings.json + report.html.",
        epilog=EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("apk", nargs="?", metavar="APK|IPA|FOLDER",
                    help="path APK Android, IPA iOS (.ipa → scan statis iOS), atau folder berisi APK; "
                         "kosong = mode interaktif")
    ap.add_argument("--no-gitleaks", action="store_true", help="lewati scan secret gitleaks")
    ap.add_argument("-o", "--out-dir", metavar="DIR", help="folder output (default: folder APK)")
    ap.add_argument("--format", choices=["both", "json", "html"], default=None,
                    help="output yang ditulis (default: both untuk APK, json untuk --source; HTML source hanya bila diminta)")
    ap.add_argument("--stdout", action="store_true",
                    help="cetak hasil ke stdout (bukan file) untuk pipeline; --format json|html (default json)")
    ap.add_argument("--fail-under", type=int, metavar="N",
                    help="exit 1 bila skor < N, exit 3 bila app tak diberi skor atau cakupan kode iOS terbatas")
    ap.add_argument("-q", "--quiet", action="store_true", help="output minimal (ringkasan ke stderr)")
    ap.add_argument("--open", action="store_true", help="buka laporan HTML di browser setelah selesai")
    ap.add_argument("--source", metavar="REPO",
                    help="scan kebocoran dari repo Flutter atau Android Gradle (gitleaks riwayat+file tanpa membaca nilai "
                         "secret, file kredensial ter-commit, konfigurasi Android)")
    ap.add_argument("--update-osv", action="store_true",
                    help="unduh database celah library (OSV Pub ~25 KB untuk Flutter, Maven ~10 MB untuk Gradle) "
                         "ke ~/.venturo; hanya bila user setuju")
    ap.add_argument("--selfcheck", action="store_true", help="tes aturan classifier + renderer, tanpa APK")
    ap.add_argument("-V", "--version", action="version", version=f"mobilescan {VERSION}")
    return ap


def update_osv() -> int:
    """Unduh DB OSV Pub (Flutter) dan Maven (Gradle). Satu gagal tidak membatalkan yang lain."""
    import osv
    failed = False
    for eco in osv.DB_PATHS:
        res = osv.update_db(eco)
        failed = failed or not res["ok"]
        print(f"database OSV {eco}: {res['advisories']} advisory -> {res['path']}" if res["ok"]
              else f"database OSV {eco} gagal diunduh: {res['reason']}", file=sys.stderr if not res["ok"] else sys.stdout)
    return 2 if failed else 0


def resolve_apk_arg(target: Path) -> Path | None:
    """Argumen APK: file APK, atau folder yang berisi tepat satu APK. None = sudah dilaporkan ke stderr."""
    apk = target
    if target.is_dir():
        found = find_apks(target, depth=2)
        if not found:
            print(f"Tak ada .apk di folder: {target}", file=sys.stderr)
            return None
        if len(found) > 1:
            print(f"Ada {len(found)} APK di {target} — sebutkan salah satu:", file=sys.stderr)
            for p in found:
                print(f"  {p}", file=sys.stderr)
            return None
        apk = found[0]
    if not apk.is_file():
        print(f"APK tak ditemukan: {apk}  (cek path; folder lain pun boleh asal path benar)", file=sys.stderr)
        return None
    return apk


def main() -> int:
    import history
    history.utf8_console()   # Windows: ringkasan berisi karakter non-ASCII (→, nama app) tak boleh crash
    ap = build_parser()
    a = ap.parse_args()
    if a.selfcheck:
        import cli_selfcheck
        return cli_selfcheck.run_selfcheck(ap)
    if a.update_osv:
        return update_osv()
    mode = scan_mode(a.apk, a.source)
    if mode == "source":
        return run_source(Path(a.source).expanduser(), a)
    if not a.apk:
        if sys.stdin.isatty():
            return wizard()
        ap.error("APK wajib di mode non-interaktif. Contoh: mobilescan app.apk  (lihat --help)")
    return run_target(Path(a.apk).expanduser(), mode, a)


def run_target(target: Path, mode: str, a: argparse.Namespace) -> int:
    """Argumen scan bisa file APK, IPA (iOS), atau folder berisi APK."""
    if target.is_file() and target.suffix.lower() == ".ipa":
        return run_ios(target, a)   # iOS = jalur tersendiri (bukan combined dengan --source)
    apk = resolve_apk_arg(target)
    if apk is None:
        return 2
    report = run_scan(apk, not a.no_gitleaks, a.quiet)
    if mode == "combined":   # APK + repo tersedia -> satu laporan gabungan
        return run_combined(report, apk, Path(a.source).expanduser(), a)
    deliver("apk", report, apk, a)
    if a.stdout and not a.quiet:   # pipeline: hasil ke stdout, ringkasan ke stderr
        print_pipeline_summary(report)
    return fail_under_gate(report["summary"]["score"], a.fail_under, apk.name, report["summary"].get("unscored_reason"))


def print_pipeline_summary(report: dict) -> None:
    s = report["summary"]
    sc = f"skor {s['score']}/100" if s.get("score") is not None else f"tak dinilai ({unscored_reason(s)})"
    print(f"[mobilescan] {report['target'].get('package','?')} {sc}", file=sys.stderr)


if __name__ == "__main__":
    raise SystemExit(main())
