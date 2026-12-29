#!/usr/bin/env python3
"""Scan kebocoran dari repo Flutter atau Android native (Gradle): riwayat git + file sekarang + file kredensial.

Aturan keras: nilai secret TIDAK PERNAH keluar dari modul ini.
- gitleaks hanya lewat gitleaks_run: nilai secret tak pernah keluar dari proses gitleaks (yang keluar
  hanya hash bergaram), dan dari hasilnya cuma field di SAFE_FIELDS yang diambil.
- File kredensial hanya didaftar NAMANYA (git ls-files), isinya tidak pernah dibuka.
- "Ikut ke APK" diputuskan dari path (+ daftar assets pubspec.yaml / modul Gradle), bukan dari isi file.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

import gitleaks_run
from findings import looks_random
from git_renames import (ALL_REFS, COMMIT_SHOWN, Ancestors, Rename, ancestry, follow_renames, former_apps, parse_renames, rename_map, renamed_into,
                         shown, visited)
from git_renames import git as _git
from git_settings import settings_problem

SAFE_FIELDS = ("RuleID", "File", "StartLine", "Commit", "Date", "SecretHash")
CRED_FILE_RX = re.compile(
    r"\.(jks|keystore|p12|pem|key)$|(^|/)key\.properties$|(^|/)google-services\.json$"
    r"|(^|/)GoogleService-Info\.plist$|(^|/)\.env(\.[^/]*)?$|(^|/)secrets\.properties$", re.I)
TEMPLATE_RX = re.compile(r"\.(example|sample|template|dist)$", re.I)
GITLEAKS_TIMEOUT = 300  # detik per mode; repo besar + riwayat panjang
# Severity secret HANYA dari metadata aman (RuleID + path + ikut APK), nilai secret tak pernah dibaca.
# Prefiks aturan gitleaks yang pasti (format token khas, jarang salah), setara aturan APK EMBEDDED_SECRET.
STRONG_RULE_PREFIXES = ("aws-", "github-", "gitlab-", "stripe-", "private-key", "slack-")
GOOGLE_RULES = {"gcp-api-key"}
_SECRET_CVSS = {  # (jenis, ikut APK) -> id aturan CVSS
    ("strong", True): "EMBEDDED_SECRET", ("strong", False): "SOURCE_SECRET_STRONG",
    ("google", True): "GOOGLE_KEY", ("google", False): "SOURCE_GOOGLE_KEY",
    ("generic", True): "GENERIC_SECRET", ("generic", False): "SOURCE_SECRET_GENERIC",
}


def rate_secret(rule_id: str, ships: bool) -> dict:
    """Severity + CVSS satu temuan secret dari RuleID gitleaks dan apakah file-nya ikut APK."""
    from cvss_map import rate
    kind = ("strong" if rule_id.startswith(STRONG_RULE_PREFIXES)
            else "google" if rule_id in GOOGLE_RULES else "generic")
    r = rate(_SECRET_CVSS[(kind, ships)])
    return {"severity": r["band"], "cvss": {k: r[k] for k in ("id", "score", "vector", "basis")}}


def _asset_item(entry: str) -> str | None:
    """Isi satu `- ...` di bawah `assets:`: string (`- assets/`), map (`- path: assets/` + `flavors:`), atau
    flow map (`- {path: assets/, flavors: [prod]}`). Kunci map lain di baris pertama (`- flavors:`): bukan path."""
    if entry.startswith("{"):
        m = re.search(r"(?:^\{|,)\s*path\s*:\s*([^,}]+)", entry)
        return m.group(1).strip().strip("'\"") if m else None
    if entry.startswith("path:"):
        return entry[len("path:"):].strip().strip("'\"")
    return None if ":" in entry else entry.strip("'\"")


def _assets_ended(st: dict, indent: int, line: str) -> bool:
    """YAML boleh menulis `- item` sejajar dengan `assets:`; kunci lain sejajar (atau lebih kiri) = selesai."""
    return indent < st["assets_indent"] or (indent == st["assets_indent"] and not line.startswith("-"))


def _pubspec_step(st: dict, indent: int, line: str) -> str | None:
    """Satu baris pubspec (sudah tanpa komentar & spasi tepi): perbarui posisi parser, kembalikan path asset."""
    if indent == 0:
        st.update(flutter=line == "flutter:", assets=False)
    elif st["flutter"] and line == "assets:":
        st.update(assets=True, assets_indent=indent, item_indent=None)
    elif st["assets"] and _assets_ended(st, indent, line):
        st["assets"] = False
    elif st["assets"]:
        return _asset_line(st, indent, line)
    return None


def _asset_line(st: dict, indent: int, line: str) -> str | None:
    if line.startswith("-") and indent == (st["item_indent"] or indent):
        st["item_indent"] = indent   # kunci bersarang di bawah item dilewati
        return _asset_item(line[1:].strip())
    if line.startswith("path:") and indent > (st["item_indent"] or 0):
        return line[len("path:"):].strip().strip("'\"")   # `path:` bukan kunci pertama
    return None


def pubspec_assets(repo: Path) -> list[str]:
    """Daftar `flutter: assets:` dari pubspec.yaml (parser baris sederhana, tanpa PyYAML)."""
    p = repo / "pubspec.yaml"
    if not p.is_file():
        return []
    out, st = [], {"flutter": False, "assets": False, "assets_indent": None, "item_indent": None}
    for raw in p.read_text(errors="replace").splitlines():
        line = raw.split("#", 1)[0].rstrip()
        if line.strip() and (item := _pubspec_step(st, len(line) - len(line.lstrip()), line.strip())):
            out.append(item)
    return out


def ships_in_apk(path: str, assets: list[str], app_prefix: str = "") -> bool:
    """lib/** dikompilasi ke libapp.so; assets ikut dibundel. Entri asset berakhiran / = folder.
    `path` relatif ke root git; `app_prefix` = folder app Flutter di dalamnya (monorepo), mis. "mobile/"."""
    if not path.startswith(app_prefix):
        return False
    path = path[len(app_prefix):]
    if path.startswith("lib/") and path.endswith(".dart"):   # file lain di lib/ hanya ikut bila jadi asset
        return True
    return any(path == a or (a.endswith("/") and _direct_child(path, a)) for a in assets)


_RES_VARIANT = re.compile(r"\d+(\.\d+)?x/[^/]+")   # folder varian resolusi, mis. `2.0x/logo.png`


def _direct_child(path: str, folder: str) -> bool:
    """Flutter membundel anak langsung dari folder asset (plus varian resolusi), bukan subfolder."""
    if not path.startswith(folder):
        return False
    rest = path[len(folder):]
    return "/" not in rest or bool(_RES_VARIANT.fullmatch(rest))




def _safe(finding: dict) -> dict:
    out = {k: finding.get(k) for k in SAFE_FIELDS if finding.get(k) not in (None, "")}
    if out.get("Commit"):
        out["Commit"] = out["Commit"][:COMMIT_SHOWN]
    return out


def _safe_findings(raw: list[dict]) -> list[dict]:
    # isi file TIDAK dibuka di sini (juga bukan untuk nama variabel): token di posisi nama tak bisa
    # dibedakan dari nama biasa, jadi satu-satunya cara aman adalah tidak membacanya.
    return [_safe({**f, "File": f.get("SymlinkFile") or f["File"]}) for f in raw]


ATTR_BLIND_RX = re.compile(r"(^|\s)(-diff|binary|diff=\S+)(\s|$)")


def _attr_files(root: Path) -> list[Path]:
    """Semua file atribut git yang berlaku: .gitattributes di pohon kerja, .git/info/attributes, global."""
    tree = [root / f for f in _git(root, "ls-files", "-co", "--exclude-standard", "-z").split("\0")
            if f == ".gitattributes" or f.endswith("/.gitattributes")]
    local = Path(_git(root, "rev-parse", "--git-path", "info/attributes").strip())
    glob_cfg = subprocess.run(["git", "-C", str(root), "config", "--get", "core.attributesFile"],
                              capture_output=True, text=True).stdout.strip()
    xdg = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config") / "git" / "attributes"
    glob = Path(glob_cfg).expanduser() if glob_cfg else xdg
    return tree + [local if local.is_absolute() else root / local, glob]


SHORT_PART = 3   # bagian huruf+angka sependek ini (mis. `v2`, `x86`) dianggap nama biasa
LONG_WORD = 16   # deretan huruf satu jenis sepanjang ini jarang nama file biasa (ref Supabase = 20 huruf kecil)
CAMEL_MAX = 40   # CamelCase kata 3+ huruf (nama kelas/target iOS) boleh sepanjang ini
CAMEL_WORDS = re.compile(r"(?:[A-Z][a-z]{2,12})+")   # tiap kata 3-13 huruf: `Qzkvhxwpmrtlbnyfdgjc` bukan kata


def _key_like_part(part: str) -> bool:
    """Bagian pola berbentuk key: huruf+angka bercampur, huruf besar-kecil acak (`lyCZyLPmiB`), huruf panjang
    tanpa pemisah, atau huruf non-ASCII. Lolos: kata biasa (`fonts`, `LICENSE`) dan CamelCase dari kata
    3-13 huruf (`GoogleService`, `MainActivity`). Batas: huruf acak satu jenis < 16 karakter,
    atau berbentuk kata Kapital (`Xqzkvhwpmr`), tetap tampil."""
    if CAMEL_WORDS.fullmatch(part) and len(part) <= CAMEL_MAX:   # GeneratedPluginRegistrant
        return False
    if not part.isascii() or (len(part) >= LONG_WORD and part.isalpha()):
        return True
    if len(part) > SHORT_PART and re.search(r"\d", part) and re.search(r"[A-Za-z]", part):
        return True
    mixed_case = re.search(r"[a-z]", part) and re.search(r"[A-Z]", part)
    return bool(mixed_case)


MAX_PATTERN = 80   # pola lebih panjang dari ini tak ditampilkan


def _blind_entry(where: str, ln: str) -> str | None:
    """Satu baris atribut jadi "file: pola atribut"; None bila komentar atau bukan aturan buta-diff."""
    m = ATTR_BLIND_RX.search(ln)
    if ln.lstrip().startswith("#") or not m:
        return None
    # pola glob + nama atributnya saja; teks lain di baris itu (bisa apa saja) tak ditampilkan
    pat = ln.split()[0]
    # pola glob / path biasa; bagian yang mencampur huruf+angka (bentuk key) membuat seluruh pola disembunyikan
    parts = re.split(r"[/._*\[\]{}?!-]+", pat)
    ok = (len(pat) <= MAX_PATTERN and re.fullmatch(r"[\w/.*\[\]{}?!-]+", pat) and not looks_random(pat)
          and not any(_key_like_part(x) for x in parts))
    pat = pat if ok else "(pola tidak ditampilkan)"
    attr = m.group(2) if not m.group(2).startswith("diff=") else "diff=<driver>"
    return f"{where}: {pat} {attr}"


def history_blind(root: Path) -> list[str]:
    """Aturan atribut git yang membuat `git log -p` (dipakai gitleaks) tak menampilkan isi file:
    -diff, binary, atau driver diff kustom. Secret di file itu tak terbaca di riwayat git, jadi
    laporan wajib menyebutnya (bukan diam-diam "0 secret"). File atribut berisi pola, bukan secret."""
    out = []
    for f in _attr_files(root):
        try:
            lines = f.read_text(errors="replace").splitlines()
        except OSError:
            continue
        where = shown(f.relative_to(root).as_posix() if f.is_relative_to(root) else str(f))
        for ln in lines:
            if entry := _blind_entry(where, ln):
                out.append(entry)
    return out


def _tracked(root: Path) -> list[str]:
    """Path semua file ter-track, seperti di temuan gitleaks. -z: tanpa itu git membungkus nama beraksen dengan
    tanda kutip, jadi file kredensialnya tak terdaftar dan path-nya tak cocok dengan temuan."""
    return [shown(p) for p in _git(root, "ls-files", "-z").split("\0") if p]


def scan_gaps(root: Path) -> dict:
    """Bagian repo yang TIDAK terpindai walau gitleaks jalan; wajib disebut di laporan, bukan diam:
    submodule (isinya repo lain, tak ikut dipindai) dan clone dangkal (riwayat git terpotong)."""
    subs = [shown(ln.split("\t", 1)[1]) for ln in _git(root, "ls-files", "-s", "-z").split("\0")
            if ln.startswith("160000 ")]
    shallow = _git(root, "rev-parse", "--is-shallow-repository").strip() == "true"
    return {**({"submodules_skipped": subs} if subs else {}), **({"history_shallow": True} if shallow else {})}


def _ignored_but_shipped(root: Path, layout, prefix: str) -> list[str]:
    """File yang di-gitignore TAPI ikut ke build rilis (pola umum: `.env` untuk flutter_dotenv,
    folder `lib/secrets/`, config Firebase native). Tidak ter-commit bukan berarti aman: siapa pun
    yang membongkar APK bisa membacanya. Folder ignore hanya dibuka bila bisa memuat file yang ikut
    build (build/ dan .dart_tool/ tak disentuh)."""
    roots = layout.ignored_roots()
    out = []
    for e in filter(None, _git(root, "ls-files", "-o", "-i", "--exclude-standard", "--directory", "-z").split("\0")):
        if not e.startswith(prefix):
            continue
        rel = e[len(prefix):]
        if not e.endswith("/"):
            out += [e] if layout.ships(rel) else []
            continue
        if not any(a.startswith(rel) or rel.startswith(a) for a in roots):
            continue
        for dp, _, names in os.walk(root / e):
            for n in names:
                p = (Path(dp) / n).relative_to(root).as_posix()
                out += [p] if layout.ships(p[len(prefix):]) else []
    return out


# Selain lib/ dan asset Flutter, file native ini juga ikut ke build rilis (resources / bundle).
NATIVE_SHIPPED = ("android/app/src/main/res/", "android/app/src/main/assets/", "android/app/src/main/kotlin/",
                  "android/app/src/main/java/", "android/app/google-services.json", "ios/Runner/")


@dataclass(frozen=True)
class FlutterLayout:
    """Aturan ikut APK repo Flutter. Repo Gradle native memakai gradle_project.Project (method sama)."""
    assets: tuple[str, ...]

    def ships(self, rel_app: str) -> bool:
        """Ikut ke build rilis: Dart di lib/, asset pubspec, atau file native di NATIVE_SHIPPED."""
        return ships_in_apk(rel_app, list(self.assets)) or rel_app.startswith(NATIVE_SHIPPED)

    def ignored_roots(self) -> list[str]:
        return [*self.assets, "lib/", *NATIVE_SHIPPED]


def _read_history(gitleaks: Path, root: Path) -> tuple[list[dict], dict]:
    """(temuan riwayat git, status). Riwayat tak terbaca utuh = ran False (secret lama tetap "belum dicek ulang", bukan
    beres) + `history_unread`; yang masih ditemukan gitleaks tetap dilaporkan."""
    problem = settings_problem(root)
    raw, complete = gitleaks_run.run_history(str(gitleaks), root, GITLEAKS_TIMEOUT)
    if not problem and not complete:
        problem = ("git gagal atau memberi peringatan saat membaca riwayat; "
                   "jalankan `git log -p --all > /dev/null` di repo ini untuk melihat sebabnya")
    return _safe_findings(raw), {"ran": False, "reason": problem, "history_unread": True} if problem else {}


def _scan_tree(gitleaks: Path, root: Path, layout, prefix: str) -> list[dict]:
    """Pindai file sekarang yang TIDAK di-ignore git (tracked + untracked baru), ditambah file yang
    di-ignore tapi ikut ke APK (ditandai `gitignored`).
    gitleaks dir tak paham .gitignore; tanpa ini build/.dart_tool (bisa GB-an) ikut dibaca lalu
    hasilnya cuma dibuang. Caranya: kebun symlink sementara berisi file yang relevan saja."""
    ignored = set(_ignored_but_shipped(root, layout, prefix))
    files = _git(root, "ls-files", "-co", "--exclude-standard", "-z").split("\0") + sorted(ignored)
    real_root = root.resolve()
    with tempfile.TemporaryDirectory() as farm:
        for f in filter(None, files):
            src, dst = root / f, Path(farm) / f
            # gitleaks dijalankan --follow-symlinks: symlink di repo yang menunjuk ke LUAR repo
            # (mis. ~/.ssh) jangan ikut dipindai. Hanya file yang hasil resolve-nya di dalam repo.
            # .gitleaksignore repo tak ikut: daftar pengecualian milik repo tak boleh membungkam scan file sekarang
            if f == gitleaks_run.IGNORE_FILE:
                continue
            if src.is_file() and src.resolve().is_relative_to(real_root):
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.symlink_to(src)
        found = _safe_findings(gitleaks_run.run(str(gitleaks), ["dir", ".", "--follow-symlinks"], cwd=farm,
                                                timeout=GITLEAKS_TIMEOUT))
    ignored_shown = {shown(p) for p in ignored}
    return [{**f, "gitignored": True} if f["File"] in ignored_shown else f for f in found]


NO_GIT_REASON = ("folder ini bukan repo git (atau git tak terpasang): secret di file, riwayat git, "
                 "dan file kredensial ter-commit TIDAK dipindai")


GITLEAKS_DISABLED = "dinonaktifkan (--no-gitleaks)"


def _gitleaks_state(gitleaks: Path | None, use_gitleaks: bool) -> dict:
    """Apakah gitleaks dijalankan; ran=False selalu dengan alasan (bukan berarti bersih)."""
    if not use_gitleaks:
        return {"ran": False, "reason": GITLEAKS_DISABLED}
    if not gitleaks or not gitleaks.is_file():
        return {"ran": False, "reason": f"biner gitleaks tak ditemukan ({gitleaks}); "
                                        "pasang gitleaks atau set MOBILESCAN_GITLEAKS"}
    return {"ran": True, "reason": None, "values_read": False}


def _paths(x: dict, path_of: str) -> tuple[str, ...]:
    """Path saat commit + nama sekarang bila file dipindah + tujuan rename lain di folder app (`app_paths`).
    Salah satu di app = temuan app (dobel lebih aman)."""
    return (x[path_of], *([x["app_path"]] if x.get("app_path") else []), *(x.get("app_paths") or []))


def _outside(x: dict, path_of: str, prefix: str) -> bool:
    """Pasti di luar folder app: path saat commit DAN nama sekarang di luar app, dan asal-usulnya pasti
    (`scope_uncertain` = file sudah tak ada, folder lamanya pun hilang: tetap dihitung temuan app)."""
    return not any(p.startswith(prefix) for p in _paths(x, path_of)) and not (
        x.get("scope_uncertain") or x.get("former_path"))


def _split_outside_app(report: dict, prefix: str) -> dict:
    """Monorepo: temuan yang file-nya di luar folder app Flutter (mis. server/, web/) dipindah ke
    `outside_app`. Tetap dilaporkan (secret ter-commit tetap bocor di repo), tapi bukan temuan app."""
    if not prefix:
        return report
    out = {**report, "outside_app": {"app_dir": prefix}}
    for key, path_of in (("credential_files", "path"), ("history", "File"), ("working_tree", "File")):
        if key in report:
            out[key] = [x for x in report[key] if not _outside(x, path_of, prefix)]
            out["outside_app"][key] = [x for x in report[key] if _outside(x, path_of, prefix)]
    return out


@dataclass(frozen=True)
class _Moves:
    """Riwayat pindah file + aturan ikut APK, untuk menilai tempat-tempat yang pernah disinggahi satu secret."""
    renames: dict[str, list[Rename]]
    ancestors: Ancestors
    former: list[Rename]   # folder app sebelum dipindah + commit kepindahannya
    prefix: str
    layout: object

    def ships(self, path: str) -> bool:
        return _shipped(path, self.layout, self.prefix)

    def hidden_places(self, f: dict, path: str) -> dict:
        """Tempat yang menentukan nasib secret tapi tak terlihat dari path saat commit dan nama sekarang (`path`)."""
        args = f["File"], self.renames
        into = renamed_into(*args, self.prefix, f.get("Commit"), self.ancestors)
        places = self._app_places((f["File"], path), into)
        if any(self.ships(p) for p in (f["File"], path, *places)):
            former = None
        else:
            former = self._former_path(visited(*args, f.get("Commit"), self.ancestors) if self.former else [])
        return {**({"app_paths": places} if places else {}), **({"former_path": former} if former else {})}

    def _app_places(self, paths: tuple[str, str], into: list[str]) -> list[str]:
        """Dari semua tujuan rename di folder app (`into`): `paths` di luar app = semuanya; di dalam app tapi tak ikut
        APK = yang ikut APK (mis. server/k -> lib/k -> tool/k)."""
        if not any(p.startswith(self.prefix) for p in paths):
            return into
        return [] if any(self.ships(p) for p in paths) else [p for p in into if self.ships(p)]

    def _former_path(self, stops: list[Rename]) -> str | None:
        """Tempat singgah pertama yang ikut APK menurut folder app LAMA. Path yang baru dipakai sesudah app pindah
        milik file lain (mis. server memakai lagi lib/ di root): tidak dihitung."""
        return next((place for place, commit in stops for old, moved in self.former
                     if moved not in self.ancestors(commit) and _shipped(place, self.layout, old)), None)


def _place_history(history: list[dict], root: Path, prefix: str, tracked: list[str], layout) -> list[dict]:
    """`File` di riwayat = path SAAT commit. App yang dipindah ke subfolder setelah secret di-commit:
    path lama diikuti lewat rename (`app_path`). Path yang kini tak ada di repo dan foldernya pun
    tak ada lagi (mis. app dulu di root) ditandai `scope_uncertain`: tetap temuan app, bukan disembunyikan.
    Path yang di-rename lebih dari sekali dan pernah masuk folder app (atau pernah ikut APK) membawa tujuan itu di
    `app_paths`. Pernah ikut APK saat app masih di folder lama (sebelum dipindah): `former_path`. Hanya rename sesudah
    commit secret yang diikuti."""
    if not history:
        return history
    try:
        current, everywhere = rename_map(root), rename_map(root, *ALL_REFS)
    except subprocess.CalledProcessError:   # `git log` gagal: temuan tetap dilaporkan, lokasinya dianggap di app
        return [{**f, "scope_uncertain": True, "renames_unread": True} if prefix else f for f in history]
    # nama sekarang = menurut branch yang dibuka; pernah ikut app = di branch mana pun
    moves = _Moves(everywhere, ancestry(root, everywhere), former_apps(everywhere, prefix), prefix, layout)
    now = set(tracked)
    tops = {p.split("/", 1)[0] for p in now}
    out = []
    for f in history:
        path = follow_renames(f["File"], current, f.get("Commit"), moves.ancestors)
        extra = {"app_path": path} if path != f["File"] else {}
        if _scope_uncertain((f["File"], path), prefix, tops, now):
            extra["scope_uncertain"] = True
        else:
            extra |= moves.hidden_places(f, path)
        out.append({**f, **extra})
    return out


# isi app Flutter di root repo: file riwayat yang sudah hilang di sini bisa jadi app lama yang dipindah
APP_LAYOUT = frozenset({"lib", "assets", "android", "ios", "web", "macos", "windows", "linux", "pubspec.yaml", ".env"})


def _scope_uncertain(paths: tuple[str, str], prefix: str, tops: set[str], now: set[str]) -> bool:
    """Tak bisa dipastikan di luar app: path sekarang tak ada dan foldernya pun hilang (app lama di root yang
    dipindah), atau folder itu dipakai lagi oleh hal lain padahal bentuknya bagian app Flutter (lib/, assets/)."""
    if not prefix or any(p.startswith(prefix) for p in paths):
        return False
    path = paths[-1]
    top = path.split("/", 1)[0]
    return top not in tops or (path not in now and top in APP_LAYOUT)


def _add_gitleaks_notes(report: dict, root: Path, native: bool = False) -> None:
    """Catatan di bagian gitleaks: yang tak dipindai, aturan atribut buta-diff, celah scan, file ignore repo."""
    report["gitleaks"]["not_scanned"] = list(gitleaks_run.NOT_SCANNED_REPO_NATIVE if native
                                             else gitleaks_run.NOT_SCANNED_REPO)
    if blind := history_blind(root):
        report["gitleaks"]["history_blind"] = blind
    report["gitleaks"].update(scan_gaps(root))
    if (root / gitleaks_run.IGNORE_FILE).is_file():   # riwayat git tetap mematuhinya (tak bisa dimatikan)
        report["gitleaks"]["repo_ignore_file"] = gitleaks_run.IGNORE_FILE


def _shipped(path: str, layout, prefix: str) -> bool:
    """Ikut build rilis menurut layout (Flutter / Gradle), tracked maupun tidak. `path` relatif ke root git."""
    return path.startswith(prefix) and layout.ships(path[len(prefix):])


def _tag(fs: list[dict], layout, prefix: str) -> list[dict]:
    """Tandai ikut APK atau tidak + severity. Riwayat: path saat commit dan nama sekarang (`app_path`)."""
    out = []
    for f in fs:
        # path saat commit ATAU nama sekarang ikut build = pernah ikut APK; asal-usul tak pasti dianggap ikut
        # (arah aman: severity tak diremehkan)
        ships = (any(_shipped(p, layout, prefix) for p in _paths(f, "File"))
                 or any(f.get(k) for k in ("gitignored", "scope_uncertain", "former_path")))
        out.append({**f, "ships_in_apk": ships, **rate_secret(f.get("RuleID", ""), ships)})
    return out


def _layout_info(layout) -> dict:
    if isinstance(layout, FlutterLayout):
        return {"pubspec_assets": list(layout.assets)}
    return {"gradle": {"app_module": layout.app_module, "modules": layout.modules}}


def scan(repo: Path, gitleaks: Path | None, use_gitleaks: bool = True, project=None) -> dict:
    """`project` (gradle_project.Project) = repo Android native; None = repo Flutter (`repo` berisi pubspec)."""
    layout = project or FlutterLayout(tuple(pubspec_assets(repo)))
    repo = project.root if project else repo
    try:
        root = Path(_git(repo, "rev-parse", "--show-toplevel").strip())
    except (OSError, subprocess.CalledProcessError):
        # mis. source dari zip: konfigurasi & library (cli) tetap jalan, bagian git ditandai tak dijalankan
        return {"repo": str(repo.resolve()), "app_dir": ".", **_layout_info(layout), "git": False,
                "credential_files": [], "gitleaks": {"ran": False, "reason": NO_GIT_REASON}}
    rel = repo.resolve().relative_to(root.resolve()).as_posix()
    raw_prefix = "" if rel == "." else rel + "/"   # untuk membuka file; `prefix` untuk dicocokkan dan ditampilkan
    prefix = shown(raw_prefix)
    tracked = _tracked(root)
    cred = [p for p in tracked if CRED_FILE_RX.search(p)]
    report = {
        "repo": shown(str(root)),
        "app_dir": prefix or ".",
        **_layout_info(layout),
        "credential_files": [{"path": p, "template": bool(TEMPLATE_RX.search(p)),
                              "ships_in_apk": _shipped(p, layout, prefix)} for p in cred],
    }
    report["gitleaks"] = _gitleaks_state(gitleaks, use_gitleaks)
    if not report["gitleaks"]["ran"]:
        return _split_outside_app(report, prefix)
    try:
        tree = _scan_tree(gitleaks, root, layout, raw_prefix)
        history, unread = _read_history(gitleaks, root)
    except gitleaks_run.Unavailable as e:   # versi lama / garam gagal: tidak dicek, BUKAN 0 secret
        report["gitleaks"] = {"ran": False, "reason": str(e)}
        return _split_outside_app(report, prefix)
    report["gitleaks"].update(unread)
    _add_gitleaks_notes(report, root, native=project is not None)
    report["history"] = _tag(_place_history(history, root, prefix, tracked, layout), layout, prefix)
    report["working_tree"] = _tag(tree, layout, prefix)
    return _split_outside_app(report, prefix)


def _check_ships_rules() -> None:
    assert ships_in_apk("lib/a.dart", []) and not ships_in_apk("test/a.dart", [])
    assert ships_in_apk(".env", [".env"]) and ships_in_apk("assets/y.json", ["assets/"])
    assert not ships_in_apk("assets/x/y.json", ["assets/"]), "subfolder tak ikut tanpa entri sendiri"
    assert ships_in_apk("assets/2.0x/y.png", ["assets/"]), "varian resolusi ikut"
    assert not ships_in_apk("lib/config.json", []) and ships_in_apk("lib/config.json", ["lib/config.json"])
    assert not ships_in_apk("assets2/y", ["assets/"])
    assert ships_in_apk("mobile/lib/a.dart", [], "mobile/") and not ships_in_apk("lib/a.dart", [], "mobile/")


GCP_KEY_SCORE = 5.3   # skor CVSS key Google publik di tabel cvss_map


def _check_cred_severity() -> None:
    for p in ("android/app/upload.jks", "android/key.properties", ".env", ".env.prod",
              "android/app/google-services.json"):
        assert CRED_FILE_RX.search(p), p
    assert not CRED_FILE_RX.search("lib/env.dart") and not CRED_FILE_RX.search("README.md")
    assert TEMPLATE_RX.search(".env.example")
    sev = lambda r, s: rate_secret(r, s)["severity"]  # noqa: E731
    assert sev("aws-access-token", True) == "critical" and sev("aws-access-token", False) == "high", "secret kuat"
    assert sev("generic-api-key", True) == "medium" and sev("generic-api-key", False) == "medium", "secret generik"
    assert sev("gcp-api-key", False) == "medium" and rate_secret("gcp-api-key", False)["cvss"]["score"] == GCP_KEY_SCORE


def _check_pubspec(repo: Path) -> None:
    (repo / "pubspec.yaml").write_text(
        "name: x\nflutter:\n  uses-material-design: true\n  assets:\n    - .env\n    - assets/\n")
    assert pubspec_assets(repo) == [".env", "assets/"], pubspec_assets(repo)
    (repo / "pubspec.yaml").write_text(   # bentuk map (Flutter 3.19+): path + flavors
        "name: x\nflutter:\n  assets:\n    - path: assets/config/\n      flavors:\n        - prod\n"
        "    - flavors:\n        - dev\n      path: assets/dev/\n    - assets/img/\n")
    assert pubspec_assets(repo) == ["assets/config/", "assets/dev/", "assets/img/"], pubspec_assets(repo)
    (repo / "pubspec.yaml").write_text(   # cek ulang PR #25 (e): flow map + daftar sejajar `assets:`
        "name: x\nflutter:\n  assets:\n  - {path: assets/config/, flavors: [prod]}\n  - {flavors: [dev], path: assets/dev/}\n"
        "  - {flavors: [x]}\n  - assets/img/\n  fonts:\n  - family: F\n")
    assert pubspec_assets(repo) == ["assets/config/", "assets/dev/", "assets/img/"], pubspec_assets(repo)
    (repo / "pubspec.yaml").write_text(
        "name: x\nflutter:\n  uses-material-design: true\n  assets:\n    - .env\n    - assets/\n")


def _plant_secrets(repo: Path) -> tuple[str, str, str, Path]:
    """Tanam secret palsu (dirakit runtime supaya file ini sendiri tak memicu scanner)."""
    fake = "AKIA" + "Z7Q3LPKW4RHN2XVD"
    (repo / "lib").mkdir()
    (repo / "lib" / "k.dart").write_text(f'const awsKey = "{fake}";\n')
    # nilai multi-baris: nama tak boleh ditebak dari baris lanjutan (yang isinya nilai)
    (repo / "lib" / "m.dart").write_text(f'final multi =\n    "{fake}";\n')
    # secret di POSISI nama (kunci YAML): nama = secret itu sendiri -> wajib tak keluar
    (repo / "k.yaml").write_text(f"{fake}: true\n")
    (repo / ".env").write_text(f"AWS_KEY={fake}\n")
    # audit: dua secret satu baris, yang satu di posisi nama -> nama tak boleh keluar (itu secret)
    fake2 = "AKIA" + "MXQ7PLRTWZKBNHJD"   # <4 angka: lolos filter angka, harus ditahan aturan lain
    (repo / "lib" / "two.dart").write_text(f'final {fake2} = "{fake}";\n')
    (repo / "two.env").write_text(f"{fake2}={fake}\n")
    # audit ulang: token acak (tak dikenali gitleaks) di posisi nama juga tak boleh keluar
    rnd = "tok" + "QwErTyUiOpAsDfGhJkLzXcVbNm"
    (repo / "lib" / "rnd.dart").write_text(f'final {rnd} = "{fake}";\n')
    # Review atasan #5: symlink ke file di LUAR repo tak boleh ikut dipindai
    outside = Path(tempfile.mkdtemp())
    (outside / "s.env").write_text("AWS_KEY=" + "AKIA" + "Q8W2ERTY5UIOPLKJ" + "\n")
    (repo / "link.env").symlink_to(outside / "s.env")
    return fake, fake2, rnd, outside


def _plant_shipped(repo: Path) -> None:
    """File gitignore / native / .gitattributes untuk tes ships_in_apk dan history_blind."""
    # audit: file di-gitignore tapi ikut APK (asset) tetap dipindai; build/ yang di-ignore tidak
    (repo / ".gitignore").write_text("assets/secret.env\nbuild/\nlib/secrets/\n")
    (repo / "android/app/src/main/res/values").mkdir(parents=True)
    (repo / "android/app/src/main/res/values/strings.xml").write_text(
        "<resources><string name='k'>" + "AKIA" + "H7GFDSA2QWERTYUP" + "</string></resources>\n")
    (repo / "lib" / "secrets").mkdir(parents=True)
    (repo / "lib" / "secrets" / "keys.dart").write_text("const k = '" + "AKIA" + "P5LKJHGF4DSAQWER" + "';\n")
    (repo / "assets").mkdir(exist_ok=True)
    (repo / "assets" / "secret.env").write_text("AWS_KEY=" + "AKIA" + "W3RTYU7IOPLKJHGF" + "\n")
    (repo / "build").mkdir()
    (repo / "build" / "out.env").write_text("AWS_KEY=" + "AKIA" + "W3RTYU7IOPLKJHGF" + "\n")
    (repo / ".gitattributes").write_text("# komentar -diff\n*.lock -diff\n*.png binary\n*.dart text\n"
                                         "lyCZyLPmiB_CWFfcSSJzz-wGbYyYzt.bin binary\nassets/Runner/*.ttf -diff\n"
                                         "qzkvhxwpmrtlbnyfdgjc.bin binary\nGoogleService-Info.plist -diff\nGeneratedPluginRegistrant.m -diff\n"
                                         "ξψζκ.bin binary\n", encoding="utf-8")


def _check_gitattributes(repo: Path) -> list[str]:
    blind = [b for b in history_blind(repo) if b.startswith(".gitattributes")]
    assert blind == [".gitattributes: *.lock -diff", ".gitattributes: *.png binary",
                     ".gitattributes: (pola tidak ditampilkan) binary",
                     ".gitattributes: assets/Runner/*.ttf -diff", ".gitattributes: (pola tidak ditampilkan) binary",
                     ".gitattributes: GoogleService-Info.plist -diff",
                     ".gitattributes: GeneratedPluginRegistrant.m -diff",
                     ".gitattributes: (pola tidak ditampilkan) binary"], blind   # nama huruf acak tanpa angka ikut disembunyikan
    return blind


def _check_no_leak(rep: dict, fake: str, fake2: str, rnd: str) -> None:
    assert not any(f["File"] == "link.env" for f in rep["working_tree"]), "symlink ke luar repo ikut dipindai"
    dumped = json.dumps(rep)
    core, core2 = fake[len("AKIA"):], fake2[len("AKIA"):]   # bagian acak tanpa awalan tetap
    assert fake not in dumped and core not in dumped, "NILAI SECRET BOCOR ke output"
    assert fake2 not in dumped and core2 not in dumped, "secret di posisi nama BOCOR lewat Name"
    assert rnd not in dumped, "token acak di posisi nama BOCOR lewat Name"
    assert any(f["File"] == "lib/k.dart" and f["ships_in_apk"] and f["severity"] == "critical"
               for f in rep["history"]), rep
    assert all(f["severity"] == "high" for f in rep["working_tree"] if f["File"] == "k.yaml"), "repo saja = high"
    assert all("Name" not in f for f in rep["working_tree"] + rep["history"]), "isi file tak dibaca: tanpa Name"


def _check_working_tree(rep: dict) -> None:
    shipped = [f for f in rep["working_tree"] if f["File"] == "assets/secret.env"]
    assert shipped and shipped[0]["gitignored"] and shipped[0]["ships_in_apk"], "di-gitignore tapi ikut APK: dipindai"
    res = [f for f in rep["working_tree"] if f["File"] == "android/app/src/main/res/values/strings.xml"]
    assert res and res[0]["ships_in_apk"] and not res[0].get("gitignored"), "res ter-track ikut APK (review ke-3)"


def _check_ignored_dirs(rep: dict) -> None:
    assert any(f["File"] == "lib/secrets/keys.dart" and f["gitignored"] for f in rep["working_tree"]), \
        "folder lib/ yang di-gitignore (ikut libapp.so) tetap dipindai"
    assert not any(f["File"].startswith("build/") for f in rep["working_tree"]), "build/ yang di-ignore tak dipindai"


def _check_gaps(repo: Path) -> None:
    subprocess.run(["git", "-C", str(repo), "update-index", "--add", "--cacheinfo",
                    "160000,1111111111111111111111111111111111111111,lib/sub"], check=True)
    assert scan_gaps(repo) == {"submodules_skipped": ["lib/sub"]}, scan_gaps(repo)
    shallow = Path(tempfile.mkdtemp()) / "c"
    subprocess.run(["git", "clone", "-q", "--depth", "1", f"file://{repo}", str(shallow)], check=True)
    assert scan_gaps(shallow) == {"history_shallow": True}, scan_gaps(shallow)
    shutil.rmtree(shallow.parent)


def _check_report(rep: dict, blind: list[str]) -> None:
    assert blind == [b for b in rep["gitleaks"].get("history_blind", []) if b.startswith(".gitattributes")]
    assert {"path": ".env", "template": False, "ships_in_apk": True} in rep["credential_files"], rep
    hashes = {f["File"]: f["SecretHash"] for f in rep["working_tree"]}
    assert hashes["lib/k.dart"] == hashes[".env"], "nilai sama di dua file = hash sama (tanda ikut nilai)"


def _selfcheck(gitleaks: Path | None) -> None:
    _check_ships_rules()
    _check_cred_severity()
    with tempfile.TemporaryDirectory() as td:
        repo = Path(td)
        _check_pubspec(repo)
        if not gitleaks or not gitleaks.is_file():
            print("source_scan selfcheck OK (tes anti-bocor DILEWATI: gitleaks tak ada)")
            return
        # Tes anti-bocor: tanam secret palsu, commit, scan, lalu pastikan nilainya tak muncul DI MANA PUN di output.
        fake, fake2, rnd, outside = _plant_secrets(repo)
        _plant_shipped(repo)
        _git_commit_all(repo)
        import history
        with history.temp_history_dir():   # garam hash ditulis ke riwayat sementara, bukan ~/.venturo
            rep = scan(repo, gitleaks)
        shutil.rmtree(outside)
        blind = _check_gitattributes(repo)
        if gitleaks_run.too_old(str(gitleaks)):
            assert rep["gitleaks"]["ran"] is False and "terlalu lama" in rep["gitleaks"]["reason"], rep["gitleaks"]
            assert "working_tree" not in rep and "history" not in rep, "versi lama: tidak dicek, bukan 0 secret"
            print("source_scan selfcheck OK (gitleaks terlalu lama: secret ditandai tidak dicek)")
            return
        import version_match
        version_match._check_version(repo)
        _check_no_leak(rep, fake, fake2, rnd)
        _check_working_tree(rep)
        _check_ignored_dirs(rep)
        _check_gaps(repo)
        _check_report(rep, blind)
    print("source_scan selfcheck OK (termasuk tes anti-bocor)")


def _git_commit_all(repo: Path) -> None:
    g = ["-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false"]
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    subprocess.run(["git", "-C", str(repo), *g, "commit", "-qm", "x"], check=True)


def _selfcheck_app_scope(gitleaks: Path | None) -> None:
    """--no-gitleaks benar-benar melewati gitleaks; di monorepo, secret & file kredensial di luar
    folder app dipisah ke `outside_app` (tidak masuk daftar temuan app)."""
    fake = "AKIA" + "Z7Q3LPKW4RHN2XVD"   # dirakit runtime supaya file ini tak memicu scanner
    with tempfile.TemporaryDirectory() as td:
        root, app = Path(td), Path(td) / "mobile"
        (app / "lib").mkdir(parents=True)
        (root / "server").mkdir()
        (app / "pubspec.yaml").write_text("name: x\nflutter:\n  assets:\n    - .env\n")
        (app / "lib" / "k.dart").write_text(f'const awsKey = "{fake}";\n')
        (root / "server" / "k.js").write_text(f'const awsKey = "{fake}";\n')
        (root / "server" / ".env").write_text("X=1\n")
        _git_commit_all(root)
        off = scan(app, Path("/tidak-ada/gitleaks"), use_gitleaks=False)
        assert off["gitleaks"] == {"ran": False, "reason": GITLEAKS_DISABLED} and "history" not in off, off
        assert [c["path"] for c in off["credential_files"]] == [], off
        assert [c["path"] for c in off["outside_app"]["credential_files"]] == ["server/.env"], off
        if not gitleaks or not gitleaks.is_file() or gitleaks_run.too_old(str(gitleaks)):
            print("source_scan app-scope OK (tes gitleaks monorepo DILEWATI: gitleaks tak ada / terlalu lama)")
            return
        import history
        with history.temp_history_dir():   # garam hash ke riwayat sementara, bukan ~/.venturo
            rep = scan(app, gitleaks)
        files = lambda xs: {f["File"] for f in xs}  # noqa: E731
        assert files(rep["working_tree"]) == files(rep["history"]) == {"mobile/lib/k.dart"}, rep
        out = rep["outside_app"]
        assert out["app_dir"] == "mobile/" and files(out["working_tree"]) == files(out["history"]) == {"server/k.js"}, rep
        flat = Path(td) / "flat"
        (flat / "lib").mkdir(parents=True)
        (flat / "pubspec.yaml").write_text("name: y\n")
        (flat / "lib" / "k.dart").write_text(f'const awsKey = "{fake}";\n')
        _git_commit_all(flat)
        with history.temp_history_dir():
            assert "outside_app" not in scan(flat, gitleaks), "repo biasa (app di root git): tak ada bagian di luar app"
    print("source_scan app-scope OK")



def _commit(repo: Path, msg: str) -> None:
    g = ["-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false"]
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    subprocess.run(["git", "-C", str(repo), *g, "commit", "-qm", msg], check=True)


def _moved_app_repo(root: Path, fake: str, fake2: str) -> None:
    """App dulu di root (secret di lib/), lalu `git mv` ke mobile/ dan secret dihapus. lib/old.dart dihapus
    sebelum pindah (asal-usul tak pasti); server/old.js milik server, dihapus, foldernya masih ada."""
    (root / "lib").mkdir(parents=True)
    (root / "server").mkdir()
    (root / "pubspec.yaml").write_text("name: x\n")
    (root / "lib" / "config.dart").write_text(f'const awsKey = "{fake}";\n')
    (root / "lib" / "old.dart").write_text(f'const awsKey = "{fake2}";\n')
    (root / "server" / "old.js").write_text(f'const awsKey = "{fake2}";\n')
    (root / "server" / "app.js").write_text("x\n")
    _git_commit_all(root)
    (root / "lib" / "old.dart").unlink()
    (root / "server" / "old.js").unlink()
    _commit(root, "hapus")
    (root / "mobile").mkdir()
    subprocess.run(["git", "-C", str(root), "mv", "lib", "pubspec.yaml", "mobile/"], check=True)
    _commit(root, "pindah")
    (root / "mobile" / "lib" / "config.dart").write_text("const awsKey = '';\n")
    _commit(root, "hapus key")


def _check_moved_rules() -> None:
    """Audit perbaikan: path berawalan R, file dipindah KELUAR app, dan asal-usul tak pasti."""
    tokens = ["c1", "\nR100", "Resources/foo.dart", "lib/foo.dart", "", "c2", "\nR090", "docs/a.md", "docs/b.md", ""]
    assert parse_renames(tokens) == {"Resources/foo.dart": [("lib/foo.dart", "c1")], "docs/a.md": [("docs/b.md", "c2")]}
    out_of_app = {"File": "mobile/lib/k.dart", "app_path": "server/k.dart", "RuleID": "aws-access-token"}
    assert not _outside(out_of_app, "File", "mobile/"), "pernah di app: tetap temuan app"
    assert _tag([out_of_app], FlutterLayout(()), "mobile/")[0]["ships_in_apk"], "pernah ikut APK: severity tak turun"
    flat = {"File": "lib/k.dart", "app_path": "tool/k.dart", "RuleID": "aws-access-token"}
    assert _tag([flat], FlutterLayout(()), "")[0]["severity"] == "critical", "dipindah keluar lib/: tetap critical"
    now = {"lib/tool.py", "server/app.js", "mobile/lib/main.dart"}
    tops = {p.split("/", 1)[0] for p in now}
    assert _scope_uncertain(("lib/keys.dart",) * 2, "mobile/", tops, now), "lib/ root dipakai lagi: tetap tak pasti"
    assert not _scope_uncertain(("server/old.js",) * 2, "mobile/", tops, now), "file server yang dihapus: di luar app"
    assert _scope_uncertain(("app/lib/k.dart",) * 2, "mobile/", tops, now), "folder lama hilang: tak pasti"
    unsure = {"File": "app/lib/k.dart", "scope_uncertain": True, "RuleID": "aws-access-token"}
    assert not _outside(unsure, "File", "mobile/") and _tag([unsure], FlutterLayout(()), "mobile/")[0]["ships_in_apk"]


def _selfcheck_moved_app(gitleaks: Path | None) -> None:
    """Review PR #29: `File` riwayat = path saat commit. Secret yang di-commit saat app masih di root lalu
    app dipindah ke subfolder tetap temuan app (ikut APK), bukan disembunyikan ke "Di luar app"."""
    _check_moved_rules()
    if not gitleaks or not gitleaks.is_file() or gitleaks_run.too_old(str(gitleaks)):
        print("source_scan app-dipindah: aturan OK, tes repo DILEWATI (gitleaks tak ada / terlalu lama)")
        return
    import history
    import merge
    with tempfile.TemporaryDirectory() as td, history.temp_history_dir():
        root = Path(td)
        _moved_app_repo(root, "AKIA" + "Z7Q3LPKW4RHN2XVD", "AKIA" + "H7GFDSA2QWERTYUP")
        rep = scan(root / "mobile", gitleaks)
    app = {f["File"]: f for f in rep["history"]}
    moved, unsure = app["lib/config.dart"], app["lib/old.dart"]
    assert moved["app_path"] == "mobile/lib/config.dart" and moved["ships_in_apk"], moved
    assert unsure.get("scope_uncertain") and unsure["ships_in_apk"], unsure
    assert {f["File"] for f in rep["outside_app"]["history"]} == {"server/old.js"}, rep["outside_app"]
    evid = " ".join(x["evidence"] for x in merge.secret_items(rep))
    assert "dipindah ke mobile/lib/config.dart" in evid and "tidak bisa dipastikan" in evid, evid
    print("source_scan app-dipindah OK")


if __name__ == "__main__":
    import sys
    gl = os.environ.get("MOBILESCAN_GITLEAKS") or shutil.which("gitleaks")
    if sys.argv[1:] == ["--selfcheck"]:
        _selfcheck(Path(gl) if gl else None)
    else:
        print(json.dumps(scan(Path(sys.argv[1]), Path(gl) if gl else None), indent=1))
