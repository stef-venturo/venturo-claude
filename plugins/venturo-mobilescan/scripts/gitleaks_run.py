#!/usr/bin/env python3
"""Satu-satunya tempat yang menjalankan gitleaks (APK dan source).

Aturan keras: nilai secret TIDAK PERNAH keluar dari proses gitleaks. Hanya ada SATU jalur:
tanpa --redact, tapi laporan ditulis lewat template milik plugin yang hanya memuat field aman +
sha256(garam + secret). Hash dihitung DI DALAM gitleaks; secret mentah tidak ditulis ke laporan,
stdout, atau stderr (dibuktikan tes kanari di _selfcheck). Hash membuat tanda "dicek aman" menempel
ke nilai secret: baris bergeser tak memindahkannya, nilai dirotasi = temuan baru.

Versi di bawah MIN_VERSION, versi tak terbaca, atau garam tak bisa dibuat -> gitleaks TIDAK dijalankan
(Unavailable; laporan: "tidak dicek", bukan "0 secret"). Tak ada jalur cadangan tanpa sensor, dan tak ada
jalur --redact lama: 8.21.2 ke bawah juga melewatkan secret di file sekarang tanpa pesan apa pun."""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets as _rand
import subprocess
import tempfile
from functools import lru_cache
from pathlib import Path

from git_settings import git_env

MIN_VERSION = (8, 21, 3)   # versi pertama dengan --report-template; diuji juga di 8.30.0
HASH_HEX = 12              # cukup membedakan secret di satu app; garam per laptop menyulitkan tebak kamus
SAFE_KEYS = ("RuleID", "Description", "File", "SymlinkFile", "StartLine", "EndColumn", "Commit", "Date",
             "SecretHash")
# Flag lain dikendalikan modul ini (mis. -v mencetak secret mentah, -c mengganti aturan): pemanggil hanya
# boleh memberi subperintah, path, dan flag di daftar ini. Daftar izin, bukan daftar larangan: bentuk
# gabungan seperti -vl atau -ldebug ikut tertolak.
ALLOWED_FLAGS = ("--source", "--no-git", "--follow-symlinks")
# Aturan bawaan gitleaks, dipaksa lewat -c: .gitleaks.toml milik repo atau APK yang dipindai tak boleh
# mematikan aturan lalu menghasilkan "0 secret" palsu. .gitleaksignore di akar folder yang dipindai tetap
# dibaca gitleaks (tak ada flag untuk mematikannya): pemanggil membuangnya (IGNORE_FILE).
CONFIG = "[extend]\nuseDefault = true\n"
IGNORE_FILE = ".gitleaksignore"
# Batas gitleaks yang TIDAK bisa ditutup plugin: wajib tertulis di laporan saat scan secret jalan,
# supaya "0 secret" tidak terbaca sebagai bersih.
NOT_SCANNED = ("file biner (classes.dex, resources.arsc, library .so selain kode Dart, framework iOS native)",
               "arsip di dalam app (zip, jar, aar)",
               "file yang dilewati gitleaks bawaan (gambar, svg, pdf, font, node_modules)",
               "file teks UTF-16 (mis. disimpan Notepad Windows)")
NOT_SCANNED_IPA = ("file biner (Mach-O dan framework iOS)", "arsip di dalam aplikasi (mis. zip)", *NOT_SCANNED[2:])
NOT_SCANNED_REPO = NOT_SCANNED[2:] + (
    "git stash, submodule, dan repo git lain di dalam folder ini",
    "pesan commit, dan secret yang hanya ada di merge commit",
    "symlink asset yang menunjuk ke luar repo, dan file flavor Android (src/<flavor>/) yang di-gitignore",
    ".gitattributes yang di-ignore (bisa menyembunyikan riwayat file)")
# repo Gradle: src/<varian>/ yang di-gitignore TETAP dipindai (gradle_project.Project.ignored_roots)
NOT_SCANNED_REPO_NATIVE = tuple("symlink yang menunjuk ke luar repo" if x.startswith("symlink asset") else x
                                for x in NOT_SCANNED_REPO)
_STR = ("RuleID", "Description", "File", "SymlinkFile", "Commit", "Date")
TEMPLATE = ("[{{- range $i, $f := . }}{{ if $i }},{{ end }}{"
            + ",".join(f'"{k}":{{{{ $f.{k} | toJson }}}}' for k in _STR)
            + ',"StartLine":{{ $f.StartLine }},"EndColumn":{{ $f.EndColumn }}'
            + ',"SecretHash":{{ printf "%s%s" "SALT" $f.Secret | sha256sum | trunc HEX | toJson }}'
            + "}{{ end }}]\n")
_HASH_RX = re.compile(rf"[0-9a-f]{{{HASH_HEX}}}")


class Unavailable(RuntimeError):
    """gitleaks tak boleh/tak bisa dijalankan dengan aman. Pemanggil WAJIB menandai ran=False + alasan ini."""


@lru_cache(maxsize=8)
def version(gitleaks: str) -> tuple[int, int, int] | None:
    try:
        out = subprocess.run([gitleaks, "version"], capture_output=True, text=True, timeout=30).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    m = re.search(r"(\d+)\.(\d+)\.(\d+)", out)
    return tuple(int(x) for x in m.groups()) if m else None


def too_old(gitleaks: str) -> str | None:
    """Alasan gitleaks tak dijalankan karena versinya; None = boleh."""
    v = version(gitleaks)
    if v and v >= MIN_VERSION:
        return None
    need = ".".join(map(str, MIN_VERSION))
    if not v:
        return (f"versi gitleaks tak terbaca dari `gitleaks version` (build dev / rusak?); pasang rilis resmi "
                f"{need} atau lebih baru; secret TIDAK dicek")
    return (f"gitleaks {'.'.join(map(str, v))} terlalu lama, butuh {need} atau lebih baru "
            "(perbarui gitleaks, mis. `brew upgrade gitleaks`); secret TIDAK dicek")


def _require_version(gitleaks: str) -> None:
    if reason := too_old(gitleaks):
        raise Unavailable(reason)


def _read_salt(path: Path) -> str | None:
    try:
        salt = path.read_bytes().decode("ascii").strip()
    except (FileNotFoundError, UnicodeDecodeError):   # BOM / byte aneh = tak sah, dibuat ulang
        return None
    return salt if re.fullmatch(r"[0-9a-f]{32}", salt) else None


def _salt() -> str:
    """Garam acak per laptop di folder riwayat: hash di laporan tak bisa dicocokkan dengan daftar password umum.
    Hilang/terhapus = semua ID secret berganti (muncul sebagai baru, tanda lama tak terbawa): arah gagal yang aman.
    Dibuat atomik: file baru dengan O_EXCL (dua scan pertama bersamaan memakai garam yang sama); file rusak
    diganti lewat tmp + os.replace."""
    import history
    path = history.history_dir() / "secret-salt"
    try:
        salt = _read_salt(path)
        if salt:
            return salt
        path.parent.mkdir(parents=True, exist_ok=True)
        new = _rand.token_hex(16)
        if path.exists():   # ada tapi rusak
            tmp = path.with_name(f"secret-salt.{_rand.token_hex(4)}.tmp")
            tmp.write_text(new, encoding="ascii")
            os.replace(tmp, path)
        else:
            try:
                fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            except FileExistsError:   # scan lain baru saja membuatnya: pakai milik dia
                return _read_salt(path) or _salt()
            with os.fdopen(fd, "w", encoding="ascii") as fh:
                fh.write(new)
        try:   # hanya pemilik; gagal (mis. FAT/Windows) tak menggagalkan scan, folder profil sudah privat
            path.chmod(0o600)
        except OSError:
            pass
        return _read_salt(path) or new
    except OSError as e:
        raise Unavailable(f"garam hash secret tak bisa dibuat di {path.parent} ({type(e).__name__}); "
                          "secret TIDAK dicek") from None


def value_digest(value: str) -> str:
    """Hash bergaram satu nilai secret yang ditemukan plugin sendiri (string libapp.so), setara SecretHash
    gitleaks. Garam gagal -> acak: ID tak pernah stabil, tanda dicek aman tak pernah diwariskan (arah aman)."""
    try:
        salt = _salt()
    except Unavailable:
        return _rand.token_hex(HASH_HEX // 2)
    return hashlib.sha256((salt + value).encode()).hexdigest()[:HASH_HEX]


def values_content(digests) -> str | None:
    """Satu `content` untuk temuan yang menggabungkan beberapa secret: nilai berganti = ID berganti."""
    ds = sorted(d for d in digests if d)
    return hashlib.sha256("|".join(ds).encode()).hexdigest()[:HASH_HEX] if ds else None


def build_cmd(gitleaks: str, args: list[str], report: Path, template: Path) -> list[str]:
    """Perintah gitleaks lengkap: selalu lewat template (hash), tak ada bentuk lain."""
    bad = [a for a in args if a.startswith("-") and a not in ALLOWED_FLAGS]
    if bad:
        raise ValueError(f"argumen gitleaks dikunci modul ini: {bad}")
    own = template.parent   # folder sementara milik modul: config + tempat .gitleaksignore (kosong)
    # --ignore-gitleaks-allow: komentar gitleaks:allow di kode tak boleh membungkam temuan; keputusan
    # "aman" lewat tanda dicek aman mobilescan (dengan alasan), bukan komentar di kode.
    return [gitleaks, *args, "--exit-code", "0", "--no-banner", "-l", "error", "-r", str(report),
            "--ignore-gitleaks-allow",
            "-f", "template", "--report-template", str(template),
            "-c", str(own / "c.toml"), "-i", str(own)]


def _invoke(gitleaks: str, args: list[str], cwd, timeout: int, salt: str) -> tuple[subprocess.CompletedProcess, str]:
    """Jalankan gitleaks; (proses, isi laporan). Dipakai run() dan tes kanari: jalurnya sama persis."""
    with tempfile.TemporaryDirectory() as td:
        report, template = Path(td) / "r.json", Path(td) / "r.tmpl"
        template.write_text(TEMPLATE.replace("SALT", salt).replace("HEX", str(HASH_HEX)), encoding="utf-8")
        (Path(td) / "c.toml").write_text(CONFIG, encoding="utf-8")
        proc = subprocess.run(build_cmd(gitleaks, args, report, template), cwd=cwd, capture_output=True,
                              timeout=timeout, env=git_env())
        return proc, report.read_text(encoding="utf-8") if report.exists() else ""


def _clean(raw) -> list[dict]:
    """Hanya field aman yang lolos; bentuk aneh atau hash tak sah = laporan tak dipercaya."""
    if not isinstance(raw, list) or not all(isinstance(f, dict) for f in raw):
        raise ValueError("laporan gitleaks bentuknya tak dikenal")
    out = [{k: f[k] for k in SAFE_KEYS if f.get(k) not in (None, "")} for f in raw]
    if not all(_HASH_RX.fullmatch(str(f.get("SecretHash", ""))) for f in out):
        raise ValueError("laporan gitleaks tanpa hash secret yang sah")
    return sorted(out, key=_order)


def _order(f: dict) -> tuple:
    """Urutan tetap antar scan (gitleaks memindai paralel, urutan keluarannya berubah-ubah):
    temuan kembar (-2, -3) dan temuan wakil per secret jadi sama di setiap scan."""
    line = f.get("StartLine")
    return (str(f.get("File", "")), line if isinstance(line, int) else -1, str(f.get("RuleID", "")),
            str(f.get("Commit", "")), str(f.get("SecretHash", "")), str(f))


def run(gitleaks: str, args: list[str], cwd: str | Path | None = None, timeout: int = 300) -> list[dict]:
    """Temuan dengan field aman saja (+ SecretHash). stdout/stderr gitleaks dibuang, tak pernah diteruskan.
    Versi lama/garam gagal -> Unavailable; gitleaks gagal -> CalledProcessError tanpa output."""
    _require_version(gitleaks)
    proc, text = _invoke(gitleaks, args, cwd, timeout, _salt())
    if proc.returncode != 0:
        raise subprocess.CalledProcessError(proc.returncode, "gitleaks") from None
    return _clean(json.loads(text or "[]"))


def run_history(gitleaks: str, cwd: str | Path, timeout: int = 300) -> tuple[list[dict], bool]:
    """(temuan riwayat git, terbaca utuh). Saat git gagal atau memberi peringatan apa pun, gitleaks berhenti membaca:
    8.21 keluar dengan galat, 8.30 keluar 0 dengan keluhan di stderr. Temuan yang sempat terbaca tetap dikembalikan.
    Isi stderr tak diteruskan (bisa memuat potongan riwayat); yang dipakai hanya ada atau tidaknya."""
    _require_version(gitleaks)
    proc, text = _invoke(gitleaks, ["git", "."], cwd, timeout, _salt())
    complete = proc.returncode == 0 and not proc.stderr.strip()
    try:
        return _clean(json.loads(text or "[]")), complete
    except ValueError:
        if complete:
            raise
        return [], False   # laporan terpotong karena gitleaks berhenti


# key palsu ditulis terpecah: file ini sendiri tak boleh terbaca sebagai kredensial oleh pemindai mana pun
_FAKE_AWS, _FAKE_AWS2 = "AKIA" + "Z3MSJV4WWNKWW5FG", "AKIA" + "QYLPMN5HHHFPZAM2"
CANARY = {"a/.env": f"AWS_KEY={_FAKE_AWS}\n",
          "b/.env": f"x=1\nAWS_KEY={_FAKE_AWS}\n",
          "a/k.txt": f"AWS_KEY={_FAKE_AWS2}\n"}


def _selfcheck(gitleaks: str | None) -> None:
    for a in (["dir", ".", "-v"], ["dir", ".", "--redact=0"], ["detect", "--report-path=x"], ["dir", "-l", "trace"],
              ["dir", ".", "-vl"], ["dir", ".", "-ldebug"], ["dir", ".", "-c", "x.toml"], ["git", ".", "-i", "x"]):
        try:
            build_cmd("gl", a, Path("r"), Path("t"))
            raise AssertionError(f"argumen terlarang lolos: {a}")
        except ValueError:
            pass
    if not gitleaks or not Path(gitleaks).is_file():
        print("gitleaks_run selfcheck OK (tes kanari DILEWATI: gitleaks tak ada)")
        return
    if too_old(gitleaks):
        try:
            run(gitleaks, ["dir", "."])
            raise AssertionError("gitleaks lama tetap dijalankan")
        except Unavailable:
            print(f"gitleaks_run selfcheck OK (gitleaks {version(gitleaks)} terlalu lama: ditolak, tak dijalankan)")
            return
    import history
    raw_values = [v.split("=", 1)[1].strip().encode() for v in CANARY.values()]
    with history.temp_history_dir(), tempfile.TemporaryDirectory() as d:
        for rel, text in CANARY.items():
            (Path(d) / rel).parent.mkdir(parents=True, exist_ok=True)
            (Path(d) / rel).write_text(text)
        # config milik folder yang dipindai tak boleh mematikan aturan
        (Path(d) / ".gitleaks.toml").write_text('title = "x"\n[[rules]]\nid = "none"\nregex = "zzqq"\n')
        (Path(d) / "a/k.txt").write_text(CANARY["a/k.txt"].rstrip() + "  # gitleaks:allow\n")
        proc, text = _invoke(gitleaks, ["dir", "."], d, 60, _salt())
        assert not any(v in proc.stdout + proc.stderr + text.encode() for v in raw_values), "nilai secret bocor"
        found = run(gitleaks, ["dir", "."], cwd=d)
        assert len(found) == 3 and all(set(f) <= set(SAFE_KEYS) for f in found), \
            f"3 secret kanari harus tetap terdeteksi walau ada .gitleaks.toml / gitleaks:allow: {found}"
        h = {f["File"]: f["SecretHash"] for f in found}
        assert h["a/.env"] == h["b/.env"] != h["a/k.txt"], "nilai sama = hash sama, nilai beda = hash beda"
        import hashlib
        assert h["a/.env"] != hashlib.sha256(raw_values[0]).hexdigest()[:HASH_HEX], "hash harus bergaram"
        sp = history.history_dir() / "secret-salt"
        sp.write_bytes(b"\xef\xbb\xbf" + sp.read_bytes())   # BOM: dulu UnicodeDecodeError -> scan gagal
        assert run(gitleaks, ["dir", "."], cwd=d) and _read_salt(sp), "garam rusak dibuat ulang, scan tetap jalan"
    print(f"gitleaks_run selfcheck OK (gitleaks {version(gitleaks)}, tes kanari lolos)")


if __name__ == "__main__":
    import shutil
    _selfcheck(os.environ.get("MOBILESCAN_GITLEAKS") or shutil.which("gitleaks"))
