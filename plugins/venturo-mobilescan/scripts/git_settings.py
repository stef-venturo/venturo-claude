"""Setelan git yang dipaksakan saat membaca riwayat git, supaya hasil scan tak bergantung pada ~/.gitconfig pemakai.
Berlaku lewat environment proses anak saja; file setelan git pemakai tak disentuh."""
from __future__ import annotations

import os
import re
import subprocess

_ON, _OFF = r"true|yes|on|[1-9]\d*", r"false|no|off|0|"
# kunci -> (nilai yang dipaksakan, nilai yang merusak). gitleaks dan pembaca rename mengurai teks `git log`; nilai
# yang merusak membuat secret hilang (warna, tanda tangan, commit pertama tanpa isi) atau path / commit / tanggalnya
# salah (awalan path dibuang, format lain), sehingga lokasi secret ikut salah. Tanpa pesan dari gitleaks.
GIT_SETTINGS = {
    "color.ui": ("false", "always"),
    "color.diff": ("false", "always"),
    "log.showsignature": ("false", _ON),
    "log.showroot": ("true", _OFF),
    "log.abbrevcommit": ("false", _ON),
    "diff.noprefix": ("false", _ON),
    "diff.srcprefix": ("a/", r"(?![^/]+/$).*"),
    "diff.dstprefix": ("b/", r"(?![^/]+/$).*"),
    "core.bigfilethreshold": ("512m", r"\d{1,8}|\d{1,5}k|\d{1,2}m"),   # file di atas batas = biner, isinya tak ditampilkan
    "log.date": ("default", r"(auto:)?(relative|human|short|format).*"),
    "format.pretty": ("medium", r"(?!(medium|fuller)$).*"),
    "diff.renames": ("true", r"cop(y|ies)"),   # salinan file tak ditampilkan isinya: secret di tempat baru hilang
    "diff.renamelimit": ("5000", r"[1-9]\d{0,2}"),   # terlalu kecil: file pindahan tak dikenali (bawaan git 1000)
    "diff.interhunkcontext": ("0", r"[1-9]\d*[kmg]?"),   # hunk digabung: nomor baris secret bergeser
    "i18n.logoutputencoding": ("UTF-8", r"utf-?(16|32).*"),
}
CHECK_TIMEOUT = 30   # detik; hanya membaca setelan


def git_env() -> dict[str, str]:
    """Environment proses + GIT_SETTINGS sesudah GIT_CONFIG_* milik pemakai (yang terakhir menang)."""
    count = os.environ.get("GIT_CONFIG_COUNT", "")
    start = int(count) if count.isdecimal() else 0
    pairs = {}
    for i, (key, (value, _)) in enumerate(GIT_SETTINGS.items(), start):
        pairs |= {f"GIT_CONFIG_KEY_{i}": key, f"GIT_CONFIG_VALUE_{i}": value}
    kept = {k: v for k, v in os.environ.items() if k != "GIT_DIFF_OPTS"}   # menggabung hunk seperti diff.interHunkContext
    return {**kept, **pairs, "GIT_CONFIG_COUNT": str(start + len(GIT_SETTINGS)),
            "GIT_NO_REPLACE_OBJECTS": "1"}   # commit yang ditutupi `git replace` tetap dibaca


def _active(cwd, env: dict[str, str]) -> dict[str, str]:
    """Nilai yang benar-benar berlaku untuk kunci di GIT_SETTINGS (yang tak disetel tidak ada)."""
    names = "|".join(re.escape(k) for k in GIT_SETTINGS)
    out = subprocess.run(["git", "config", "-z", "--get-regexp", f"^({names})$"], cwd=cwd, env=env,
                         capture_output=True, timeout=CHECK_TIMEOUT).stdout.decode("utf-8", "replace")
    # tiap entri `kunci\nnilai`; tanpa nilai (`[log] showSignature`) = true. Kunci berulang: yang terakhir berlaku
    entries = (e.partition("\n") for e in out.split("\0") if e)
    active = {key: value if sep else "true" for key, sep, value in entries}
    if "color.diff" in active:
        active.pop("color.ui", None)   # untuk `git log -p`, color.diff mengalahkan color.ui
    return active


def settings_problem(cwd) -> str | None:
    """Setelan merusak yang tetap berlaku walau sudah ditimpa; None = aman. Git sebelum 2.31 mengabaikan GIT_CONFIG_COUNT
    tanpa pesan, dan `git -c` di luar plugin menang atasnya."""
    bad = sorted(k for k, v in _active(cwd, git_env()).items() if re.fullmatch(GIT_SETTINGS[k][1], v, re.I))
    if not bad:
        return None
    return (f"setelan git {', '.join(bad)} mengubah keluaran `git log` dan tak bisa ditimpa "
            "(perbarui git ke 2.31 atau lebih baru, atau hapus setelan itu)")
