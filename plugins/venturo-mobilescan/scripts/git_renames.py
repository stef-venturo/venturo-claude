"""Rename di riwayat git: ke mana sebuah path pindah sesudah commit tertentu (dipakai source_scan untuk menentukan
secret lama milik app atau di luar folder app)."""
from __future__ import annotations

import re
import subprocess
from collections.abc import Callable
from functools import cache
from pathlib import Path
from typing import NamedTuple

COMMIT_SHOWN = 12   # panjang SHA di temuan (source_scan); commit rename memakai potongan yang sama


def git(repo: Path, *args: str, stdin: str | None = None) -> str:
    r = subprocess.run(["git", "-C", str(repo), *args], input=stdin,
                       capture_output=True, text=True, check=True)
    return r.stdout


class Rename(NamedTuple):
    """Satu rename di riwayat git: path barunya + commit-nya."""
    to: str
    commit: str


def rename_map(root: Path) -> dict[str, list[Rename]]:
    """Path lama -> semua rename-nya di riwayat git, urut dari commit terlama."""
    return parse_renames(git(root, "log", "-M", "--reverse", "--diff-filter=R", "--name-status",
                             "--format=%H", "-z").split("\0"))


def ancestry(root: Path, renames: dict[str, list[Rename]]) -> Callable[[str | None], frozenset[str]]:
    """Fungsi commit -> commit rename yang sudah ada saat itu (commit itu sendiri + leluhurnya). Commit tak dikenal
    (mis. clone dangkal) = kosong. Hanya commit rename yang disimpan: riwayat panjang tak memenuhi memori."""
    wanted = {r.commit for found in renames.values() for r in found}

    @cache
    def known(commit: str | None) -> frozenset[str]:
        if not commit:
            return frozenset()
        try:
            shas = git(root, "rev-list", commit, "--").split()   # `--`: file bernama mirip SHA tak membingungkan git
        except subprocess.CalledProcessError:
            return frozenset()
        return frozenset(wanted.intersection(sha[:COMMIT_SHOWN] for sha in shas))
    return known


RENAME_TOKENS = 3   # status, path lama, path baru


def parse_renames(tokens: list[str]) -> dict[str, list[Rename]]:
    """Keluaran -z: SHA commit, lalu `R<skor>`, path lama, path baru berurutan. Dibaca per tiga token supaya path
    yang kebetulan berawalan R (Resources/, README) tak dikira status. Path yang dipakai lagi lalu di-rename lagi
    punya beberapa tujuan: semuanya disimpan."""
    renames: dict[str, list[Rename]] = {}
    i, commit = 0, ""
    while i < len(tokens):
        token = tokens[i].strip()
        if re.fullmatch(r"R\d*", token) and i + 2 < len(tokens):
            renames.setdefault(tokens[i + 1], []).append(Rename(tokens[i + 2], commit))
            i += RENAME_TOKENS
        else:
            commit = token[:COMMIT_SHOWN] or commit
            i += 1
    return renames


def follow_renames(path: str, renames: dict[str, list[Rename]]) -> str:
    """Nama sekarang untuk path lama di riwayat (mis. lib/a.dart -> mobile/lib/a.dart setelah git mv).
    Path dengan beberapa tujuan: yang terakhir."""
    seen = set()
    while path in renames and path not in seen:
        seen.add(path)
        path = renames[path][-1].to
    return path


def renamed_into(path: str, renames: dict[str, list[Rename]], prefix: str, start: str | None = None,
                 ancestors: Callable[[str | None], frozenset[str]] = lambda _commit: frozenset()) -> list[str]:
    """Tujuan rename dari `path` (langsung maupun berantai) di folder app sesudah commit `start`. Rename yang sudah
    ada di leluhur commit itu milik file lain yang dulu memakai path yang sama: dilewati. Rename di branch paralel
    ikut (bisa berlaku lewat merge). Tanpa `start` / `ancestors`: semua rename dianggap berlaku."""
    into, seen, queue = [], set(), [(path, start)]
    for place, commit in queue:   # queue bertambah selama diputar; tiap rename diikuti sekali, jadi pasti berhenti
        later = [r for r in renames.get(place, ()) if r not in seen]
        older = ancestors(commit) if later else frozenset()
        for r in later:
            if r.commit in older:
                continue
            seen.add(r)
            queue.append((r.to, r.commit))
            if r.to.startswith(prefix) and r.to not in into:
                into.append(r.to)
    return into
