"""Rename di riwayat git: ke mana sebuah path pindah sesudah commit tertentu (dipakai source_scan untuk menentukan
secret lama milik app atau di luar folder app)."""
from __future__ import annotations

import re
import subprocess
from collections.abc import Callable
from functools import cache
from pathlib import Path
from typing import NamedTuple

from git_settings import git_env

Ancestors = Callable[[str | None], frozenset[str]]   # commit -> commit rename yang sudah ada saat itu
COMMIT_SHOWN = 12   # panjang SHA di temuan (source_scan); commit rename memakai potongan yang sama


def git(repo: Path, *args: str) -> str:
    """Keluaran git. Nama file bukan UTF-8 tetap bisa dipakai membuka file-nya (surrogateescape); sebelum dicocokkan
    dengan temuan gitleaks atau ditulis ke laporan, lewatkan `shown`. Setelan git pemakai ditimpa (git_env)."""
    r = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, check=True, env=git_env())
    return r.stdout.decode("utf-8", "surrogateescape")


def shown(path: str) -> str:
    """Path seperti yang ditulis gitleaks: tiap byte yang bukan UTF-8 jadi U+FFFD."""
    return re.sub("[\udc80-\udcff]", "\ufffd", path)


class Rename(NamedTuple):
    """Satu rename di riwayat git: path barunya + commit-nya."""
    to: str
    commit: str


ALL_REFS = ("--all", "HEAD")   # semua branch, seperti yang dibaca gitleaks


def rename_map(root: Path, *refs: str) -> dict[str, list[Rename]]:
    """Path lama -> semua rename-nya di riwayat `refs` (kosong = branch yang dibuka), urut dari commit terlama."""
    return parse_renames(shown(git(root, "log", *refs, "-M", "--reverse", "--diff-filter=R", "--name-status",
                                   "--format=%H", "-z")).split("\0"))


def ancestry(root: Path, renames: dict[str, list[Rename]]) -> Ancestors:
    """Fungsi commit -> commit rename yang sudah ada saat itu (commit itu sendiri + leluhurnya). Commit tak dikenal
    (mis. clone dangkal) = kosong."""
    @cache
    def table() -> tuple[list[str], dict[str, int]]:
        return _rename_masks(root, sorted({r.commit for found in renames.values() for r in found}))

    @cache
    def known(commit: str | None) -> frozenset[str]:
        wanted, masks = table()
        mask = masks.get((commit or "")[:COMMIT_SHOWN], 0)
        return frozenset(c for i, c in enumerate(wanted) if mask >> i & 1)
    return known


def _rename_masks(root: Path, wanted: list[str]) -> tuple[list[str], dict[str, int]]:
    """(commit rename, commit -> bit rename yang dimuatnya). Seluruh riwayat dibaca sekali, induk sebelum anak: waktunya
    tak bergantung pada jumlah commit berisi secret."""
    bit = {c: 1 << i for i, c in enumerate(wanted)}
    masks: dict[str, int] = {}
    try:
        graph = git(root, "rev-list", "--topo-order", "--reverse", "--parents", "--all", "HEAD", "--")
    except subprocess.CalledProcessError:
        return wanted, masks
    for line in graph.splitlines():
        commit, *parents = (sha[:COMMIT_SHOWN] for sha in line.split())
        mask = bit.get(commit, 0)
        for parent in parents:
            mask |= masks.get(parent, 0)
        masks[commit] = mask
    return wanted, masks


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


def _no_ancestors(_commit: str | None) -> frozenset[str]:
    return frozenset()


def follow_renames(path: str, renames: dict[str, list[Rename]], start: str | None = None,
                   ancestors: Ancestors = _no_ancestors) -> str:
    """Nama sekarang untuk path di commit `start` (mis. lib/a.dart -> mobile/lib/a.dart setelah git mv). Rename yang
    sudah ada di leluhur commit itu milik file lain yang dulu memakai path yang sama: dilewati (lihat `renamed_into`).
    Path dengan beberapa tujuan: yang terakhir. Tanpa `start` / `ancestors`: semua rename dianggap berlaku."""
    seen: set[str] = set()
    commit = start
    while path in renames and path not in seen:
        seen.add(path)
        older = ancestors(commit)
        later = [r for r in renames[path] if r.commit not in older]
        if not later:
            break
        path, commit = later[-1]
    return path


def visited(path: str, renames: dict[str, list[Rename]], start: str | None = None,
            ancestors: Ancestors = _no_ancestors) -> list[Rename]:
    """Semua tempat yang disinggahi file di `path` sejak commit `start`: tempat awal, lalu tujuan tiap rename (langsung
    maupun berantai) + commit kedatangannya. Rename yang sudah ada di leluhur commit itu milik file lain yang dulu
    memakai path yang sama: dilewati. Rename di branch paralel ikut (bisa berlaku lewat merge). Tanpa `start` /
    `ancestors`: semua rename dianggap berlaku."""
    places, seen = [Rename(path, start or "")], set()
    for place, commit in places:   # bertambah selama diputar; tiap rename diikuti sekali, jadi pasti berhenti
        later = [r for r in renames.get(place, ()) if r not in seen]
        older = ancestors(commit) if later else frozenset()
        fresh = [r for r in later if r.commit not in older]
        seen.update(fresh)
        places.extend(fresh)
    return places


def renamed_into(path: str, renames: dict[str, list[Rename]], prefix: str, start: str | None = None,
                 ancestors: Ancestors = _no_ancestors) -> list[str]:
    """Tujuan rename dari `path` di folder app sesudah commit `start` (lihat `visited`), tanpa pengulangan."""
    places = visited(path, renames, start, ancestors)[1:]
    return list(dict.fromkeys(r.to for r in places if r.to.startswith(prefix)))


APP_MARKERS = ("pubspec.yaml", "settings.gradle.kts", "settings.gradle")   # file penanda folder app (Flutter / Gradle)


def former_apps(renames: dict[str, list[Rename]], prefix: str) -> list[Rename]:
    """Folder app sebelum dipindah + commit kepindahannya, dari rename file penandanya (mis. pubspec.yaml ->
    mobile/pubspec.yaml: "" adalah folder app sampai commit itu). Pindah berkali-kali: semua folder lamanya."""
    arrived: dict[str, list[Rename]] = {}   # path penanda -> folder asal + commit
    for source, moves in renames.items():
        name = source.rpartition("/")[2]
        if name in APP_MARKERS:
            for r in moves:
                arrived.setdefault(r.to, []).append(Rename(source.removesuffix(name), r.commit))
    found, folders = [], [prefix]
    for folder in folders:   # bertambah selama diputar; tiap kepindahan dicatat sekali, jadi pasti berhenti
        fresh = [m for marker in APP_MARKERS for m in arrived.get(folder + marker, ()) if m not in found]
        found.extend(fresh)
        folders.extend(m.to for m in fresh)
    return found
