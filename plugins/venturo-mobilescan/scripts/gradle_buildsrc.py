"""Konstanta string di buildSrc (gaya lama `implementation(Deps.retrofit)` dengan `object Deps { const val .. }`).

Rujukan `${Versions.x}` di dalam konstanta dicari seperti aturan Kotlin (objek terdalam dulu). Nilai yang ganda,
terlalu panjang, atau `val` lokal di dalam fungsi tidak dipakai: lebih baik tak terbaca daripada salah.
"""
from __future__ import annotations

import re
from pathlib import Path

import gradle_project

_STRING = gradle_project._STRING
strip_comments = gradle_project.strip_comments
BUILDSRC = "buildSrc"
_BLOCK_SPLIT = re.compile(rf"({_STRING})|([{{}};])")
MAX_VALUE_LEN = 256    # nilai hasil `$x` lebih panjang = bukan versi / koordinat wajar, tidak diekspansi
MAX_OBJECT_DEPTH = 8   # `object` bersarang


def _read(p: Path, root: Path) -> str:
    import gradle_libs
    return gradle_libs._read(p, root)


def _one_statement_per_line(text: str) -> str:
    """`{`, `}`, `;` di luar string jadi batas baris: `object V { const val a = "1" }` terbaca seperti multi-baris."""
    return _BLOCK_SPLIT.sub(lambda m: m.group(1) or {"{": "{\n", "}": "\n}", ";": "\n"}[m.group(2)], text)


def _object_vals(text: str) -> list[tuple[str, str]]:
    """`val x = "..."` di file Kotlin buildSrc -> ("Objek.Dalam.x", nilai) menurut `object` yang membungkusnya.
    Hanya anggota langsung objek (atau tingkat atas): `val` lokal di dalam `fun` bukan konstanta."""
    pairs, stack, depth = [], [], 0
    for line in _one_statement_per_line(text).splitlines():
        bare = re.sub(_STRING, '""', line)
        val = re.match(r"""\s*(?:(?:private|internal|public)\s+)?(?:const\s+)?val\s+(\w+)\s*(?::\s*String\s*)?="""
                       r"""\s*"([^"\n]*)"\s*$""", line)
        if val and depth == (stack[-1][1] + 1 if stack else 0):
            pairs.append((".".join([s for s, _ in stack] + [val.group(1)]), val.group(2)))
        obj = re.search(r"\bobject\s+(\w+)", bare)
        opens = bare.count("{")
        if obj and opens and len(stack) < MAX_OBJECT_DEPTH:
            stack.append((obj.group(1), depth))
        depth += opens - bare.count("}")
        while stack and depth <= stack[-1][1]:
            stack.pop()
    return pairs


def _expand(key: str, value: str, consts: dict[str, str]) -> str:
    """`${Versions.x}` / `$x` di dalam konstanta, dicari seperti aturan Kotlin: dari objek terdalam yang
    membungkusnya, naik ke induk, terakhir tingkat atas (bukan nama global dulu)."""
    scopes = key.split(".")[:-1]

    def one(m: re.Match) -> str:
        ref = m.group(1) or m.group(2)
        for i in range(len(scopes), -1, -1):
            hit = consts.get(".".join([*scopes[:i], ref]))
            if hit is not None:
                return hit if len(hit) <= MAX_VALUE_LEN else m.group(0)
        return m.group(0)
    if len(value) > MAX_VALUE_LEN or value.count("$") > MAX_VALUE_LEN // 2:   # bukan versi: hindari ledakan memori
        return value
    out = re.sub(r"\$\{([\w.]+)\}|\$(\w+)", one, value)
    return out if len(out) <= MAX_VALUE_LEN else value


def buildsrc_constants(root: Path) -> dict[str, tuple[str, str]]:
    """Konstanta string di buildSrc (gaya lama `implementation(Deps.retrofit)`) -> (nilai, file). Nama ganda
    bernilai beda dibuang."""
    base = root / BUILDSRC
    if not base.is_dir():
        return {}
    values: dict[str, set] = {}
    where: dict[str, str] = {}
    for p in sorted(base.rglob("*.kt")):
        if "build" in p.relative_to(base).parts[:-1]:
            continue
        for k, v in _object_vals(strip_comments(_read(p, root))):
            values.setdefault(k, set()).add(v)
            where.setdefault(k, p.relative_to(root).as_posix())
    consts = {k: next(iter(v)) for k, v in values.items() if len(v) == 1}
    return {k: (_expand(k, v, consts), where[k]) for k, v in consts.items()}
