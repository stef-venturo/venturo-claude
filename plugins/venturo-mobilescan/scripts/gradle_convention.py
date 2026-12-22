"""Dependensi dari buildSrc / build-logic (convention plugin, FEI-151).

Build file-nya = classpath plugin itu sendiri (alat build, terpisah dari app). Kode convention plugin
(`dependencies { add("implementation", libs.findLibrary("x").get()) }`, literal) = ditambahkan ke modul app, scope
menurut konfigurasinya. `findLibrary("x")` di luar blok dependencies tetap dihitung ikut APK.
"""
from __future__ import annotations

import re
from dataclasses import replace
from pathlib import Path

import gradle_project

CONVENTION_DIRS = ("build-logic", "buildSrc")
SOURCE_SUFFIXES = (".kt", ".kts", ".gradle", ".groovy")
_FIND_LIBRARY = re.compile(r"""find(Library|Bundle)\s*\(\s*["']([\w.\-]+)["']\s*\)""")


def convention_files(root: Path) -> list[Path]:
    """File build-logic / buildSrc: build file-nya sendiri + kode convention plugin (.kt, .gradle.kts)."""
    out = []
    for d in CONVENTION_DIRS:
        base = root / d
        if base.is_dir():
            out += [p for p in sorted(base.rglob("*")) if p.suffix in SOURCE_SUFFIXES
                    and "build" not in p.relative_to(base).parts[:-1]]
    return out


def _file_deps(p: Path, root: Path, base, cat) -> tuple[list, dict[str, str]]:
    """(dependensi, alias catalog -> scope) satu file build-logic / buildSrc."""
    import gradle_libs as gl
    text, rel = gl._read(p, root), p.relative_to(root).as_posix()
    found, aliases = gl._module_deps(text, replace(base, rel=rel), cat)
    if p.name in gradle_project.BUILD_FILES:   # classpath plugin itu sendiri, terpisah dari app
        found = [replace(x, scope="build", tool=x.tool or gl.PLUGIN_BUILD) for x in found]
        plain = [a for a in aliases if not a.startswith(gl.TOOL_KEY)]
        aliases = {**{a: "build" for a in plain}, **{gl.TOOL_KEY + a: "build" for a in plain}}
    for _kind, a in _FIND_LIBRARY.findall(text):
        aliases[gl._norm_alias(a)] = "apk"
    return found, aliases


def convention_deps(root: Path, cat, consts: dict) -> tuple[list, dict[str, str]]:
    """(dependensi semua file build-logic / buildSrc, alias catalog yang dipakai -> scope terberat)."""
    import gradle_libs as gl
    deps, used = [], {}
    base = gl.BuildFile("", {k: v for k, (v, _) in consts.items()}, {k: f for k, (_, f) in consts.items()})
    for p in convention_files(root):
        if (skipped := gl._skipped(p, root)):
            deps += skipped
            continue
        found, aliases = _file_deps(p, root, base, cat)
        deps += found
        used.update({a: max(s, used.get(a, s), key=gl.SCOPE_RANK.__getitem__) for a, s in aliases.items()})
    return deps, used
