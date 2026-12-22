"""File di repo Gradle yang ikut menentukan library, selain build.gradle modul Android (FEI-151).

- version catalog: `gradle/libs.versions.toml` + catalog lain yang didaftarkan di settings
  (`versionCatalogs { create("deps") { from(files("gradle/deps.versions.toml")) } }`)
- script yang di-apply: `apply from: 'deps.gradle'`, `apply(from = "$rootDir/x.gradle.kts")`
- modul non-Android (`java-library` / Kotlin JVM) yang dipakai app lewat `project(':x')`

Path dari repo tak tepercaya: hanya file di dalam root repo yang dibaca; yang tak terbaca dilaporkan, bukan dilewati.
"""
from __future__ import annotations

import os
import re
from pathlib import Path

import gradle_project

DEFAULT_CATALOG = "libs"
MAX_APPLY_DEPTH = 3   # script yang meng-apply script lain; lebih dalam = tidak wajar
MAX_APPLY_REFS = 50   # rujukan apply per file; file berisi ribuan apply = tidak wajar, sisanya diringkas
SCRIPT_SUFFIXES = (".gradle", ".kts")
# kuantifier posesif (`*+`): spasi tidak bisa dibagi ulang di antara dua `\s*`, jadi tidak kuadratik pada input jahat
_CATALOG_DECL = re.compile(r"""create\s*+\(\s*+["'](\w+)["']\s*+\)\s*+\{[^{}]*?from\s*+\(\s*+files\s*+\(\s*+["']([^"'\n]+)["']""")
_APPLY_FROM = re.compile(r"""\bapply\s*+(?:\(\s*+)?from\s*+[:=]\s*+(?:(rootProject\.)?file\s*+\(\s*+)?["']([^"'\n]+)["']""")
MAX_MODULE_PARTS = 6   # `:a:b:c`; path modul sepanjang ini tidak wajar
_PROJECT_REF = re.compile(r"""\bproject\s*+\(\s*+(?:path\s*+[:=]\s*+)?["'](:[\w\-.:]{1,200})["']""")
_TYPESAFE_REF = re.compile(r"(?<![\w.])projects\.([A-Za-z]\w*(?:\.[A-Za-z]\w*){0,5})")   # projects.core.model
_ROOT_VARS = re.compile(r"\$\{?(?:rootDir|rootProject\.projectDir|rootProject\.rootDir)\}?")
_PROJECT_VARS = re.compile(r"\$\{?(?:projectDir|project\.projectDir)\}?")


def _read(p: Path, root: Path) -> str:
    import gradle_libs
    return gradle_libs._read(p, root)


def _inside(root: Path, p: Path) -> bool:
    try:
        return p.resolve().is_relative_to(root.resolve())
    except OSError:
        return False


def catalog_files(root: Path) -> dict[str, Path]:
    """nama accessor -> file TOML. `libs` = `gradle/libs.versions.toml` kecuali settings mengubahnya."""
    out = {DEFAULT_CATALOG: root / gradle_project.CATALOG}
    for s in gradle_project.SETTINGS_FILES:
        text = gradle_project.strip_comments(_read(root / s, root))
        for name, path in _CATALOG_DECL.findall(text):
            if _inside(root, root / path):
                out[name] = root / path
    return out


def applied_scripts(root: Path, module_dir: Path, text: str) -> tuple[list[Path], list[str]]:
    """(script yang bisa dibaca, rujukan yang tidak bisa: URL / variabel lain / di luar repo / tidak ada)."""
    found, unreadable = [], []
    matches = list(_APPLY_FROM.finditer(gradle_project.strip_comments(text)))
    if len(matches) > MAX_APPLY_REFS:
        unreadable.append(f"{len(matches) - MAX_APPLY_REFS} rujukan lain (tidak wajar, tidak dibaca)")
    for m in matches[:MAX_APPLY_REFS]:
        raw = m.group(2)
        path = _PROJECT_VARS.sub(str(module_dir), _ROOT_VARS.sub(str(root), raw))
        target = Path(os.path.normpath(Path(path) if Path(path).is_absolute()
                                       else (root if m.group(1) else module_dir) / path))   # `a/../x` -> `x`
        ok = ("://" not in raw and "$" not in path and target.suffix in SCRIPT_SUFFIXES
              and _inside(root, target) and target.is_file())
        if ok:
            found.append(target)
        else:
            unreadable.append("URL" if "://" in raw else raw)
    return found, unreadable


def script_tree(root: Path, build_file: Path) -> tuple[list[Path], list[str]]:
    """Semua script yang di-apply dari satu build file, termasuk yang di-apply script itu (paling dalam
    `MAX_APPLY_DEPTH`). Urutan = urutan apply."""
    seen: list[Path] = []
    unreadable: list[str] = []
    level = [build_file]
    for _ in range(MAX_APPLY_DEPTH):
        nxt = []
        for f in level:
            found, bad = applied_scripts(root, build_file.parent, _read(f, root))
            unreadable += bad
            nxt += [p for p in found if p not in seen and p != build_file]
            seen += [p for p in found if p not in seen and p != build_file]
        level = nxt
    return seen, unreadable


def project_modules(root: Path, dirs: list[Path]) -> list[Path]:
    """`dirs` + folder modul yang dirujuk `project(':x')` dari build file / script-nya, berantai (modul JVM yang
    dipakai app ikut menyumbang library). Folder dari `projectDir` di settings dipakai; selain itu layout bawaan
    Gradle: `:a:b` = `<root>/a/b`."""
    custom = gradle_project.custom_module_dirs(root)[0]
    out = list(dict.fromkeys(dirs))
    i = 0
    while i < len(out):
        bf = gradle_project._build_file(out[i])
        i += 1
        if not bf:
            continue
        scripts, _ = script_tree(root, bf)
        for f in (bf, *scripts):
            refs = _module_refs(gradle_project.strip_comments(_read(f, root)))
            out += [d for d in filter(None, (_module_path(root, list(r), custom) for r in refs)) if d not in out]
    return out


def _module_refs(text: str) -> list[tuple[str, ...]]:
    """Path modul unik yang dirujuk: `project(':a:b')` -> ("a", "b"), `projects.coreModel` -> ("coreModel",)."""
    refs = [tuple(x for x in r.split(":") if x) for r in _PROJECT_REF.findall(text)]
    refs += [tuple(r.split(".")) for r in _TYPESAFE_REF.findall(re.sub(gradle_project._STRING, '""', text))]
    return [r for r in dict.fromkeys(refs) if 0 < len(r) <= MAX_MODULE_PARTS]


def _module_path(root: Path, parts: list[str], custom: dict[str, Path]) -> Path | None:
    """Folder modul dari bagian path. Accessor `projects.coreModel` = folder `core-model` (camelCase -> kebab)."""
    kebab_parts = [re.sub(r"(?<=[a-z0-9])([A-Z])", lambda m: "-" + m.group(1).lower(), p) for p in parts]
    for key in dict.fromkeys((":" + ":".join(parts), ":" + ":".join(kebab_parts))):
        if key in custom:
            return custom[key] if gradle_project._build_file(custom[key]) else None
    d = root
    for p in parts:
        kebab = re.sub(r"(?<=[a-z0-9])([A-Z])", lambda m: "-" + m.group(1).lower(), p)
        d = next((d / c for c in dict.fromkeys((p, kebab)) if (d / c).is_dir()), d / p)
    return d if _inside(root, d) and gradle_project._build_file(d) else None
