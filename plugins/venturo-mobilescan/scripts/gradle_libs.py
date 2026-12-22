"""Daftar library repo Android Gradle untuk dicocokkan dengan OSV Maven. Hanya membaca file teks, Gradle tidak dijalankan.

Sumber: version catalog (`gradle/libs.versions.toml`), blok dependensi `build.gradle(.kts)` semua modul Android,
dan `gradle.lockfile` bila ada. Tanpa lockfile, library turunan (yang dibawa library lain) tidak terlihat:
laporan wajib menyebut cakupannya hanya library langsung.

Pemakaian (`scope`):
- "apk"     ikut APK rilis (implementation, api, runtimeOnly, <flavor>Implementation, ...)
- "unknown" ada di version catalog tapi pemakaiannya tak terlihat di build file modul (mis. lewat convention
            plugin). Dinilai seperti "apk" (arah aman).
- "dev"     hanya tes atau build debug (testImplementation, androidTestImplementation, debugImplementation)
- "build"   alat build (buildscript classpath, plugin build-logic, ksp/kapt, compileOnly, lintChecks)
Severity tidak diturunkan menurut pemakaian: pemakaian hanya diberi keterangan siapa yang terancam.

Baris dependensi yang bentuknya tidak dikenali tidak dibuang diam-diam: masuk daftar tak pasti.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field, replace
from pathlib import Path

import tomllib

import gradle_project
import gradle_sources
import maven_version

SCOPE_RANK = {"apk": 3, "unknown": 2, "dev": 1, "build": 0}
SCOPE_LABEL = {"apk": "ikut APK", "unknown": "pemakaian tak terlihat, dianggap ikut APK",
               "dev": "tes / debug", "build": "alat build"}
SCOPE_NOTE = {"dev": "Library tes / debug: tidak ikut APK rilis, tetapi ikut APK debug bila APK itu dibagikan ke "
                     "tester atau klien.",
              "build": "Alat build: tidak ikut APK. Yang terancam mesin build / CI, yang bisa dipakai menyisipkan kode "
                       "ke APK atau mencuri kunci rilis."}
UNREADABLE = "baris dependensi tidak dikenali, library ini tidak dicek"
CATALOG_UNREADABLE = "file TOML rusak, library di dalamnya tidak dicek"
CATALOG_ENTRY_UNREADABLE = "entri version catalog tidak dikenali, library ini tidak dicek"
SCRIPT_UNREADABLE = "script yang di-apply tidak terbaca, library di dalamnya tidak dicek"
MAX_SNIPPET = 80   # potongan baris dependensi tak dikenali yang tampil di laporan
BUILDSRC = "buildSrc"
# bukan dependensi Maven (modul sendiri, file lokal, API Gradle)
_NOT_MAVEN = ("project(", "projects.", "rootProject.project(", "files(", "fileTree(", "gradleApi(", "localGroovy(",
              "gradleTestKit(", "gradleKotlinDsl(")
_ADD_CALL = re.compile(r"""^[ \t]*add[ \t]*\([ \t]*["'](\w+)["'][ \t]*,[ \t]*(.+)$""")   # add("implementation", ...)
LOCKFILE, BUILDSCRIPT_LOCKFILE = "gradle.lockfile", "buildscript-gradle.lockfile"
CONVENTION_DIRS = ("build-logic", "buildSrc")   # convention plugin: dependensinya alat build
PROPERTIES = "gradle.properties"
MAX_FILE_BYTES = 2 * 1024 * 1024   # build file / lockfile lebih besar = bukan file build wajar, dilewati

_COORD = r"([A-Za-z0-9_.\-]+):([A-Za-z0-9_.\-]+)"
# `implementation("g:n:v")`, `api 'g:n:v@aar'`, `debugImplementation(platform("g:n:v"))`, `implementation libs.x.y`
# satu pernyataan (tanpa baris baru / `;` / kurung kurawal di luar string): `"implementation"(...)` Kotlin DSL ikut
_DEP_STMT = re.compile(r"""^[ \t]*+(?:["'](?P<quoted>\w+)["'](?=\()|(?P<bare>\w+))[ \t]*+\(?[ \t]*+"""
                       r"""(?:(?:enforcedP|p)latform[ \t]*+\([ \t]*+)?(?P<rest>.*)$""")
_STRING = gradle_project._STRING
# pemisah pernyataan di luar string; string utuh dipertahankan (isi `${x}` tidak terpotong)
_STATEMENT = re.compile(rf"""(?:{_STRING}|[^;{{}}\n"'])+""")
_BLOCK_SPLIT = re.compile(rf"({_STRING})|([{{}};])")
_STRING_COORD = re.compile(rf"""["']{_COORD}(?::(?P<version>[^"'@:]*))?(?::[^"'@]*)?(?:@\w+)?["']""")
_MAP_COORD = re.compile(r"""group\s*[:=]\s*["']([\w.\-]+)["']\s*,\s*name\s*[:=]\s*["']([\w.\-]+)["']"""
                        r"""(?:\s*,\s*version\s*[:=]\s*["']([^"']+)["'])?""")
_ACCESSOR = re.compile(r"^(\w+\.(?:bundles\.)?[\w.]+?)(?:\.(?:get|asProvider)\(\))?[\s)]*$")   # libs.x, deps.y
# flavor `testing` / `debugger` bukan source set tes / debug: setelah awalan harus huruf besar atau habis
_DEV_PREFIX = re.compile(r"^(?:test|androidTest|testFixtures|debug)(?![a-z])")
_FIND_LIBRARY = re.compile(r"""find(Library|Bundle)\s*\(\s*["']([\w.\-]+)["']\s*\)""")
_VAR = re.compile(r"^\$\{?([A-Za-z_][\w.]*)\}?$")
_NAME_REF = re.compile(r"^([A-Za-z_][\w.]*)[\s)]*$")   # `Deps.retrofit`, `retrofitDep` (konstanta / val)
_KOTLIN_MODULE = re.compile(r"""^kotlin\s*\(\s*["']([\w\-]+)["']""")   # kotlin("stdlib") -> kotlin-stdlib
_CONCAT = re.compile(r"^\s*\+\s*(?:([A-Za-z_][\w.]*)(?![\w.(]))?")   # `+ nama` saja; `+ f()` = ekspresi
MAX_JOIN = 10   # satu dependensi tak wajar ditulis lebih dari ini
# nilai literal harus menutup pernyataan: `"4.0" + suffix` = ekspresi, tidak dibaca (bukan "4.0")
_VALUE_END = r"""(?=[ \t]*(?:[\n;}]|$))"""
_DEPENDENCIES_BLOCK = re.compile(rf"""(?P<string>{_STRING})|(?P<deps>\bdependencies[ \t\n]*+\{{)|(?P<brace>[{{}}])""")
_NOT_CONFIG = frozenset({"id", "alias", "version", "because", "namespace", "group", "name", "classpath"})


@dataclass(frozen=True)
class Dep:
    coord: str               # group:name
    version: str | None      # None = tak pasti (lihat `why`)
    scope: str
    location: str            # file (relatif root Gradle) tempat versi ditulis
    why: str | None = None   # alasan versi tak pasti


def _read(p: Path, root: Path) -> str:
    """Isi file teks repo. File di luar `root` (lewat symlink / `..`) tidak dibaca: repo tak tepercaya tidak boleh
    membuat scan membaca file lain di mesin, dan isinya tidak boleh masuk laporan."""
    try:
        if not p.resolve().is_relative_to(root.resolve()):
            return ""
        return p.read_text(errors="replace") if p.is_file() and p.stat().st_size <= MAX_FILE_BYTES else ""
    except OSError:
        return ""


strip_comments = gradle_project.strip_comments   # komentar di luar string (`"**/*.jar"` tetap utuh)


def _is_dev_config(c: str) -> bool:
    return "Test" in c or bool(_DEV_PREFIX.match(c))


def config_scope(config: str) -> str | None:
    """Pemakaian dari nama konfigurasi Gradle. None = bukan konfigurasi dependensi (namespace, id, ...)."""
    low = config.lower()
    if low.startswith(("ksp", "kapt")) or low.endswith(("annotationprocessor", "compileonly", "compileonlyapi",
                                                         "lintchecks", "lintpublish", "classpath", "provided")) \
            or low == "detektplugins":
        return "build"
    # `compile`, `apk`, `testCompile`, `androidTestUtil`: nama lama Gradle < 7, masih ada di repo lama
    if not low.endswith(("implementation", "api", "runtimeonly", "corelibrarydesugaring", "compile", "androidtestutil")) \
            and low != "apk":
        return None
    return "dev" if _is_dev_config(config) else "apk"


def property_sources(root: Path, module_dir: Path | None = None) -> dict[str, tuple[str, str]]:
    """nama -> (nilai, file relatif root tempat nilai ditulis). gradle.properties, lalu `val/def x = "..."`,
    `ext.x = "..."`, `extra["x"] = "..."` di build file root dan modul (modul menimpa root). Bukan evaluasi Gradle."""
    out: dict[str, tuple[str, str]] = {}
    for d in dict.fromkeys(x for x in (root, module_dir) if x is not None):
        rel_props = (d / PROPERTIES).relative_to(root).as_posix()
        for line in _read(d / PROPERTIES, root).splitlines():
            k, sep, v = line.partition("=")
            if sep and not k.lstrip().startswith(("#", "!")):
                out[k.strip()] = (v.strip(), rel_props)
        bf = gradle_project._build_file(d)
        if bf:
            rel = bf.relative_to(root).as_posix()
            out.update({k: (v, rel) for k, v in _build_file_values(strip_comments(_read(bf, root))).items()})
    return out


def properties(root: Path, module_dir: Path | None = None) -> dict[str, str]:
    """Nilai dari `property_sources` saja (dipakai membaca applicationId variabel)."""
    return {k: v for k, (v, _) in property_sources(root, module_dir).items()}


def _build_file_values(text: str) -> dict[str, str]:
    """Nilai literal di satu build file. Nama yang diberi dua nilai berbeda (mis. `val id` di dua flavor)
    dibuang: lebih baik tak terbaca daripada mengambil nilai dari tempat yang salah."""
    pairs = [m.groups() for m in re.finditer(
        r"""(?:\b(?:val|var|def|String)\s+|\bext\.|\bextra\[\s*["']|\bset\(\s*["'])"""
        r"""([A-Za-z_]\w*)["']?\s*\]?\s*[=,]\s*["']([^"'$\n]+)["']\)?""" + _VALUE_END, text)]
    for block in re.findall(r"\bext\s*\{([^{}]*)\}", text):
        pairs += re.findall(r"""^\s*([A-Za-z_]\w*)\s*=\s*["']([^"'$\n]+)["']""" + _VALUE_END, block, re.M)
    pairs += _map_values(text)
    values: dict[str, set] = {}
    for k, v in pairs:
        values.setdefault(re.sub(r"^(?:project\.|rootProject\.)?ext\.", "", k), set()).add(v)
    flat = {k: next(iter(v)) for k, v in values.items() if len(v) == 1}
    return {k: _expand(k, v, flat) for k, v in flat.items()}


def _map_values(text: str) -> list[tuple[str, str]]:
    """Gaya Groovy lama: `deps.okhttp = "..."` dan map satu tingkat `ext.deps = [okhttp: "g:n:$ver"]` ->
    ("deps.okhttp", nilai). Map bersarang tidak dibaca (barisnya muncul sebagai tak dikenali)."""
    pairs = re.findall(r"""(?<![\w.])([A-Za-z_]\w*(?:\.\w+)+)\s*=\s*["']([^"'\n]+)["']""" + _VALUE_END, text)
    for name, body in re.findall(r"""\b([A-Za-z_][\w.]*)\s*=\s*\[([^\[\]]*)\]""", text):
        pairs += [(f"{name}.{k}", v) for k, v in
                  re.findall(r"""\b(\w+)\s*:\s*["']([^"'\n]*)["'](?=\s*(?:,|$))""", body.strip())]
    return pairs


def _lookup(name: str, props: dict[str, str]) -> str | None:
    """Nama lengkap dulu (`Versions.retrofit`), lalu tanpa awalan `project.` / `rootProject.` / `ext.`."""
    while name:
        if name in props:
            return props[name]
        head, dot, rest = name.partition(".")
        name = rest if dot and head in ("project", "rootProject", "ext") else ""
    return None


def resolve(value: str | None, props: dict[str, str]) -> str | None:
    """`$x`, `${x}`, `x`, `${Versions.x}`, `rootProject.ext.x`, `property("x")` -> nilai dari `properties`;
    None = tak terbaca."""
    if not value:
        return None
    v = value.strip()
    m = (_VAR.match(v) or re.match(r"""^(?:project\.)?(?:find)?[Pp]roperty\s*\(\s*["'](\w+)["']\s*\)""", v)
         or re.match(r"^([A-Za-z_][\w.]*)$", v))
    return _lookup(m.group(1), props) if m else None


FROM_BOM = "versi dari BOM / platform"
GAV_PARTS = 3   # group:name:versi


def _norm_alias(alias: str) -> str:
    return re.sub(r"[-_]", ".", alias)


def _rich_version(v):
    """`{ strictly / require / prefer = "..." }` -> nilainya; bentuk lain dikembalikan apa adanya."""
    return (v.get("strictly") or v.get("require") or v.get("prefer")) if isinstance(v, dict) else v


def _catalog_version(spec, versions: dict) -> tuple[str | None, str | None]:
    """(versi, alasan tak pasti) untuk satu entri [libraries]."""
    if isinstance(spec, str):
        parts = spec.split(":")
        return (parts[2], None) if len(parts) >= GAV_PARTS and parts[2] else (None, FROM_BOM)
    v = spec.get("version")
    if isinstance(v, dict) and "ref" in v:
        v = versions.get(str(v["ref"]))
    v = _rich_version(v)
    return (None, FROM_BOM) if v is None or isinstance(v, dict) else (str(v), None)


def _catalog_coord(spec) -> str | None:
    if isinstance(spec, str):
        coord = ":".join(spec.split(":")[:2])
    elif isinstance(spec, dict):
        coord = spec.get("module") or (f"{spec.get('group')}:{spec.get('name')}" if spec.get("group") else None)
    else:
        return None
    return coord if isinstance(coord, str) and re.fullmatch(_COORD, coord) else None


@dataclass(frozen=True)
class Catalog:
    """Version catalog repo. Kunci = accessor tanpa `libs.` (catalog lain: `deps.okhttp`)."""
    libs: dict = field(default_factory=dict)        # kunci -> (group:name, versi, alasan tak pasti, file catalog)
    bundles: dict = field(default_factory=dict)     # kunci bundle -> [kunci library]
    names: frozenset = frozenset({gradle_sources.DEFAULT_CATALOG})
    problems: tuple = ()                            # Dep "tidak dicek": file rusak / entri tak dikenali

    def key(self, accessor: str) -> tuple[str, str] | None:
        """`libs.okhttp` -> ("", "okhttp"), `deps.bundles.net` -> ("deps.", "bundles.net"); bukan catalog = None."""
        head, _, rest = accessor.partition(".")
        if head not in self.names or not rest:
            return None
        return ("" if head == gradle_sources.DEFAULT_CATALOG else f"{head}."), rest


def _toml(path: Path, root: Path) -> dict | None:
    """Isi TOML; None = rusak (dilaporkan, bukan dianggap kosong)."""
    try:
        data = tomllib.loads(_read(path, root))
    except tomllib.TOMLDecodeError:
        return None
    return data if isinstance(data, dict) else None


def _table(data: dict, name: str) -> dict:
    t = data.get(name, {})
    return t if isinstance(t, dict) else {}


def _one_catalog(prefix: str, rel: str, data: dict) -> tuple[dict, dict, list[Dep]]:
    libs, problems = {}, []
    versions = _table(data, "versions")
    for alias, spec in _table(data, "libraries").items():
        coord = _catalog_coord(spec)
        if coord:
            libs[prefix + _norm_alias(alias)] = (coord, *_catalog_version(spec, versions), rel)
        else:
            problems.append(Dep(f"{rel}: {alias}"[:MAX_SNIPPET], None, "unknown", rel, CATALOG_ENTRY_UNREADABLE))
    bundles = {prefix + _norm_alias(b): [prefix + _norm_alias(a) for a in v if isinstance(a, str)]
               for b, v in _table(data, "bundles").items() if isinstance(v, list)}
    return libs, bundles, problems


def catalog(root: Path) -> Catalog:
    """Semua version catalog repo (libs + yang didaftarkan settings). File rusak / entri tak dikenali tidak
    dibuang diam-diam: masuk `problems`."""
    libs, bundles, problems = {}, {}, []
    files = gradle_sources.catalog_files(root)
    for name, path in files.items():
        if not path.is_file():
            continue
        rel = path.relative_to(root).as_posix() if gradle_sources._inside(root, path) else path.name
        data = _toml(path, root)
        if data is None:
            problems.append(Dep(f"version catalog {rel}", None, "unknown", rel, CATALOG_UNREADABLE))
            continue
        prefix = "" if name == gradle_sources.DEFAULT_CATALOG else f"{name}."
        one_libs, one_bundles, bad = _one_catalog(prefix, rel, data)
        libs.update(one_libs)
        bundles.update(one_bundles)
        problems += bad
    return Catalog(libs, bundles, frozenset(files), tuple(problems))


def _literals(rest: str, props: dict[str, str]) -> list[tuple[str, str | None, str | None]]:
    """Notasi string (Groovy boleh beberapa: `'a:b:1', 'c:d:2'`; `"g:n:" + versi`), map, konstanta / val berisi
    koordinat (`Deps.retrofit`), atau `kotlin("x")`. [] = tidak dikenali."""
    if rest[:1] in "\"'":
        return [_string_coord(m, rest, props) for m in _STRING_COORD.finditer(rest)]
    if (m := _MAP_COORD.search(rest)):
        return [_coord_version(*m.groups(), props)]
    if (k := _KOTLIN_MODULE.match(rest)):
        return [(f"org.jetbrains.kotlin:kotlin-{k.group(1)}", None, "versi mengikuti plugin Kotlin")]
    ref = _NAME_REF.match(rest)
    value = _lookup(ref.group(1), props) if ref else None
    return _literals(f'"{value}"', props) if value and _STRING_COORD.fullmatch(f'"{value}"') else []


def _string_coord(m: re.Match, rest: str, props: dict[str, str]) -> tuple[str, str | None, str | None]:
    g, n, v = m.groups()
    concat = _CONCAT.match(rest[m.end():])
    if v or not concat:
        return _coord_version(g, n, v, props)
    if concat.group(1):   # "g:n:" + versiVar
        return _coord_version(g, n, "${" + concat.group(1) + "}", props)
    return f"{g}:{n}", None, "versi dari ekspresi"


def _coord_version(g: str, n: str, v: str | None, props: dict[str, str]) -> tuple[str, str | None, str | None]:
    """(group:name, versi, alasan tak pasti); `$var` dicari di `properties`."""
    if not v:
        return f"{g}:{n}", None, FROM_BOM
    if "$" in v:
        r = resolve(v, props)
        if r and not maven_version.is_exact(r):   # nilai variabel tidak ditampilkan: bisa saja bukan versi (token)
            return f"{g}:{n}", None, f"versi dari variabel ({v}) bukan angka pasti"
        return (f"{g}:{n}", r, None) if r else (f"{g}:{n}", None, f"versi dari variabel ({v})")
    return f"{g}:{n}", v, None


def _paren_balance(line: str) -> int:
    bare = re.sub(_STRING, '""', line)
    return bare.count("(") - bare.count(")")


def join_open_parens(text: str) -> str:
    """Dependensi yang ditulis di beberapa baris (`implementation(\n  "g:n:v"\n)`) disambung jadi satu baris.
    Hanya baris yang diawali nama konfigurasi dependensi, paling banyak `MAX_JOIN` baris: string dengan kutip
    bersarang (`"${getenv("X")}"`) di tempat lain tidak boleh membuat seluruh file tersambung."""
    lines, out, i = text.split("\n"), [], 0
    while i < len(lines):
        line, i = lines[i], i + 1
        head = _DEP_STMT.match(line)
        balance = _paren_balance(line) if head and config_scope(head.group("quoted") or head.group("bare")) else 0
        joined = 0
        while balance > 0 and i < len(lines) and joined < MAX_JOIN:
            line, balance, i, joined = f"{line} {lines[i].strip()}", balance + _paren_balance(lines[i]), i + 1, joined + 1
        out.append(line)
    return "\n".join(out)


def _unreadable(config: str, rest: str, scope: str, rel: str) -> Dep:
    """Baris tak dikenali untuk laporan. Isi string disamarkan: baris build file bisa memuat secret / URL berkredensial,
    dan laporan dibagikan ke tim. Bentuk pemanggilannya cukup untuk menemukan barisnya."""
    masked = re.sub(_STRING, '"…"', rest)
    snippet = "".join(c for c in f"{config}: {masked}" if c.isprintable())[:MAX_SNIPPET]
    return Dep(snippet, None, scope, rel, UNREADABLE)


def _dependency_stmt(stmt: str, in_buildscript: bool) -> tuple[str, str, str] | None:
    """(konfigurasi, scope, sisa) bila pernyataan ini baris dependensi. Blok (`ksp {`) dan properti
    (`renderscriptTargetApi = 26`, `testImplementation.exclude`) bukan baris dependensi."""
    split = _split_stmt(stmt)
    if split is None:
        return None
    config, rest = split
    scope = config_scope(config) or _custom_config_scope(config, rest)
    if scope is None or (config == "classpath" and not in_buildscript) or not rest or rest[0] in ".=":
        return None
    return config, scope, rest


def _split_stmt(stmt: str) -> tuple[str, str] | None:
    """(nama konfigurasi, sisa): `add("implementation", ...)` atau `implementation(...)` / `"implementation"(...)`."""
    if (add := _ADD_CALL.match(stmt)):
        return add.group(1), add.group(2).strip()
    m = _DEP_STMT.match(stmt)
    return (m.group("quoted") or m.group("bare"), m.group("rest").strip()) if m else None


def _custom_config_scope(config: str, rest: str) -> str | None:
    """Konfigurasi buatan sendiri / `force` dengan koordinat lengkap (`group:nama:versi`): tetap dicek."""
    coord = _STRING_COORD.match(rest)
    return "unknown" if coord and coord.group("version") and config not in _NOT_CONFIG else None


@dataclass(frozen=True)
class BuildFile:
    rel: str                                        # path build file relatif root Gradle
    props: dict                                     # nama -> nilai (gradle.properties, val/ext, konstanta buildSrc)
    origins: dict = field(default_factory=dict)     # nama -> file tempat nilainya ditulis


def _rest_deps(config: str, scope: str, rest: str, bf: BuildFile) -> list[Dep]:
    """Dependensi Maven dari sisa pernyataan. Lokasi = file tempat nama yang dirujuk ditulis (versi di buildSrc /
    gradle.properties diubah di sana); tidak dikenali = satu entri "tidak dicek"."""
    if rest.startswith(_NOT_MAVEN):   # modul / file lokal; string Maven sesudahnya tetap dibaca
        return [Dep(c, v, scope, bf.rel, w) for c, v, w in
                (_string_coord(x, rest, bf.props) for x in _STRING_COORD.finditer(rest))]
    found = _literals(rest, bf.props)
    if not found:
        return [_unreadable(config, rest, scope, bf.rel)]
    where = _origin(rest, bf.origins) or bf.rel
    return [Dep(coord, version, scope, where, why) for coord, version, why in found]


def _catalog_keys(rest: str, cat: Catalog) -> list[str] | None:
    """Kunci library catalog yang dirujuk (`libs.x`, `libs.bundles.y`, `deps.z`). None = bukan rujukan catalog
    yang ada (mis. `libs` map Groovy, alias yang tidak ada): diteruskan ke pembaca biasa, tidak dibuang."""
    acc = _ACCESSOR.match(rest)
    split = cat.key(acc.group(1)) if acc else None
    if not split:
        return None
    prefix, name = split
    bundle = name.removeprefix("bundles.")
    keys = cat.bundles.get(prefix + bundle) if bundle != name else [prefix + name]
    return keys if keys and all(k in cat.libs for k in keys) else None


def dependency_spans(text: str) -> list[tuple[int, int]]:
    """Rentang isi setiap blok `dependencies { ... }` (bersarang ikut). Hanya di sini baris dibaca sebagai
    dependensi: `storePassword "a:b:c"` atau `renderscriptTargetApi 18` di blok lain bukan library."""
    spans, stack = [], []
    for m in _DEPENDENCIES_BLOCK.finditer(text):
        if m.group("deps"):
            stack.append((True, m.end()))
        elif m.group("brace") == "{":
            stack.append((False, m.start()))
        elif m.group("brace") and stack:
            is_deps, start = stack.pop()
            if is_deps:
                spans.append((start, m.start()))
    return spans + [(start, len(text)) for is_deps, start in stack if is_deps]   # blok tak ditutup


def _module_deps(text: str, bf: BuildFile, cat: Catalog) -> tuple[list[Dep], dict[str, str]]:
    """(dependensi literal + baris tak dikenali, alias catalog -> scope) dari blok dependencies satu build file."""
    deps, used = [], {}
    text = join_open_parens(strip_comments(text))
    in_buildscript = re.search(r"\bbuildscript\s*\{", text) is not None
    spans = dependency_spans(text)
    for m in _STATEMENT.finditer(text):
        if not any(a <= m.start() < b for a, b in spans):
            continue
        parsed = _dependency_stmt(m.group(0), in_buildscript)
        if parsed is None:
            continue
        config, scope, rest = parsed
        if (keys := _catalog_keys(rest, cat)) is not None:
            for a in keys:
                used[a] = max(scope, used.get(a, scope), key=SCOPE_RANK.__getitem__)
            continue
        deps += _rest_deps(config, scope, rest, bf)
    return deps, used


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
        if obj and opens:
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
                return hit
        return m.group(0)
    return re.sub(r"\$\{([\w.]+)\}|\$(\w+)", one, value)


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


def _origin(rest: str, origins: dict[str, str]) -> str | None:
    """File tempat nama yang dirujuk baris ini ditulis (`Deps.x`, `${Versions.x}`, `$okhttpVersion`): di situ
    versi diubah saat perbaikan. None = tidak merujuk nama yang diketahui."""
    for name in re.findall(r"[A-Za-z_][\w.]*", rest):
        if (hit := _lookup(name, origins)) is not None:
            return hit
    return None


def _convention_used(root: Path) -> dict[str, str]:
    """Alias catalog yang dipakai convention plugin: `findLibrary("x")` di kode plugin = ditambahkan ke modul
    (dianggap ikut APK), `libs.x` di build file build-logic = classpath plugin itu sendiri (alat build)."""
    used: dict[str, str] = {}
    for d in CONVENTION_DIRS:
        base = root / d
        if not base.is_dir():
            continue
        for p in sorted(base.rglob("*")):
            if "build" in p.relative_to(base).parts[:-1] or p.suffix not in (".kt", ".kts", ".gradle", ".groovy"):
                continue
            text = _read(p, root)
            if p.name in gradle_project.BUILD_FILES:
                for a in re.findall(r"\blibs\.([\w.]+?)(?:\.get\(\))?\s*\)", text):
                    used.setdefault(a, "build")
            for _kind, a in _FIND_LIBRARY.findall(text):
                used[_norm_alias(a)] = "apk"
    return used


def _lock_scope(configs: str) -> str:
    """Pemakaian dari daftar konfigurasi lockfile: runtime classpath varian non-debug, non-tes = ikut APK."""
    names = [c.strip() for c in configs.split(",") if c.strip()]
    runtime = [c for c in names if c.endswith("RuntimeClasspath") or c == "runtimeClasspath"]
    if any(not _is_dev_config(c) for c in runtime):
        return "apk"
    return "dev" if runtime or any(_is_dev_config(c) for c in names) else "build"


def lockfile_deps(path: Path, root: Path, scope_override: str | None = None) -> list[Dep]:
    """Baris `group:name:versi=konfigurasi,...` gradle.lockfile; `empty=...` dilewati."""
    out, rel = [], path.relative_to(root).as_posix()
    for line in _read(path, root).splitlines():
        left, sep, configs = line.strip().partition("=")
        parts = left.split(":")
        if not sep or len(parts) != GAV_PARTS or left.startswith("#"):
            continue
        out.append(Dep(f"{parts[0]}:{parts[1]}", parts[2], scope_override or _lock_scope(configs), rel))
    return out


def _merge(deps: list[Dep]) -> list[Dep]:
    """Satu baris per (library, versi): pemakaian terberat menang, lokasi pertama dipertahankan."""
    out: dict[tuple, Dep] = {}
    for d in deps:
        key = (d.coord, d.version, d.why)
        old = out.get(key)
        if old is None:
            out[key] = d
        elif SCOPE_RANK[d.scope] > SCOPE_RANK[old.scope]:
            out[key] = replace(old, scope=d.scope)
    return sorted(out.values(), key=lambda d: (d.coord, d.version or ""))


def _module_dir(root: Path, module: str) -> Path:
    return root if module == gradle_project.ROOT_MODULE else root / module


def _sources(root: Path, d: Path, consts: dict, scripts: list[Path]) -> BuildFile:
    """Nilai yang bisa dirujuk build file modul `d`: konstanta buildSrc, nilai script yang di-apply (root dan modul),
    gradle.properties + build file root dan modul (paling akhir = menang)."""
    applied = {}
    for p in scripts:
        rel = p.relative_to(root).as_posix()
        applied.update({k: (v, rel) for k, v in _build_file_values(strip_comments(_read(p, root))).items()})
    sources = {**consts, **applied, **property_sources(root, d)}
    return BuildFile("", {k: v for k, (v, _) in sources.items()}, {k: f for k, (_, f) in sources.items()})


def _declared_deps(root: Path, dirs: list[Path]) -> list[Dep]:
    """Dependensi yang ditulis di build file dan script yang di-apply (literal) + version catalog (pemakaian dari
    build file / build-logic). Yang tidak terbaca (catalog rusak, script di luar repo) masuk sebagai tak pasti."""
    cat = catalog(root)
    deps: list[Dep] = list(cat.problems)
    used = _convention_used(root)
    consts = buildsrc_constants(root)
    root_bf = gradle_project._build_file(root)
    root_scripts = gradle_sources.script_tree(root, root_bf)[0] if root_bf else []
    parsed: set[Path] = set()
    for d in dirs:
        bf = gradle_project._build_file(d)
        if not bf:
            continue
        scripts, unreadable = gradle_sources.script_tree(root, bf)
        base = _sources(root, d, consts, list(dict.fromkeys([*root_scripts, *scripts])))
        for f in (bf, *scripts):
            if f in parsed:
                continue
            parsed.add(f)
            rel = f.relative_to(root).as_posix()
            found, aliases = _module_deps(_read(f, root), replace(base, rel=rel), cat)
            deps += found
            for a, s in aliases.items():
                used[a] = max(s, used.get(a, s), key=SCOPE_RANK.__getitem__)
        rel_bf = bf.relative_to(root).as_posix()
        deps += [Dep(f"apply from: {u}"[:MAX_SNIPPET], None, "unknown", rel_bf, SCRIPT_UNREADABLE) for u in unreadable]
    return deps + [Dep(coord, version, used.get(alias, "unknown"), rel, why)
                   for alias, (coord, version, why, rel) in cat.libs.items()]


def _locked_deps(root: Path, dirs: list[Path]) -> tuple[list[Dep], list[Path]]:
    locks = [d / LOCKFILE for d in dirs if (d / LOCKFILE).is_file()]
    deps = [x for p in locks for x in lockfile_deps(p, root)]
    if (root / BUILDSCRIPT_LOCKFILE).is_file():
        deps += lockfile_deps(root / BUILDSCRIPT_LOCKFILE, root, "build")
    return deps, locks


def collect(project: gradle_project.Project) -> dict:
    """Library repo Gradle. `coverage` = "lockfile" (termasuk library turunan) atau "direct" (hanya library langsung):
    lengkap bila modul app (repo library: semua modul) punya gradle.lockfile."""
    root = project.root
    dirs = gradle_sources.project_modules(root, [root, *(_module_dir(root, m) for m in project.modules)])
    locked, locks = _locked_deps(root, dirs)
    need = [project.app_module] if project.app_module else list(project.modules)
    complete = bool(locks) and all(_module_dir(root, m) / LOCKFILE in locks for m in need)
    exact, uncertain = _split_exact(_merge(_declared_deps(root, dirs) + locked))
    return {"coverage": "lockfile" if complete else "direct",
            "lockfiles": [p.relative_to(root).as_posix() for p in locks], "deps": exact, "uncertain": uncertain}


def _split_exact(deps: list[Dep]) -> tuple[list[Dep], list[Dep]]:
    """(versi pasti, tak pasti). Versi berbentuk rentang / dinamis (`1.+`) diberi alasan."""
    exact = [d for d in deps if maven_version.is_exact(d.version)]
    rest = [d if d.why else replace(d, why=f"versi bukan angka pasti ({d.version})")
            for d in deps if not maven_version.is_exact(d.version)]
    return exact, rest
