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

import bisect
import re
from dataclasses import dataclass, field, replace
from pathlib import Path

import tomllib

import gradle_project
import gradle_sources
from gradle_buildsrc import _expand, buildsrc_constants
from gradle_convention import convention_deps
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
FILE_SKIPPED = "file tidak dibaca ({}), library di dalamnya tidak dicek"
CLASSPATH, PLUGIN_BUILD = "classpath", "plugin-build"   # Dep.tool
TOOL_KEY = "tool:"   # kunci tambahan di `used`: alias catalog yang dipakai classpath alat build
MODULE_DIR_UNREADABLE = "folder modul (projectDir di settings) tidak terbaca, library di dalamnya tidak dicek"
MAX_SNIPPET = 80   # potongan baris dependensi tak dikenali yang tampil di laporan
# bukan dependensi Maven (modul sendiri, file lokal, API Gradle)
_NOT_MAVEN = ("project(", "projects.", "rootProject.project(", "files(", "fileTree(", "gradleApi(", "localGroovy(",
              "gradleTestKit(", "gradleKotlinDsl(")
# add("implementation", ...); nama konfigurasi dinamis (`variant.name + "Implementation"`) = tak diketahui
_ADD_CALL = re.compile(r"""^[ \t]*+add[ \t]*+\([ \t]*+(?:["'](\w+)["']|[^,"'\n]++(?:["']\w*["'])?)[ \t]*+,[ \t]*+(.+)$""")
LOCKFILE, BUILDSCRIPT_LOCKFILE = "gradle.lockfile", "buildscript-gradle.lockfile"
PROPERTIES = "gradle.properties"
MB = 1024 * 1024
MAX_FILE_BYTES = 2 * MB   # build file / lockfile lebih besar = bukan file build wajar, dilaporkan tidak dibaca

_COORD = r"([A-Za-z0-9_.\-]+):([A-Za-z0-9_.\-]+)"
# `implementation("g:n:v")`, `api 'g:n:v@aar'`, `debugImplementation(platform("g:n:v"))`, `implementation libs.x.y`
# satu pernyataan (tanpa baris baru / `;` / kurung kurawal di luar string): `"implementation"(...)` Kotlin DSL ikut
_DEP_STMT = re.compile(r"""^[ \t]*+(?:["'](?P<quoted>\w+)["'](?=\()|(?P<bare>\w+))[ \t]*+\(?[ \t]*+"""
                       r"""(?:(?:enforcedP|p)latform[ \t]*+\([ \t]*+)?(?P<rest>.*)$""")
_STRING = gradle_project._STRING
# pemisah pernyataan di luar string; string utuh dipertahankan (isi `${x}` tidak terpotong)
_STATEMENT = re.compile(rf"""(?:{_STRING}|[^;{{}}\n"'])+""")
_STRING_COORD = re.compile(rf"""["']{_COORD}(?::(?P<version>[^"'@:]*))?(?::[^"'@]*)?(?:@\w+)?["']""")
_MAP_VERSION_VAR = re.compile(r"""^\s*+,\s*+version\s*+[:=]\s*+([A-Za-z_][\w.]*+)\s*+(?:[),]|$)""")   # version: v
_MAP_COORD = re.compile(r"""group\s*[:=]\s*["']([\w.\-]+)["']\s*,\s*name\s*[:=]\s*["']([\w.\-]+)["']"""
                        r"""(?:\s*,\s*version\s*[:=]\s*["']([^"']+)["'])?""")
_ACCESSOR = re.compile(r"^(\w+\.(?:bundles\.)?[\w.]+?)(?:\.(?:get|asProvider)\(\))?[\s),]*$")   # libs.x, deps.y
# flavor `testing` / `debugger` bukan source set tes / debug: setelah awalan harus huruf besar atau habis
_DEV_PREFIX = re.compile(r"^(?:test|androidTest|testFixtures|debug)(?![a-z])")
_FIND_ACCESSOR = re.compile(r"""^(?P<head>\w+)\.find(?P<kind>Library|Bundle)\(\s*+["'](?P<alias>[\w.\-]+)["']\s*+\)"""
                            r"""(?:\.get\(\))?[\s),]*$""")
# kode convention plugin: `val bom = libs.findLibrary("x").get()` lalu `implementation(platform(bom))`
_LOCAL_FIND = re.compile(r"""\bval\s++(\w+)\s*+=\s*+(\w+\.find(?:Library|Bundle)\(\s*+["'][\w.\-]+["']\s*+\)(?:\.get\(\))?)""")
_VAR = re.compile(r"^\$\{?([A-Za-z_][\w.]*)\}?$")
_NAME_REF = re.compile(r"^([A-Za-z_][\w.]*)[\s)]*$")   # `Deps.retrofit`, `retrofitDep` (konstanta / val)
_KOTLIN_MODULE = re.compile(r"""^kotlin\s*\(\s*["']([\w\-]+)["']""")   # kotlin("stdlib") -> kotlin-stdlib
_EXPR_TAIL = re.compile(r"^\s*+(?:\+|\.[A-Za-z_])")   # string diikuti `+ ...` / `.replace(..)` = ekspresi
_CONCAT_VAR = re.compile(r"^\s*+\+\s*+([A-Za-z_][\w.]*+)(?![\w.(])\s*+(?:[),]|$)")   # `+ nama` lalu selesai
EXPRESSION = "versi dari ekspresi"
DYNAMIC_CONFIG = "<konfigurasi dinamis>"
MAX_BUNDLE = 200       # isi satu bundle catalog; lebih = tidak wajar, rujukannya muncul sebagai tak dikenali
_FORCE = re.compile(r"""^[ \t]*+(?:resolutionStrategy\.)?force[ \t]*+\(?[ \t]*+(["'].*)$""")   # force 'g:n:v'
FORCED = "versi dipaksa resolutionStrategy.force"
MAX_JOIN = 10   # satu dependensi tak wajar ditulis lebih dari ini
# nilai literal harus menutup pernyataan: `"4.0" + suffix` = ekspresi, tidak dibaca (bukan "4.0")
_VALUE_END = r"""(?=[ \t]*(?:[\n;}]|$))"""
_DEPENDENCIES_BLOCK = re.compile(rf"""(?P<string>{_STRING})|(?P<deps>\bdependencies[ \t\n]*+(?:\([ \t\n]*+\)[ \t\n]*+)?\{{)"""
                                 r"""|(?P<brace>[{}])""")
# force di blok ini (build file root) berlaku untuk semua modul; di tempat lain hanya untuk modul file itu
_ALL_PROJECTS_BLOCK = re.compile(rf"""(?P<string>{_STRING})|(?P<deps>\b(?:allprojects|subprojects)[ \t\n]*+\{{)"""
                                 r"""|(?P<brace>[{}])""")
_DEPENDENCIES_CALL = re.compile(r"^[ \t]*+(?:project\.)?dependencies\.")   # dependencies.add(..) di luar blok
_NOT_CONFIG = frozenset({"id", "alias", "version", "because", "namespace", "group", "name", "classpath", "println",
                         "print", "exclude", "logger", "require", "check"})


@dataclass(frozen=True)
class Dep:
    coord: str               # group:name
    version: str | None      # None = tak pasti (lihat `why`)
    scope: str
    location: str            # file (relatif root Gradle) tempat versi ditulis
    why: str | None = None   # alasan versi tak pasti
    # classpath alat build yang terpisah dari app: CLASSPATH (buildscript) / PLUGIN_BUILD (build file buildSrc,
    # build-logic). compileOnly / kapt / ksp bukan ini: mereka tercatat di gradle.lockfile app.
    tool: str | None = None


def _read(p: Path, root: Path) -> str:
    """Isi file teks repo. File di luar `root` (lewat symlink / `..`) tidak dibaca: repo tak tepercaya tidak boleh
    membuat scan membaca file lain di mesin, dan isinya tidak boleh masuk laporan."""
    try:
        return "" if skip_reason(p, root) else p.read_text(errors="replace")
    except OSError:
        return ""


def skip_reason(p: Path, root: Path) -> str | None:
    """Alasan file yang ada tidak dibaca (dilaporkan sebagai tak pasti, bukan dilewati diam-diam). None = dibaca."""
    if not gradle_project.inside(root, p):
        return "menunjuk ke luar repo"
    try:
        return None if not p.is_file() or p.stat().st_size <= MAX_FILE_BYTES else \
            f"lebih dari {MAX_FILE_BYTES // MB} MB"
    except OSError:
        return "tidak bisa dibuka"


def _skipped(p: Path, root: Path) -> list[Dep]:
    """Entri tak pasti untuk file build / script / lockfile yang ada tapi tidak dibaca."""
    reason = skip_reason(p, root)
    rel = p.relative_to(root).as_posix() if reason else ""
    return [Dep(rel[:MAX_SNIPPET], None, "unknown", rel, FILE_SKIPPED.format(reason))] if reason else []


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
    pairs += _map_values(text) + _reassignments(text)
    values: dict[str, set] = {}
    for k, v in pairs:
        values.setdefault(re.sub(r"^(?:project\.|rootProject\.)?ext\.", "", k), set()).add(v)
    flat = {k: next(iter(v)) for k, v in values.items() if len(v) == 1 and None not in v}
    return {k: _expand(k, v, flat) for k, v in flat.items()}


def _reassignments(text: str) -> list[tuple[str, str | None]]:
    """Penugasan ulang `v = "2.0"` / `v = hitung()` setelah `def v = "1.0"`: literal ikut dihitung (nilai ganda =
    dibuang), selain literal = None (nama itu tak terbaca). Tanpa ini `$v` terbaca 1.0 padahal nilainya berubah."""
    out = []
    for name, rhs in re.findall(r"""^[ \t]*+([A-Za-z_]\w*+)[ \t]*+=(?![=~])[ \t]*+([^\n]*)$""", text, re.M):
        lit = re.fullmatch(r"""["']([^"'$\n]*)["'][ \t;]*""", rhs)
        out.append((name, lit.group(1) if lit else None))
    return out


def _map_values(text: str) -> list[tuple[str, str]]:
    """Gaya Groovy lama: `deps.okhttp = "..."` dan map satu tingkat `ext.deps = [okhttp: "g:n:$ver"]` ->
    ("deps.okhttp", nilai). Map bersarang tidak dibaca (barisnya muncul sebagai tak dikenali)."""
    pairs = re.findall(r"""(?<![\w.])([A-Za-z_]\w*+(?:\.\w++)++)\s*+=\s*+["']([^"'\n]++)["']""" + _VALUE_END, text)
    for name, body in re.findall(r"""(?<![\w.])([A-Za-z_][\w.]*+)\s*+=\s*+\[([^\[\]]*+)\]""", text):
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
               for b, v in _table(data, "bundles").items() if isinstance(v, list) and len(v) <= MAX_BUNDLE}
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
        if _EXPR_TAIL.match(rest[m.end():]):   # version: "1.0" + x
            return [(f"{m.group(1)}:{m.group(2)}", None, EXPRESSION)]
        g, n, v = m.groups()
        var = None if v else _MAP_VERSION_VAR.match(rest[m.end():])
        return [_coord_version(g, n, "${" + var.group(1) + "}" if var else v, props)]
    if (k := _KOTLIN_MODULE.match(rest)):
        return [(f"org.jetbrains.kotlin:kotlin-{k.group(1)}", None, "versi mengikuti plugin Kotlin")]
    ref = _NAME_REF.match(rest)
    value = _lookup(ref.group(1), props) if ref else None
    return _literals(f'"{value}"', props) if value and _STRING_COORD.fullmatch(f'"{value}"') else []


def _string_coord(m: re.Match, rest: str, props: dict[str, str]) -> tuple[str, str | None, str | None]:
    """Koordinat string. Disambung / diolah lagi (`"g:n:1.0" + x`, `"g:n:" + v + "-SNAPSHOT"`, `.replace(..)`)
    = versi dari ekspresi, tidak ditebak. Hanya `"g:n:" + versiVar` (berdiri sendiri) yang dicari nilainya."""
    g, n, v = m.groups()
    tail = rest[m.end():]
    if not _EXPR_TAIL.match(tail):
        return _coord_version(g, n, v, props)
    var = _CONCAT_VAR.match(tail)
    if var and not v:
        return _coord_version(g, n, "${" + var.group(1) + "}", props)
    return f"{g}:{n}", None, EXPRESSION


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
        # kurung belum ditutup, atau Groovy `implementation 'a:b:1',` yang berlanjut ke baris berikutnya
        while (balance > 0 or (head and line.rstrip().endswith(","))) and i < len(lines) and joined < MAX_JOIN:
            line, balance, i, joined = f"{line} {lines[i].strip()}", balance + _paren_balance(lines[i]), i + 1, joined + 1
        out.append(line)
    return "\n".join(out)


def _unreadable(config: str, rest: str, scope: str, rel: str) -> Dep:
    """Baris tak dikenali untuk laporan. Isi string disamarkan: baris build file bisa memuat secret / URL berkredensial,
    dan laporan dibagikan ke tim. Bentuk pemanggilannya cukup untuk menemukan barisnya."""
    masked = re.sub(_STRING, '"…"', rest).rstrip(") ")
    snippet = "".join(c for c in f"{config}: {masked}" if c.isprintable())[:MAX_SNIPPET]
    return Dep(snippet, None, scope, rel, UNREADABLE)


def _dependency_stmt(stmt: str, in_buildscript: bool) -> tuple[str, str, str] | None:
    """(konfigurasi, scope, sisa) bila pernyataan ini baris dependensi. Blok (`ksp {`) dan properti
    (`renderscriptTargetApi = 26`, `testImplementation.exclude`) bukan baris dependensi."""
    split = _split_stmt(stmt)
    if split is None:
        return None
    config, rest = split
    scope = "unknown" if config == DYNAMIC_CONFIG else config_scope(config) or _custom_config_scope(config, rest)
    if scope is None or (config == "classpath" and not in_buildscript) or not rest or rest[0] in ".=":
        return None
    return config, scope, rest


def _split_stmt(stmt: str) -> tuple[str, str] | None:
    """(nama konfigurasi, sisa): `add("implementation", ...)` atau `implementation(...)` / `"implementation"(...)`."""
    if (add := _ADD_CALL.match(stmt)):
        return add.group(1) or DYNAMIC_CONFIG, add.group(2).strip()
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
    tool = CLASSPATH if config == "classpath" else None
    if rest.startswith(_NOT_MAVEN):   # modul / file lokal; string Maven sesudahnya tetap dibaca
        return [Dep(c, v, scope, bf.rel, w, tool) for c, v, w in
                (_string_coord(x, rest, bf.props) for x in _STRING_COORD.finditer(rest))]
    found = _literals(rest, bf.props)
    if not found:
        return [_unreadable(config, rest, scope, bf.rel)]
    where = _origin(rest, bf.origins) or bf.rel
    return [Dep(coord, version, scope, where, why, tool) for coord, version, why in found]


def _find_as_accessor(rest: str, cat: Catalog) -> str:
    """`libs.findLibrary("x").get()` (kode convention plugin) -> `libs.x`; bentuk lain dikembalikan apa adanya."""
    find = _FIND_ACCESSOR.match(rest)
    if not find:
        return rest
    head, kind, alias = find.group("head"), find.group("kind"), find.group("alias")
    head = head if head in cat.names else gradle_sources.DEFAULT_CATALOG
    return f"{head}.{'bundles.' if kind == 'Bundle' else ''}{_norm_alias(alias)}"


def _catalog_keys(rest: str, cat: Catalog) -> list[str] | None:
    """Kunci library catalog yang dirujuk (`libs.x`, `libs.bundles.y`, `deps.z`). None = bukan rujukan catalog
    yang ada (mis. `libs` map Groovy, alias yang tidak ada): diteruskan ke pembaca biasa, tidak dibuang."""
    acc = _ACCESSOR.match(_find_as_accessor(rest, cat))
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
    return _block_spans(text, _DEPENDENCIES_BLOCK)


def _block_spans(text: str, pattern: re.Pattern) -> list[tuple[int, int]]:
    """Rentang isi blok yang dibuka oleh grup `deps` di `pattern` (kurung kurawal di dalam string dilewati)."""
    spans, stack = [], []
    for m in pattern.finditer(text):
        if m.group("deps"):
            stack.append((True, m.end()))
        elif m.group("brace") == "{":
            stack.append((False, m.start()))
        elif m.group("brace") and stack:
            is_deps, start = stack.pop()
            if is_deps:
                spans.append((start, m.start()))
    spans += [(start, len(text)) for is_deps, start in stack if is_deps]   # blok tak ditutup
    return _merge_spans(spans)


def _merge_spans(spans: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """Rentang bersarang / bertumpuk digabung dan diurutkan: pencarian per pernyataan cukup bisect."""
    merged: list[tuple[int, int]] = []
    for a, b in sorted(spans):
        if merged and a <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(b, merged[-1][1]))
        else:
            merged.append((a, b))
    return merged


def _in_spans(pos: int, spans: list[tuple[int, int]], starts: list[int]) -> bool:
    i = bisect.bisect_right(starts, pos) - 1
    return i >= 0 and pos < spans[i][1]


def _module_deps(text: str, bf: BuildFile, cat: Catalog) -> tuple[list[Dep], dict[str, str]]:
    """(dependensi literal + baris tak dikenali, alias catalog -> scope) dari blok dependencies satu build file."""
    deps, used = [], {}
    text = join_open_parens(strip_comments(text))
    in_buildscript = re.search(r"\bbuildscript\s*\{", text) is not None
    spans = dependency_spans(text)
    starts = [a for a, _ in spans]
    local = dict(_LOCAL_FIND.findall(text))
    for m in _STATEMENT.finditer(text):
        stmt = m.group(0)
        if not _in_spans(m.start(), spans, starts):
            if not _DEPENDENCIES_CALL.match(stmt):
                continue
            stmt = _DEPENDENCIES_CALL.sub("", stmt)   # dependencies.add("api", ..) / dependencies.implementation(..)
        parsed = _dependency_stmt(stmt, in_buildscript)
        if parsed is None:
            continue
        config, scope, rest = parsed
        rest = local.get(rest.rstrip("), "), rest)
        if (keys := _catalog_keys(rest, cat)) is not None:
            for a in keys:
                used[a] = max(scope, used.get(a, scope), key=SCOPE_RANK.__getitem__)
                if config == "classpath":
                    used[TOOL_KEY + a] = scope
            continue
        deps += _rest_deps(config, scope, rest, bf)
    return deps, used


def _origin(rest: str, origins: dict[str, str]) -> str | None:
    """File tempat nama yang dirujuk baris ini ditulis (`Deps.x`, `${Versions.x}`, `$okhttpVersion`): di situ
    versi diubah saat perbaikan. None = tidak merujuk nama yang diketahui."""
    for name in re.findall(r"[A-Za-z_][\w.]*", rest):
        if (hit := _lookup(name, origins)) is not None:
            return hit
    return None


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


@dataclass(frozen=True)
class Scan:
    """Konteks baca satu repo: catalog, konstanta buildSrc, script yang di-apply root, force untuk semua modul,
    dan modul yang memakai gradle.lockfile (versinya diambil dari lockfile saja)."""
    root: Path
    cat: Catalog
    consts: dict
    root_scripts: list
    global_forced: list
    locked: frozenset        # folder modul yang punya gradle.lockfile terbaca
    lock_coords: frozenset   # group:name yang tercatat di lockfile mana pun
    lock_versions: frozenset = frozenset()   # (group:name, versi) yang tercatat di lockfile mana pun
    buildscript_coords: frozenset = frozenset()   # group:name di buildscript-gradle.lockfile root

    def keep_when_locked(self, d: Dep) -> bool:
        """Lockfile menggantikan versi tertulis untuk library yang tercatat di lockfile (termasuk compileOnly, kapt,
        ksp). Yang tidak tercatat dan entri "tidak dicek" tetap dicantumkan. Classpath alat build yang terpisah
        (buildscript, build file buildSrc/build-logic) tidak tercatat di lockfile app: dibuang hanya bila versinya
        persis sama (okhttp 3.0.0 di buildSrc tetap dicek walau lockfile app berisi okhttp 4.12.0)."""
        if _not_read(d):
            return True
        if d.tool:
            return (d.coord, d.version) not in self.lock_versions
        return d.coord not in self.lock_coords

    def drop_by_buildscript_lock(self, d: Dep) -> bool:
        """buildscript classpath root: versinya dari buildscript-gradle.lockfile bila library-nya tercatat di sana."""
        return d.tool == CLASSPATH and d.coord in self.buildscript_coords


def _module_files(scan: Scan, d: Path) -> tuple[list[Dep], dict[str, str]]:
    """(dependensi modul `d` dari build file + script-nya, alias catalog yang dipakai). Script yang di-apply
    beberapa modul diproses untuk tiap modul (force di dalamnya berlaku di masing-masing). Force di modul ini hanya
    berlaku untuk modul ini. Modul berlockfile: versi dari lockfile, yang tertulis dilewati kecuali alat build."""
    bf = gradle_project._build_file(d)
    if not bf:
        return [], {}
    root = scan.root
    scripts, unreadable = gradle_sources.script_tree(root, bf)
    base = _sources(root, d, scan.consts, list(dict.fromkeys([*scan.root_scripts, *scripts])))
    deps, forced, used = [], [], {}
    for f in dict.fromkeys((bf, *scripts)):
        if (skipped := _skipped(f, root)):
            deps += skipped
            continue
        rel, text = f.relative_to(root).as_posix(), _read(f, root)
        found, aliases = _module_deps(text, replace(base, rel=rel), scan.cat)
        local, _ = _forced(text, replace(base, rel=rel), is_root=d == root)
        deps, forced = deps + found, forced + local
        used.update({a: max(s, used.get(a, s), key=SCOPE_RANK.__getitem__) for a, s in aliases.items()})
    deps += [Dep(f"apply from: {u}"[:MAX_SNIPPET], None, "unknown", bf.relative_to(root).as_posix(),
                 SCRIPT_UNREADABLE) for u in unreadable]
    return _finish_module(scan, d, deps, forced), used


def _finish_module(scan: Scan, d: Path, deps: list[Dep], forced: list[Dep]) -> list[Dep]:
    """Classpath root ikut buildscript-gradle.lockfile; modul berlockfile ikut lockfile; selain itu force diterapkan."""
    if d == scan.root:
        deps = [x for x in deps if not scan.drop_by_buildscript_lock(x)]
    if d in scan.locked:
        return [x for x in deps if scan.keep_when_locked(x)]
    return _apply_forced(deps, forced + scan.global_forced)


def _global_forced(root: Path, root_scripts: list[Path], consts: dict) -> list[Dep]:
    """Force di `allprojects { }` / `subprojects { }` build file root (dan script yang di-apply root)."""
    root_bf = gradle_project._build_file(root)
    out = []
    for f in ([root_bf] if root_bf else []) + root_scripts:
        base = _sources(root, root, consts, root_scripts)
        out += _forced(_read(f, root), replace(base, rel=f.relative_to(root).as_posix()), is_root=True)[1]
    return out


def _catalog_tool(alias: str, used: dict[str, str]) -> str | None:
    """Alias catalog yang dipakai HANYA oleh classpath alat build (buildscript, build file buildSrc/build-logic)."""
    return PLUGIN_BUILD if TOOL_KEY + alias in used and used.get(alias) == "build" else None


def _not_read(d: Dep) -> bool:
    """Entri "tidak dicek" (baris / file / script / modul tak terbaca): tetap dilaporkan walau ada lockfile.
    Bukan termasuk versi dari BOM / variabel, yang versinya memang ada di lockfile."""
    return bool(d.why) and d.why.endswith("tidak dicek")


def _new_scan(root: Path, locked: list[Dep], locks: list[Path]) -> Scan:
    cat, consts = catalog(root), buildsrc_constants(root)
    root_bf = gradle_project._build_file(root)
    root_scripts = gradle_sources.script_tree(root, root_bf)[0] if root_bf else []
    return Scan(root, cat, consts, root_scripts, _global_forced(root, root_scripts, consts),
                frozenset(p.parent for p in locks), frozenset(d.coord for d in locked),
                frozenset((d.coord, d.version) for d in locked),
                frozenset(d.coord for d in locked if d.location == BUILDSCRIPT_LOCKFILE))


def _declared_deps(root: Path, dirs: list[Path], locked: list[Dep], locks: list[Path], complete: bool) -> list[Dep]:
    """Dependensi yang ditulis di build file dan script yang di-apply + version catalog (pemakaian dari build file /
    build-logic). Yang tidak terbaca masuk sebagai tak pasti. Cakupan lockfile lengkap: versi dari catalog / BOM /
    convention plugin diganti lockfile, kecuali alat build yang tidak tercatat di lockfile."""
    scan = _new_scan(root, locked, locks)
    cat = scan.cat
    shared, used = convention_deps(root, cat, scan.consts)
    modules: list[Dep] = []
    for d in dirs:
        found, aliases = _module_files(scan, d)
        modules += found
        used.update({a: max(s, used.get(a, s), key=SCOPE_RANK.__getitem__) for a, s in aliases.items()})
    shared += _apply_forced([Dep(coord, version, used.get(alias, "unknown"), rel, why, _catalog_tool(alias, used))
                             for alias, (coord, version, why, rel) in cat.libs.items()], scan.global_forced)
    if complete:   # catalog / convention dipakai bersama: versi yang tercatat di lockfile app menggantikannya
        shared = [x for x in shared if scan.keep_when_locked(x)]
    return list(cat.problems) + modules + shared


def _forced(text: str, bf: BuildFile, is_root: bool = False) -> tuple[list[Dep], list[Dep]]:
    """`resolutionStrategy { force 'g:n:v' }`: (berlaku untuk modul file ini, berlaku untuk semua modul). Yang
    semua modul hanya force di build file root di dalam `allprojects { }` / `subprojects { }`."""
    text = join_open_parens(strip_comments(text))
    spans = _block_spans(text, _ALL_PROJECTS_BLOCK) if is_root else []
    starts = [a for a, _ in spans]
    local, everywhere = [], []
    for m in _STATEMENT.finditer(text):
        if not (f := _FORCE.match(m.group(0))):
            continue
        found = [Dep(c, v, "unknown", bf.rel, FORCED) for c, v, w in
                 (_string_coord(x, f.group(1), bf.props) for x in _STRING_COORD.finditer(f.group(1))) if not w]
        (everywhere if _in_spans(m.start(), spans, starts) else local).extend(found)
    return local, everywhere


def _apply_forced(deps: list[Dep], forced: list[Dep]) -> list[Dep]:
    """Versi `force` menggantikan versi yang ditulis untuk library yang sama di `deps` (lokasi menunjuk ke
    `force`). Library yang hanya di-force (mungkin library turunan) tetap dicek dengan scope tak diketahui."""
    by_coord = {d.coord: d for d in forced}
    out = [replace(d, version=by_coord[d.coord].version, location=by_coord[d.coord].location)
           if d.coord in by_coord and d.why is None else d for d in deps]
    declared = {d.coord for d in out}
    return out + [replace(f, why=None) for c, f in by_coord.items() if c not in declared]


def _locked_deps(root: Path, dirs: list[Path]) -> tuple[list[Dep], list[Path]]:
    """(library dari lockfile + lockfile yang tidak terbaca, lockfile yang benar-benar dibaca). Lockfile yang tidak
    dibaca tidak boleh membuat cakupan tertulis "lengkap"."""
    present = [d / LOCKFILE for d in dirs if (d / LOCKFILE).is_file()]
    deps = [x for p in present for x in _skipped(p, root)]
    locks = [p for p in present if not skip_reason(p, root)]
    deps += [x for p in locks for x in lockfile_deps(p, root)]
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
    declared = _declared_deps(root, dirs, locked, locks, complete)
    unresolved = [Dep(m if m == gradle_project.DYNAMIC_PROJECT_DIR else f"modul {m}", None, "unknown",
                      "settings.gradle", MODULE_DIR_UNREADABLE) for m in gradle_project.custom_module_dirs(root)[1]]
    exact, uncertain = _split_exact(_merge(declared + locked + unresolved))
    return {"coverage": "lockfile" if complete else "direct",
            "lockfiles": [p.relative_to(root).as_posix() for p in locks], "deps": exact, "uncertain": uncertain}


def _split_exact(deps: list[Dep]) -> tuple[list[Dep], list[Dep]]:
    """(versi pasti, tak pasti). Versi berbentuk rentang / dinamis (`1.+`) diberi alasan."""
    exact = [d for d in deps if maven_version.is_exact(d.version)]
    rest = [d if d.why else replace(d, why=f"versi bukan angka pasti ({d.version})")
            for d in deps if not maven_version.is_exact(d.version)]
    return exact, rest
