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

import gradle_project
import maven_version

SCOPE_RANK = {"apk": 3, "unknown": 2, "dev": 1, "build": 0}
SCOPE_LABEL = {"apk": "ikut APK", "unknown": "pemakaian tak terlihat, dianggap ikut APK",
               "dev": "tes / debug", "build": "alat build"}
SCOPE_NOTE = {"dev": "Library tes / debug: tidak ikut APK rilis, tetapi ikut APK debug bila APK itu dibagikan ke "
                     "tester atau klien.",
              "build": "Alat build: tidak ikut APK. Yang terancam mesin build / CI, yang bisa dipakai menyisipkan kode "
                       "ke APK atau mencuri kunci rilis."}
UNREADABLE = "baris dependensi tidak dikenali, library ini tidak dicek"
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
_DEP_STMT = re.compile(r"""^[ \t]*(?:["'](?P<quoted>\w+)["'](?=\()|(?P<bare>\w+))[ \t]*\(?[ \t]*"""
                       r"""(?:(?:enforcedP|p)latform[ \t]*\([ \t]*)?(?P<rest>.*)$""")
_STRING = r""""(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'"""
# pemisah pernyataan di luar string; string utuh dipertahankan (isi `${x}` tidak terpotong)
_STATEMENT = re.compile(rf"""(?:{_STRING}|[^;{{}}\n"'])+""")
_COMMENT_OUTSIDE_STRING = re.compile(rf"""({_STRING})|//[^\n]*|/\*.*?\*/""", re.S)
_BLOCK_SPLIT = re.compile(rf"({_STRING})|([{{}};])")
_STRING_COORD = re.compile(rf"""["']{_COORD}(?::([^"'@:]*))?(?::[^"'@]*)?(?:@\w+)?["']""")
_MAP_COORD = re.compile(r"""group\s*[:=]\s*["']([\w.\-]+)["']\s*,\s*name\s*[:=]\s*["']([\w.\-]+)["']"""
                        r"""(?:\s*,\s*version\s*[:=]\s*["']([^"']+)["'])?""")
_ACCESSOR = re.compile(r"^libs\.((?:bundles\.)?[\w.]+?)(?:\.(?:get|asProvider)\(\))?[\s)]*$")
# flavor `testing` / `debugger` bukan source set tes / debug: setelah awalan harus huruf besar atau habis
_DEV_PREFIX = re.compile(r"^(?:test|androidTest|testFixtures|debug)(?![a-z])")
_FIND_LIBRARY = re.compile(r"""find(Library|Bundle)\s*\(\s*["']([\w.\-]+)["']\s*\)""")
_VAR = re.compile(r"^\$\{?([A-Za-z_][\w.]*)\}?$")
_NAME_REF = re.compile(r"^([A-Za-z_][\w.]*)[\s)]*$")   # `Deps.retrofit`, `retrofitDep` (konstanta / val)
_KOTLIN_MODULE = re.compile(r"""^kotlin\s*\(\s*["']([\w\-]+)["']""")   # kotlin("stdlib") -> kotlin-stdlib
_CONCAT = re.compile(r"^\s*\+\s*(?:([A-Za-z_][\w.]*)(?![\w.(]))?")   # `+ nama` saja; `+ f()` = ekspresi
MAX_JOIN = 10   # satu dependensi tak wajar ditulis lebih dari ini


@dataclass(frozen=True)
class Dep:
    coord: str               # group:name
    version: str | None      # None = tak pasti (lihat `why`)
    scope: str
    location: str            # file (relatif root Gradle) tempat versi ditulis
    why: str | None = None   # alasan versi tak pasti


def _read(p: Path) -> str:
    try:
        return p.read_text(errors="replace") if p.is_file() and p.stat().st_size <= MAX_FILE_BYTES else ""
    except OSError:
        return ""


def strip_comments(text: str) -> str:
    """Buang komentar `//` dan `/* */` di luar string (`"https://..."`, `"**/*.jar"` tetap utuh)."""
    return _COMMENT_OUTSIDE_STRING.sub(lambda m: m.group(1) or "", text)


def _is_dev_config(c: str) -> bool:
    return "Test" in c or bool(_DEV_PREFIX.match(c))


def config_scope(config: str) -> str | None:
    """Pemakaian dari nama konfigurasi Gradle. None = bukan konfigurasi dependensi (namespace, id, ...)."""
    low = config.lower()
    if low.startswith(("ksp", "kapt")) or low.endswith(("annotationprocessor", "compileonly", "compileonlyapi",
                                                         "lintchecks", "lintpublish", "classpath")) or low == "detektplugins":
        return "build"
    if not low.endswith(("implementation", "api", "runtimeonly", "corelibrarydesugaring")):
        return None
    return "dev" if _is_dev_config(config) else "apk"


def property_sources(root: Path, module_dir: Path | None = None) -> dict[str, tuple[str, str]]:
    """nama -> (nilai, file relatif root tempat nilai ditulis). gradle.properties, lalu `val/def x = "..."`,
    `ext.x = "..."`, `extra["x"] = "..."` di build file root dan modul (modul menimpa root). Bukan evaluasi Gradle."""
    out: dict[str, tuple[str, str]] = {}
    for d in dict.fromkeys(x for x in (root, module_dir) if x is not None):
        rel_props = (d / PROPERTIES).relative_to(root).as_posix()
        for line in _read(d / PROPERTIES).splitlines():
            k, sep, v = line.partition("=")
            if sep and not k.lstrip().startswith(("#", "!")):
                out[k.strip()] = (v.strip(), rel_props)
        bf = gradle_project._build_file(d)
        if bf:
            rel = bf.relative_to(root).as_posix()
            out.update({k: (v, rel) for k, v in _build_file_values(strip_comments(_read(bf))).items()})
    return out


def properties(root: Path, module_dir: Path | None = None) -> dict[str, str]:
    """Nilai dari `property_sources` saja (dipakai membaca applicationId variabel)."""
    return {k: v for k, (v, _) in property_sources(root, module_dir).items()}


def _build_file_values(text: str) -> dict[str, str]:
    """Nilai literal di satu build file. Nama yang diberi dua nilai berbeda (mis. `val id` di dua flavor)
    dibuang: lebih baik tak terbaca daripada mengambil nilai dari tempat yang salah."""
    pairs = [m.groups() for m in re.finditer(
        r"""(?:\b(?:val|var|def|String)\s+|\bext\.|\bextra\[\s*["']|\bset\(\s*["'])"""
        r"""([A-Za-z_]\w*)["']?\s*\]?\s*[=,]\s*["']([^"'$\n]+)["']""", text)]
    for block in re.findall(r"\bext\s*\{([^{}]*)\}", text):
        pairs += re.findall(r"""^\s*([A-Za-z_]\w*)\s*=\s*["']([^"'$\n]+)["']""", block, re.M)
    values: dict[str, set] = {}
    for k, v in pairs:
        values.setdefault(k, set()).add(v)
    return {k: next(iter(v)) for k, v in values.items() if len(v) == 1}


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


def catalog(root: Path) -> tuple[dict[str, tuple[str, str | None, str | None]], dict[str, list[str]]]:
    """(alias -> (group:name, versi, alasan tak pasti), bundle -> [alias]); alias dinormalisasi seperti accessor."""
    versions = gradle_project._catalog_table(root, "versions")
    libs = {_norm_alias(alias): (coord, *_catalog_version(spec, versions))
            for alias, spec in gradle_project._catalog_table(root, "libraries").items()
            if (coord := _catalog_coord(spec))}
    bundles = {_norm_alias(b): [_norm_alias(a) for a in v if isinstance(a, str)]
               for b, v in gradle_project._catalog_table(root, "bundles").items() if isinstance(v, list)}
    return libs, bundles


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
    add = _ADD_CALL.match(stmt)
    m = None if add else _DEP_STMT.match(stmt)
    if not (add or m):
        return None
    config, rest = (add.group(1), add.group(2).strip()) if add else (m.group("quoted") or m.group("bare"),
                                                                    m.group("rest").strip())
    scope = config_scope(config)
    if scope is None or (config == "classpath" and not in_buildscript) or not rest or rest[0] in ".=":
        return None
    return config, scope, rest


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


def _module_deps(text: str, bf: BuildFile, libs: dict, bundles: dict) -> tuple[list[Dep], dict[str, str]]:
    """(dependensi literal + baris tak dikenali, alias catalog -> scope) dari satu build file."""
    deps, used = [], {}
    text = join_open_parens(strip_comments(text))
    in_buildscript = re.search(r"\bbuildscript\s*\{", text) is not None
    for stmt in _STATEMENT.findall(text):
        parsed = _dependency_stmt(stmt, in_buildscript)
        if parsed is None:
            continue
        config, scope, rest = parsed
        if (acc := _ACCESSOR.match(rest)):
            name = acc.group(1)
            for a in (bundles.get(name[len("bundles."):], []) if name.startswith("bundles.") else [name]):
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
        for k, v in _object_vals(strip_comments(_read(p))):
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
            text = _read(p)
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


def lockfile_deps(path: Path, rel: str, scope_override: str | None = None) -> list[Dep]:
    """Baris `group:name:versi=konfigurasi,...` gradle.lockfile; `empty=...` dilewati."""
    out = []
    for line in _read(path).splitlines():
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


def _declared_deps(root: Path, dirs: list[Path]) -> list[Dep]:
    """Dependensi yang ditulis di build file (literal) + version catalog (pemakaian dari build file / build-logic)."""
    libs, bundles = catalog(root)
    deps: list[Dep] = []
    used = _convention_used(root)
    consts = buildsrc_constants(root)
    for d in dirs:
        bf = gradle_project._build_file(d)
        if not bf:
            continue
        sources = {**consts, **property_sources(root, d)}
        build = BuildFile(bf.relative_to(root).as_posix(), {k: v for k, (v, _) in sources.items()},
                          {k: f for k, (_, f) in sources.items()})
        found, aliases = _module_deps(_read(bf), build, libs, bundles)
        deps += found
        for a, s in aliases.items():
            used[a] = max(s, used.get(a, s), key=SCOPE_RANK.__getitem__)
    return deps + [Dep(coord, version, used.get(alias, "unknown"), gradle_project.CATALOG, why)
                   for alias, (coord, version, why) in libs.items()]


def _locked_deps(root: Path, dirs: list[Path]) -> tuple[list[Dep], list[Path]]:
    locks = [d / LOCKFILE for d in dirs if (d / LOCKFILE).is_file()]
    deps = [x for p in locks for x in lockfile_deps(p, p.relative_to(root).as_posix())]
    if (root / BUILDSCRIPT_LOCKFILE).is_file():
        deps += lockfile_deps(root / BUILDSCRIPT_LOCKFILE, BUILDSCRIPT_LOCKFILE, "build")
    return deps, locks


def collect(project: gradle_project.Project) -> dict:
    """Library repo Gradle. `coverage` = "lockfile" (termasuk library turunan) atau "direct" (hanya library langsung):
    lengkap bila modul app (repo library: semua modul) punya gradle.lockfile."""
    root = project.root
    dirs = list(dict.fromkeys([root, *(_module_dir(root, m) for m in project.modules)]))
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


def _check_scopes() -> None:
    table = {"implementation": "apk", "api": "apk", "runtimeOnly": "apk", "prodImplementation": "apk",
             "releaseApi": "apk", "coreLibraryDesugaring": "apk", "testImplementation": "dev",
             "androidTestImplementation": "dev", "testDemoImplementation": "dev", "debugImplementation": "dev",
             "kspTest": "build", "ksp": "build", "kapt": "build", "annotationProcessor": "build",
             "compileOnly": "build", "lintChecks": "build", "classpath": "build", "compileOnlyApi": "build",
             "testingImplementation": "apk", "debuggerImplementation": "apk", "testingReleaseApi": "apk",
             "namespace": None, "id": None, "alias": None, "buildConfigField": None}
    for config, scope in table.items():
        assert config_scope(config) == scope, (config, config_scope(config), scope)
    assert _lock_scope("releaseRuntimeClasspath,debugRuntimeClasspath") == "apk"
    assert _lock_scope("debugRuntimeClasspath,debugUnitTestRuntimeClasspath") == "dev"
    assert _lock_scope("kapt,lintClassPath") == "build"
    # nama konfigurasi dari gradle.lockfile asli (Gradle 9.6, AGP 8): hanya releaseRuntimeClasspath = ikut APK rilis
    for configs, scope in (("debugCompileClasspath,releaseCompileClasspath,releaseRuntimeClasspath", "apk"),
                           ("debugAndroidTestRuntimeClasspath,debugUnitTestRuntimeClasspath", "dev"),
                           ("androidLintTool,kotlin-extension,kotlinCompilerClasspath", "build"),
                           ("kotlinCompilerPluginClasspathRelease,releaseLintChecksClasspath", "build"),
                           ("unified-test-platform-gradle-work-action", "build"), ("releaseCompileClasspath", "build")):
        assert _lock_scope(configs) == scope, (configs, _lock_scope(configs))


CATALOG_FIXTURE = """[versions]
okhttp = "4.9.0"
[libraries]
okhttp = { module = "com.squareup.okhttp3:okhttp", version.ref = "okhttp" }
guava = "com.google.guava:guava:31.0.1-android"
jsoup = { group = "org.jsoup", name = "jsoup", version = { strictly = "1.15.1" } }
compose-ui = { module = "androidx.compose.ui:ui" }
junit = "junit:junit:4.12"
agp = "com.android.tools.build:gradle:8.5.0"
coroutines = "org.jetbrains.kotlinx:kotlinx-coroutines-android:1.8.0"
rusak = 5
[bundles]
net = ["okhttp", "guava"]
"""

APP_FIXTURE = """plugins { id("com.android.application") }
val commonsVer = "2.5"
dependencies {
    implementation(libs.bundles.net)
    implementation(platform("androidx.compose:compose-bom:2024.01.00"))
    implementation(libs.compose.ui)
    debugImplementation(libs.jsoup)
    testImplementation(libs.junit)
    implementation("commons-io:commons-io:$commonsVer")
    implementation "org.bouncycastle:bcprov-jdk15on:${bcVer}"
    implementation group: 'org.json', name: 'json', version: '20180130'
    implementation("com.example:dinamis:1.+")
    // implementation("com.example:dikomentari:1.0")
    implementation(project(":core"))
    ksp("com.google.dagger:hilt-compiler:2.50")
}
"""


def _check_collect() -> None:
    import tempfile
    with tempfile.TemporaryDirectory() as t:
        r = Path(t)
        (r / "settings.gradle.kts").write_text('include(":app")\n')
        (r / "gradle").mkdir()
        (r / gradle_project.CATALOG).write_text(CATALOG_FIXTURE)
        (r / "app").mkdir()
        (r / "app/build.gradle.kts").write_text(APP_FIXTURE)
        (r / "build-logic/convention/src/main/kotlin").mkdir(parents=True)
        (r / "build-logic/convention/build.gradle.kts").write_text("dependencies { compileOnly(libs.agp) }\n")
        (r / "build-logic/convention/src/main/kotlin/Android.kt").write_text(
            'add("implementation", libs.findLibrary("coroutines").get())\n')
        res = collect(gradle_project.detect(r))
        got = {(d.coord.split(":")[1], d.version, d.scope) for d in res["deps"]}
        want = {("okhttp", "4.9.0", "apk"), ("guava", "31.0.1-android", "apk"), ("jsoup", "1.15.1", "dev"),
                ("junit", "4.12", "dev"), ("commons-io", "2.5", "apk"), ("json", "20180130", "apk"),
                ("compose-bom", "2024.01.00", "apk"), ("hilt-compiler", "2.50", "build"),
                ("gradle", "8.5.0", "build"), ("kotlinx-coroutines-android", "1.8.0", "apk")}
        assert got == want, (got ^ want)
        unc = {d.coord.split(":")[1]: d.why for d in res["uncertain"]}
        assert set(unc) == {"ui", "bcprov-jdk15on", "dinamis"}, unc
        assert "BOM" in unc["ui"] and "bcVer" in unc["bcprov-jdk15on"], unc
        assert res["coverage"] == "direct" and not res["lockfiles"]
        loc = {d.coord.split(":")[1]: d.location for d in res["deps"]}
        assert loc["okhttp"] == gradle_project.CATALOG and loc["commons-io"] == "app/build.gradle.kts", loc
        (r / "gradle.properties").write_text("bcVer=1.70\n")
        assert ("org.bouncycastle:bcprov-jdk15on", "1.70") in {(d.coord, d.version) for d in collect(
            gradle_project.detect(r))["deps"]}, "variabel dari gradle.properties"
        (r / "app" / LOCKFILE).write_text(
            "# lockfile\ncom.squareup.okio:okio:2.8.0=debugRuntimeClasspath,releaseRuntimeClasspath\n"
            "org.hamcrest:hamcrest-core:1.3=debugUnitTestRuntimeClasspath\nempty=annotationProcessor\n")
        res = collect(gradle_project.detect(r))
        assert res["coverage"] == "lockfile" and res["lockfiles"] == ["app/gradle.lockfile"], res["coverage"]
        assert {("okio", "apk"), ("hamcrest-core", "dev")} <= {(d.coord.split(":")[1], d.scope) for d in res["deps"]}


HOSTILE_SIZE = 40_000   # regex kuadratik makan puluhan detik di ukuran ini; linear < 0,1 detik


def _check_notations() -> None:
    """Bentuk penulisan lain + input tak tepercaya (review FEI-151)."""
    import time
    text = ('dependencies { implementation("a:one:1") }\n'
            'implementation("a:two:2"); implementation("a:three:3")\n'
            "implementation 'a:four:4', 'a:five:5'\n"
            '"implementation"("a:six:6")\n'
            'implementation(fileTree(mapOf("dir" to "libs", "include" to listOf("**/*.jar"))))\n'
            'implementation("a:seven:7")\n/* komentar */\n'
            'implementation("a:eight:${v}") { exclude(group = "x") }\n'
            'implementation(libs.nine.asProvider())\n')
    deps, used = _module_deps(text, BuildFile("app/build.gradle.kts", {"v": "8"}), {}, {})
    assert [(d.coord.split(":")[1], d.version) for d in deps] == [
        ("one", "1"), ("two", "2"), ("three", "3"), ("four", "4"), ("five", "5"), ("six", "6"), ("seven", "7"),
        ("eight", "8")], deps
    assert used == {"nine": "apk"}, used
    assert _build_file_values('val a = "1"\nflavor { val a = "2" }\nval b = "3"') == {"b": "3"}, "nilai ganda dibuang"
    for hostile in ("\n" * HOSTILE_SIZE + "x", "implementation(libs.a" + " " * HOSTILE_SIZE + "x"):
        start = time.monotonic()
        _module_deps(hostile, BuildFile("b", {}), {}, {})
        assert time.monotonic() - start < 1, "regex tidak boleh kuadratik pada input tak tepercaya"


BUILDSRC_FIXTURE = """object Versions {
    const val retrofit = "2.9.0"
    const val okhttp = "4.9.0"
}
object Deps {
    const val retrofit = "com.squareup.retrofit2:retrofit:${Versions.retrofit}"
    object Square {
        val okhttp = "com.squareup.okhttp3:okhttp:${Versions.okhttp}"
    }
    const val leak = "com.squareup.leakcanary:leakcanary-android:$leakVersion"
    private const val leakVersion = "2.12"
    const val ganda = "a:b:1"
}
object Lain { const val ganda = "a:b:2" }
"""

LEGACY_APP = """dependencies {
    implementation(Deps.retrofit)
    implementation Deps.Square.okhttp
    debugImplementation(Deps.leak)
    implementation(
        "com.google.code.gson:gson:2.8.5"
    )
    implementation("io.reactivex.rxjava2:rxjava:" + rxVersion)
    implementation("io.reactivex.rxjava2:rxandroid:" + versions.rx.get())
    implementation(kotlin("stdlib"))
    implementation(Deps.tidakAda)
    implementation(compose.runtime)
    implementation(project(":core"))
    implementation(files("libs/x.aar"))
}
"""


SCOPING_FIXTURE = """object V { const val x = "2" }
object A {
    object V { const val x = "1" }
    const val d = "g:inner:${V.x}"
    const val v = "1"
    const val e = "g:rel:$v"
    fun f() { val v = "9" }
}
const val v = "9"
"""


def _check_buildsrc_scoping() -> None:
    """Rujukan dicari dari objek terdalam dulu; `val` lokal di fungsi dan objek satu baris (review FEI-151)."""
    consts = {k: _expand(k, v, dict(_object_vals(SCOPING_FIXTURE))) for k, v in _object_vals(SCOPING_FIXTURE)}
    assert consts["A.d"] == "g:inner:1" and consts["A.e"] == "g:rel:1" and consts["V.x"] == "2", consts
    assert "A.f.v" not in consts and "A.v" in consts, "val lokal di fun bukan konstanta objek"
    deps, _ = _module_deps('implementation(files("a.aar"), "g:n:1")\nadd("implementation", "g:m:2")\n'
                           'implementation(gradleKotlinDsl())\nimplementation(getKey("AKIA_RAHASIA"))\n',
                           BuildFile("b", {}), {}, {})
    got = [(d.coord, d.version, d.why) for d in deps]
    assert got[:2] == [("g:n", "1", None), ("g:m", "2", None)], got
    unread = got[-1]
    assert unread[2] == UNREADABLE and "RAHASIA" not in unread[0], "isi string disamarkan"


def _check_legacy() -> None:
    """Gaya lama buildSrc, dependensi beberapa baris, `"g:n:" + versi`, dan baris tak dikenali (FEI-151)."""
    import tempfile
    with tempfile.TemporaryDirectory() as t:
        r = Path(t)
        (r / "settings.gradle").write_text("include ':app'\n")
        (r / "buildSrc/src/main/kotlin").mkdir(parents=True)
        (r / "buildSrc/src/main/kotlin/Deps.kt").write_text(BUILDSRC_FIXTURE)
        (r / "app").mkdir()
        (r / "app/build.gradle").write_text("apply plugin: 'com.android.application'\next.rxVersion = '2.2.0'\n"
                                            + LEGACY_APP)
        res = collect(gradle_project.detect(r))
        got = {(d.coord.split(":")[1], d.version, d.scope) for d in res["deps"]}
        want = {("retrofit", "2.9.0", "apk"), ("okhttp", "4.9.0", "apk"), ("leakcanary-android", "2.12", "dev"),
                ("gson", "2.8.5", "apk"), ("rxjava", "2.2.0", "apk")}
        assert got == want, got ^ want
        loc = {d.coord.split(":")[1]: d.location for d in res["deps"]}
        assert loc["retrofit"] == loc["okhttp"] == "buildSrc/src/main/kotlin/Deps.kt", loc
        assert loc["gson"] == loc["rxjava"] == "app/build.gradle", "versi di build file itu sendiri"
        unc = {d.coord: d.why for d in res["uncertain"]}
        assert unc.get("io.reactivex.rxjava2:rxandroid") == "versi dari ekspresi", unc
        assert unc.get("org.jetbrains.kotlin:kotlin-stdlib") == "versi mengikuti plugin Kotlin", unc
        unread = sorted(c for c, why in unc.items() if why == UNREADABLE)
        assert unread == ["implementation: Deps.tidakAda)", "implementation: compose.runtime)"], unread
        assert not any("project(" in c or "files(" in c for c in unc), "modul sendiri / file lokal bukan library"
        assert "a:b" not in str(unc), "konstanta bernama sama di dua objek tetap dibedakan per objek"


NOT_DEPENDENCY = """android {
    defaultConfig {
        renderscriptTargetApi = 26
        buildConfigField(
            "String", "URL",
            "\\"${System.getenv("BASE_URL") ?: ""}\\""
        )
    }
    lint { disable 'RestrictedApi', 'ExportedReceiver' }
}
ksp {
    arg("room.schemaLocation", "x")
}
configurations { testImplementation.exclude group: "org.conscrypt", module: "conscrypt-android" }
dependencies {
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.ui)
}
"""


def _check_not_dependency() -> None:
    """Blok / properti bernama mirip konfigurasi bukan baris dependensi; kutip bersarang tak menyambung file."""
    deps, used = _module_deps(NOT_DEPENDENCY, BuildFile("app/build.gradle.kts", {}), {}, {})
    assert deps == [] and used == {"androidx.core.ktx": "apk", "androidx.ui": "apk"}, (deps, used)


def _selfcheck() -> None:
    _check_scopes()
    _check_not_dependency()
    _check_notations()
    _check_legacy()
    _check_buildsrc_scoping()
    _check_collect()
    print("gradle_libs selfcheck OK")


if __name__ == "__main__":
    _selfcheck()
