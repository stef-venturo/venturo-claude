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
"""
from __future__ import annotations

import re
from dataclasses import dataclass, replace
from pathlib import Path

import gradle_project
import maven_version

SCOPE_RANK = {"apk": 3, "unknown": 2, "dev": 1, "build": 0}
SCOPE_LABEL = {"apk": "ikut APK", "unknown": "pemakaian tak terlihat, dianggap ikut APK",
               "dev": "hanya tes / build debug", "build": "alat build, tidak ikut APK"}
LOCKFILE, BUILDSCRIPT_LOCKFILE = "gradle.lockfile", "buildscript-gradle.lockfile"
CONVENTION_DIRS = ("build-logic", "buildSrc")   # convention plugin: dependensinya alat build
PROPERTIES = "gradle.properties"
MAX_FILE_BYTES = 2 * 1024 * 1024   # build file / lockfile lebih besar = bukan file build wajar, dilewati

_COORD = r"([A-Za-z0-9_.\-]+):([A-Za-z0-9_.\-]+)"
# `implementation("g:n:v")`, `api 'g:n:v@aar'`, `debugImplementation(platform("g:n:v"))`, `implementation libs.x.y`
_DEP_LINE = re.compile(r"^\s*(\w+)\s*\(?\s*(?:(?:enforcedP|p)latform\s*\(\s*)?(.+)$", re.M)
_STRING_COORD = re.compile(rf"""^["']{_COORD}(?::([^"'@:]*))?(?::[^"'@]*)?(?:@\w+)?["']""")
_MAP_COORD = re.compile(r"""group\s*[:=]\s*["']([\w.\-]+)["']\s*,\s*name\s*[:=]\s*["']([\w.\-]+)["']"""
                        r"""(?:\s*,\s*version\s*[:=]\s*["']([^"']+)["'])?""")
_ACCESSOR = re.compile(r"^libs\.((?:bundles\.)?[\w.]+?)(?:\.get\(\))?\s*\)*\s*(?:\{|$|//)")
_FIND_LIBRARY = re.compile(r"""find(Library|Bundle)\s*\(\s*["']([\w.\-]+)["']\s*\)""")
_VAR = re.compile(r"^\$\{?(?:project\.|rootProject\.)?(?:ext\.)?([A-Za-z_]\w*)\}?$")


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


def config_scope(config: str) -> str | None:
    """Pemakaian dari nama konfigurasi Gradle. None = bukan konfigurasi dependensi (namespace, id, ...)."""
    low = config.lower()
    if low.startswith(("ksp", "kapt")) or low.endswith(("annotationprocessor", "compileonly", "lintchecks",
                                                         "lintpublish", "classpath")) or low == "detektplugins":
        return "build"
    if not low.endswith(("implementation", "api", "runtimeonly", "corelibrarydesugaring")):
        return None
    if low.startswith(("test", "androidtest")) or "Test" in config or low.startswith("debug"):
        return "dev"
    return "apk"


def properties(root: Path, module_dir: Path | None = None) -> dict[str, str]:
    """Nilai sederhana yang bisa dirujuk build file: gradle.properties, lalu `val/def x = "..."`, `ext.x = "..."`,
    `extra["x"] = "..."` di build file root dan modul (modul menimpa root). Bukan evaluasi Gradle."""
    out: dict[str, str] = {}
    for d in dict.fromkeys(x for x in (root, module_dir) if x is not None):
        for line in _read(d / PROPERTIES).splitlines():
            k, sep, v = line.partition("=")
            if sep and not k.lstrip().startswith(("#", "!")):
                out[k.strip()] = v.strip()
        bf = gradle_project._build_file(d)
        text = gradle_project._COMMENT.sub("", _read(bf)) if bf else ""
        for m in re.finditer(r"""(?:\b(?:val|var|def|String)\s+|\bext\.|\bextra\[\s*["']|\bset\(\s*["'])"""
                             r"""([A-Za-z_]\w*)["']?\s*\]?\s*[=,]\s*["']([^"'$\n]+)["']""", text):
            out[m.group(1)] = m.group(2)
        for block in re.findall(r"\bext\s*\{([^{}]*)\}", text):
            out.update(re.findall(r"""^\s*([A-Za-z_]\w*)\s*=\s*["']([^"'$\n]+)["']""", block, re.M))
    return out


def resolve(value: str | None, props: dict[str, str]) -> str | None:
    """`$x`, `${x}`, `x`, `project.x`, `rootProject.ext.x`, `property("x")` -> nilai dari `properties`; None = tak terbaca."""
    if not value:
        return None
    v = value.strip()
    m = (_VAR.match(v) or re.match(r"""^(?:project\.)?(?:find)?[Pp]roperty\s*\(\s*["'](\w+)["']\s*\)""", v)
         or re.match(r"^(?:project\.|rootProject\.)?(?:ext\.)?([A-Za-z_]\w*)$", v))
    return props.get(m.group(1)) if m else None


def _catalog_version(spec, versions: dict) -> tuple[str | None, str | None]:
    """(versi, alasan tak pasti) untuk satu entri [libraries]."""
    if isinstance(spec, str):
        parts = spec.split(":")
        return (parts[2], None) if len(parts) > 2 and parts[2] else (None, "versi dari BOM / platform")
    v = spec.get("version") if isinstance(spec, dict) else None
    if isinstance(v, dict):
        v = versions.get(str(v.get("ref"))) if "ref" in v else (v.get("strictly") or v.get("require") or v.get("prefer"))
        if isinstance(v, dict):
            v = v.get("strictly") or v.get("require") or v.get("prefer")
    if v is None:
        return None, "versi dari BOM / platform"
    return str(v), None


def catalog(root: Path) -> tuple[dict[str, tuple[str, str | None, str | None]], dict[str, list[str]]]:
    """(alias -> (group:name, versi, alasan tak pasti), bundle -> [alias]); alias dinormalisasi seperti accessor."""
    norm = lambda a: re.sub(r"[-_]", ".", a)   # noqa: E731
    versions = {k: v for k, v in gradle_project._catalog_table(root, "versions").items()}
    libs = {}
    for alias, spec in gradle_project._catalog_table(root, "libraries").items():
        if isinstance(spec, str):
            coord = ":".join(spec.split(":")[:2])
        elif isinstance(spec, dict):
            coord = spec.get("module") or (f"{spec.get('group')}:{spec.get('name')}" if spec.get("group") else None)
        else:
            continue
        if not isinstance(coord, str) or not re.fullmatch(_COORD, coord):
            continue
        version, why = _catalog_version(spec, versions)
        libs[norm(alias)] = (coord, version, why)
    bundles = {norm(b): [norm(a) for a in v if isinstance(a, str)]
               for b, v in gradle_project._catalog_table(root, "bundles").items() if isinstance(v, list)}
    return libs, bundles


def _literal(rest: str, props: dict[str, str]) -> tuple[str, str | None, str | None] | None:
    """(group:name, versi, alasan) dari notasi string / map; None = bukan dependensi Maven (project(), files())."""
    m = _STRING_COORD.match(rest)
    if m:
        g, n, v = m.group(1), m.group(2), m.group(3)
    elif (mm := _MAP_COORD.search(rest)):
        g, n, v = mm.groups()
    else:
        return None
    if not v:
        return f"{g}:{n}", None, "versi dari BOM / platform"
    if "$" in v:
        r = resolve(v, props)
        return (f"{g}:{n}", r, None) if r else (f"{g}:{n}", None, f"versi dari variabel ({v})")
    return f"{g}:{n}", v, None


def _module_deps(text: str, rel: str, props: dict, libs: dict, bundles: dict) -> tuple[list[Dep], dict[str, str]]:
    """(dependensi literal, alias catalog -> scope) dari satu build file."""
    deps, used = [], {}
    in_buildscript = "buildscript" in text
    for m in _DEP_LINE.finditer(gradle_project._COMMENT.sub("", text)):
        config, rest = m.group(1), m.group(2).strip()
        scope = config_scope(config)
        if scope is None:
            continue
        if config == "classpath" and not in_buildscript:
            continue
        if (acc := _ACCESSOR.match(rest)):
            name = acc.group(1)
            for a in (bundles.get(name[len("bundles."):], []) if name.startswith("bundles.") else [name]):
                used[a] = max(scope, used.get(a, scope), key=SCOPE_RANK.__getitem__)
            continue
        if (lit := _literal(rest, props)):
            deps.append(Dep(lit[0], lit[1], scope, rel, lit[2]))
    return deps, used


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
            for kind, a in _FIND_LIBRARY.findall(text):
                used[re.sub(r"[-_]", ".", a)] = "apk"
    return used


def _lock_scope(configs: str) -> str:
    names = [c.strip() for c in configs.split(",") if c.strip()]
    runtime = [c for c in names if c.endswith("RuntimeClasspath") or c == "runtimeClasspath"]
    if any(not c.lower().startswith("debug") and "Test" not in c and not c.startswith(("test", "androidTest"))
           for c in runtime):
        return "apk"
    return "dev" if runtime or any("Test" in c or c.startswith("test") for c in names) else "build"


def lockfile_deps(path: Path, rel: str, scope_override: str | None = None) -> list[Dep]:
    """Baris `group:name:versi=konfigurasi,...` gradle.lockfile; `empty=...` dilewati."""
    out = []
    for line in _read(path).splitlines():
        left, sep, configs = line.strip().partition("=")
        parts = left.split(":")
        if not sep or len(parts) != 3 or left.startswith("#"):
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


def collect(project: gradle_project.Project) -> dict:
    """Library repo Gradle. `coverage` = "lockfile" (termasuk library turunan) atau "direct" (hanya library langsung)."""
    root = project.root
    libs, bundles = catalog(root)
    deps: list[Dep] = []
    used = _convention_used(root)
    mod_dirs = [root / m if m != gradle_project.ROOT_MODULE else root for m in project.modules]
    for d in dict.fromkeys([root, *mod_dirs]):
        bf = gradle_project._build_file(d)
        if not bf:
            continue
        rel = bf.relative_to(root).as_posix()
        found, aliases = _module_deps(_read(bf), rel, properties(root, d), libs, bundles)
        deps += found
        for a, s in aliases.items():
            used[a] = max(s, used.get(a, s), key=SCOPE_RANK.__getitem__)
    for alias, (coord, version, why) in libs.items():
        deps.append(Dep(coord, version, used.get(alias, "unknown"), gradle_project.CATALOG, why))
    locks = [d / LOCKFILE for d in dict.fromkeys([root, *mod_dirs]) if (d / LOCKFILE).is_file()]
    for p in locks:
        deps += lockfile_deps(p, p.relative_to(root).as_posix())
    if (root / BUILDSCRIPT_LOCKFILE).is_file():
        deps += lockfile_deps(root / BUILDSCRIPT_LOCKFILE, BUILDSCRIPT_LOCKFILE, "build")
    need = ([project.app_module] if project.app_module else list(project.modules))
    complete = all(((root / m) if m != gradle_project.ROOT_MODULE else root) / LOCKFILE in locks for m in need)
    merged = _merge(deps)
    return {"coverage": "lockfile" if complete and locks else "direct",
            "lockfiles": [p.relative_to(root).as_posix() for p in locks],
            "deps": [d for d in merged if d.version and maven_version.is_exact(d.version)],
            "uncertain": [d if d.why else replace(d, why=f"versi bukan angka pasti ({d.version})")
                          for d in merged if not (d.version and maven_version.is_exact(d.version))]}


def _check_scopes() -> None:
    table = {"implementation": "apk", "api": "apk", "runtimeOnly": "apk", "prodImplementation": "apk",
             "releaseApi": "apk", "coreLibraryDesugaring": "apk", "testImplementation": "dev",
             "androidTestImplementation": "dev", "testDemoImplementation": "dev", "debugImplementation": "dev",
             "kspTest": "build", "ksp": "build", "kapt": "build", "annotationProcessor": "build",
             "compileOnly": "build", "lintChecks": "build", "classpath": "build",
             "namespace": None, "id": None, "alias": None, "buildConfigField": None}
    for config, scope in table.items():
        assert config_scope(config) == scope, (config, config_scope(config), scope)
    assert _lock_scope("releaseRuntimeClasspath,debugRuntimeClasspath") == "apk"
    assert _lock_scope("debugRuntimeClasspath,debugUnitTestRuntimeClasspath") == "dev"
    assert _lock_scope("kapt,lintClassPath") == "build"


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


def _selfcheck() -> None:
    _check_scopes()
    _check_collect()
    print("gradle_libs selfcheck OK")


if __name__ == "__main__":
    _selfcheck()
