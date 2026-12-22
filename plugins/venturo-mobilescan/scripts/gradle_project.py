"""Repo Android native (Gradle): cari modul app dan tentukan file yang ikut ke APK. Hanya baca file teks build.

Modul app = modul yang memasang plugin `com.android.application` (langsung, `apply plugin:`, atau alias version
catalog), bukan modul bernama `app`. Kode Kotlin/Java tidak dibaca (cakupan FEI-143).
"""
from __future__ import annotations

import json
import os
import re
import tomllib
from dataclasses import dataclass
from pathlib import Path

import cross_platform

APP_PLUGIN = "com.android.application"
LIB_PLUGIN = "com.android.library"
DYNAMIC_FEATURE = "com.android.dynamic-feature"   # modul fitur, ikut dibundel ke app
CONVENTION_APP, CONVENTION_ANDROID = ".android.application", ".android."   # convention plugin build-logic
FIREBASE_CONFIG = "google-services.json"
BUILD_FILES = ("build.gradle.kts", "build.gradle")
SETTINGS_FILES = ("settings.gradle.kts", "settings.gradle")
CATALOG = "gradle/libs.versions.toml"
SKIP_DIRS = frozenset({"build", ".gradle", ".git", ".idea", "node_modules", "buildSrc", "build-logic"})
MAX_DEPTH = 3   # modul Gradle biasanya 1-2 tingkat (app/, feature/login/); lebih dalam = bukan modul
# source set yang tidak ikut APK rilis
TEST_SOURCE_SETS = re.compile(r"^(test|androidTest|testFixtures)([A-Z]\w*)?$")   # flavor `testing` tetap ikut APK
# plugin Secrets Gradle: isi file ini masuk BuildConfig/manifest, jadi ikut APK
SECRETS_PLUGIN_FILES = ("secrets.properties", "local.defaults.properties")
# string tanpa penutup dianggap berakhir di ujung baris, komentar `/*` tanpa penutup di ujung file: pola selalu
# cocok sekali jalan, jadi file jahat (`\"` berulang, `/*` berulang) tidak membuat waktu baca kuadratik
_STRING = r""""(?:\\.|[^"\\\n])*(?:"|(?=\n)|\Z)|'(?:\\.|[^'\\\n])*(?:'|(?=\n)|\Z)"""
# komentar di luar string saja: `"https://..."` dan glob `"**/*.jar"` bukan komentar
_COMMENT_OUTSIDE_STRING = re.compile(rf"""({_STRING})|//[^\n]*|/\*.*?(?:\*/|\Z)""", re.S)
# `id("com.android.application") apply false` di build file root hanya mendaftarkan plugin, tidak memasangnya
_APPLY_FALSE = re.compile(r"""(?:\bid\s*\(?\s*["'][\w.\-]+["']\s*\)?|\balias\s*\(\s*libs\.plugins\.[\w.]+\s*\))"""
                          r"(?:\s*\bversion\b[^\n;}]*?)?\s*\bapply\s*\(?\s*false\s*\)?")   # hanya pernyataan itu
ROOT_MODULE = "."   # project satu modul: plugin app dipasang di build file root (sebelah settings.gradle)
# folder android/ dari app lintas platform: kode utamanya di folder induk (Flutter lib/, JS src/), bukan di sini
FLUTTER_MARKER, JS_MARKER = "pubspec.yaml", "package.json"
JS_FRAMEWORKS = {"react-native": "react-native", "expo": "react-native", "@capacitor/core": "cordova",
                 "@capacitor/android": "cordova", "cordova-android": "cordova"}
WRAPPER_DIR, CORDOVA_PLATFORMS = "android", "platforms"   # <app>/android/ atau <app>/platforms/android/ (Cordova)


def inside(root: Path, p: Path) -> bool:
    """`p` benar-benar di dalam `root` setelah symlink / `..` diikuti. File repo tak tepercaya yang menunjuk ke
    luar repo tidak boleh dibaca."""
    try:
        return p.resolve().is_relative_to(root.resolve())
    except OSError:
        return False


def _catalog_table(root: Path, name: str) -> dict:
    """Tabel [name] version catalog; rusak / bukan tabel = {} (file repo tak tepercaya, jangan crash)."""
    p = root / CATALOG
    try:
        if not inside(root, p):   # symlink keluar repo: jangan dibaca
            return {}
        table = tomllib.loads(p.read_text(errors="replace")).get(name, {}) if p.is_file() else {}
    except (tomllib.TOMLDecodeError, OSError):
        return {}
    return table if isinstance(table, dict) else {}


def _plugin_aliases(root: Path) -> dict[str, str]:
    """alias version catalog -> id plugin, mis. `android.application` -> com.android.application."""
    out = {}
    for alias, spec in _catalog_table(root, "plugins").items():
        pid = spec.get("id") if isinstance(spec, dict) else spec.split(":")[0] if isinstance(spec, str) else None
        if isinstance(pid, str) and pid:
            out[re.sub(r"[-_]", ".", alias)] = pid
    return out


def catalog_versions(root: Path) -> dict[str, str]:
    """[versions] version catalog, kunci dinormalisasi seperti accessor Gradle (minSdk, min-sdk -> min.sdk)."""
    return {re.sub(r"[-_]", ".", k): str(v) for k, v in _catalog_table(root, "versions").items()
            if isinstance(v, (str, int)) and not isinstance(v, bool)}


def strip_comments(text: str) -> str:
    """Buang komentar `//` dan `/* */` di luar string."""
    return _COMMENT_OUTSIDE_STRING.sub(lambda m: m.group(1) or "", text)


def module_kind(build_text: str, aliases: dict[str, str]) -> str | None:
    """"app", "library", atau None dari isi build.gradle(.kts) (komentar dibuang dulu)."""
    text = _APPLY_FALSE.sub("", strip_comments(build_text))
    ids = set(re.findall(r"""(?:\bid\s*\(?\s*|\bapply\s*\(?\s*plugin\s*[:=]\s*)["']([\w.\-]+)["']""", text))
    ids |= {aliases.get(a, "") for a in re.findall(r"\balias\s*\(\s*libs\.plugins\.([\w.]+)", text)}
    # convention plugin build-logic (mis. `nowinandroid.android.application`) membungkus plugin AGP yang sama
    if any(i == APP_PLUGIN or i.endswith(CONVENTION_APP) for i in ids):
        return "app"
    return "library" if any(i in (LIB_PLUGIN, DYNAMIC_FEATURE) or CONVENTION_ANDROID in i for i in ids) else None


def _build_file(d: Path) -> Path | None:
    return next((d / b for b in BUILD_FILES if (d / b).is_file()), None)


def gradle_root(start: Path, stop: Path | None = None) -> Path | None:
    """Folder settings.gradle(.kts) terdekat dari `start` ke atas (berhenti di `stop`, mis. root git)."""
    for d in (start, *start.parents):
        if any((d / s).is_file() for s in SETTINGS_FILES):
            return d
        if stop is not None and d == stop:
            return None
    return None


# `project(':core').projectDir = file('modules/core')` / `File(rootDir, "x")` / `file("$rootDir/x")` di settings
_PROJECT_DIR = re.compile(r"""\bproject\s*+\(\s*+["'](:?[\w\-.:]{1,200})["']\s*+\)\s*+\.\s*+projectDir\s*+=\s*+([^\n;]*)""")
_ANY_PROJECT_DIR = re.compile(r"\bprojectDir\s*+=(?!=)")
DYNAMIC_PROJECT_DIR = "(projectDir diatur dinamis di settings, mis. children.each)"
_DIR_BASE = re.compile(r"""\$\{?(?:rootDir|settingsDir|rootProject\.projectDir)\}?/""")


def _project_dir(root: Path, rhs: str) -> Path | None:
    """Folder dari sisi kanan `projectDir = ...`. Hanya path literal (boleh diawali rootDir / settingsDir) di dalam
    repo; selain itu None (dilaporkan, bukan ditebak)."""
    lit = re.search(r"""["']([^"'\n]+)["']""", rhs)
    if not lit or re.search(r"\+|\.\s*(?:resolve|toPath)", rhs):
        return None
    path = _DIR_BASE.sub("", lit.group(1))
    if "$" in path:
        return None
    d = (root / path) if not Path(path).is_absolute() else Path(path)
    return d if inside(root, d) and d.is_dir() else None


def custom_module_dirs(root: Path) -> tuple[dict[str, Path], list[str]]:
    """Modul yang foldernya diatur di settings (`projectDir`): (path Gradle `:a:b` -> folder, path yang foldernya
    tidak bisa dibaca: variabel, di luar repo, atau tidak ada)."""
    found, unresolved = {}, []
    for s in SETTINGS_FILES:
        p = root / s
        text = strip_comments(p.read_text(errors="replace")) if p.is_file() and inside(root, p) else ""
        literal = [(m.start(), m.end()) for m in _PROJECT_DIR.finditer(text)]
        for path, rhs in _PROJECT_DIR.findall(text):
            key = path if path.startswith(":") else f":{path}"
            d = _project_dir(root, rhs)
            if d is None:
                unresolved.append(key)
            else:
                found[key] = d
        # `children.each { it.projectDir = ... }` dan bentuk dinamis lain: modulnya tidak bisa ditentukan
        if any(not any(a <= m.start() < b for a, b in literal) for m in _ANY_PROJECT_DIR.finditer(text)):
            unresolved.append(DYNAMIC_PROJECT_DIR)
    return found, list(dict.fromkeys(unresolved))


def _module_kind_at(root: Path, d: Path, aliases: dict[str, str]) -> str | None:
    """Jenis modul folder `d`; build file yang menunjuk ke luar repo (symlink) tidak dibaca."""
    bf = _build_file(d)
    return module_kind(bf.read_text(errors="replace"), aliases) if bf and inside(root, bf) else None


def modules(root: Path) -> dict[str, str]:
    """Modul Android di bawah root: path relatif -> "app" / "library". Modul non-Android dilewati."""
    aliases = _plugin_aliases(root)
    out = {}
    for dp, dirs, _ in os.walk(root):
        d = Path(dp)
        depth = len(d.relative_to(root).parts)
        # nama folder berkarakter kontrol (mis. escape ANSI) tak boleh sampai ke terminal / laporan
        dirs[:] = [] if depth >= MAX_DEPTH else sorted(x for x in dirs if x not in SKIP_DIRS
                                                       and not x.startswith(".") and x.isprintable())
        kind = _module_kind_at(root, d, aliases)
        # root hanya dihitung bila modul app (project satu modul); plugin lain di root bukan modul Android
        if kind and (depth or kind == "app"):
            out[d.relative_to(root).as_posix()] = kind
    return {**_custom_modules(root, aliases), **out}


def _custom_modules(root: Path, aliases: dict[str, str]) -> dict[str, str]:
    """Modul Android yang foldernya diatur `projectDir` di settings (bisa lebih dalam dari MAX_DEPTH)."""
    out = {}
    for d in custom_module_dirs(root)[0].values():
        rel = d.resolve().relative_to(root.resolve()).as_posix()
        if (kind := _module_kind_at(root, d, aliases)) and rel != ROOT_MODULE:
            out[rel] = kind
    return out


def _prefix(module: str) -> str:
    return "" if module == ROOT_MODULE else module + "/"


def _js_framework(package_json: Path) -> str | None:
    """Kunci cross_platform dari dependensi package.json; None = bukan app lintas platform (mis. tooling husky).
    File repo tak tepercaya: rusak / bentuk aneh = None."""
    try:
        data = json.loads(package_json.read_text(errors="replace")) if package_json.is_file() else None
    except (ValueError, OSError, RecursionError):   # RecursionError: JSON bersarang sangat dalam
        return None
    if not isinstance(data, dict):
        return None
    deps = [k for sect in ("dependencies", "devDependencies") if isinstance(data.get(sect), dict) for k in data[sect]]
    return next((JS_FRAMEWORKS[d] for d in deps if d in JS_FRAMEWORKS), None)


def wrapper_of(root: Path) -> tuple[str, Path] | None:
    """(label framework, folder app) bila root Gradle adalah folder android/ milik app Flutter / lintas platform."""
    if root.name != WRAPPER_DIR:   # repo native biasa tak pernah bernama android/; jangan tolak repo native asli
        return None
    app_dir = root.parent.parent if root.parent.name == CORDOVA_PLATFORMS else root.parent
    if (app_dir / FLUTTER_MARKER).is_file():
        return "Flutter", app_dir
    key = _js_framework(app_dir / JS_MARKER)
    return (cross_platform.labels([key])[0], app_dir) if key else None


@dataclass(frozen=True)
class Project:
    root: Path              # folder settings.gradle(.kts)
    app_module: str | None  # relatif ke root; None = repo library murni
    modules: dict           # semua modul Android (app + library)

    def ships(self, rel: str) -> bool:
        """File (relatif ke root) ikut APK: source set non-tes semua modul Android (library di repo yang sama
        dianggap dipakai app, arah aman), build file semua modul Android (buildConfigField/resValue library juga
        terkompilasi ke APK), google-services.json modul app, dan file properties plugin Secrets Gradle."""
        if rel in SECRETS_PLUGIN_FILES:
            return True
        for m in self.modules:
            pre = _prefix(m)
            if not rel.startswith(pre):
                continue
            sub = rel[len(pre):]
            if sub.startswith("src/"):
                parts = sub.split("/")
                return len(parts) > 2 and not TEST_SOURCE_SETS.match(parts[1])
            if sub in BUILD_FILES or (m == self.app_module and sub == FIREBASE_CONFIG):
                return True
        return False

    def ignored_roots(self) -> list[str]:
        """Folder / file yang boleh dibuka saat mencari file di-gitignore yang tetap ikut APK. Bukan folder modul
        utuh: build/ modul bisa berukuran GB."""
        return ([f"{_prefix(m)}src/" for m in self.modules]
                + [f"{_prefix(m)}{b}" for m in self.modules for b in BUILD_FILES]
                + ([f"{_prefix(self.app_module)}{FIREBASE_CONFIG}"] if self.app_module else [])
                + list(SECRETS_PLUGIN_FILES))


class ChooseModule(ValueError):
    """Lebih dari satu modul app: user harus memilih (pesan berisi daftarnya)."""


class NotNativeRepo(ValueError):
    """Folder android/ milik app Flutter / lintas platform: kode utamanya di luar folder ini (pesan berisi arahan)."""


def _wrapper_message(repo: Path, label: str, app_dir: Path) -> str:
    if label == "Flutter":
        return (f"{repo} adalah folder Android dari repo Flutter {app_dir}: kode Dart di luar folder ini ikut APK. "
                f"Jalankan ulang dengan --source {app_dir}.")
    return (f"{repo} adalah folder Android dari app {label} ({app_dir}): kode JavaScript di luar folder ini ikut "
            f"APK, dan scan repo {label} lewat --source belum didukung. Scan APK-nya saja.")


def detect(repo: Path, stop: Path | None = None) -> Project | None:
    """Project Gradle untuk `--source repo`. None = bukan repo Gradle Android.
    `repo` boleh root project atau folder modul app. Lebih dari satu modul app di root -> ChooseModule.
    Folder android/ milik app Flutter / lintas platform -> NotNativeRepo (jangan nilai kode Dart/JS sebagai di luar app)."""
    root = gradle_root(repo.resolve(), stop.resolve() if stop else None)
    if root is None:
        return None
    if wrapped := wrapper_of(root):
        raise NotNativeRepo(_wrapper_message(repo, *wrapped))
    mods = modules(root)
    if not mods:
        return None
    here = repo.resolve().relative_to(root).as_posix()
    if here != "." and mods.get(here) == "app":
        return Project(root, here, mods)
    apps = sorted(m for m, k in mods.items() if k == "app")
    if len(apps) > 1:
        raise ChooseModule("repo ini punya lebih dari satu modul app (plugin com.android.application): "
                           + ", ".join(apps) + ". Jalankan ulang dengan --source <repo>/<modul> untuk modul "
                           "yang APK-nya diperiksa.")
    return Project(root, apps[0] if apps else None, mods)


def _check_plugin_forms() -> None:
    """Bentuk pemasangan plugin lain, source set mirip tes, dan version catalog rusak (review independen)."""
    import tempfile
    assert module_kind('apply(plugin = "com.android.application")', {}) == "app", "Kotlin DSL apply()"
    assert module_kind('plugins { id("com.android.dynamic-feature") }', {}) == "library", "dynamic feature"
    assert module_kind('plugins { id("nowinandroid.android.feature") }', {}) == "library", "convention feature"
    assert module_kind('fooId("com.android.application")', {}) is None, "bukan pemanggilan id()"
    assert module_kind('implementation(fileTree(mapOf("include" to listOf("**/*.jar"))))\n'
                       'plugins { id("com.android.application") }\n/* catatan */', {}) == "app", "glob bukan komentar"
    assert not TEST_SOURCE_SETS.match("testing") and not TEST_SOURCE_SETS.match("testnet"), "flavor test*"
    assert TEST_SOURCE_SETS.match("testDebug") and TEST_SOURCE_SETS.match("androidTestStagingDebug")
    with tempfile.TemporaryDirectory() as t:
        (Path(t) / "gradle").mkdir()
        for bad in ('plugins = 3\nversions = "x"\n', '[plugins]\na = { id = 5 }\nb = 7\n[versions]\nok = true\n'):
            (Path(t) / CATALOG).write_text(bad)
            assert _plugin_aliases(Path(t)) == {} and catalog_versions(Path(t)) == {}, bad
    p = Project(Path("/x"), "app", {"app": "app"})
    assert "app/" not in p.ignored_roots() and not any(r.startswith("app/build/") for r in p.ignored_roots()), \
        "folder build/ modul jangan dijelajahi"


def _check_root_module() -> None:
    """Project satu modul dikenali; `apply false` di build file root project multi-modul tidak dihitung app."""
    import tempfile
    for text in ('plugins {\n  id("com.android.application") version "8.5.0" apply false\n}',
                 "plugins {\n  id 'com.android.application' version '8.5.0' apply false\n}",
                 "plugins {\n  alias(libs.plugins.android.application) apply false\n}"):
        assert module_kind(text, {"android.application": APP_PLUGIN}) is None, text
    assert module_kind("plugins { id 'com.android.application'; id 'x' apply false }", {}) == "app", "satu baris"
    with tempfile.TemporaryDirectory() as t:
        r = Path(t)
        (r / "settings.gradle").write_text("rootProject.name = 'satu'\n")
        (r / "build.gradle").write_text("apply plugin: 'com.android.application'\n")
        p = detect(r)
        assert p.app_module == ROOT_MODULE and p.modules == {ROOT_MODULE: "app"}, p
        assert all(p.ships(x) for x in ("src/main/java/A.kt", "build.gradle", FIREBASE_CONFIG)), "modul root ikut APK"
        assert not any(p.ships(x) for x in ("src/test/java/T.kt", "README.md", "docs/build.gradle")), "tes/dok root"
        assert "src/" in p.ignored_roots() and FIREBASE_CONFIG in p.ignored_roots(), p.ignored_roots()
        (r / "build.gradle").write_text("plugins { id 'com.android.application' version '8.5.0' apply false }\n")
        (r / "mobile").mkdir()
        (r / "mobile/build.gradle").write_text("apply plugin: 'com.android.application'\n")
        assert detect(r).modules == {"mobile": "app"}, "root multi-modul dengan apply false bukan modul"
        (r / "build.gradle").write_text("plugins { id 'com.android.library' }\n")
        assert ROOT_MODULE not in detect(r).modules, "root hanya dihitung bila modul app"


DEEP_JSON = "[" * 100_000   # package.json bersarang sangat dalam: json.loads -> RecursionError


def _check_wrapper() -> None:
    """Folder android/ milik app Flutter / React Native / Capacitor / Cordova ditolak; package.json tooling tidak."""
    import tempfile
    cases = (("pubspec.yaml", "name: contoh\n", "android", "Flutter"),
             ("package.json", '{"dependencies": {"react-native": "0.76.0"}}', "android", "React Native"),
             ("package.json", '{"dependencies": {"@capacitor/android": "6.0.0"}}', "android", "Capacitor"),
             ("package.json", '{"devDependencies": {"cordova-android": "13.0.0"}}', "platforms/android", "Cordova"))
    for marker, body, sub, label in cases:
        with tempfile.TemporaryDirectory() as t:
            app = Path(t)
            (app / marker).write_text(body)
            (app / sub / "app").mkdir(parents=True)
            (app / sub / "settings.gradle").write_text("include ':app'\n")
            (app / sub / "app/build.gradle").write_text("apply plugin: 'com.android.application'\n")
            for target in (app / sub, app / sub / "app"):
                try:
                    detect(target)
                    raise AssertionError(f"{label}: folder android/ harus ditolak")
                except NotNativeRepo as e:
                    assert label in str(e) and str(app.resolve()) in str(e), str(e)
    with tempfile.TemporaryDirectory() as t:
        r = Path(t) / WRAPPER_DIR   # folder android/ yang induknya punya package.json non-lintas-platform
        (r / "app").mkdir(parents=True)
        (r / "settings.gradle").write_text("include ':app'\n")
        (r / "app/build.gradle").write_text("apply plugin: 'com.android.application'\n")
        for body in ('{"devDependencies": {"husky": "9.0.0"}}', "{rusak", '["react-native"]',
                     '{"dependencies": "react-native"}', DEEP_JSON):
            (Path(t) / JS_MARKER).write_text(body)
            assert detect(r).app_module == "app", "package.json tooling / rusak / bersarang dalam bukan app lintas platform"
    _check_wrapper_native_lookalikes()


def _check_wrapper_native_lookalikes() -> None:
    """Repo native asli yang mirip: pubspec di root (host add-to-app), atau di bawah monorepo JS (apps/android-x)."""
    import tempfile
    with tempfile.TemporaryDirectory() as t:
        mono = Path(t)
        (mono / JS_MARKER).write_text('{"dependencies": {"expo": "52.0.0"}}')
        for r in (mono / "host", mono / "apps" / "android-x"):
            (r / "app").mkdir(parents=True)
            (r / "settings.gradle").write_text("include ':app'\n")
            (r / "app/build.gradle").write_text("apply plugin: 'com.android.application'\n")
        (mono / "host" / FLUTTER_MARKER).write_text("name: modul\n")
        assert detect(mono / "host").app_module == "app", "pubspec di root repo native bukan folder android/ Flutter"
        assert detect(mono / "apps" / "android-x").app_module == "app", "native di bawah monorepo JS"


def _selfcheck() -> None:
    import tempfile
    al = {"android.application": APP_PLUGIN}
    assert module_kind('plugins {\n  id("com.android.application")\n}', {}) == "app"
    assert module_kind("apply plugin: 'com.android.application'", {}) == "app"
    assert module_kind("plugins { alias(libs.plugins.android.application) }", al) == "app", "alias catalog"
    assert module_kind("plugins { id 'com.android.library' }", {}) == "library"
    assert module_kind('plugins { alias(libs.plugins.nia.android.application) }',
                       {"nia.android.application": "nowinandroid.android.application"}) == "app", "convention plugin"
    assert module_kind('plugins { id("nowinandroid.android.library") }', {}) == "library"
    assert module_kind('// id("com.android.application")\nplugins { id("kotlin") }', {}) is None, "komentar"
    for check in (_check_plugin_forms, _check_root_module, _check_wrapper):
        check()
    with tempfile.TemporaryDirectory() as t:
        r = Path(t)
        (r / "settings.gradle.kts").write_text('include(":mobile", ":core", ":wear")\n')
        (r / "gradle").mkdir()
        (r / CATALOG).write_text('[versions]\nmin-sdk = "24"\n[plugins]\n'
                                 'android-application = { id = "com.android.application", version = "8.5" }\n')
        for m, body in (("mobile", "plugins { alias(libs.plugins.android.application) }"),
                        ("core", "plugins { id(\"com.android.library\") }"), ("server", "plugins { java }")):
            (r / m).mkdir()
            (r / m / "build.gradle.kts").write_text(body)
        p = detect(r)
        assert p.app_module == "mobile" and p.modules == {"core": "library", "mobile": "app"}, p
        assert catalog_versions(r) == {"min.sdk": "24"}
        assert detect(r / "mobile").app_module == "mobile", "--source ke folder modul"
        shipped = ("mobile/src/main/res/values/strings.xml", "mobile/src/prod/java/A.kt", "core/src/main/kotlin/K.kt",
                   "mobile/build.gradle.kts", "core/build.gradle.kts", "mobile/google-services.json",
                   *SECRETS_PLUGIN_FILES)
        not_shipped = ("mobile/src/test/java/T.kt", "mobile/src/androidTest/java/T.kt", "core/google-services.json",
                       "server/src/main/A.java", "server/build.gradle.kts", "build.gradle.kts", "mobile/src/main")
        assert all(p.ships(x) for x in shipped) and not any(p.ships(x) for x in not_shipped), \
            {x: p.ships(x) for x in shipped + not_shipped}
        (r / "wear").mkdir()
        (r / "wear" / "build.gradle").write_text("apply plugin: 'com.android.application'\n")
        try:
            detect(r)
            raise AssertionError("dua modul app harus diminta pilih")
        except ChooseModule as e:
            assert "mobile, wear" in str(e)
        assert detect(r / "wear").app_module == "wear"
        (r / "mobile" / "build.gradle.kts").write_text("plugins { id(\"com.android.library\") }")
        (r / "wear" / "build.gradle").unlink()
        lib = detect(r)
        assert lib.app_module is None and lib.ships("mobile/build.gradle.kts"), "repo library: build file ikut APK pemakai"
        assert not lib.ships("mobile/google-services.json"), "repo library: tanpa modul app"
    with tempfile.TemporaryDirectory() as t:
        assert detect(Path(t)) is None, "bukan repo Gradle"
    print("gradle_project selfcheck OK")


def _selfcheck_scan(gitleaks: Path | None) -> None:
    """Ujung ke ujung source_scan.scan repo native: secret di source set app = ikut APK, di README / tes = tidak."""
    import tempfile
    import source_scan
    fake = "AKIA" + "Q4MZ7TRW2KXN7PLD"   # dirakit runtime supaya file ini tak memicu scanner
    with tempfile.TemporaryDirectory() as t:
        r = Path(t)
        (r / "settings.gradle").write_text("include ':mobile'\n")
        (r / "mobile/src/main/java/x").mkdir(parents=True)
        (r / "mobile/src/test/java/x").mkdir(parents=True)
        (r / "mobile/build.gradle").write_text("apply plugin: 'com.android.application'\n")
        (r / "mobile/src/main/java/x/K.kt").write_text(f'val k = "{fake}"\n')
        (r / "mobile/src/test/java/x/T.kt").write_text(f'val k = "{fake}"\n')
        (r / "README.md").write_text(f"contoh {fake}\n")
        (r / "secrets.properties").write_text("MAPS_API_KEY=palsu\n")   # file palsu plugin Secrets Gradle
        source_scan._git_commit_all(r)
        rep = source_scan.scan(r / "mobile", gitleaks, True, detect(r / "mobile"))
        assert rep["gradle"]["app_module"] == "mobile" and rep["app_dir"] == ".", rep.get("gradle")
        cred = [(c["path"], c["ships_in_apk"]) for c in rep["credential_files"]]
        assert cred == [("secrets.properties", True)], f"file plugin Secrets Gradle = file kredensial ikut APK: {cred}"
        if not rep["gitleaks"]["ran"]:
            print("gradle_project scan OK (gitleaks tidak jalan: secret tidak dicek)")
            return
        ships = {f["File"]: f["ships_in_apk"] for f in rep["working_tree"] if f["RuleID"].startswith("aws")}
        assert ships == {"mobile/src/main/java/x/K.kt": True, "mobile/src/test/java/x/T.kt": False,
                         "README.md": False}, ships
        assert fake not in str(rep), "nilai secret tak boleh keluar"
        assert not any("src/<flavor>" in x for x in rep["gitleaks"]["not_scanned"]), \
            "repo native: varian di-gitignore tetap dipindai, jangan disebut tak terbaca"
    print("gradle_project scan OK")


if __name__ == "__main__":
    _selfcheck()
