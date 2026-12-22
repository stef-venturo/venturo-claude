"""Selfcheck gradle_libs (FEI-151): bentuk penulisan dependensi, scope, buildSrc, lockfile, input tak tepercaya."""
from __future__ import annotations

from pathlib import Path

import gradle_project
from gradle_buildsrc import _expand, _object_vals
from gradle_libs import (LOCKFILE, UNREADABLE, BuildFile, Catalog, _build_file_values, _lock_scope, _module_deps,
                         collect, config_scope)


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
        assert set(unc) == {"ui", "bcprov-jdk15on", "dinamis", " rusak"}, unc
        assert unc[" rusak"].startswith("entri version catalog"), "entri catalog tak dikenali dilaporkan"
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
    cat = Catalog({"nine": ("x:nine", "9", None, "gradle/libs.versions.toml")})
    deps, used = _module_deps("dependencies {\n" + text + "}\n", BuildFile("app/build.gradle.kts", {"v": "8"}), cat)
    assert [(d.coord.split(":")[1], d.version) for d in deps] == [
        ("one", "1"), ("two", "2"), ("three", "3"), ("four", "4"), ("five", "5"), ("six", "6"), ("seven", "7"),
        ("eight", "8")], deps
    assert used == {"nine": "apk"}, used
    assert _build_file_values('val a = "1"\nflavor { val a = "2" }\nval b = "3"') == {"b": "3"}, "nilai ganda dibuang"
    for hostile in ("\n" * HOSTILE_SIZE + "x", "implementation(libs.a" + " " * HOSTILE_SIZE + "x",
                    '\\"' * HOSTILE_SIZE, "/*\n" * HOSTILE_SIZE, 'implementation("' + '\\"' * HOSTILE_SIZE):
        start = time.monotonic()
        _module_deps(hostile, BuildFile("b", {}), Catalog())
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
    deps, _ = _module_deps('dependencies {\nimplementation(files("a.aar"), "g:n:1")\nadd("implementation", "g:m:2")\n'
                           'implementation(gradleKotlinDsl())\nimplementation(getKey("AKIA_RAHASIA"))\n}\n',
                           BuildFile("b", {}), Catalog())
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
        assert unread == ["implementation: Deps.tidakAda", "implementation: compose.runtime"], unread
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
    cat = Catalog({a: ("x:" + a, "1", None, "gradle/libs.versions.toml") for a in ("androidx.core.ktx", "androidx.ui")})
    deps, used = _module_deps(NOT_DEPENDENCY, BuildFile("app/build.gradle.kts", {}), cat)
    assert deps == [] and used == {"androidx.core.ktx": "apk", "androidx.ui": "apk"}, (deps, used)


def _repo(files: dict[str, str]) -> Path:
    import tempfile
    r = Path(tempfile.mkdtemp())
    for rel, body in files.items():
        (r / rel).parent.mkdir(parents=True, exist_ok=True)
        (r / rel).write_text(body)
    return r


APP = "apply plugin: 'com.android.application'\n"


def _check_audit_gaps() -> None:
    """Temuan audit akhir FEI-151: tidak ada library yang hilang diam-diam, nilai properti tidak bocor."""
    import shutil
    r = _repo({
        "settings.gradle": "include ':app', ':jvm'\ndependencyResolutionManagement { versionCatalogs {\n"
                           "  create('deps') { from(files('gradle/deps.versions.toml')) } } }\n",
        "gradle/deps.versions.toml": '[libraries]\nokio = "com.squareup.okio:okio:2.0.0"\n',
        "gradle/libs.versions.toml": "[libraries\nrusak",
        "gradle.properties": "tok=ghp_" + "SECRET123\n",
        "build.gradle": "apply from: 'versions.gradle'\napply from: 'https://contoh.invalid/x.gradle'\n",
        "versions.gradle": "ext.okhttpVer = '3.0.0'\next.deps = [jsoup: \"org.jsoup:jsoup:1.15.1\"]\n",
        "jvm/build.gradle": "apply plugin: 'java-library'\ndependencies { api 'a:jvmdep:1.0' }\n",
        "core-model/build.gradle.kts": "plugins { id(\"java-library\") }\ndependencies { api(\"a:typesafe:1.0\") }\n",
        "app/build.gradle": APP + "apply from: \"$rootDir/app/more.gradle\"\ndependencies {\n"
                            "  compile 'a:old:1.0'\n  testCompile 'a:oldtest:1.0'\n  androidTestUtil 'a:util:1.0'\n"
                            "  provided 'a:prov:1.0'\n  myConfig 'a:custom:1.0'\n  implementation project(':jvm')\n"
                            "  implementation \"com.squareup.okhttp3:okhttp:$okhttpVer\"\n  implementation deps.jsoup\n"
                            "  implementation deps.okio\n  implementation libs.hilang\n  implementation projects.coreModel\n"
                            "  implementation \"a:tok:$tok\"\n}\n",
        "app/more.gradle": "dependencies { implementation 'a:applied:1.0' }\n",
    })
    try:
        res = collect(gradle_project.detect(r))
        got = {(d.coord.split(":")[1], d.version, d.scope) for d in res["deps"]}
        want = {("old", "1.0", "apk"), ("oldtest", "1.0", "dev"), ("util", "1.0", "dev"), ("prov", "1.0", "build"),
                ("custom", "1.0", "unknown"), ("jvmdep", "1.0", "apk"), ("okhttp", "3.0.0", "apk"),
                ("jsoup", "1.15.1", "apk"), ("okio", "2.0.0", "apk"), ("applied", "1.0", "apk"),
                ("typesafe", "1.0", "apk")}
        assert want <= got, want - got
        loc = {d.coord.split(":")[1]: d.location for d in res["deps"]}
        assert loc["applied"] == "app/more.gradle" and loc["okio"] == "gradle/deps.versions.toml", loc
        unc = {d.coord: d.why for d in res["uncertain"]}
        assert any(w == "file TOML rusak, library di dalamnya tidak dicek" for w in unc.values()), unc
        assert unc.get("apply from: URL") == "script yang di-apply tidak terbaca, library di dalamnya tidak dicek", unc
        assert any("libs.hilang" in c for c in unc), "alias yang tidak ada di catalog dilaporkan"
        assert "SECRET123" not in str(res), "nilai gradle.properties tidak boleh tampil di laporan"
    finally:
        shutil.rmtree(r)


def _check_audit_round2() -> None:
    """Audit ulang FEI-151: symlink keluar repo, nilai + ekspresi, baris non-dependensi, regex linear."""
    import os
    import shutil
    import tempfile
    import time
    import gradle_sources
    outside = Path(tempfile.mkdtemp())
    (outside / "luar.gradle").write_text("dependencies { implementation 'evil:out:1.0' }\n")
    (outside / "gradle.properties").write_text("v=9.9\n")
    r = _repo({"settings.gradle": "include ':app', ':jvm'\n",
               "app/build.gradle": APP + "ext.deps = [okhttp: 'com.sq:okhttp:4.0' + suffix]\n"
                                   "android {\n  signingConfigs { release { storePassword 'ab:cd:ef'\n"
                                   "    keyPassword 'u:p:1.0' } }\n  defaultConfig { renderscriptTargetApi 18 }\n}\n"
                                   "kotlin { explicitApi() }\nconfigurations { compileClasspath += files('x') }\n"
                                   "println 'x:y:1.0'\ndependencies {\n  implementation project(':jvm')\n"
                                   "  implementation deps.okhttp\n  implementation \"a:b:$v\"\n}\n"})
    os.symlink(outside / "gradle.properties", r / "app" / "gradle.properties")
    (r / "jvm").mkdir()
    os.symlink(outside / "luar.gradle", r / "jvm" / "build.gradle")
    try:
        res = collect(gradle_project.detect(r))
        text = str(res)
        for leaked in ("evil", "9.9", "ab:cd", "u:p", "x:y", "4.0"):
            assert leaked not in text, (leaked, res)
        unc = {d.coord: d.why for d in res["uncertain"]}
        assert set(unc) == {"implementation: deps.okhttp", "a:b", "jvm/build.gradle"}, unc
        assert "luar repo" in unc["jvm/build.gradle"], "file lewat symlink keluar repo dilaporkan, tidak dibaca"
    finally:
        shutil.rmtree(r)
        shutil.rmtree(outside)
    for text in ("apply" + " " * HOSTILE_SIZE, "project(':" + "a:" * HOSTILE_SIZE + "')"):
        start = time.monotonic()
        gradle_sources.applied_scripts(Path("/x"), Path("/x"), text)
        _module_deps(text, BuildFile("b", {}), Catalog())
        assert time.monotonic() - start < 1, "regex apply / project tidak boleh kuadratik"


def _check_audit_round3() -> None:
    """Audit putaran 3: ekspresi versi, lockfile tak terbaca bukan "lengkap", dependencies.add di luar blok,
    kode convention plugin, penugasan ulang, ukuran file."""
    import os
    import shutil
    import tempfile
    import time
    outside = Path(tempfile.mkdtemp())
    (outside / "gradle.lockfile").write_text("evil:lock:1.0=releaseRuntimeClasspath\n")
    r = _repo({
        "settings.gradle": "include ':app'\n",
        "gradle/libs.versions.toml": '[libraries]\nconv = "c:conv:1.0"\n',
        "build-logic/convention/build.gradle.kts": 'dependencies { compileOnly("tool:agp:8.0") }\n',
        "build-logic/convention/src/main/kotlin/AndroidConvention.kt":
            'fun apply() { dependencies { add("implementation", libs.findLibrary("conv").get())\n'
            '  add("implementation", "lit:conv:2.0") } }\n',
        "app/build.gradle": APP + "def v = '1.0'\nv = '2.0'\ndef w = '1.0'\nw = hitung()\n"
                            "dependencies() {\n  implementation 'e:plus:1.0' + suffix\n"
                            "  implementation 'e:snap:' + v + '-SNAPSHOT'\n  implementation \"e:repl:1.0\".replace('1', '2')\n"
                            "  implementation group: 'e', name: 'map', version: '1.0' + x\n"
                            "  implementation \"e:reass:$v\"\n  implementation \"e:call:$w\"\n"
                            "  println 'p:q:1.0'\n}\ndependencies.add('api', 'e:add:1.0')\n",
    })
    os.symlink(outside / "gradle.lockfile", r / "app" / "gradle.lockfile")
    try:
        res = collect(gradle_project.detect(r))
        exact = {(d.coord, d.version, d.scope) for d in res["deps"]}
        assert {("e:add", "1.0", "apk"), ("tool:agp", "8.0", "build"), ("lit:conv", "2.0", "apk"),
                ("c:conv", "1.0", "apk")} <= exact, exact
        unc = {d.coord: d.why for d in res["uncertain"]}
        for coord in ("e:plus", "e:snap", "e:repl", "e:map"):
            assert unc.get(coord) == "versi dari ekspresi", (coord, unc)
        assert "e:reass" in unc and "e:call" in unc, "nilai yang diubah ulang tidak ditebak"
        assert not any(c.startswith("p:q") for c, _, _ in exact) and "p:q" not in unc, "println bukan library"
        assert res["coverage"] == "direct" and not res["lockfiles"] and "evil" not in str(res), \
            "lockfile lewat symlink keluar repo tidak dibaca dan tidak membuat cakupan 'lengkap'"
        assert "luar repo" in unc.get("app/gradle.lockfile", ""), unc
    finally:
        shutil.rmtree(r)
        shutil.rmtree(outside)
    big = "dependencies { implementation 'a:b:1.0' }\n" * HOSTILE_SIZE   # ~1,7 MB, banyak blok
    start = time.monotonic()
    _module_deps(big, BuildFile("b", {}), Catalog())
    assert time.monotonic() - start < 2, "banyak blok dependencies tetap linear"


def _check_audit_round4() -> None:
    """Audit putaran 4: force, koma bersambung Groovy, add() dinamis, version: var di map, input jahat."""
    import shutil
    import time
    from gradle_libs import _build_file_values
    r = _repo({"settings.gradle": "include ':app'\n",
               "app/build.gradle": APP + "def okVer = '1.70'\nconfigurations.all { resolutionStrategy {\n"
                                   "  force 'com.squareup.okhttp3:okhttp:4.12.0', 'org.bouncycastle:bcprov:' + okVer\n"
                                   "  force 'only:forced:2.0' } }\ndependencies {\n"
                                   "  implementation 'com.squareup.okhttp3:okhttp:3.0.0',\n      'c:second:2.0'\n"
                                   "  add(variant.name + 'Implementation', 'z:dyn:1.0')\n"
                                   "  implementation group: 'g', name: 'mapvar', version: okVer\n}\n"})
    try:
        res = collect(gradle_project.detect(r))
        got = {(d.coord, d.version, d.scope) for d in res["deps"]}
        want = {("com.squareup.okhttp3:okhttp", "4.12.0", "apk"), ("only:forced", "2.0", "unknown"),
                ("c:second", "2.0", "apk"), ("z:dyn", "1.0", "unknown"), ("g:mapvar", "1.70", "apk")}
        assert want <= got, want - got
        assert ("com.squareup.okhttp3:okhttp", "3.0.0", "apk") not in got, "versi force menggantikan versi tertulis"
    finally:
        shutil.rmtree(r)
    hostile = {"dotted": "a." * HOSTILE_SIZE + "a = 1",
               "expand": "ext.a = '" + "x" * HOSTILE_SIZE + "'\next.deps = [b: \"" + "$a" * HOSTILE_SIZE + "\"]\n"}
    for name, text in hostile.items():
        start = time.monotonic()
        _build_file_values(text)
        assert time.monotonic() - start < 1, name
    nested = "object A {\n val a = \"1\"\n" * HOSTILE_SIZE
    start = time.monotonic()
    _object_vals(nested)
    assert time.monotonic() - start < 2, "object bersarang dalam"


LIB = "apply plugin: 'com.android.library'\n"


def _collect_files(files: dict[str, str]) -> dict:
    import shutil
    r = _repo(files)
    try:
        return collect(gradle_project.detect(r))
    finally:
        shutil.rmtree(r)


def _check_pr42_review() -> None:
    """Review PR #42: force per modul, projectDir khusus di settings, lockfile menggantikan versi tertulis."""
    okhttp = "com.squareup.okhttp3:okhttp"
    app_old = APP + f"dependencies {{ implementation '{okhttp}:3.0.0' }}\n"
    force = f"configurations.all {{ resolutionStrategy {{ force '{okhttp}:4.12.0' }} }}\n"
    res = _collect_files({"settings.gradle": "include ':app', ':lib'\n", "app/build.gradle": app_old,
                          "lib/build.gradle": LIB + force})
    got = {(d.version, d.location) for d in res["deps"] if d.coord == okhttp}
    assert ("3.0.0", "app/build.gradle") in got, f"force di modul lain tidak boleh menutupi celah app: {got}"
    res = _collect_files({"settings.gradle": "include ':app', ':lib'\n", "build.gradle": f"allprojects {{ {force} }}\n",
                          "app/build.gradle": app_old, "lib/build.gradle": LIB})
    assert {d.version for d in res["deps"] if d.coord == okhttp} == {"4.12.0"}, "force di allprojects root berlaku"
    res = _collect_files({"settings.gradle": "include ':app', ':core', ':x'\n"
                                             "project(':core').projectDir = file('modules/deep/nested/core')\n"
                                             "project(':x').projectDir = file(someVar)\n",
                          "app/build.gradle": APP + "dependencies { implementation project(':core') }\n",
                          "modules/deep/nested/core/build.gradle": LIB + "dependencies { api 'org.jsoup:jsoup:1.15.1' }\n"})
    assert ("org.jsoup:jsoup", "1.15.1") in {(d.coord, d.version) for d in res["deps"]}, "projectDir khusus dibaca"
    assert any(d.coord == "modul :x" for d in res["uncertain"]), "projectDir tak terbaca dilaporkan"
    res = _collect_files({"settings.gradle": "include ':app'\n",
                          "gradle/libs.versions.toml": '[libraries]\nui = { module = "androidx.compose.ui:ui" }\n',
                          "app/build.gradle": APP + "dependencies { implementation 'org.jsoup:jsoup:1.15.1'\n"
                                              " implementation libs.ui }\n",
                          "app/gradle.lockfile": "org.jsoup:jsoup:1.15.3=releaseRuntimeClasspath\n"
                                                 "androidx.compose.ui:ui:1.6.0=releaseRuntimeClasspath\n"})
    assert {(d.coord, d.version) for d in res["deps"]} == {("org.jsoup:jsoup", "1.15.3"), ("androidx.compose.ui:ui", "1.6.0")}
    assert res["coverage"] == "lockfile" and not res["uncertain"], "lockfile: versi tertulis dan BOM tidak ikut"


def _check_pr42_review2() -> None:
    """Review kedua PR #42: alat build tetap dicantumkan walau ada lockfile, script apply from diproses per modul,
    projectDir dinamis (children.each) dilaporkan."""
    res = _collect_files({
        "settings.gradle": "include ':a', ':b'\nrootProject.children.each { it.projectDir = new File(rootDir, it.name) }\n",
        "build.gradle": "buildscript { dependencies { classpath 'org.jetbrains.kotlin:kotlin-gradle-plugin:2.3.0' } }\n",
        "build-logic/convention/build.gradle.kts": 'dependencies { compileOnly("com.android.tools.build:gradle:8.0.0") }\n',
        "common.gradle": "configurations.all { resolutionStrategy { force 'com.squareup.okhttp3:okhttp:4.12.0' } }\n"
                         "dependencies { implementation 'org.jsoup:jsoup:1.15.1' }\n",
        "a/build.gradle": APP + "apply from: \"$rootDir/common.gradle\"\n",
        "a/gradle.lockfile": "org.jsoup:jsoup:1.15.3=releaseRuntimeClasspath\n",
        "b/build.gradle": LIB + "apply from: \"$rootDir/common.gradle\"\n"
                          "dependencies { implementation 'com.squareup.okhttp3:okhttp:3.0.0' }\n"})
    got = {(d.coord, d.version) for d in res["deps"]}
    assert res["coverage"] == "lockfile", res["coverage"]
    assert {("org.jetbrains.kotlin:kotlin-gradle-plugin", "2.3.0"), ("com.android.tools.build:gradle", "8.0.0")} <= got, \
        f"alat build di luar lockfile tetap dicantumkan: {got}"
    assert ("org.jsoup:jsoup", "1.15.1") in got and ("org.jsoup:jsoup", "1.15.3") in got, \
        "script yang di-apply modul berlockfile tetap diproses untuk modul lain tanpa lockfile"
    okhttp = {v for c, v in got if c == "com.squareup.okhttp3:okhttp"}
    assert okhttp == {"4.12.0"}, f"force di script berlaku juga di modul b: {okhttp}"
    assert all(".." not in d.location for d in res["deps"]), "lokasi tanpa a/../"
    assert any("children.each" in d.coord for d in res["uncertain"]), "projectDir dinamis dilaporkan"


def _check_buildtool_versions() -> None:
    """Alat build dengan versi beda dari lockfile app tetap dicantumkan (lanjutan review PR #42)."""
    res = _collect_files({
        "settings.gradle": "include ':app'\n",
        "buildSrc/build.gradle.kts": 'dependencies { implementation("com.squareup.okhttp3:okhttp:3.0.0") }\n',
        "app/build.gradle": "buildscript { dependencies { classpath 'com.google.guava:guava:31.0.1-jre' } }\n" + APP
                            + "dependencies { implementation 'com.squareup.okhttp3:okhttp:4.12.0'\n"
                              " implementation 'com.google.guava:guava:33.4.0-android' }\n",
        "app/gradle.lockfile": "com.squareup.okhttp3:okhttp:4.12.0=releaseRuntimeClasspath\n"
                               "com.google.guava:guava:33.4.0-android=releaseRuntimeClasspath\n"})
    got = {(d.coord.split(":")[1], d.version, d.scope) for d in res["deps"]}
    assert {("okhttp", "3.0.0", "build"), ("guava", "31.0.1-jre", "build")} <= got, f"alat build versi lain: {got}"
    assert {("okhttp", "4.12.0", "apk"), ("guava", "33.4.0-android", "apk")} <= got, got
    res = _collect_files({
        "settings.gradle": "include ':app'\n",
        "buildSrc/build.gradle.kts": 'dependencies { implementation("com.squareup.okhttp3:okhttp:4.12.0") }\n',
        "app/build.gradle": APP + "dependencies { implementation 'com.squareup.okhttp3:okhttp:4.12.0' }\n",
        "app/gradle.lockfile": "com.squareup.okhttp3:okhttp:4.12.0=releaseRuntimeClasspath\n"})
    assert [(d.version, d.scope) for d in res["deps"] if d.coord.endswith("okhttp")] == [("4.12.0", "apk")], \
        "versi alat build yang persis sama dengan lockfile tidak dicantumkan dua kali"
    _check_buildtool_review()


def _check_buildtool_review() -> None:
    """Review PR lanjutan: compileOnly / kapt / ksp tetap ikut lockfile app; hanya classpath alat build yang terpisah
    (buildscript, build file buildSrc/build-logic, alias catalog yang hanya dipakai di sana) dicocokkan nama + versi;
    buildscript-gradle.lockfile menggantikan classpath root."""
    res = _collect_files({"settings.gradle": "include ':app'\n",
                          "app/build.gradle": APP + "dependencies { compileOnly 'org.jsoup:jsoup:1.15.1'\n"
                                              " kapt 'com.google.dagger:dagger-compiler' }\n",
                          "app/gradle.lockfile": "org.jsoup:jsoup:1.17.2=releaseCompileClasspath\n"
                                                 "com.google.dagger:dagger-compiler:2.50=kapt\n"})
    assert {(d.coord.split(":")[1], d.version) for d in res["deps"]} == {("jsoup", "1.17.2"), ("dagger-compiler", "2.50")}
    assert not res["uncertain"], "kapt dari BOM yang ada di lockfile tidak muncul 'tidak dicek'"
    res = _collect_files({"settings.gradle": "include ':app'\n",
                          "build.gradle": "buildscript { dependencies { classpath 'com.android.tools.build:gradle:8.0.0' } }\n",
                          "buildscript-gradle.lockfile": "com.android.tools.build:gradle:8.5.0=classpath\n",
                          "app/build.gradle": APP})
    assert [(d.version, d.location) for d in res["deps"]] == [("8.5.0", "buildscript-gradle.lockfile")], res["deps"]
    res = _collect_files({"settings.gradle": "include ':app'\n",
                          "gradle/libs.versions.toml": '[libraries]\nagp = "com.android.tools.build:gradle:8.0.0"\n',
                          "build-logic/convention/build.gradle.kts": "dependencies { compileOnly(libs.agp) }\n",
                          "app/build.gradle": APP,
                          "app/gradle.lockfile": "com.android.tools.build:gradle:8.5.0=lintClassPath\n"})
    assert ("8.0.0", "gradle/libs.versions.toml") in {(d.version, d.location) for d in res["deps"]}, \
        "alias catalog yang hanya dipakai build-logic = classpath alat build, dicocokkan nama + versi"


def _selfcheck() -> None:
    _check_scopes()
    _check_not_dependency()
    _check_notations()
    _check_legacy()
    _check_audit_gaps()
    _check_audit_round2()
    _check_audit_round3()
    _check_audit_round4()
    _check_pr42_review()
    _check_pr42_review2()
    _check_buildtool_versions()
    _check_buildsrc_scoping()
    _check_collect()
    print("gradle_libs selfcheck OK")


if __name__ == "__main__":
    _selfcheck()
