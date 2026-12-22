"""Konfigurasi Android dari source (manifest, network_security_config, gradle) -> temuan.

Fakta disusun dengan kunci yang sama seperti facts.apk_facts, lalu dinilai rules.apply_rules,
jadi vonis source dan APK memakai aturan + CVSS yang sama. Repo hanya DIBACA: tidak ada
gradle/flutter yang dijalankan.

Batas yang dilaporkan jujur:
- Nilai placeholder (`${...}`, diisi manifestPlaceholders saat build) = "tak pasti", bukan aman.
- targetSdk/minSdk `flutter.*` dibaca dari Flutter SDK (local.properties, lalu flutter di PATH);
  `libs.versions.*` dari version catalog (repo native); tak ketemu = tidak diketahui.
- Repo native: modul app = `mod` (relatif ke root Gradle); manifest per flavor/build type dicatat tak pasti.
- Komponen dari plugin baru tergabung saat build (manifest merger): hanya terlihat di scan APK.
- Kunci penanda tangan TIDAK dinilai dari gradle (3/10 repo OSS memakai signingConfig debug di
  gradle padahal APK rilisnya ter-sign benar); itu dicek dari sertifikat APK.
"""
from __future__ import annotations

import posixpath
import re
import shutil
from pathlib import Path

from facts import nsc_facts, parse_components
from findings import HIDDEN, Findings, looks_random, safe_version
from rules import apply_rules

NS = "{http://schemas.android.com/apk/res/android}"
FLUTTER_MODULE = "android/app"   # modul app di repo Flutter; repo native: hasil gradle_project.detect
MANIFEST = f"{FLUTTER_MODULE}/src/main/AndroidManifest.xml"
NON_SHIPPED_SETS = ("main", "test", "androidTest", "testFixtures")
FLUTTER_EXT = "packages/flutter_tools/gradle/src/main/kotlin/FlutterExtension.kt"
PLACEHOLDER_RX = re.compile(r"\$\{[^}]+\}")
APP_FLAGS = ("usesCleartextTraffic", "allowBackup", "debuggable", "networkSecurityConfig")
XML_REF = "@xml/"
NSC_NAME_RX = re.compile(r"^[A-Za-z0-9_]+$")   # nama resource Android; cegah @xml/../.. keluar dari res/xml
MERGER_NOTE = ("Komponen dan izin dari plugin Flutter baru digabung saat build (manifest merger), "
               "jadi hanya terlihat di scan APK.")
MERGER_NOTE_NATIVE = ("Komponen dan izin dari library baru digabung saat build (manifest merger), "
                      "jadi hanya terlihat di scan APK.")
CATALOG_RX = re.compile(r"libs\.versions\.([\w.]+?)(?:\.get\(\))?(?:\.toInt(?:eger)?\(\))?")
ID_PART_RX = r"\.[A-Za-z][\w.]{0,63}"   # bentuk applicationIdSuffix yang boleh tampil (identifier Java)
SOURCE_SET_RX = re.compile(r"^[A-Za-z]\w{0,63}$")   # nama flavor / build type yang boleh tampil


def manifest_path(mod: str) -> str:
    return posixpath.normpath(f"{mod}/src/main/AndroidManifest.xml")   # modul root "." -> src/main/...


def gradle_files(mod: str) -> tuple[str, str]:
    return (posixpath.normpath(f"{mod}/build.gradle.kts"), posixpath.normpath(f"{mod}/build.gradle"))


def _sdk_from_flutter(sdk_dir: Path | None, key: str) -> int | None:
    if not sdk_dir:
        return None
    ext = sdk_dir / FLUTTER_EXT
    if not ext.is_file():
        return None
    m = re.search(rf"val {key}\s*:\s*Int\s*=\s*(\d+)", ext.read_text(errors="replace"))
    return int(m.group(1)) if m else None


def _flutter_sdk(app: Path) -> tuple[Path | None, str]:
    """Flutter SDK yang dipakai repo ini: local.properties (dibuat saat build lokal), lalu PATH."""
    lp = app / "android/local.properties"
    if lp.is_file():
        m = re.search(r"^flutter\.sdk=(.+)$", lp.read_text(errors="replace"), re.M)
        if m:
            return Path(m.group(1).strip()), "Flutter SDK dari android/local.properties"
    exe = shutil.which("flutter")
    if exe:
        return (Path(exe).resolve().parent.parent,
                "Flutter SDK di PATH mesin ini (bisa beda dengan yang dipakai build rilis)")
    return None, "Flutter SDK tidak ditemukan"


def _ascii_digits(text: str) -> bool:
    """Angka 0-9 saja: isdigit() juga menerima digit Unicode (mis. "²") yang membuat int() gagal."""
    return text.isascii() and text.isdigit()


def _raw_sdk(text: str, name: str) -> str | None:
    """Nilai mentah `minSdk` / `targetSdk` (juga `...Version`) di gradle, tanpa komentar."""
    m = re.search(rf"^\s*{name}Sdk(?:Version)?\s*=?\s*(.+?)\s*$", text, re.M)
    return re.sub(r"\s*(//|/\*).*$", "", m.group(1)) if m else None   # komentar gradle bisa berisi apa saja


def _sdk_value(raw: str | None, ctx: dict, flutter_key: str) -> tuple[int | None, str]:
    """(angka, asal angka) dari nilai mentah: literal, version catalog, atau `flutter.*` (repo Flutter saja)."""
    if raw and _ascii_digits(raw):
        return int(raw), f"{ctx['gradle']}: {raw}"
    cm = CATALOG_RX.fullmatch(raw) if raw else None
    if cm and _ascii_digits(ctx["catalog"].get(cm.group(1), "")):
        val = int(ctx["catalog"][cm.group(1)])
        return val, f"{CATALOG_PATH}: {cm.group(1)} = {val}"
    if raw and ctx["flutter"] and raw.startswith("flutter."):
        val = _sdk_from_flutter(ctx["sdk_dir"], flutter_key)
        return val, f"{_shown(raw)} -> {val or '?'} ({ctx['sdk_label']})"
    return None, f"tidak terbaca ({_shown(raw) if raw else 'tidak ada'})"


def _gradle_sdk(app: Path, mod: str = FLUTTER_MODULE) -> dict:
    """minSdk/targetSdk dari gradle app. Angka literal dipakai; `flutter.*` dibaca dari SDK, `libs.versions.*`
    dari version catalog; ekspresi lain (mis. `cond ? 24 : 23`) = tidak diketahui."""
    gradle = next((app / g for g in gradle_files(mod) if (app / g).is_file()), None)
    text = gradle.read_text(errors="replace") if gradle else ""
    flutter = mod == FLUTTER_MODULE
    sdk_dir, sdk_label = _flutter_sdk(app) if flutter else (None, "")
    ctx = {"gradle": gradle.relative_to(app).as_posix() if gradle else None, "flutter": flutter,
           "sdk_dir": sdk_dir, "sdk_label": sdk_label, "catalog": {} if flutter else _catalog(app)}
    out = {"gradle": ctx["gradle"]}
    for name, flutter_key in (("min", "minSdkVersion"), ("target", "targetSdkVersion")):
        out[name], out[name + "_source"] = _sdk_value(_raw_sdk(text, name), ctx, flutter_key)
    return out


# bentuk nilai config yang boleh tampil apa adanya; selain ini (komentar, teks bebas) tidak ditampilkan
SHOWN_FORMS = (r"\d+", r"flutter\.\w+", r"libs\.versions\.[\w.]+?(\.get\(\))?(\.toInt(eger)?\(\))?", r"\$\{\w+\}", r"@xml/(\w+|\$\{\w+\})", r"[\w.]+\s*\?\s*\d+\s*:\s*\d+")


def _shown(text: str) -> str:
    """Teks dari file repo yang boleh masuk laporan: hanya bentuk di SHOWN_FORMS."""
    ok = any(re.fullmatch(f, text) for f in SHOWN_FORMS) and not looks_random(text)
    return text if ok else HIDDEN


def _catalog(app: Path) -> dict[str, str]:
    from gradle_project import catalog_versions
    return catalog_versions(app)


CATALOG_PATH = "gradle/libs.versions.toml"


def _parse_manifest(app: Path, mod: str = FLUTTER_MODULE):
    """Parse manifest repo (tak tepercaya) tanpa entity eksternal / jaringan. XMLSyntaxError diteruskan."""
    from lxml import etree
    parser = etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False)
    return etree.parse(str(app / manifest_path(mod)), parser).getroot()


def _read_nsc(app: Path, ref: str | None, mod: str = FLUTTER_MODULE) -> tuple[dict, str | None]:
    """android:networkSecurityConfig="@xml/nama" -> fakta NSC. Kembalikan (fakta, path atau None)."""
    name = ref[len(XML_REF):] if ref and ref.startswith(XML_REF) else ""
    if not NSC_NAME_RX.match(name):
        return {}, None
    rel = posixpath.normpath(f"{mod}/src/main/res/xml/{name}.xml")
    p = app / rel
    return (nsc_facts(p.read_text(errors="replace")), rel) if p.is_file() else ({}, None)


def _variant_manifests(app: Path, mod: str) -> list[dict]:
    """Manifest flavor/build type (src/<varian>/AndroidManifest.xml): digabung saat build varian itu, tak dinilai."""
    src = app / mod / "src"
    found = sorted(p for p in src.glob("*/AndroidManifest.xml")
                   if p.parent.name not in NON_SHIPPED_SETS and SOURCE_SET_RX.match(p.parent.name)) \
        if src.is_dir() else []
    return [{"what": p.relative_to(app).as_posix(), "value": "manifest varian", "kind": "variant_manifest",
             "why": f"digabung ke manifest utama saat build varian {p.parent.name}; isinya tidak dinilai di sini, "
                    "cek di APK varian itu"} for p in found]


def _app_flags(app_el) -> tuple[dict, list[dict]]:
    """Atribut <application> yang dinilai; placeholder `${...}` = "?" + dicatat tak pasti."""
    flags, uncertain = {}, []
    for name in APP_FLAGS:
        val = app_el.get(NS + name) if app_el is not None else None
        if val and PLACEHOLDER_RX.search(val):
            uncertain.append({"what": f"android:{name}", "value": _shown(val),
                              "why": "placeholder diisi saat build (manifestPlaceholders); cek nilainya per varian rilis"})
            val = "?"   # bukan None: None berarti "absen = default platform", itu vonis yang salah
        flags[name] = val
    return flags, uncertain


def _sdk_uncertain(sdk: dict) -> list[dict]:
    return [{"what": f"{name}Sdk", "value": sdk[name + "_source"],
             "why": "aturan yang bergantung versi Android (cleartext default, allowBackup, minSdk) "
                    "dinilai tanpa angka ini; cek nilainya di APK rilis"}
            for name in ("min", "target") if sdk[name] is None]


def config_facts(app: Path, mod: str = FLUTTER_MODULE) -> dict:
    """Fakta konfigurasi dari source, kunci sama dengan apk_facts. `uncertain` = nilai yang baru
    ditentukan saat build (placeholder) atau tak terbaca."""
    mani = _parse_manifest(app, mod)
    app_el = mani.find("application")
    flags, uncertain = _app_flags(app_el)
    nsc, nsc_path = _read_nsc(app, flags["networkSecurityConfig"], mod)
    if flags["networkSecurityConfig"] not in (None, "?") and not nsc_path:
        uncertain.append({"what": "android:networkSecurityConfig", "value": _shown(flags["networkSecurityConfig"]),
                          "why": "file NSC tidak ditemukan di res/xml"})
    sdk = _gradle_sdk(app, mod)
    uncertain += _sdk_uncertain(sdk)
    uncertain += [] if mod == FLUTTER_MODULE else _variant_manifests(app, mod)
    comps = parse_components(app_el, NS)
    return {
        **comps,
        "cleartext_attr": flags["usesCleartextTraffic"],
        "allow_backup_attr": flags["allowBackup"],
        "debuggable": flags["debuggable"] == "true",
        "nsc": nsc, "nsc_path": nsc_path,
        "permissions": sorted({e.get(NS + "name") for e in mani.findall("uses-permission") if e.get(NS + "name")}),
        "min_sdk": sdk["min"] or 0, "target_sdk": sdk["target"] or 0, "sdk": sdk,
        "uncertain": uncertain,
    }


def scan(app: Path, mod: str = FLUTTER_MODULE) -> dict:
    """Temuan konfigurasi dari source. `app` = root repo Flutter / root Gradle, `mod` = modul app di dalamnya.
    Tanpa manifest -> found=False (bukan "aman")."""
    manifest = manifest_path(mod)
    if not (app / manifest).is_file():
        return {"found": False, "reason": f"{manifest} tidak ada (bukan app Android, atau folder salah)"}
    from lxml import etree
    try:
        facts = config_facts(app, mod)
    except etree.XMLSyntaxError as e:   # manifest rusak tak boleh menggagalkan scan secret/library
        # pesan parser bisa memuat potongan isi file: cukup nomor barisnya
        return {"found": False, "reason": f"{manifest} tidak bisa dibaca (XML rusak di baris {e.lineno}); "
                                          "konfigurasi tidak dicek"}
    F = Findings()
    apply_rules(facts, {}, [], F)
    findings = [{**x, "source": "source-config", "location": _location(x, facts, manifest), "rule_location": x["location"]}
                for x in F.items if not x.get("positive")]
    return {"found": True, "manifest": manifest, "application_id": _application_id(app, mod),
            "app_label": app_label(app, mod), "nsc": facts["nsc_path"], "sdk": facts["sdk"],
            "findings": findings, "uncertain": facts["uncertain"],
            "notes": [MERGER_NOTE if mod == FLUTTER_MODULE else MERGER_NOTE_NATIVE],
            # hanya bila ada, supaya JSON repo Flutter lama tidak berubah
            **({"application_id_suffixes": sfx} if (sfx := _suffixes(app, mod)) else {}),
            **({"application_ids": ids} if len(ids := _application_ids(app, mod)) > 1 else {}),
            **({} if mod == FLUTTER_MODULE else {"version_name": _version_name(app, mod)})}


def app_label(app: Path, mod: str = FLUTTER_MODULE) -> str | None:
    """Nama app dari source: android:label literal / @string/... di strings.xml, lalu `name:` pubspec."""
    from lxml import etree
    label = None
    if (app / manifest_path(mod)).is_file():
        try:
            el = _parse_manifest(app, mod).find("application")
        except etree.XMLSyntaxError:
            el = None
        label = el.get(NS + "label") if el is not None else None
    if label and label.startswith("@string/"):
        strings = app / mod / "src/main/res/values/strings.xml"
        m = re.search(rf'<string name="{re.escape(label[8:])}">([^<]+)</string>',
                      strings.read_text(errors="replace")) if strings.is_file() else None
        label = m.group(1).strip() if m else None
    if label and not label.startswith(("@", "$")):
        return label
    pub = app / "pubspec.yaml"
    m = re.search(r"^name:\s*(\S+)", pub.read_text(errors="replace"), re.M) if pub.is_file() else None
    return m.group(1) if m else None


def _gradle_text(app: Path, mod: str) -> str:
    gradle = next((app / g for g in gradle_files(mod) if (app / g).is_file()), None)
    return gradle.read_text(errors="replace") if gradle else ""


def _suffixes(app: Path, mod: str) -> list[str]:
    """applicationIdSuffix literal (build type / flavor): paket APK = applicationId + suffix."""
    return sorted(set(re.findall(rf'applicationIdSuffix\s*=?\s*["\']({ID_PART_RX})["\']', _gradle_text(app, mod))))


def _version_name(app: Path, mod: str) -> str | None:
    """versionName literal pertama (defaultConfig). Variabel / dari CI = None."""
    m = re.search(r'versionName\s*=?\s*["\']([\w.\-+]+)["\']', _gradle_text(app, mod))
    return safe_version(m.group(1)) if m else None


# nilai harus berdiri sendiri sampai akhir pernyataan: `appId + ".debug"` = ekspresi, tak terbaca (bukan `appId`)
_APP_ID_EXPR = re.compile(r"""(?<![.\w$])applicationId\b[ \t]*=?[ \t]*(["'][^"'\n]*["']|[A-Za-z_][\w.]*"""
                          r"""(?:\(\s*["']\w+["']\s*\))?(?:[ \t]+as[ \t]+String)?)(?=[ \t]*(?:[\n;}]|$))""")
_APP_ID_WRITTEN = re.compile(r"""(?<![.\w$])applicationId\b[ \t]*(?:=|["'\w(])""")   # diisi, bentuk apa pun
APP_ID_RX = re.compile(r"[A-Za-z][\w.]{0,127}")


def _application_ids(app: Path, mod: str) -> list[str]:
    """Semua applicationId (defaultConfig + override per flavor), urut kemunculan. Literal dibaca langsung;
    variabel (`APP_ID`, `"${appId}"`, `project.property("x")`) dicari nilainya di gradle.properties dan
    `val/def/ext` build file (gradle_libs.properties). Tetap tak terbaca (dari CI / fungsi) = dilewati."""
    import gradle_libs
    module_dir = app / mod
    root = app / "android" if mod == FLUTTER_MODULE else app
    props: dict | None = None
    out = []
    for raw in _APP_ID_EXPR.findall(gradle_libs.strip_comments(_gradle_text(app, mod))):
        raw = re.sub(r"[ \t]+as[ \t]+String$", "", raw)
        value = raw[1:-1] if raw[0] in "\"'" else raw
        if raw[0] not in "\"'" or "$" in value:
            props = gradle_libs.properties(root, module_dir) if props is None else props
            value = gradle_libs.resolve(value, props)
        if value and APP_ID_RX.fullmatch(value):   # nilai tak tepercaya tampil di laporan: hanya bentuk paket
            out.append(value)
    return list(dict.fromkeys(out))


def _application_id(app: Path, mod: str = FLUTTER_MODULE) -> str | None:
    """applicationId pertama (defaultConfig) untuk mencocokkan repo dengan APK. Tak ditulis sama sekali =
    `namespace` (perilaku AGP). Tak terbaca = None."""
    import gradle_libs
    text = gradle_libs.strip_comments(_gradle_text(app, mod))
    if (ids := _application_ids(app, mod)) or _APP_ID_WRITTEN.search(text):
        return next(iter(ids), None)   # ditulis tapi tak terbaca: jangan tebak dari namespace
    m = re.search(r"""\bnamespace\s*=?\s*["']([^"'\n]+)["']""", text)
    return m.group(1) if m and APP_ID_RX.fullmatch(m.group(1)) else None


def _location(f: dict, facts: dict, manifest: str = MANIFEST) -> str:
    """Tunjuk file source tempat perbaikan dilakukan."""
    loc = f.get("location", "")
    if "network_security_config" in loc and facts["nsc_path"]:
        return facts["nsc_path"]
    if f["category"] == "MSTG-RESILIENCE-1" and facts["sdk"]["gradle"]:
        return facts["sdk"]["gradle"]
    return manifest + ("" if loc in ("AndroidManifest", "") or loc.startswith("AndroidManifest") else f" ({loc})")


def _selfcheck() -> None:
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        app = Path(d)
        (app / "android/app/src/main/res/xml").mkdir(parents=True)
        (app / MANIFEST).write_text(
            '<manifest xmlns:android="http://schemas.android.com/apk/res/android">'
            '<uses-permission android:name="android.permission.WRITE_EXTERNAL_STORAGE"/>'
            '<application android:usesCleartextTraffic="true" android:allowBackup="${allowBackup}" '
            'android:networkSecurityConfig="@xml/nsc">'
            '<activity android:name=".Pay" android:exported="true"/></application></manifest>')
        (app / "android/app/src/main/res/xml/nsc.xml").write_text(
            '<network-security-config><base-config cleartextTrafficPermitted="true"><trust-anchors>'
            '<certificates src="user"/></trust-anchors></base-config></network-security-config>')
        (app / "android/app/build.gradle.kts").write_text("android {\n  minSdk = 24\n  targetSdk = 35\n}\n")
        rep = scan(app)
        by = {x["title"]: x for x in rep["findings"]}
        assert by["network_security_config mengizinkan HTTP polos"]["cvss"]["score"] == 7.6, by.keys()
        # minSdk>=24: manifest diabaikan saat NSC ada, jadi tak ada temuan manifest dobel
        assert "Lalu lintas HTTP polos diizinkan (bisa disadap)" not in by, by.keys()
        # NSC tanpa atribut cleartext + targetSdk>=28 + minSdk>=24: usesCleartextTraffic=true diabaikan Android
        nsc_file = app / "android/app/src/main/res/xml/nsc.xml"
        nsc_file.write_text(nsc_file.read_text().replace(' cleartextTrafficPermitted="true"', ""))
        assert not any(x["category"] == "MSTG-NETWORK-2" and not x.get("positive") for x in scan(app)["findings"]), \
            "NSC menimpa usesCleartextTraffic mulai API 24"
        assert by["App memercayai sertifikat yang dipasang pengguna (user CA)"]["location"].endswith("nsc.xml")
        assert not any(x["category"] == "MSTG-STORAGE-8" for x in rep["findings"]), "placeholder bukan vonis"
        assert [u["what"] for u in rep["uncertain"]] == ["android:allowBackup"], rep["uncertain"]
        assert any(x["location"].endswith("(.Pay)") for x in rep["findings"]), "komponen ter-ekspor ditunjuk"
        assert rep["sdk"]["target"] == 35 and rep["sdk"]["min"] == 24, rep["sdk"]
        assert all(x["source"] == "source-config" and not x.get("positive") for x in rep["findings"])
        _check_edge_cases(app)
    _check_native()
    print("source_config selfcheck OK")


def _check_edge_cases(app: Path) -> None:
    """SDK tak terbaca, NSC di luar res/xml, manifest rusak / ber-entity, manifest tidak ada."""
    # gradle flutter.* tanpa SDK terbaca -> tidak diketahui (bukan angka karangan)
    (app / "android/app/build.gradle.kts").write_text("android {\n  targetSdk = flutter.targetSdkVersion\n}\n")
    assert _gradle_sdk(app)["target_source"].startswith("flutter.targetSdkVersion ->"), _gradle_sdk(app)
    (app / "android/app/build.gradle.kts").write_text("android {\n  minSdk = a ? 24 : 23\n  targetSdk = 35\n}\n")
    assert [u["what"] for u in scan(app)["uncertain"]] == ["android:allowBackup", "minSdk"], scan(app)["uncertain"]
    (app / "android/app/src/main/res/xml/luar.xml").write_text('<network-security-config><base-config '
                                                              'cleartextTrafficPermitted="true"/></network-security-config>')
    assert _read_nsc(app, "@xml/../xml/luar") == ({}, None), "@xml/.. tak boleh keluar dari res/xml"
    (app / MANIFEST).write_text('<?xml version="1.0"?><!DOCTYPE m [<!ENTITY x SYSTEM "file:///etc/hostname">]>'
                                '<manifest><application android:label="&x;"/></manifest>')
    assert scan(app)["found"] is False and "tidak bisa dibaca" in scan(app)["reason"], "manifest rusak/entity -> dilewati"
    (app / MANIFEST).unlink()
    assert scan(app)["found"] is False, "tanpa manifest -> found False"


NATIVE_FIXTURE_SDK = (26, 35)   # minSdk, targetSdk di version catalog repo uji
ROOT_FIXTURE_SDK = (23, 34)   # minSdk / targetSdk fixture project satu modul


def _check_native() -> None:
    """Repo native: modul bukan `app`, SDK dari version catalog, manifest per flavor dicatat tak pasti."""
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        (root / "mobile/src/main/res/xml").mkdir(parents=True)
        (root / "mobile/src/prod").mkdir()
        (root / "mobile/src/androidTest").mkdir()
        (root / "gradle").mkdir()
        min_sdk, target_sdk = NATIVE_FIXTURE_SDK
        (root / CATALOG_PATH).write_text(f'[versions]\nminSdk = "{min_sdk}"\ntarget-sdk = "{target_sdk}"\n')
        (root / "mobile/build.gradle.kts").write_text(
            'android {\n  defaultConfig {\n    applicationId = "com.contoh.app"\n'
            '    minSdk = libs.versions.minSdk.get().toInt()\n    targetSdk = libs.versions.target.sdk.get().toInt()\n'
            '  }\n}\n')
        (root / manifest_path("mobile")).write_text(
            '<manifest xmlns:android="http://schemas.android.com/apk/res/android">'
            '<application android:label="Contoh" android:allowBackup="true"/></manifest>')
        (root / "mobile/src/prod/AndroidManifest.xml").write_text("<manifest/>")
        (root / "mobile/src/androidTest/AndroidManifest.xml").write_text("<manifest/>")
        rep = scan(root, "mobile")
        assert rep["found"] and rep["manifest"] == "mobile/src/main/AndroidManifest.xml", rep
        assert (rep["sdk"]["min"], rep["sdk"]["target"]) == (min_sdk, target_sdk), rep["sdk"]
        assert rep["sdk"]["min_source"] == f"{CATALOG_PATH}: minSdk = {min_sdk}", rep["sdk"]
        assert rep["application_id"] == "com.contoh.app" and rep["app_label"] == "Contoh"
        assert [u["what"] for u in rep["uncertain"]] == ["mobile/src/prod/AndroidManifest.xml"], rep["uncertain"]
        assert any(x["category"] == "MSTG-STORAGE-8" and x["location"].startswith("mobile/src/main")
                   for x in rep["findings"]), "allowBackup ditunjuk ke manifest modul"
        assert rep["notes"] == [MERGER_NOTE_NATIVE] and rep["version_name"] is None
        (root / "mobile/build.gradle.kts").write_text(
            'android {\n  defaultConfig {\n    versionName = "2.1.0"\n  }\n  buildTypes {\n'
            '    getByName("debug") { applicationIdSuffix = ".debug" }\n  }\n'
            '  productFlavors { create("staging") { applicationIdSuffix = ".staging" } }\n}\n')
        rep = scan(root, "mobile")
        assert rep["version_name"] == "2.1.0" and rep["application_id_suffixes"] == [".debug", ".staging"], rep
        (root / "mobile/build.gradle.kts").write_text("android {\n  minSdk = flutter.minSdkVersion\n}\n")
        assert scan(root, "mobile")["sdk"]["min"] is None, "flutter.* di repo native: tak dibaca dari SDK Flutter"
        _check_native_hostile(root)
    _check_native_root()
    _check_application_id_forms()


def _check_application_id_forms() -> None:
    """applicationId variabel dibaca nilainya (FEI-151); tak ditulis = namespace; tak terbaca = None, bukan tebakan."""
    import tempfile
    cases = (('final def APP_ID = "com.contoh.var"\nandroid { defaultConfig { applicationId APP_ID } }', None),
             ('android { defaultConfig { applicationId = appId } }', "appId=com.contoh.prop\n"),
             ('android { defaultConfig { applicationId "${appId}" } }', "appId=com.contoh.prop\n"),
             ('android { defaultConfig { applicationId = project.property("appId") as String } }', "appId=com.contoh.prop\n"),
             ('ext { appId = "com.contoh.ext" }\nandroid { defaultConfig { applicationId rootProject.ext.appId } }', None),
             ('android { namespace "com.contoh.ns"\n defaultConfig { applicationIdSuffix ".debug" } }', None),
             ('// applicationId diisi CI\nandroid { namespace "com.contoh.ns" }', None))
    want = ["com.contoh.var", "com.contoh.prop", "com.contoh.prop", "com.contoh.prop", "com.contoh.ext", "com.contoh.ns", "com.contoh.ns"]
    for (gradle, props), expect in zip(cases, want):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "mobile").mkdir()
            (root / "mobile/build.gradle").write_text(gradle)
            if props:
                (root / "gradle.properties").write_text(props)
            assert _application_id(root, "mobile") == expect, (gradle, _application_id(root, "mobile"))
    with tempfile.TemporaryDirectory() as d:
        (Path(d) / "mobile").mkdir()
        for gradle in ('android { namespace "com.ns"\n defaultConfig { applicationId System.getenv("ID") } }',
                       'android { defaultConfig { applicationId "${base}.app" } }',
                       'val id = "bukan paket; rm -rf"\nandroid { defaultConfig { applicationId = id } }',
                       'android { namespace "com.ns"\n defaultConfig { applicationId appId + ".debug" } }',
                       'android { defaultConfig { applicationId "com.x" + sfx } }',
                       'val appId = "com.a"\nandroid { productFlavors { create("b") { val appId = "com.b" } }\n'
                       '  defaultConfig { applicationId = appId } }'):
            (Path(d) / "mobile/build.gradle").write_text(gradle)
            assert _application_id(Path(d), "mobile") is None, gradle


def _check_native_root() -> None:
    """Project satu modul: modul app di root ("."), path laporan tanpa awalan "./"."""
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        (root / "src/main").mkdir(parents=True)
        (root / "src/prod").mkdir()
        min_sdk, target_sdk = ROOT_FIXTURE_SDK
        (root / "build.gradle").write_text("android {\n  defaultConfig {\n    applicationId 'com.contoh.satu'\n"
                                           f"    minSdkVersion {min_sdk}\n    targetSdkVersion {target_sdk}\n  }}\n}}\n")
        (root / "src/main/AndroidManifest.xml").write_text(
            '<manifest xmlns:android="http://schemas.android.com/apk/res/android">'
            '<application android:allowBackup="true"/></manifest>')
        (root / "src/prod/AndroidManifest.xml").write_text("<manifest/>")
        rep = scan(root, ".")
        assert rep["manifest"] == "src/main/AndroidManifest.xml" and rep["application_id"] == "com.contoh.satu", rep
        assert rep["sdk"]["min"] == min_sdk and [u["what"] for u in rep["uncertain"]] == ["src/prod/AndroidManifest.xml"]
        assert any(x["location"].startswith("src/main/") for x in rep["findings"]), rep["findings"]


def _check_native_hostile(root: Path) -> None:
    """Isi repo tak tepercaya: digit Unicode tak membuat crash, nama varian aneh tak tampil, bentuk Groovy terbaca."""
    (root / "mobile/build.gradle").write_text("android {\n  minSdkVersion libs.versions.minSdk.get().toInteger()\n"
                                              "  targetSdkVersion ²\n}\n")
    (root / "mobile/build.gradle.kts").unlink()
    (root / "mobile/src/x y").mkdir()
    (root / "mobile/src/x y/AndroidManifest.xml").write_text("<manifest/>")
    rep = scan(root, "mobile")
    assert rep["sdk"]["min"] == NATIVE_FIXTURE_SDK[0] and rep["sdk"]["target"] is None, rep["sdk"]
    assert not any("x y" in u["what"] for u in rep["uncertain"]), "nama folder varian aneh tidak masuk laporan"


if __name__ == "__main__":
    _selfcheck()
