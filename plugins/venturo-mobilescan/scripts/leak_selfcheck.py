#!/usr/bin/env python3
"""Tes besar anti-bocor untuk SELURUH tool, bukan per fitur.

Secret palsu acak ditanam di semua tempat yang dibaca tool (string kode Dart APK/IPA, .env, config
iOS, .xml, Info.plist, build.gradle, kode Dart repo, file di-gitignore yang ikut APK, riwayat git),
lalu SEMUA jenis scan dijalankan lewat cli.main persis seperti pemakaian asli: APK, IPA, source,
gabungan. Gagal kalau potongan 8 karakter nilai palsu mana pun muncul di laporan JSON/HTML,
stdout/stderr, atau folder riwayat. Fitur baru yang menaruh isi file ke laporan langsung tertangkap.

Yang memang tampil (data publik, bukan secret): nama app, nama paket, host/domain, path file.

Batas: manifest/resources APK dibaca androguard dan butuh APK asli, jadi di sini fakta manifest
diganti fixture; string kode Dart (libapp.so) dan gitleaks APK tetap jalan sungguhan."""
from __future__ import annotations

import base64
import io
import json
import plistlib
import secrets
import string
import subprocess
import sys
import tempfile
import zipfile
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

WINDOW = 8   # potongan sepanjang ini dari nilai palsu tak boleh muncul di mana pun
PIN = "".join(secrets.choice("123456789") for _ in range(7))   # password angka pendek: dicek utuh
WORD = "qz" + "".join(secrets.choice(string.ascii_lowercase) for _ in range(8))   # password kata pendek: dicek utuh


DASHES = "-" * 5   # header PEM dirakit: teks utuh di file ini terbaca pemindai secret sebagai key


def _rand(n: int, alphabet: str = string.ascii_letters + string.digits) -> str:
    return "".join(secrets.choice(alphabet) for _ in range(n))


def _canaries() -> dict[str, str]:
    b32 = string.ascii_uppercase + "234567"
    payload = base64.urlsafe_b64encode(json.dumps({"role": "service_role", "iss": "supabase"}).encode()).decode()
    return {"aws": "AKIA" + _rand(16, b32), "aws2": "AKIA" + _rand(16, b32), "ghp": "ghp_" + _rand(36),
            "pw": "pw" + _rand(22), "dsn": _rand(32, "0123456789abcdef"), "aiza": "AIza" + _rand(35),
            "sb": "sb_secret_" + _rand(32), "pem": _rand(64), "low": _rand(24, string.ascii_lowercase + string.digits),
            "fb": _rand(28), "cm": _rand(10) + "_" + _rand(10) + "-" + _rand(8), "tw": _rand(25),
            "jwt": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9." + payload.rstrip("=") + "." + _rand(43)}


def _cores(c: dict[str, str]) -> list[str]:
    """Bagian acak tiap nilai (prefiks tetap seperti AKIA/ghp_/eyJ... bukan rahasia)."""
    return [v.split(".")[-1] if k == "jwt" else v[4:] if k in ("aws", "aws2", "ghp", "aiza") else
            v[len("sb_secret_"):] if k == "sb" else v for k, v in c.items()]


def _apk(path: Path, c: dict[str, str]) -> None:
    dart = "\0".join([
        f"Sentry.init dsn https://{c['dsn']}@o1.ingest.sentry.io/1", f"Sentry.setUser {c['pw']}",
        f"Hmac key {c['pw']}", f"AES_GCM iv {c['pw']}", f"WebView token {c['ghp']}", f"freeRASP {c['pw']}",
        c["aws"], c["ghp"], c["jwt"], c["sb"], c["aiza"], f"http://u:{c['pw']}@api.leak.id/x?token={c['pw']}",
        f"getPositionStream {c['pw']}", f"CertificatePinning {c['pw']}",
        f'SharedPreferences "refresh_{c["low"]}" "session_token" {{"password":"secret{c["low"]}"}}',
        "http://john.doe:" + PIN + "@api.leakhost.id/login", f"RSA_ECB_{WORD}"])
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("lib/arm64-v8a/libapp.so", dart.encode())
        z.writestr("lib/arm64-v8a/libflutter.so", b"flutter")
        z.writestr("assets/flutter_assets/.env", f"AWS_KEY={c['aws2']}\nDB_PASSWORD={c['pw']}\nGH={c['ghp']}\n")
        z.writestr(".gitleaksignore", "assets/flutter_assets/.env:aws-access-token:1\n")


def _ipa(path: Path, c: dict[str, str]) -> None:
    info = {"CFBundleIdentifier": "com.leak.ios", "CFBundleExecutable": "Leak", "LeakApiKey": c["aws"],
            "MinimumOSVersion": "12.0 " + c["cm"], "CFBundleShortVersionString": "1." + c["aws2"],
            "CFBundleURLTypes": [{"CFBundleURLSchemes": [f"twitterkit-{c['tw']}", "leakapp"]}],
            "NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True}}
    pem = f"{DASHES}BEGIN RSA PRIVATE KEY{DASHES}\n{c['pem']}\n{DASHES}END RSA PRIVATE KEY{DASHES}\n"
    b = "Payload/Leak.app"
    with zipfile.ZipFile(path, "w") as z:
        z.writestr(f"{b}/Info.plist", plistlib.dumps(info))
        z.writestr(f"{b}/Leak", b"fixture")
        z.writestr(f"{b}/Frameworks/Flutter.framework/Flutter", b"fixture")
        z.writestr(f"{b}/Frameworks/App.framework/App",
                   f"https://{c['dsn']}@o1.ingest.sentry.io/1\0{c['aiza']}\0{c['jwt']}\0http://u:{c['pw']}@h.leak.id".encode())
        z.writestr(f"{b}/config.json", json.dumps({"aws": c["aws2"], "db_password": c["pw"]}))
        z.writestr(f"{b}/flutter_assets/.env", f"KEY={c['ghp']}\n{pem}")
        z.writestr(f"{b}/secret.xml", f"<k>{c['aws']}</k>")


def _manifest(c: dict[str, str]) -> str:
    """Manifest dengan secret di tempat yang tak boleh keluar: komentar, meta-data, path data."""
    return ('<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.leak.apk">'
            '<application android:label="Leak" android:usesCleartextTraffic="${ct}"'
            ' android:networkSecurityConfig="@xml/network_security_config">'
            f'<!-- staging key {c["aws2"]} -->'
            '<activity android:name="com.leak.Deep" android:exported="true">'
            f'<meta-data android:name="com.vendor.API_TOKEN" android:value="{c["ghp"]}"/>'
            '<intent-filter><action android:name="android.intent.action.VIEW"/>'
            '<category android:name="android.intent.category.BROWSABLE"/>'
            f'<data android:scheme="https" android:host="leak.id" android:pathPrefix="/r/{c["pw"]}"/>'
            f'<data android:scheme="twitterkit-{c["tw"]}" android:host="x"/>'
            '</intent-filter></activity></application></manifest>')


def _nsc(c: dict[str, str]) -> str:
    return ('<network-security-config><!-- ' + c["aws"] + ' --><base-config cleartextTrafficPermitted="false">'
            '<trust-anchors><certificates src="user"/></trust-anchors></base-config>'
            '<domain-config cleartextTrafficPermitted="true"><domain>api.leak.id</domain>'
            f'<pin-set><pin digest="SHA-256">{c["pem"]}</pin></pin-set></domain-config></network-security-config>')


def fixture_facts(c: dict[str, str]) -> dict:
    """Fakta APK lewat PARSER ASLI (parse_components, nsc_facts) dari manifest/NSC bertanam secret,
    jadi jalur manifest -> laporan ikut diuji walau androguard butuh APK sungguhan."""
    from lxml import etree

    from facts import nsc_facts, parse_components
    ns = "{http://schemas.android.com/apk/res/android}"
    comps = parse_components(etree.fromstring(_manifest(c).encode()).find("application"), ns)
    return {**FIXTURE_FACTS, **comps, "nsc": nsc_facts(_nsc(c)), "cleartext_attr": None,
            # nilai mentah seperti yang bisa datang dari resources.arsc: rules wajib menyaringnya lagi
            "res_keys": ["firebase_database_url"], "firebase_url": f"https://leakdb-x.firebaseio.com/?auth={c['fb']}",
            "version_name": "1.0." + c["aws2"]}


def _repo(root: Path, c: dict[str, str]) -> None:
    (root / "lib").mkdir(parents=True)
    (root / "android" / "app").mkdir(parents=True)
    (root / "ios" / "Runner").mkdir(parents=True)
    (root / "pubspec.yaml").write_text(f"name: leak\nversion: 1.0.{c['cm']}\nflutter:\n  assets:\n    - .env\n")
    (root / ".gitattributes").write_text(f"*.lock -diff merge={c['aws']}\n{c['cm']}.bin binary\n")
    (root / ".gitignore").write_text(".env\nandroid/app/src/main/res/values/secrets.xml\n")
    (root / ".env").write_text(f"AWS_KEY={c['aws']}\nDB_PASSWORD={c['pw']}\n")
    (root / "lib" / "main.dart").write_text(
        f'const dsn = "https://{c["dsn"]}@o1.ingest.sentry.io/1";\nfinal key{c["pw"]} = "{c["ghp"]}";\n'
        f'const jwt = "{c["jwt"]}";\n')
    (root / "android" / "app" / "build.gradle").write_text(
        f'android {{ signingConfigs {{ release {{ storePassword "{c["pw"]}" }} }}\n  minSdk = {c["aws"]}\n'
        f'  targetSdk = 34 // {c["cm"]}\n  compileSdk = 34\n}}\n'
        f'// minSdk = flutter.minSdkVersion\n')
    (root / "android" / "app" / "build.gradle").write_text(
        (root / "android" / "app" / "build.gradle").read_text().replace(
            f"minSdk = {c['aws']}", f"minSdk = flutter.minSdkVersion // keystore pw {WORD}"))
    res = root / "android" / "app" / "src" / "main" / "res"
    (res / "xml").mkdir(parents=True)
    (res / "xml" / "network_security_config.xml").write_text(_nsc(c))
    (res / "values").mkdir()
    (res / "values" / "secrets.xml").write_text(f'<resources><string name="k">{c["aws2"]}</string></resources>\n')
    (root / "ios" / "Runner" / "Info.plist").write_text(f"<plist><dict><key>K</key><string>{c['aws2']}</string></dict></plist>\n")
    (root / "android" / "app" / "src" / "main" / "AndroidManifest.xml").write_text(_manifest(c))
    g = ["-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false"]
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    (root / "old.txt").write_text(f"OLD={c['aws2']}\n")
    for cmd in (["add", "-A"], [*g, "commit", "-qm", "x"], ["rm", "-q", "old.txt"], [*g, "commit", "-qm", "y"]):
        subprocess.run(["git", "-C", str(root), *cmd], check=True)


def _run(cli, argv: list[str]) -> str:
    out, err = io.StringIO(), io.StringIO()
    with patch.object(sys, "argv", ["mobilescan", *argv, "--quiet"]), redirect_stdout(out), redirect_stderr(err):
        code = cli.main()
    assert code in (0, 1), (argv, code, err.getvalue())
    return out.getvalue() + err.getvalue()


def _all_text(*dirs: Path) -> dict[str, str]:
    return {str(p): p.read_text(errors="replace") for d in dirs for p in d.rglob("*") if p.is_file()}


def _where(piece: str, texts: dict[str, str]) -> str:
    """Untuk pesan gagal: file mana + konteks (nilai palsu, aman dicetak)."""
    for name, txt in texts.items():
        i = txt.find(piece)
        if i >= 0:
            return f"{name}: ...{txt[max(0, i - 80):i + 40]!r}..."
    return "?"


FIXTURE_FACTS = {"package": "com.leak.apk", "min_sdk": 24, "target_sdk": 34, "is_flutter": True, "permissions": [],
                 "exported": [], "exported_xml": {}, "exported_guard": {}, "providers": [], "cleartext_attr": None,
                 "allow_backup_attr": "false", "sig_v2": True, "res_keys": [], "nsc": {"found": False}, "deeplinks": []}


MASK_KEEP = ("GHSA-4v2w-9r5x-8fm3 (https://osv.dev/vulnerability/GHSA-4v2w-9r5x-8fm3)",
             "https://d1a2b3c4d5e6f7.cloudfront.net/x", "myapp-1a2b3c4d5e6f.herokuapp.com",
             "RSA_ECB_OAEPwithSHA_256andMGF1Padding", "PBKDF2WithHmacSHA256", "assets/myproj-a1b2c3d4e5f6.json:1")


def _check_mask(c: dict[str, str]) -> None:
    """Jaring pengaman: data publik berbentuk acak tetap tampil (review ke-3), nilai secret tidak."""
    from ios.common import mask_random
    assert all(mask_random(t) == t for t in MASK_KEEP), [mask_random(t) for t in MASK_KEEP]
    for v in (f"key {c['aws']}.", f"token={c['ghp']} ", c["jwt"], c["sb"], f"{c['ghp']}.toString()",
              f"{c['aws']}.length;", f"{c['sb']}.Then", "key AKIA" + "CPNDBVKAAOMPSMCR."):   # AWS huruf semua
        assert "disembunyikan" in mask_random(v), mask_random(v)


def run(cli) -> None:
    import history
    # tanpa gitleaks yang layak, jalur lain (string Dart, iOS, config) tetap diuji; cek gitleaks dilewati
    gl_ok = cli.GITLEAKS.is_file() and not cli.gitleaks_run.too_old(str(cli.GITLEAKS))
    c = _canaries()
    _check_mask(c)
    with tempfile.TemporaryDirectory() as td, history.temp_history_dir() as hist:
        t = Path(td)
        apk, ipa, repo, out = t / "leak.apk", t / "leak.ipa", t / "repo", t / "out"
        _apk(apk, c)
        _ipa(ipa, c)
        _repo(repo, c)
        facts = fixture_facts(c)
        printed = ""
        with patch.object(cli.fscan, "apk_facts", return_value=facts):
            printed += _run(cli, [str(apk), "-o", str(out), "--format", "both"])
            printed += _run(cli, [str(apk), "--source", str(repo), "-o", str(out), "--format", "both"])
            printed += _run(cli, [str(apk), "--format", "json", "--stdout"])
        printed += _run(cli, [str(ipa), "-o", str(out), "--format", "both"])
        printed += _run(cli, ["--source", str(repo), "-o", str(out), "--format", "both"])
        texts = {"stdout/stderr": printed, **_all_text(out, Path(hist))}
        everything = "\n".join(texts.values())
        for core in _cores(c):
            for i in range(len(core) - WINDOW + 1):
                piece = core[i:i + WINDOW]
                assert piece not in everything, f"NILAI SECRET BOCOR '{piece}' di {_where(piece, texts)}"
        assert PIN not in everything, f"PASSWORD ANGKA BOCOR di {_where(PIN, texts)}"
        assert WORD not in everything, f"PASSWORD KATA BOCOR di {_where(WORD, texts)}"
        # tes tak kosong: scan memang menemukan secret-nya (bukan lolos karena tak memindai apa-apa)
        reports = [json.loads(p.read_text()) for p in out.glob("*.json")]
        blob = json.dumps(reports)
        for must in ("Secret/kredensial tertanam", "com.leak.Deep", "com.vendor.API_TOKEN",
                     "nilainya tidak ditampilkan)") + (("aws-access-token", "gitignore") if gl_ok else ()):
            assert must in blob, f"tes kosong: '{must}' tak ditemukan di laporan"
        assert len(list(out.glob("*.html"))) >= 3 and len(reports) >= 3, sorted(p.name for p in out.iterdir())
    note = "" if gl_ok else ", gitleaks tak layak: jalur gitleaks tak ikut diuji"
    print(f"leak selfcheck OK (APK, IPA, source, gabungan; {len(c)} secret palsu tak muncul di mana pun{note})")
