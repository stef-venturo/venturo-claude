#!/usr/bin/env python3
"""flutterscan: classifier statis non-AI untuk APK Flutter.

APK (+ opsional gitleaks) -> laporan (dict/JSON).
Deterministik, tanpa AI: fakta (facts.py) -> aturan (rules.py) -> temuan + skor (findings.py).
File ini merakit laporan + selfcheck; dipanggil lewat cli.py.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone

from facts import (_facts_from_text, android_plugins, _loc_stream, _nsc_cleartext_domains, apk_facts, detect_security_libs, mine_strings,
                   parse_components, run_gitleaks, GitleaksSkipped, scan_backend_keys, scan_embedded_secrets)
from findings import CONF_FACTOR, DANGEROUS, HIGH_FLOOR, HIGH_SOFT_CAP, SEV_PENALTY, Findings, compute_score
from rules import NOT_OBF_TITLE, _backend_key_findings, apply_rules

# dipakai cli.py lewat `import flutterscan as fscan`
__all__ = ["apk_facts", "mine_strings", "run_gitleaks", "Findings", "apply_rules",
           "build", "compute_score"]

# --- konteks aplikasi & checklist kontrol (bahan laporan; dibaca render.py) ---
SENSITIVE_PERMS = {
    "android.permission.ACCESS_FINE_LOCATION", "android.permission.ACCESS_COARSE_LOCATION",
    "android.permission.ACCESS_BACKGROUND_LOCATION", "android.permission.CAMERA",
    "android.permission.RECORD_AUDIO", "android.permission.READ_CONTACTS",
    "android.permission.READ_SMS", "android.permission.RECEIVE_SMS",
    "android.permission.READ_PHONE_STATE", "android.permission.READ_CALL_LOG",
}
AUTH_EP_RX = re.compile(r"/(?:login|auth|oauth|token|signin|session|register|password|account)", re.I)


def _sensitivity(facts: dict, re_facts: dict) -> dict:
    """Tebak seberapa 'penting' data yang dipegang app dari sinyal statis — ini yang
    menentukan apakah kontrol seperti pinning WAJIB ada atau sekadar nice-to-have.
    Konservatif: bobot 2 = sinyal kredensial/auth kuat, 1 = PII/backend. Ragu → naik."""
    sig, perms = [], set(facts.get("permissions") or [])
    endpoints = re_facts.get("endpoints") or []
    if re_facts.get("sensitive_pref_keys"):
        sig.append((2, "menyimpan key bernama token/password/secret"))
    if re_facts.get("secure_storage"):
        sig.append((2, "memakai secure storage (indikasi simpan kredensial)"))
    if any(AUTH_EP_RX.search(e) for e in endpoints):
        sig.append((2, "punya endpoint login/auth/token"))
    sp = sorted(perms & SENSITIVE_PERMS)
    if sp:
        sig.append((1, "minta izin sensitif: " + ", ".join(DANGEROUS.get(p, p) for p in sp[:3])))
    if re_facts.get("sentry_setuser"):
        sig.append((1, "mengirim identitas pengguna ke layanan crash (PII)"))
    if re_facts.get("loc_stream") or re_facts.get("loc_oneshot"):
        sig.append((1, "mengakses/melacak lokasi"))
    if (re_facts.get("hosts") and endpoints) or facts.get("firebase_url") or re_facts.get("fb_buckets"):
        sig.append((1, "berkomunikasi dengan backend/Firebase"))
    strong = sum(1 for w, _ in sig if w == 2)
    weak = sum(1 for w, _ in sig if w == 1)
    level = "high" if (strong >= 1 or weak >= 3) else "medium" if weak >= 1 else "low"
    return {"level": level, "signals": [s for _, s in sig]}


def _controls(facts: dict, re_facts: dict, sens: str) -> list[dict]:
    """Checklist kontrol: ADA / TIDAK ADA / belum dicek — supaya absennya kontrol
    KELIHATAN (bukan hilang karena tak jadi temuan). `relevant` naik untuk app
    sensitif; render menandai WARNING bila kontrol relevan tapi absen."""
    has_re = bool(re_facts)   # False = tak ada libapp.so (build debug / bukan Flutter)
    nsc = facts.get("nsc") or {}
    no_dart = ("tak dicek: libapp.so melebihi batas ukuran analisis" if facts.get("libapp_too_large")
               else "tak bisa dicek: tak ada libapp.so (build debug / bukan Flutter)")
    rp = re_facts.get("readable_dart_pkgs", 0)
    obf_unknown = not has_re or 0 < rp < 20   # ambang sama dengan rules.py (obfuscation)

    def ctl(cid, label, present, relevant, note="", unknown=False):
        return {"id": cid, "label": label,
                "state": "unknown" if unknown else ("present" if present else "absent"),
                "relevant": relevant, "note": note}

    pin_note = "" if (has_re or nsc.get("found")) else "pinning level-Dart " + no_dart
    return [
        ctl("pinning", "Certificate pinning (anti-MITM)",
            bool(nsc.get("pinning") or re_facts.get("tls_pinning")), sens in ("high", "medium"), pin_note),
        ctl("cleartext", "Blokir trafik HTTP polos (cleartext)", not facts.get("cleartext"), True),
        ctl("backup", "Backup data app dimatikan", facts.get("allow_backup_attr") == "false",
            sens in ("high", "medium"), "atribut absen → default AKTIF" if not facts.get("allow_backup_attr") else ""),
        ctl("debuggable", "Build rilis non-debuggable", not facts.get("debuggable"), True),
        ctl("signing", "Signing modern (v2/v3)", bool(facts.get("sig_v2") or facts.get("sig_v3")), True),
        ctl("secure_storage", "Secure storage untuk data sensitif", re_facts.get("secure_storage"),
            sens == "high", "" if has_re else no_dart, unknown=not has_re),
        ctl("obfuscation", "Obfuscation kode Dart (anti-RE)", has_re and rp == 0,
            sens == "high", "" if has_re else no_dart, unknown=obf_unknown),
        ctl("rasp", "Proteksi runtime (RASP/anti-tamper)", re_facts.get("rasp"),
            sens == "high",
            "ADA → tahan terhadap root/instrumentasi; uji dinamis perlu menangani RASP dulu"
            if re_facts.get("rasp") else (no_dart if not has_re else ""),
            unknown=not has_re and not re_facts.get("rasp")),
    ]


def build(apk_path, facts, re_facts, F) -> dict:
    counts = {s: sum(1 for x in F.items if x["severity"] == s and not x.get("positive")) for s in SEV_PENALTY}
    good_count = sum(1 for x in F.items if x.get("positive"))
    in_scope = bool(facts.get("is_flutter"))   # P4: native di luar cakupan utk sekarang
    score = compute_score(F.items, in_scope)
    return {
        "tool": "flutterscan", "schema": "0.1",
        "target": {
            "app_name": facts.get("package", "?"), "package": facts.get("package"),
            "version_name": facts.get("version_name"), "flutter": facts.get("is_flutter"),
            "min_sdk": facts.get("min_sdk"), "target_sdk": facts.get("target_sdk"),
            "libapp_too_large": bool(facts.get("libapp_too_large")),
        },
        "scan": {
            "static_tools": ["androguard"] + (["gitleaks"] if any(x["source"] == "gitleaks" for x in F.items) else [])
            + (["libapp-strings"] if re_facts else []),
            "timestamp": datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds"),
        },
        "summary": {"score": score, "in_scope": in_scope, "counts": counts, "good": good_count,
                    # top-level biar konsumen (termasuk agen AI) tau DI AWAL app ber-RASP
                    # (tak perlu gali ke findings).
                    "rasp": bool(re_facts.get("rasp")), "rasp_signals": re_facts.get("rasp_signals") or []},
        "context": _sensitivity(facts, re_facts),
        "controls": _controls(facts, re_facts, _sensitivity(facts, re_facts)["level"]),
        # host backend saja; jalur API cuma dihitung. Daftar jalur sengaja tak ditulis: laporan bisa
        # beredar (jangan jadi peta serangan), dan jalur dari string mentah tak bisa diandalkan.
        "endpoints": {"hosts": re_facts.get("hosts", []),
                      "path_count": re_facts.get("endpoint_count") or len(re_facts.get("endpoints") or [])},
        "findings": F.items,
        # aturan akses backend (Firebase Rules / Supabase RLS): tak terlihat statik, wajib dicek manusia
        "must_check": [{"id": x["id"], "title": x["title"], "steps": x["must_check"]}
                       for x in F.items if x.get("must_check")],
    }


def _selfcheck() -> None:
    # bug lama: Timer.periodic sendirian memicu "lokasi dipantau" di semua app
    assert not _loc_stream("Timer.periodic WorkManager"), "Timer/WorkManager tanpa API lokasi bukan pelacakan"
    # alarm palsu app nyata: ambil lokasi sekali + timer fitur lain ≠ pelacakan
    assert not _loc_stream("Geolocator getCurrentPosition Timer.periodic"), "lokasi sekali + timer lain bukan pelacakan"
    assert _loc_stream("getPositionStream"), "stream lokasi langsung terdeteksi"
    Fs = Findings()
    apply_rules({}, {"re_source": "strings", "loc_stream": True}, [], Fs)
    assert all(x["source"] in ("androguard", "libapp-strings") for x in Fs.items), "sumber temuan harus jujur"
    # obfuscation dari nama paket terbaca: banyak = low, nol = kemungkinan obfuscate, tengah = tak pasti
    def _obf(rp):
        Fo = Findings(); apply_rules({}, {"re_source": "strings", "readable_dart_pkgs": rp}, [], Fo)
        return [(x["severity"], x["title"]) for x in Fo.items if x["category"] == "MSTG-RESILIENCE-2"]
    assert _obf(600) == [("low", NOT_OBF_TITLE)], _obf(600)
    assert _obf(0)[0][1].startswith("Kode Dart kemungkinan di-obfuscate"), _obf(0)
    assert _obf(5)[0][1] == "Status obfuscation Dart tak dapat dipastikan", _obf(5)
    # host placeholder bukan backend; host asli (termasuk yang mirip) tetap
    ph = _facts_from_text("https://xxx.supabase.co https://your-server.com http://your-project.io "
                          "https://abcxyz.supabase.co https://api.tokoku.id https://xbox.com")
    assert ph["hosts"] == ["abcxyz.supabase.co", "api.tokoku.id", "xbox.com"], ph["hosts"]
    # jumlah jalur = jumlah sebenarnya, bukan daftar yang dipotong 40
    many = _facts_from_text(" ".join(f"/api/v1/r{i}" for i in range(55)))
    assert many["endpoint_count"] == 55 and len(many["endpoints"]) == 40, many["endpoint_count"]
    Fm = Findings(); apply_rules({}, {**many, "re_source": "strings"}, [], Fm)
    assert any("55 jalur API, host: tak terdeteksi" in x["evidence"] for x in Fm.items), "hitung 55 + host kosong jujur"
    assert build("m.apk", {"is_flutter": True}, {**many, "re_source": "strings"}, Fm)["endpoints"]["path_count"] == 55
    # libapp.so terlalu besar: laporan tak boleh menyebutnya build debug
    big = {c["id"]: c for c in _controls({"libapp_too_large": True}, {}, "low")}
    assert "batas ukuran" in big["obfuscation"]["note"], big["obfuscation"]

    assert ph["cleartext_urls"] == [], ph["cleartext_urls"]
    Fn = Findings(); apply_rules({}, {}, [], Fn)
    assert not any(x["category"] == "MSTG-RESILIENCE-2" for x in Fn.items), "tanpa libapp.so jangan nilai obfuscation"
    ctl = {c["id"]: c for c in _controls({}, {"re_source": "strings", "readable_dart_pkgs": 0}, "low")}
    assert ctl["obfuscation"]["state"] == "present", "rp=0 -> obfuscation ada (kemungkinan)"
    ctl = {c["id"]: c for c in _controls({}, {"re_source": "strings", "readable_dart_pkgs": 600}, "low")}
    assert ctl["obfuscation"]["state"] == "absent", "banyak paket terbaca -> obfuscation tidak ada"
    ctl = {c["id"]: c for c in _controls({}, {}, "low")}
    assert ctl["obfuscation"]["state"] == "unknown" and "libapp.so" in ctl["obfuscation"]["note"], "tanpa libapp -> unknown"
    # laporan TIDAK memuat daftar jalur API (peta serangan), hanya host + jumlah
    erf = {"re_source": "strings", "hosts": ["api.x.id"], "endpoints": ["/api/v1/login", "/api/v1/users"]}
    Fe = Findings(); apply_rules({"is_flutter": True}, erf, [], Fe)
    epr = build("e.apk", {"is_flutter": True}, erf, Fe)
    assert epr["endpoints"] == {"hosts": ["api.x.id"], "path_count": 2}, epr["endpoints"]
    assert any(x["category"] == "MSTG-ARCH-2" and "2 jalur API" in x["evidence"] for x in Fe.items), "ARCH-2 hitung jalur"
    assert "/api/v1/" not in json.dumps(epr), "jalur API tak boleh bocor ke JSON laporan (termasuk detail temuan)"
    F = Findings()
    facts = {"package": "x", "min_sdk": 24, "target_sdk": 36, "is_flutter": True,
             "permissions": ["android.permission.WRITE_EXTERNAL_STORAGE"],
             "exported": ["com.x.Evil", "androidx.profileinstaller.ProfileInstallReceiver", "com.x.Guarded"],
             "exported_xml": {},
             "exported_guard": {
                 "com.x.Evil": {"permission": None, "implicit": True, "tag": "activity"},
                 "androidx.profileinstaller.ProfileInstallReceiver": {"permission": None, "implicit": False, "tag": "receiver"},
                 "com.x.Guarded": {"permission": "p.PERM", "implicit": False, "tag": "activity"}},
             "providers": [{"name": "com.x.Prov", "grant": True, "permission": None}],
             "cleartext": True, "cleartext_attr": "true", "allow_backup_attr": "true",
             "sig_v1": True, "sig_v2": False, "sig_v3": False,
             "res_keys": ["firebase_database_url", "google_api_key"],
             "nsc": {"found": True, "trust_user_ca": True, "cleartext_permitted": False, "pinning": False, "raw": "<x src=\"user\"/>"},
             "deeplinks": [{"scheme": "myapp", "host": "pay", "autoverify": False},
                           {"scheme": "https", "host": "example.com", "autoverify": False}]}
    re_facts = {"aes_cbc": True, "aes_gcm": False, "hmac": False, "endpoints": ["/login"], "hosts": ["api.x.id"],
                "sentry_setuser": True, "sentry_disabled": True, "raw_sentry": ["Sentry disabled: SENTRY_DSN"],
                "tls_pinning": True, "secure_storage": True, "webview": True, "webview_js": True,
                "rasp": True, "rasp_signals": ["freerasp", "talsec"], "raw_rasp": ["freeRASP init"]}
    apply_rules(facts, re_facts, [{"RuleID": "generic-api-key", "File": "/a/b.xml"},
                                  {"RuleID": "generic-api-key", "File": "assets/io.sentry/verification.properties"}], F)
    cats = {x["category"] for x in F.items}
    # P1: FP gitleaks Sentry → info (bukan medium)
    sent_secret = [x for x in F.items if x["source"] == "gitleaks" and "Sentry" in x["title"]]
    assert sent_secret and sent_secret[0]["severity"] == "info", "Sentry verification.properties should be info FP"
    assert any(x["source"] == "gitleaks" and x["severity"] == "medium" for x in F.items), "real secret should stay medium"
    # P1: allowBackup eksplisit true → medium (bukan positif)
    assert any(x["category"] == "MSTG-STORAGE-8" and not x.get("positive") for x in F.items), "allowBackup true must be a finding"
    assert not any(x["category"] == "MSTG-STORAGE-8" and x.get("positive") for x in F.items), "allowBackup true must NOT be positive"
    assert "MSTG-NETWORK-2" in cats, "cleartext rule missing"
    assert "MSTG-CRYPTO-2" in cats, "unauth-CBC rule missing"
    # 11 Des: aturan akses backend = medium + wajib cek (bukan high), dan muncul di report["must_check"]
    fdb = [x for x in F.items if "Database Firebase" in x["title"]]
    assert fdb and fdb[0]["severity"] == "medium" and "Rules" in fdb[0]["must_check"], "firebase db: medium + must_check"
    Fb = Findings(); apply_rules({}, {"re_source": "strings", "fb_buckets": ["x.appspot.com"]}, [], Fb)
    rep = build("x.apk", {}, {"re_source": "strings"}, Fb)
    assert [x["severity"] for x in Fb.items if "Firebase Storage" in x["title"]] == ["medium"], "bucket: medium, bukan high"
    assert [m["title"] for m in rep["must_check"]] == ["Firebase Storage dipakai: WAJIB cek aturan aksesnya"], rep["must_check"]
    import render as _rnd
    assert "Wajib dicek: aturan akses backend" in _rnd.render(rep), "must_check block must render at top of HTML"
    rasp = [x for x in F.items if x["category"] == "MSTG-RESILIENCE-4"]
    assert rasp and rasp[0].get("positive") and "frida" in rasp[0]["why"].lower(), "RASP rule must mention instrumentation impact"
    # gap#1: deteksi lib keamanan native by-filename (fungsi murni)
    sl = detect_security_libs({"libts.so", "libsqlcipher.so", "libflutter.so"})
    assert {x["so"] for x in sl} == {"libts.so", "libsqlcipher.so"}, "security-lib filename match"
    assert any(x["cls"] == "resilience" for x in sl) and any(x["cls"] == "storage" for x in sl), "security-lib class split"
    assert detect_security_libs({"libfoo.so"}) == [], "no false security-lib match"
    # plugin Android dari registrant DEX: WebView desktop-only tak boleh jadi temuan Android
    reg = b"Error registering plugin webview_flutter_android, io.flutter.plugins.webviewflutter.X"
    assert android_plugins([reg, b"junk"]) == ["webview_flutter_android"], "plugin registrant parse"
    assert android_plugins([b"no registrant"]) is None, "no registrant -> unknown, not empty"
    wv = {"re_source": "strings", "webview": True}
    def _wv(fx):
        Fw = Findings(); apply_rules(fx, wv, [], Fw)
        return any("WebView" in x["title"] for x in Fw.items)
    assert not _wv({"android_plugins": ["flutter_web_auth_2"]}), "webview w/o android webview plugin = silent"
    assert _wv({"android_plugins": ["webview_flutter_android"]}), "android webview plugin -> finding"
    assert _wv({}), "plugin list unknown -> keep Dart signal"
    # setTrustedCertificatesBytes sendirian = tambah CA, bukan pinning (FluffyChat)
    tf = _facts_from_text("setTrustedCertificatesBytes")
    assert not tf["tls_pinning"] and tf["custom_trust"], "custom CA is not pinning"
    assert _facts_from_text("enableCertificatePinning")["tls_pinning"], "named pinning still detected"
    Fp = Findings(); apply_rules({}, {"re_source": "strings", "custom_trust": True, "hosts": ["a.b"]}, [], Fp)
    assert not any(x["title"].startswith("Certificate pinning di level") for x in Fp.items), "no false pinning label"
    assert any("setTrustedCertificatesBytes" in x["evidence"] for x in Fp.items), "custom trust noted for dynamic check"
    # gap#2: scan secret di string biner (AWS AKIA dkk) — gitleaks lewati .so
    es = scan_embedded_secrets("x " + "AKIA" + "TESTFAKEKEY00000" + " y ghp_" + "a" * 36 + " z")
    assert {s["type"] for s in es} == {"AWS access key", "GitHub token"}, "embedded-secret match"
    assert scan_embedded_secrets("no secrets here, just AKIA short") == [], "no false secret match"
    # Review atasan #3: zip bomb. Batas dikecilkan sementara; APK melebihi batas -> GitleaksSkipped
    # (bukan [] diam-diam) dan libapp.so terlalu besar -> tak dibaca.
    import tempfile as _tf, zipfile as _zf, facts as _facts
    with _tf.TemporaryDirectory() as _d:
        _apk = f"{_d}/bomb.apk"
        with _zf.ZipFile(_apk, "w", _zf.ZIP_DEFLATED) as _z:
            _z.writestr("lib/arm64-v8a/libapp.so", b"\0" * 5000)
            _z.writestr("a.txt", b"\0" * 5000)
        _old = (_facts.MAX_UNPACKED_BYTES, _facts.MAX_LIBAPP_BYTES)
        try:
            _facts.MAX_UNPACKED_BYTES, _facts.MAX_LIBAPP_BYTES = 6000, 4000
            try:
                run_gitleaks(_apk, "/bin/true"); raise AssertionError("zip bomb must raise GitleaksSkipped")
            except GitleaksSkipped as e:
                assert "terlalu besar" in str(e), e
            assert _facts._read_libapp(_apk) == b"", "libapp.so over limit must not be read"
        finally:
            _facts.MAX_UNPACKED_BYTES, _facts.MAX_LIBAPP_BYTES = _old
        assert len(_facts._read_libapp(_apk)) == 5000, "libapp.so within limit must be read"
    # FEI-95-1: key Supabase/JWT diklasifikasi; anon/publishable TIDAK boleh high (alarm palsu)
    import base64 as _b64
    def _jwt(role):  # JWT palsu dirakit runtime (tak ada token utuh di repo)
        enc = lambda d: _b64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")
        return f"{enc({'alg': 'HS256'})}.{enc({'role': role, 'iss': 'supabase'})}." + "s" * 43
    bk = scan_backend_keys(" ".join([_jwt("anon"), _jwt("service_role"), _jwt("authenticated"),
                                     "sb_publishable_" + "p" * 31, "sb_secret_" + "q" * 31, '"sb_secret_"']))
    kinds = sorted((k["type"], k["kind"]) for k in bk)
    assert kinds == [("JWT", "public"), ("JWT", "secret"), ("JWT", "token"),
                     ("Supabase key", "public"), ("Supabase key", "secret")], f"backend key classes: {kinds}"
    assert all("…" in k["masked"] and "q" * 20 not in k["masked"] for k in bk), "backend key must be masked"
    assert all(k["masked"].endswith("karakter)") for k in bk), "masking tanpa ekor nilai"
    assert scan_backend_keys('prefix only "sb_secret_" "sb_publishable_"') == [], "SDK prefix literal is not a key"
    Fk = Findings(); _backend_key_findings([k for k in bk if k["kind"] == "public"], "t", Fk)
    assert [x["severity"] for x in Fk.items] == ["medium"] and Fk.items[0].get("must_check"), "public key: medium + wajib cek RLS, bukan high"
    Fk = Findings(); _backend_key_findings(bk, "t", Fk)
    assert sorted(x["severity"] for x in Fk.items) == ["high", "medium", "medium"], "secret/token/public severities"
    # FEI-95-5 (AppFlowy): NSC cleartext cuma ke localhost -> info, bukan high
    lo = '<network-security-config><domain-config cleartextTrafficPermitted="true"><domain>127.0.0.1</domain><domain>localhost</domain></domain-config></network-security-config>'
    real = lo.replace("<domain>localhost</domain>", "<domain>api.x.id</domain>")
    base = '<network-security-config><base-config cleartextTrafficPermitted="true"/></network-security-config>'
    assert _nsc_cleartext_domains(lo) == ["127.0.0.1", "localhost"] and _nsc_cleartext_domains(base) is None, "nsc domains"
    def _net(nsc_xml):
        f2 = {**facts, "cleartext_attr": None, "cleartext": False, "nsc": {"found": True, "cleartext_permitted": True,
              "cleartext_domains": _nsc_cleartext_domains(nsc_xml), "raw": nsc_xml}}
        F2 = Findings(); apply_rules(f2, {"cleartext_urls": ["http://localhost:11434", "http://a.x.id"]}, [], F2)
        return [(x["severity"], x["evidence"]) for x in F2.items if x["category"] == "MSTG-NETWORK-2"]
    n_lo, n_real = _net(lo), _net(real)
    assert [s for s, _ in n_lo] == ["info", "low"] and "localhost" not in str(n_lo[1]), f"loopback-only NSC: {n_lo}"
    assert sorted(s for s, _ in n_real) == ["high", "high"], f"NSC real domain must stay high: {n_real}"
    # FEI-95-5 (Immich): enum cipher flutter_secure_storage -> low, bukan high CBC
    cr = [x for x in F.items if x["category"] == "MSTG-CRYPTO-2" and not x.get("positive")]
    assert [x["severity"] for x in cr] == ["low"] and "flutter_secure_storage" in cr[0]["title"], "fss cipher must be low"
    ft = _facts_from_text("http://deine-server-ip http://10.1.2.3:2283 http://localhost:1234 RSA/ECB/PKCS1Padding")
    assert ft["cleartext_urls"] == ["http://10.1.2.3:2283", "http://localhost:1234"], f"placeholder url: {ft['cleartext_urls']}"
    assert ft["rsa_pkcs1_java"] and not ft["rsa_pkcs1"], "java RSA form split from fss enum"
    # Provider wajib-library (super_native_extensions) -> medium + alasan; provider app sendiri tetap high
    sne = "com.superlist.super_native_extensions.DataProvider"
    F3 = Findings(); apply_rules({**facts, "providers": [{"name": sne, "grant": True, "permission": None},
                                                         {"name": "com.x.Own", "grant": True, "permission": None}]}, {}, [], F3)
    pv = {x["location"]: x for x in F3.items if x["category"] == "MSTG-PLATFORM-2"}
    assert pv[sne]["severity"] == "medium" and "berurutan" in pv[sne]["why"] and "Bukan high" in pv[sne]["why"], "library provider: medium + why"
    assert pv["com.x.Own"]["severity"] == "high", "app's own exported provider must stay high"
    # Widget layar depan polos -> low; receiver dgn action kustom tetap medium
    wblk = ('<receiver android:name="com.x.W" android:exported="true"><intent-filter>'
            '<action android:name="android.appwidget.action.APPWIDGET_UPDATE"/></intent-filter>'
            '<meta-data android:name="android.appwidget.provider" android:resource="@x"/></receiver>')
    cblk = wblk.replace("com.x.W", "com.x.C").replace("</intent-filter>",
            '<action android:name="com.x.DO_PAY"/></intent-filter>')
    F4 = Findings(); apply_rules({**facts, "exported": ["com.x.W", "com.x.C"], "exported_xml": {"com.x.W": wblk, "com.x.C": cblk},
                                  "exported_guard": {c: {"permission": None, "implicit": False, "tag": "receiver"} for c in ("com.x.W", "com.x.C")}},
                                 {}, [], F4)
    ex = {x["location"]: x["severity"] for x in F4.items if x["location"] in ("com.x.W", "com.x.C")}
    assert ex == {"com.x.W": "low", "com.x.C": "medium"}, f"widget receiver severities: {ex}"
    assert "MSTG-CODE-1" in cats, "janus rule missing"
    assert any(x["severity"] == "high" for x in F.items), "no high finding"
    assert any(x.get("why") for x in F.items if x["severity"] == "high"), "high finding lacks 'why'"
    assert all(x.get("impact") for x in F.items if x["severity"] in ("high", "medium")), "high/medium finding lacks 'impact'"
    # 11 Des: alasan high/medium wajib format 3 arah ("Bukan <level lain>") supaya bisa dipertanggungjawabkan
    lazy = [x["title"] for x in F.items if x["severity"] in ("high", "medium") and "Bukan " not in (x.get("why") or "")]
    assert not lazy, f"why high/medium tanpa 'Bukan ...': {lazy}"
    # peredam noise + P3: framework/permission-guarded -> info, custom unguarded -> medium
    exp = {x["location"]: x["severity"] for x in F.items if x["category"] == "MSTG-PLATFORM-1"}
    assert exp.get("com.x.Evil") == "medium", "custom unguarded exported should be medium"
    assert exp.get("androidx.profileinstaller.ProfileInstallReceiver") == "info", "androidx should be info"
    assert exp.get("com.x.Guarded") == "info", "permission-guarded exported should be info (P3)"
    assert any("IMPLISIT" in x["evidence"] for x in F.items if x["location"] == "com.x.Evil"), "implicit export flagged"
    # P2: provider ter-ekspor tanpa proteksi -> high (grant), webview+js -> medium
    assert any(x["category"] == "MSTG-PLATFORM-2" and x["severity"] == "high" and "Prov" in x["location"] for x in F.items), "unprotected provider should be high"
    assert any(x["category"] == "MSTG-PLATFORM-2" and "WebView" in x["title"] for x in F.items), "webview rule missing"
    # sentry disabled -> info, bukan low
    sentry = [x for x in F.items if x["category"] == "MSTG-STORAGE-3"]
    assert sentry and sentry[0]["severity"] == "info", "disabled Sentry should be info"
    assert "MSTG-NETWORK-3" in cats, "user-CA trust rule missing"
    assert "MSTG-RESILIENCE-2" in cats, "obfuscation rule missing"
    goods = [x for x in F.items if x.get("positive")]
    assert len(goods) >= 2, "positive findings missing"
    assert all(g["severity"] == "info" and not g.get("impact") for g in goods), "positive must be info & no impact"
    gtitles = " ".join(g["title"] for g in goods)
    assert "pinning di level kode Dart" in gtitles, "P2: Dart TLS-pinning positive missing"
    assert "flutter_secure_storage" in gtitles, "P2: secure storage positive missing"
    rep0 = build("x", facts, re_facts, F)
    assert rep0["summary"]["good"] == len(goods), "good count mismatch"
    assert rep0["summary"]["counts"]["info"] == sum(1 for x in F.items if x["severity"] == "info" and not x.get("positive")), "positives leaked into info count"
    titles = " ".join(x["title"] for x in F.items)
    assert "skema kustom" in titles, "custom deeplink rule missing"
    assert "autoVerify" in titles, "unverified applink rule missing"
    rep = build("x.apk", facts, re_facts, F)
    assert rep["summary"]["counts"]["high"] >= 1
    # P4: floor — ada HIGH needs-dynamic (Firebase) → skor <= 70
    assert rep["summary"]["score"] <= HIGH_FLOOR, "unresolved HIGH must floor score"
    assert rep["summary"]["in_scope"] is True
    json.dumps(rep)  # serializable
    # P4: app native → tak diberi skor /100 (di luar cakupan)
    repn = build("n.apk", {**facts, "is_flutter": False}, {}, Findings())
    assert repn["summary"]["score"] is None and repn["summary"]["in_scope"] is False, "native must be out-of-scope (no score)"
    # P4+: HIGH suspected saja → soft-cap 85 (bukan floor 70)
    S = Findings()
    S.add("libapp-strings", "high", "suspected", "MSTG-CRYPTO-2", "cbc", "libapp.so", "x", "pakai GCM", impact="y")
    assert build("s", {"is_flutter": True, "target_sdk": 36}, {}, S)["summary"]["score"] == HIGH_SOFT_CAP, "suspected-high must soft-cap at 85"

    # P1: atribut ABSEN tak boleh jadi centang hijau palsu (default platform diperhitungkan)
    G = Findings()
    apply_rules({"package": "y", "target_sdk": 26, "min_sdk": 21, "permissions": [],
                 "exported": [], "cleartext_attr": None, "allow_backup_attr": None, "sig_v2": True}, {}, [], G)
    gg = [(x["category"], bool(x.get("positive"))) for x in G.items]
    assert ("MSTG-STORAGE-8", False) in gg and ("MSTG-STORAGE-8", True) not in gg, "absent allowBackup must be finding not positive"
    assert ("MSTG-NETWORK-2", False) in gg and ("MSTG-NETWORK-2", True) not in gg, "targetSdk<28 cleartext default must be flagged, no HTTPS positive"
    assert CONF_FACTOR["needs-dynamic"] < CONF_FACTOR["confirmed"], "confidence weighting broken"

    # P3: uji extractor manifest struktural (parse_components) tanpa APK — fixture lxml
    from lxml import etree
    NS2 = "{http://schemas.android.com/apk/res/android}"
    appx = etree.fromstring(
        '<application xmlns:android="http://schemas.android.com/apk/res/android">'
        '<activity android:name=".Main"><intent-filter>'
        '<action android:name="android.intent.action.MAIN"/>'
        '<category android:name="android.intent.category.LAUNCHER"/></intent-filter></activity>'
        '<activity android:name=".Impl"><intent-filter>'
        '<action android:name="android.intent.action.VIEW"/></intent-filter></activity>'
        '<receiver android:name=".Guard" android:exported="true" android:permission="p.P"/>'
        '<activity android:name=".Exp" android:exported="true"/>'
        '<activity android:name=".Priv" android:exported="false"/>'
        '<provider android:name=".Prov" android:exported="true" android:grantUriPermissions="true"/>'
        '</application>')
    pc = parse_components(appx, NS2)
    e = set(pc["exported"])
    assert ".Main" not in e and ".Priv" not in e, "launcher & exported=false must be excluded"
    assert {".Impl", ".Guard", ".Exp", ".Prov"} <= e, "explicit+implicit+guarded+provider must be exported"
    assert pc["exported_guard"][".Impl"]["implicit"] is True, "implicit export must be flagged"
    assert pc["exported_guard"][".Guard"]["permission"] == "p.P", "permission guard must be captured"
    assert any(p["name"] == ".Prov" and p["grant"] for p in pc["providers"]), "grantUri provider must be captured"
    print(f"selfcheck OK: {len(F.items)} findings, score {rep['summary']['score']}, cats={sorted(cats)}")


if __name__ == "__main__":
    _selfcheck()
