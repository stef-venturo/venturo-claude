#!/usr/bin/env python3
"""mobilescan: classifier statis non-AI untuk APK Flutter.

APK (+ opsional gitleaks) -> laporan (dict/JSON).
Deterministik, tanpa AI: fakta (facts.py) -> aturan (rules.py) -> temuan + skor (findings.py).
File ini merakit laporan + selfcheck; dipanggil lewat cli.py.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone

from facts import (_facts_from_text, nsc_facts, android_plugins, _loc_stream, _nsc_cleartext_domains, apk_facts, detect_security_libs, mine_strings,
                   parse_components, run_gitleaks, GitleaksSkipped, scan_backend_keys, scan_embedded_secrets)
from findings import safe_version, MAX_SCORE, CONF_FACTOR, DANGEROUS, HIGH_FLOOR, HIGH_SOFT_CAP, SEV_PENALTY, Findings, compute_score
from rules import apply_rules, rasp_view
from rules_dart import NOT_OBF_TITLE, _backend_key_findings
from dex_strings import SRC_DEX, mine_dex
from controls import apk_controls as _controls, is_native
import cross_platform

UNSCORED_DEX_BLIND = "kode Kotlin/Java (DEX) tak terbaca"
UNSCORED_DART_BLIND = ("kode Dart tak terbaca (tak ada libapp.so, biasanya build debug, atau libapp.so melebihi "
                       "batas ukuran analisis); yang dinilai cuma manifest, jadi skor bisa terlihat aman padahal "
                       "kode app belum diperiksa")

# dipakai cli.py lewat `import mobilescan as fscan`
__all__ = ["apk_facts", "mine_strings", "mine_dex", "run_gitleaks", "Findings", "apply_rules",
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


def _apk_target(facts: dict) -> dict:
    return {
        "app_name": facts.get("app_label") or facts.get("package", "?"), "package": facts.get("package"),
        "version_name": safe_version(facts.get("version_name")), "flutter": facts.get("is_flutter"),
        "min_sdk": facts.get("min_sdk"), "target_sdk": facts.get("target_sdk"),
        "libapp_too_large": bool(facts.get("libapp_too_large")),
        # nilai flag manifest apa adanya (None = absen); dipakai menjawab placeholder ${...} di source
        "manifest": {"usesCleartextTraffic": facts.get("cleartext_attr"),
                     "allowBackup": facts.get("allow_backup_attr"),
                     "networkSecurityConfig": bool((facts.get("nsc") or {}).get("found"))},
        # hanya bila ada, supaya JSON app biasa tidak berubah
        **({"cross_platform": cross_platform.labels(facts["cross_platform"])}
           if facts.get("cross_platform") else {}),
    }


def _static_tools(re_facts: dict, F) -> list:
    code = SRC_DEX if re_facts.get("re_source") == SRC_DEX else "libapp-strings"
    return (["androguard"] + (["gitleaks"] if any(x["source"] == "gitleaks" for x in F.items) else [])
            + ([code] if re_facts else []))


def _unscored_reason(facts: dict, re_facts: dict) -> str | None:
    """Alasan APK tak diberi skor, None = dinilai. Lintas platform dicek dulu karena alasannya paling spesifik."""
    if facts.get("cross_platform"):
        return cross_platform.unscored_reason(facts["cross_platform"], bool(facts.get("is_flutter")))
    if re_facts:
        return None
    return UNSCORED_DEX_BLIND if is_native(facts) else UNSCORED_DART_BLIND


def _apk_summary(facts: dict, re_facts: dict, F) -> dict:
    # Dinilai hanya bila kode utama app terbaca (DEX untuk native, libapp.so untuk Flutter) dan app bukan lintas
    # platform: kalau cuma manifest yang dicek, skor 100 menyesatkan (review PR #34, FEI-143).
    reason = _unscored_reason(facts, re_facts)
    in_scope = reason is None
    unscored = {} if in_scope else {"unscored_reason": reason}
    return {"score": compute_score(F.items, in_scope), "in_scope": in_scope, **unscored,
            "counts": {s: sum(1 for x in F.items if x["severity"] == s and not x.get("positive")) for s in SEV_PENALTY},
            "good": sum(1 for x in F.items if x.get("positive")),
            # top-level biar konsumen (termasuk agen AI) tau DI AWAL app ber-RASP
            # (tak perlu gali ke findings).
            **{k: v for k, v in rasp_view(facts, re_facts).items() if k in ("rasp", "rasp_signals")}}


def _must_check(F) -> list:
    # aturan akses backend (Firebase Rules / Supabase RLS): tak terlihat statik, wajib dicek manusia
    return [{"id": x["id"], "title": x["title"], "steps": x["must_check"],
             "cvss_if_open": (x.get("cvss") or {}).get("score")}
            for x in F.items if x.get("must_check")]


def build(apk_path, facts, re_facts, F) -> dict:
    return {
        "tool": "mobilescan", "schema": "0.1",
        "target": _apk_target(facts),
        "scan": {
            "static_tools": _static_tools(re_facts, F),
            "timestamp": datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds"),
        },
        "summary": _apk_summary(facts, re_facts, F),
        "context": _sensitivity(facts, re_facts),
        "controls": _controls(facts, re_facts, _sensitivity(facts, re_facts)["level"]),
        # host backend saja; jalur API cuma dihitung. Daftar jalur sengaja tak ditulis: laporan bisa
        # beredar (jangan jadi peta serangan), dan jalur dari string mentah tak bisa diandalkan.
        "endpoints": {"hosts": re_facts.get("hosts", []),
                      "path_count": re_facts.get("endpoint_count") or len(re_facts.get("endpoints") or [])},
        "findings": F.items,
        "must_check": _must_check(F),
    }


def _gl(path, line, h=None):
    return {"RuleID": "generic-api-key", "File": path, "StartLine": line, **({"SecretHash": h} if h else {})}
def _ids(secrets):
    Fg2 = Findings(); apply_rules({}, {}, secrets, Fg2)
    return [(x["location"], x["id"], None) for x in Fg2.items if x["source"] == "gitleaks"]


def _check_loc_obf() -> None:
    """Deteksi pelacakan lokasi, sumber temuan, dan status obfuscation."""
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


def _check_hosts_endpoints() -> None:
    """Host placeholder, jumlah jalur, dan filter URL cleartext."""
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


def _check_obf_controls() -> None:
    """Obfuscation di checklist kontrol keamanan."""
    Fn = Findings(); apply_rules({}, {}, [], Fn)
    assert not any(x["category"] == "MSTG-RESILIENCE-2" for x in Fn.items), "tanpa libapp.so jangan nilai obfuscation"
    ctl = {c["id"]: c for c in _controls({}, {"re_source": "strings", "readable_dart_pkgs": 0}, "low")}
    assert ctl["obfuscation"]["state"] == "present", "rp=0 -> obfuscation ada (kemungkinan)"
    ctl = {c["id"]: c for c in _controls({}, {"re_source": "strings", "readable_dart_pkgs": 600}, "low")}
    assert ctl["obfuscation"]["state"] == "absent", "banyak paket terbaca -> obfuscation tidak ada"
    ctl = {c["id"]: c for c in _controls({}, {}, "low")}
    assert ctl["obfuscation"]["state"] == "unknown" and "libapp.so" in ctl["obfuscation"]["note"], "tanpa libapp -> unknown"


def _check_endpoints_report() -> None:
    """Laporan hanya memuat host dan jumlah jalur."""
    # laporan TIDAK memuat daftar jalur API (peta serangan), hanya host + jumlah
    erf = {"re_source": "strings", "hosts": ["api.x.id"], "endpoints": ["/api/v1/login", "/api/v1/users"]}
    Fe = Findings(); apply_rules({"is_flutter": True}, erf, [], Fe)
    epr = build("e.apk", {"is_flutter": True}, erf, Fe)
    assert epr["endpoints"] == {"hosts": ["api.x.id"], "path_count": 2}, epr["endpoints"]
    assert any(x["category"] == "MSTG-ARCH-2" and "2 jalur API" in x["evidence"] for x in Fe.items), "ARCH-2 hitung jalur"
    assert "/api/v1/" not in json.dumps(epr), "jalur API tak boleh bocor ke JSON laporan (termasuk detail temuan)"


def _selfcheck_fixture() -> tuple:
    """Fixture lengkap + hasil apply_rules, dipakai banyak cek di bawah."""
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
    return facts, re_facts, F, cats


def _check_gitleaks_backup(F, cats) -> None:
    """FP gitleaks Sentry, allowBackup, dan aturan cleartext/CBC."""
    # P1: FP gitleaks Sentry → info (bukan medium)
    sent_secret = [x for x in F.items if x["source"] == "gitleaks" and "Sentry" in x["title"]]
    assert sent_secret and sent_secret[0]["severity"] == "info", "Sentry verification.properties should be info FP"
    assert any(x["source"] == "gitleaks" and x["severity"] == "medium" for x in F.items), "real secret should stay medium"
    # P1: allowBackup eksplisit true → medium (bukan positif)
    assert any(x["category"] == "MSTG-STORAGE-8" and not x.get("positive") for x in F.items), "allowBackup true must be a finding"
    assert not any(x["category"] == "MSTG-STORAGE-8" and x.get("positive") for x in F.items), "allowBackup true must NOT be positive"
    assert "MSTG-NETWORK-2" in cats, "cleartext rule missing"
    assert "MSTG-CRYPTO-2" in cats, "unauth-CBC rule missing"


def _check_must_check(F) -> None:
    """Aturan akses backend wajib dicek dan RASP."""
    # 11 Des: aturan akses backend = medium + wajib cek (bukan high), dan muncul di report["must_check"]
    fdb = [x for x in F.items if "Database Firebase" in x["title"]]
    assert fdb and fdb[0]["severity"] == "medium" and "Rules" in fdb[0]["must_check"], "firebase db: medium + must_check"
    Fb = Findings(); apply_rules({}, {"re_source": "strings", "fb_buckets": ["x.appspot.com"]}, [], Fb)
    rep = build("x.apk", {}, {"re_source": "strings"}, Fb)
    assert [x["severity"] for x in Fb.items if "Firebase Storage" in x["title"]] == ["medium"], "bucket: medium, bukan high"
    assert [m["title"] for m in rep["must_check"]] == ["Firebase Storage dipakai: WAJIB cek aturan aksesnya"], rep["must_check"]
    import render as _rnd
    assert "Wajib dicek: aturan akses backend" in _rnd.render(rep), "must_check block must render at top of HTML"


def _check_rasp(F) -> None:
    """Aturan RASP wajib menyebut dampak instrumentasi."""
    rasp = [x for x in F.items if x["category"] == "MSTG-RESILIENCE-4"]
    assert rasp and rasp[0].get("positive") and "frida" in rasp[0]["why"].lower(), "RASP rule must mention instrumentation impact"


def _check_security_libs() -> None:
    """Deteksi lib keamanan native by-filename."""
    # gap#1: deteksi lib keamanan native by-filename (fungsi murni)
    sl = detect_security_libs({"libts.so", "libsqlcipher.so", "libflutter.so"})
    assert {x["so"] for x in sl} == {"libts.so", "libsqlcipher.so"}, "security-lib filename match"
    assert any(x["cls"] == "resilience" for x in sl) and any(x["cls"] == "storage" for x in sl), "security-lib class split"
    assert detect_security_libs({"libfoo.so"}) == [], "no false security-lib match"
    # review #1: lib RASP native + Dart tak terbaca -> re_facts tetap kosong, kontrol Dart tetap unknown
    nat = {"security_libs": [{"so": "libts.so", "label": "Talsec", "cls": "resilience"}]}
    empty = {}
    Fr = Findings(); apply_rules(nat, empty, [], Fr)
    assert empty == {}, "apply_rules tak boleh memutasi re_facts"
    cr = {c["id"]: c["state"] for c in build("x.apk", nat, empty, Fr)["controls"]}
    assert cr["rasp"] == "present" and cr["obfuscation"] == "unknown" and cr["secure_storage"] == "unknown", cr


def _check_nsc_trust() -> None:
    """User CA di NSC: debug-overrides bukan celah rilis."""
    # review #3: user CA di <debug-overrides> bukan celah rilis
    dbg = nsc_facts('<network-security-config><debug-overrides><trust-anchors><certificates src="user"/>'
                    '</trust-anchors></debug-overrides></network-security-config>')
    assert not dbg["trust_user_ca"], "debug-overrides tak dihitung"
    assert nsc_facts('<network-security-config><base-config><trust-anchors><certificates src="user"/>'
                     '</trust-anchors></base-config></network-security-config>')["trust_user_ca"]


def _check_nsc_cleartext() -> None:
    """NSC menimpa usesCleartextTraffic mulai API 24."""
    # review #6 + #4: NSC menimpa usesCleartextTraffic mulai API 24; checklist ikut aturan yang sama
    strict = nsc_facts('<network-security-config><base-config cleartextTrafficPermitted="false"/></network-security-config>')
    def _ct(**fx):
        Fc = Findings(); fx = {"cleartext_attr": "true", "target_sdk": 33, "nsc": strict, **fx}
        apply_rules(fx, {}, [], Fc)
        ctl = next(c for c in _controls(fx, {}, "low") if c["id"] == "cleartext")["state"]
        return [x["severity"] for x in Fc.items if x["category"] == "MSTG-NETWORK-2" and not x.get("positive")], ctl
    assert _ct(min_sdk=24) == ([], "present"), "NSC ketat + minSdk>=24 -> bukan temuan"
    assert _ct(min_sdk=21) == (["low"], "absent"), "NSC ketat + minSdk<24 -> hanya HP lama"
    loose = nsc_facts("<network-security-config><base-config/></network-security-config>")
    assert _ct(min_sdk=24, target_sdk=27, nsc=loose) == (["high"], "absent"), "NSC tanpa atribut ikut default targetSdk"
    assert _ct(min_sdk=24, nsc={"found": False}) == (["high"], "absent"), "tanpa NSC manifest berlaku"
    assert _ct(min_sdk=24, cleartext_attr=None, target_sdk=26, nsc={"found": False}) == (["high"], "absent"), \
        "checklist tak boleh bilang Ada saat default targetSdk<28 mengizinkan"
    # cek ulang PR #25 (b): NSC tanpa atribut + targetSdk<28 tetap celah walau manifest bilang false
    assert _ct(min_sdk=24, target_sdk=27, nsc=loose, cleartext_attr="false") == (["high"], "absent"), \
        "usesCleartextTraffic=false diabaikan saat NSC ada (Android 7+)"


def _check_nsc_domains() -> None:
    """NSC buka domain tertentu dan URL http di HP lama."""
    strict = nsc_facts('<network-security-config><base-config cleartextTrafficPermitted="false"/></network-security-config>')
    # cek ulang PR #25 (d): NSC buka domain tertentu -> manifest true tak boleh jadi HIGH 'semua domain'
    dom = nsc_facts('<network-security-config><base-config cleartextTrafficPermitted="false"/><domain-config '
                    'cleartextTrafficPermitted="true"><domain>api.example.com</domain></domain-config>'
                    '</network-security-config>')
    def _ct_titles(**fx):
        Fc = Findings(); apply_rules({"cleartext_attr": "true", "target_sdk": 33, "nsc": dom, **fx}, {}, [], Fc)
        return sorted((x["severity"], x["title"]) for x in Fc.items
                      if x["category"] == "MSTG-NETWORK-2" and not x.get("positive"))
    assert _ct_titles(min_sdk=24) == [("high", "network_security_config mengizinkan HTTP polos")], _ct_titles(min_sdk=24)
    assert [s for s, _ in _ct_titles(min_sdk=21)] == ["high", "low"], "minSdk<24: sisa celah manifest hanya HP lama"
    # cek ulang PR #25 (c): URL http saat cleartext hanya terbuka di HP lama = low, bukan HIGH 'tidak diblokir'
    Fu = Findings()
    apply_rules({"cleartext_attr": "true", "target_sdk": 33, "min_sdk": 21, "nsc": strict},
                {"cleartext_urls": ["http://api.example.com"]}, [], Fu)
    assert sorted(x["severity"] for x in Fu.items if x["category"] == "MSTG-NETWORK-2") == ["low", "low"], \
        [(x["severity"], x["title"]) for x in Fu.items]
    # cek ulang PR #25 (a): teks bukti 'Trafik dipaksa HTTPS' menyebut minSdk asli


def _check_nsc_https_evidence() -> None:
    """Bukti 'Trafik dipaksa HTTPS' menyebut minSdk asli."""
    strict = nsc_facts('<network-security-config><base-config cleartextTrafficPermitted="false"/></network-security-config>')
    def _https_ev(**fx):
        Fg = Findings(); apply_rules({"cleartext_attr": None, "target_sdk": 33, "nsc": strict, **fx}, {}, [], Fg)
        return next(x["evidence"] for x in Fg.items if x.get("positive") and x["category"] == "MSTG-NETWORK-2")
    assert "minSdk>=24" not in _https_ev(min_sdk=21) and "minSdk=21" in _https_ev(min_sdk=21), _https_ev(min_sdk=21)
    assert "minSdk=26" in _https_ev(min_sdk=26), _https_ev(min_sdk=26)


def _check_secret_ids() -> None:
    """ID secret APK mengikuti path dan nilai, bukan baris."""
    # review PR #27: secret APK pakai path di dalam APK (dev/.env != prod/.env); ID mengikuti NILAI secret
    # (hash dari gitleaks_run), bukan baris: baris bergeser tak memindahkan tanda, nilai dirotasi = ID baru
    got = _ids([_gl("assets/prod/.env", 4, "b" * 12), _gl("assets/dev/.env", 1, "a" * 12), _gl("assets/prod/.env", 1, "a" * 12)])
    assert [loc for loc, _, _ in got] == ["assets/dev/.env:1", "assets/prod/.env:1", "assets/prod/.env:4"], got
    assert len({i for _, i, _ in got}) == 3 and not any(i.endswith("-2") or nm for _, i, nm in got), got
    return got


def _check_secret_rotation(got) -> None:
    """Baris bergeser: ID tetap; nilai dirotasi: ID baru."""
    shifted = _ids([_gl("assets/prod/.env", 2, "a" * 12), _gl("assets/prod/.env", 9, "b" * 12)])
    assert {i for _, i, _ in shifted} == {i for loc, i, _ in got if "prod" in loc}, "baris geser: ID tetap"
    rotated = _ids([_gl("assets/prod/.env", 1, "c" * 12)])
    assert rotated[0][1] not in {i for _, i, _ in got}, "nilai dirotasi: ID baru, tanda lama tak ikut"


def _check_dart_http_literal() -> None:
    """URL http literal Dart AOT dan userinfo."""
    # review ke-3 PR #27: Dart AOT menyimpan 'http://h:$port' sebagai literal "http://h:" -> tetap terdeteksi;
    # userinfo (user:pw@host) -> host saja
    cu = _facts_from_text('"http://api.x.id:" "http://10.0.2.2:" http://u:' + '97132@api.leak.id/x')["cleartext_urls"]
    assert cu == ["http://10.0.2.2", "http://api.leak.id", "http://api.x.id"], cu


def _check_libapp_ids() -> None:
    """ID temuan gabungan libapp.so ikut nilai secret."""
    # review ke-3 PR #27: temuan gabungan libapp.so (secret, AIza, Supabase/JWT) ID-nya ikut nilai secret
    def _lib_ids(d):
        rf = {"re_source": "strings", "dart_api_keys": ["k"], "dart_api_key_digests": [d],
              "embedded_secrets": [{"type": "Stripe live key", "match": "m", "digest": d}],
              "backend_keys": [{"type": "Supabase key", "kind": k, "role": None, "masked": "x", "digest": d}
                               for k in ("secret", "public", "token")]}
        Fl = Findings(); apply_rules({}, rf, [], Fl)
        return sorted(x["id"] for x in Fl.items if x["category"] in ("MSTG-STORAGE-1", "MSTG-PLATFORM-1")
                      and x["source"] != "gitleaks")
    one = _lib_ids("a" * 12)
    assert len(one) >= 5 and one == _lib_ids("a" * 12), one
    assert not set(one) & set(_lib_ids("b" * 12)), "key diganti: semua ID temuan libapp berganti"


def _check_android_plugins() -> None:
    """Plugin Android dari registrant DEX."""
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


def _check_custom_trust() -> None:
    """Custom CA bukan pinning."""
    # setTrustedCertificatesBytes sendirian = tambah CA, bukan pinning (FluffyChat)
    tf = _facts_from_text("setTrustedCertificatesBytes")
    assert not tf["tls_pinning"] and tf["custom_trust"], "custom CA is not pinning"
    assert _facts_from_text("enableCertificatePinning")["tls_pinning"], "named pinning still detected"
    Fp = Findings(); apply_rules({}, {"re_source": "strings", "custom_trust": True, "hosts": ["a.b"]}, [], Fp)
    assert not any(x["title"].startswith("Certificate pinning di level") for x in Fp.items), "no false pinning label"
    assert any("setTrustedCertificatesBytes" in x["evidence"] for x in Fp.items), "custom trust noted for dynamic check"


def _check_embedded_secrets() -> None:
    """Scan secret di string biner."""
    # gap#2: scan secret di string biner (AWS AKIA dkk) — gitleaks lewati .so
    es = scan_embedded_secrets("x " + "AKIA" + "TESTFAKEKEY00000" + " y ghp_" + "a" * 36 + " z")
    assert {s["type"] for s in es} == {"AWS access key", "GitHub token"}, "embedded-secret match"
    assert scan_embedded_secrets("no secrets here, just AKIA short") == [], "no false secret match"


def _check_zip_bomb() -> None:
    """Batas zip bomb dan ukuran libapp.so."""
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


def _check_backend_keys() -> None:
    """Klasifikasi key Supabase/JWT."""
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
    assert all("disembunyikan" in k["masked"] and "q" * 3 not in k["masked"] for k in bk), "backend key must be masked"
    assert all(k["masked"].endswith("karakter)") for k in bk), "masking tanpa ekor nilai"
    assert scan_backend_keys('prefix only "sb_secret_" "sb_publishable_"') == [], "SDK prefix literal is not a key"
    Fk = Findings(); _backend_key_findings([k for k in bk if k["kind"] == "public"], "t", Fk)
    assert [x["severity"] for x in Fk.items] == ["medium"] and Fk.items[0].get("must_check"), "public key: medium + wajib cek RLS, bukan high"
    Fk = Findings(); _backend_key_findings(bk, "t", Fk)
    assert sorted(x["severity"] for x in Fk.items) == ["critical", "medium", "medium"], "secret/token/public severities"


def _check_loopback_nsc(facts) -> None:
    """NSC cleartext cuma ke localhost = info."""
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


def _check_fss_cipher(F) -> None:
    """Enum cipher flutter_secure_storage = low."""
    # FEI-95-5 (Immich): enum cipher flutter_secure_storage -> low, bukan high CBC
    cr = [x for x in F.items if x["category"] == "MSTG-CRYPTO-2" and not x.get("positive")]
    assert [x["severity"] for x in cr] == ["low"] and "flutter_secure_storage" in cr[0]["title"], "fss cipher must be low"
    ft = _facts_from_text("http://deine-server-ip http://10.1.2.3:2283 http://localhost:1234 RSA/ECB/PKCS1Padding")
    assert ft["cleartext_urls"] == ["http://10.1.2.3:2283", "http://localhost:1234"], f"placeholder url: {ft['cleartext_urls']}"
    assert ft["rsa_pkcs1_java"] and not ft["rsa_pkcs1"], "java RSA form split from fss enum"


def _check_provider_widget(facts) -> None:
    """Provider wajib-library dan widget layar depan."""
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


def _check_finding_quality(F, cats) -> None:
    """Temuan high wajib beralasan dan berdampak."""
    assert "MSTG-CODE-1" in cats, "janus rule missing"
    assert any(x["severity"] == "high" for x in F.items), "no high finding"
    assert any(x.get("why") for x in F.items if x["severity"] == "high"), "high finding lacks 'why'"
    assert all(x.get("impact") for x in F.items if x["severity"] in ("high", "medium")), "high/medium finding lacks 'impact'"
    # 11 Des: alasan high/medium wajib format 3 arah ("Bukan <level lain>") supaya bisa dipertanggungjawabkan
    lazy = [x["title"] for x in F.items if x["severity"] in ("high", "medium") and "Bukan " not in (x.get("why") or "")]
    assert not lazy, f"why high/medium tanpa 'Bukan ...': {lazy}"


def _check_exported_rules(F, cats) -> None:
    """Peredam noise exported, provider, Sentry, obfuscation."""
    # peredam noise + P3: framework/permission-guarded -> info, custom unguarded -> medium
    exp = {x["location"]: x["severity"] for x in F.items if x["category"] == "MSTG-PLATFORM-1"}
    assert exp.get("com.x.Evil") == "medium", "custom unguarded exported should be medium"
    assert exp.get("androidx.profileinstaller.ProfileInstallReceiver") == "info", "androidx should be info"
    assert exp.get("com.x.Guarded") == "info", "permission-guarded exported should be info (P3)"
    assert any("IMPLISIT" in x["evidence"] for x in F.items if x["location"] == "com.x.Evil"), "implicit export flagged"
    # P2: provider ter-ekspor tanpa proteksi -> high (grant), webview+js -> medium
    assert any(x["category"] == "MSTG-PLATFORM-2" and x["severity"] == "high" and "Prov" in x["location"] for x in F.items), "unprotected provider should be high"
    assert any(x["category"] == "MSTG-PLATFORM-2" and "WebView" in x["title"] for x in F.items), "webview rule missing"


def _check_sentry_cats(F, cats) -> None:
    """Sentry nonaktif = info, aturan trust dan obfuscation ada."""
    # sentry disabled -> info, bukan low
    sentry = [x for x in F.items if x["category"] == "MSTG-STORAGE-3"]
    assert sentry and sentry[0]["severity"] == "info", "disabled Sentry should be info"
    assert "MSTG-NETWORK-3" in cats, "user-CA trust rule missing"
    assert "MSTG-RESILIENCE-2" in cats, "obfuscation rule missing"


def _check_positives(F) -> list:
    """Temuan positif wajib info dan tanpa impact."""
    goods = [x for x in F.items if x.get("positive")]
    assert len(goods) >= 2, "positive findings missing"
    assert all(g["severity"] == "info" and not g.get("impact") for g in goods), "positive must be info & no impact"
    gtitles = " ".join(g["title"] for g in goods)
    assert "pinning di level kode Dart" in gtitles, "P2: Dart TLS-pinning positive missing"
    assert "flutter_secure_storage" in gtitles, "P2: secure storage positive missing"
    return goods


def _check_report_summary(facts, re_facts, F, goods) -> dict:
    """Ringkasan laporan dan floor skor HIGH."""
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
    return rep


def _check_cross_platform(facts) -> None:
    """App lintas platform tak diberi skor walau DEX/libapp.so terbaca; alasan menyebut framework + letak kode."""
    rn = build("r.apk", {**facts, "is_flutter": False, "cross_platform": ["react-native"]},
               {"re_source": "dex-strings", "app_classes": 3}, Findings())
    reason = rn["summary"]["unscored_reason"]
    assert rn["summary"]["score"] is None and "React Native" in reason and "index.android.bundle" in reason \
        and "Kotlin/Java (DEX)" in reason, reason
    assert rn["target"]["cross_platform"] == ["React Native"]
    unity_fl = build("u.apk", {**facts, "is_flutter": True, "cross_platform": ["unity"]}, {"re_source": "strings"},
                     Findings())["summary"]["unscored_reason"]
    assert "Unity" in unity_fl and "Dart" in unity_fl, "Flutter + Unity: alasan menyebut kode Dart"
    plain = build("p.apk", {**facts, "is_flutter": True}, {"re_source": "strings"}, Findings())
    assert "cross_platform" not in plain["target"], "JSON app biasa tidak berubah"


def _check_scope_and_caps(facts) -> None:
    """APK native dinilai hanya bila DEX terbaca (FEI-136, review PR #34) dan soft-cap HIGH suspected."""
    native = {**facts, "is_flutter": False}
    repn = build("n.apk", native, {"re_source": "dex-strings", "app_classes": 1}, Findings())
    assert repn["summary"]["score"] == MAX_SCORE and repn["summary"]["in_scope"] is True, "APK native ber-DEX dinilai"
    blind = build("n.apk", native, {}, Findings())["summary"]   # DEX rusak / terlalu besar
    assert blind["score"] is None and blind["in_scope"] is False, "DEX tak terbaca tak boleh dapat skor (fail-open)"
    assert blind["unscored_reason"] == UNSCORED_DEX_BLIND, blind
    flutter_debug = build("d.apk", {**facts, "is_flutter": True}, {}, Findings())["summary"]
    assert flutter_debug["score"] is None and flutter_debug["unscored_reason"] == UNSCORED_DART_BLIND, \
        "Flutter tanpa libapp.so terbaca cuma manifest yang dinilai: tanpa skor (FEI-143)"
    _check_cross_platform(facts)
    # P4+: HIGH suspected saja → soft-cap 85 (bukan floor 70)
    S = Findings()
    S.add("libapp-strings", "high", "suspected", "MSTG-CRYPTO-2", "cbc", "libapp.so", "x", "pakai GCM", impact="y")
    assert build("s", {"is_flutter": True, "target_sdk": 36}, {"re_source": "strings"}, S)["summary"]["score"] == HIGH_SOFT_CAP, "suspected-high must soft-cap at 85"


def _check_absent_attrs() -> None:
    """Atribut absen tak boleh jadi centang hijau palsu."""
    # P1: atribut ABSEN tak boleh jadi centang hijau palsu (default platform diperhitungkan)
    G = Findings()
    apply_rules({"package": "y", "target_sdk": 26, "min_sdk": 21, "permissions": [],
                 "exported": [], "cleartext_attr": None, "allow_backup_attr": None, "sig_v2": True}, {}, [], G)
    gg = [(x["category"], bool(x.get("positive"))) for x in G.items]
    assert ("MSTG-STORAGE-8", False) in gg and ("MSTG-STORAGE-8", True) not in gg, "absent allowBackup must be finding not positive"
    assert ("MSTG-NETWORK-2", False) in gg and ("MSTG-NETWORK-2", True) not in gg, "targetSdk<28 cleartext default must be flagged, no HTTPS positive"
    assert CONF_FACTOR["needs-dynamic"] < CONF_FACTOR["confirmed"], "confidence weighting broken"


def _check_parse_components() -> None:
    """Extractor manifest struktural tanpa APK."""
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


def _selfcheck() -> None:
    """Self-test aturan: dipecah per topik ke helper _check_*."""
    _check_loc_obf()
    _check_hosts_endpoints()
    _check_obf_controls()
    _check_endpoints_report()
    facts, re_facts, F, cats = _selfcheck_fixture()
    _check_gitleaks_backup(F, cats)
    _check_must_check(F)
    _check_rasp(F)
    _check_security_libs()
    _check_nsc_trust()
    _check_nsc_cleartext()
    _check_nsc_domains()
    _check_nsc_https_evidence()
    got = _check_secret_ids()
    _check_secret_rotation(got)
    _check_dart_http_literal()
    _check_libapp_ids()
    _check_android_plugins()
    _check_custom_trust()
    _check_embedded_secrets()
    _check_zip_bomb()
    _check_backend_keys()
    _check_loopback_nsc(facts)
    _check_fss_cipher(F)
    _check_provider_widget(facts)
    _check_finding_quality(F, cats)
    _check_exported_rules(F, cats)
    _check_sentry_cats(F, cats)
    goods = _check_positives(F)
    rep = _check_report_summary(facts, re_facts, F, goods)
    _check_scope_and_caps(facts)
    _check_absent_attrs()
    _check_parse_components()
    _selfcheck_cvss(facts)
    print(f"selfcheck OK: {len(F.items)} findings, score {rep['summary']['score']}, cats={sorted(cats)}")


def _check_cvss_strict_band() -> None:
    """Severity beda pita CVSS = bug aturan, gagal keras."""
    from cvss_map import _selfcheck as cvss_selfcheck
    cvss_selfcheck()
    # severity yang tak cocok pita CVSS = bug aturan -> gagal keras, bukan diam
    try:
        Findings().add("t", "high", "confirmed", "c", "t", "l", "e", "r", cvss="DEBUGGABLE")
        raise AssertionError("severity beda pita CVSS harus ValueError")
    except ValueError:
        pass


def _cvss_fixture(facts) -> Findings:
    """Fixture lengkap: semua temuan ber-CVSS."""
    # semua temuan ber-CVSS di fixture lengkap: severity == pita (kecuali bersyarat = medium)
    F = Findings()
    apply_rules({**facts, "target_sdk": 26, "debuggable": True},
                {"re_source": "strings", "rsa_pkcs1_java": True, "loc_stream": True, "webview": True,
                 "webview_js": True, "embedded_secrets": [{"type": "AWS access key", "match": "AKIA" + "X" * 16}],
                 "fb_buckets": ["b.appspot.com"], "cleartext_urls": ["http://api.x.id"]},
                [{"RuleID": "generic-api-key", "File": "/a/b.xml"}], F)
    return F


def _check_cvss_bands(F) -> None:
    """Severity == pita CVSS, high/medium wajib CVSS dan alasan."""
    rated = [x for x in F.items if x.get("cvss")]
    assert len({x["cvss"]["id"] for x in rated}) >= 14, sorted({x["cvss"]["id"] for x in rated})
    for x in rated:
        want = "medium" if x["cvss"]["conditional"] else x["cvss"]["band"]
        assert x["severity"] == want, (x["title"], x["severity"], x["cvss"])


def _check_cvss_coverage(F) -> None:
    """High/medium/critical wajib CVSS dan alasan 3 arah."""
    unrated = [x["title"] for x in F.items if x["severity"] in ("critical", "high", "medium") and not x.get("cvss")]
    assert not unrated, f"high/medium/critical tanpa CVSS: {unrated}"
    lazy = [x["title"] for x in F.items if x["severity"] in ("critical", "high", "medium") and "Bukan " not in x["why"]]
    assert not lazy, f"why tanpa 'Bukan ...': {lazy}"
    sev = {x["title"]: x["severity"] for x in F.items}
    assert sev["Aplikasi rilis masih dalam mode debug"] == "medium", "debuggable = CVSS 6.8 medium"
    assert sev["Secret/kredensial tertanam di snapshot Dart (libapp.so)"] == "critical", "secret AWS = 9.3"


def _check_cvss_score_caps() -> None:
    """Skor dibatasi temuan critical."""
    from findings import CRITICAL_FLOOR, CRITICAL_SOFT_CAP
    # skor: critical suspected -> maks 70; critical confirmed -> maks 50
    def _score(conf):
        S = Findings(); S.add("t", "critical", conf, "c", "t", "l", "e", "r")
        return compute_score(S.items, True)
    assert _score("suspected") == CRITICAL_SOFT_CAP and _score("confirmed") == CRITICAL_FLOOR, (_score("suspected"), _score("confirmed"))


def _check_cvss_backup_perm() -> None:
    """allowBackup dan WRITE_EXTERNAL ikut versi SDK."""
    # allowBackup: min & targetSdk 31+ -> info; targetSdk 31+ tapi minSdk < 31 -> 4.1; targetSdk < 31 -> 5.1
    def _bk(mn, tsdk, attr):
        Fb = Findings(); apply_rules({"min_sdk": mn, "target_sdk": tsdk, "allow_backup_attr": attr}, {}, [], Fb)
        return [(x["severity"], (x.get("cvss") or {}).get("score")) for x in Fb.items if x["category"] == "MSTG-STORAGE-8"]
    assert _bk(31, 31, "true") == [("info", None)] and _bk(31, 36, None) == [("info", None)], _bk(31, 31, "true")
    assert _bk(24, 36, "true") == [("medium", 4.1)], _bk(24, 36, "true")   # HP Android 11- masih bisa di-backup
    assert _bk(24, 30, None) == [("medium", 5.1)], _bk(24, 30, None)
    # WRITE_EXTERNAL: minSdk 29+ & targetSdk 30+ -> info; selain itu low
    def _we(mn, tg):
        Fw = Findings(); apply_rules({"min_sdk": mn, "target_sdk": tg,
                                      "permissions": ["android.permission.WRITE_EXTERNAL_STORAGE"]}, {}, [], Fw)
        return [x["severity"] for x in Fw.items if x["category"] == "MSTG-STORAGE-2"]
    assert _we(29, 30) == ["info"] and _we(24, 36) == ["low"] and _we(29, 29) == ["low"], (_we(29, 30), _we(24, 36))


def _check_cvss_debug_key() -> None:
    """Kunci debug dari CN sertifikat APK."""
    # FEI-97-2: kunci debug dari CN sertifikat APK, cocok persis (Lichess CN "Android" = bukan debug)
    def _dbg(cns):
        Fd = Findings(); apply_rules({"signer_cns": cns}, {}, [], Fd)
        return [x["severity"] for x in Fd.items if "kunci debug" in x["title"]]
    assert _dbg(["Android Debug"]) == ["high"] and _dbg(["Android"]) == [] and _dbg(None) == [], _dbg(["Android"])


def _check_cvss_report(facts, F) -> None:
    """Laporan: critical, skor CVSS, aturan akses bersyarat."""
    from findings import CRITICAL_FLOOR, CRITICAL_SOFT_CAP
    import render as _rnd
    # laporan: critical tampil, skor CVSS tampil, aturan akses bersyarat jadi peringatan
    rep = build("c.apk", {**facts, "target_sdk": 26}, {"re_source": "strings"}, F)
    assert rep["summary"]["counts"]["critical"] >= 1 and rep["summary"]["score"] <= CRITICAL_SOFT_CAP, rep["summary"]
    assert rep["must_check"] and all(m["cvss_if_open"] == 9.1 for m in rep["must_check"]), rep["must_check"]
    page = _rnd.render(rep)
    for needle in ("temuan CRITICAL", "CVSS v4.0 9.3", "Bila ternyata terbuka: CVSS 9.1", "CVSS:4.0/AV:"):
        assert needle in page, f"HTML tanpa '{needle}'"


def _selfcheck_cvss(facts: dict) -> None:
    """FEI-97-1: severity high/medium ikut pita CVSS v4.0, level critical, aturan bersyarat."""
    _check_cvss_strict_band()
    F = _cvss_fixture(facts)
    _check_cvss_bands(F)
    _check_cvss_coverage(F)
    _check_cvss_score_caps()
    _check_cvss_backup_perm()
    _check_cvss_debug_key()
    _check_cvss_report(facts, F)


if __name__ == "__main__":
    _selfcheck()
