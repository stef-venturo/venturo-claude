"""Aturan kode APK Android native (fakta dari dex_strings.py, sumber dex-strings).

Aturan yang maknanya sama dengan versi Dart memakai fungsi rules_dart dengan lokasi DEX. Yang
teksnya khas Flutter (flutter_secure_storage, --obfuscate, snapshot Dart) punya versi sendiri di
sini. Aturan khusus Dart (cipher enum flutter_secure_storage, Sentry, lokasi) tak dipanggil, jadi
tak pernah mengurangi skor app native."""
from __future__ import annotations

import rules_dart as dart
from dex_strings import DEX_LOCATION, SRC_DEX
from facts import MAX_DART_KEYS
from findings import Findings
from gitleaks_run import values_content
from rules_manifest import SRC_MANIFEST, cleartext_policy

# Rasio nama kelas pendek (hasil R8) di antara kelas non-library. Data testbed 18 Des:
# R8 nyala 0.41, APK produksi besar 0.99; R8 mati 0.12; build debug 0.00. Di antara dua ambang = ambigu.
NOT_OBF_MAX_RATIO = 0.2
OBF_MIN_RATIO = 0.3


def dex_findings(facts: dict, re_facts: dict, secrets: list[dict], F: Findings) -> None:
    """Temuan non-manifest APK native, berurutan (urutan = urutan di laporan dan sufiks ID kembar)."""
    dart.firebase_db_finding(facts, re_facts, F, src=SRC_MANIFEST, loc="resources")
    dart.google_key_finding(facts, F)
    dart.gitleaks_findings(secrets, F)
    obfuscation_finding(re_facts, F)
    weak_cipher_finding(re_facts, F)
    dart.rsa_pkcs1_finding(re_facts, F, src=SRC_DEX, loc=DEX_LOCATION)
    dart.firebase_storage_finding(re_facts, F, src=SRC_DEX, loc=DEX_LOCATION)
    google_key_in_code_finding(facts, re_facts, F)
    embedded_secret_finding(re_facts, F)
    dart._backend_key_findings(re_facts.get("backend_keys") or [], SRC_DEX, F, loc=DEX_LOCATION,
                               legacy=re_facts.get("legacy_contents"))
    dart.cleartext_url_findings(re_facts, cleartext_policy(facts), F, src=SRC_DEX, loc=DEX_LOCATION)
    shared_pref_finding(re_facts, F)
    dart.endpoint_finding(re_facts, F, src=SRC_DEX, loc=DEX_LOCATION)
    dart.webview_finding(facts, re_facts, F, src=SRC_DEX, loc=DEX_LOCATION)


def obfuscation_finding(re_facts: dict, F: Findings) -> None:
    n = re_facts.get("app_classes") or 0
    if not n:
        return
    ratio = (re_facts.get("short_class_names") or 0) / n
    evidence = f"{re_facts.get('short_class_names') or 0} dari {n} kelas non-library bernama pendek ({ratio:.0%})"
    if ratio < NOT_OBF_MAX_RATIO:
        F.add(SRC_DEX, "low", "confirmed", "MSTG-RESILIENCE-2",
              "Kode Kotlin/Java TIDAK di-obfuscate (nama kelas terbaca)", DEX_LOCATION, evidence,
              "Aktifkan R8 di build rilis: `isMinifyEnabled = true` di buildTypes.release, lalu cek keep rule.",
              tags=["resilience"],
              why="Severity low: nama kelas dan method app terbaca utuh, jadi logika app mudah dipetakan saat "
                  "reverse engineering. Perbaikannya murah (satu pengaturan build).")
    elif ratio >= OBF_MIN_RATIO:
        F.add(SRC_DEX, "info", "confirmed", "MSTG-RESILIENCE-2",
              "Kode Kotlin/Java kemungkinan di-obfuscate (R8)", DEX_LOCATION, evidence,
              "Pertahankan bila disengaja.", tags=["resilience"], positive=True,
              why="Sebagian besar kelas app bernama pendek (pola R8) → indikasi obfuscation aktif.")
    else:
        F.add(SRC_DEX, "info", "needs-dynamic", "MSTG-RESILIENCE-2",
              "Status obfuscation Kotlin/Java tak dapat dipastikan", DEX_LOCATION, evidence + " (ambigu)",
              "Pastikan `isMinifyEnabled = true` di buildTypes.release.", tags=["resilience"],
              why="Sinyal nama kelas ambigu → jangan diasumsikan aman maupun tidak.")


def weak_cipher_finding(re_facts: dict, F: Findings) -> None:
    weak = re_facts.get("weak_ciphers") or []
    if weak:
        F.add(SRC_DEX, "medium", "suspected", "MSTG-CRYPTO-4", "Algoritma enkripsi lemah dipakai (DES / RC4 / mode ECB)",
              DEX_LOCATION, "transformasi Cipher: " + ", ".join(weak),
              "Ganti dengan AES/GCM/NoPadding dan simpan kuncinya di Android Keystore.",
              cwe="CWE-327", tags=["crypto"], cvss="WEAK_CIPHER",
              why=("Severity medium (suspected): DES dan RC4 sudah bisa dibongkar, dan mode ECB membocorkan pola isi. "
                   "Bukan high: penyerang harus memegang ciphertext lebih dulu (file app atau backup). "
                   "Bukan low: kalau ciphertext didapat, isinya bisa terbuka. "
                   "Tetap suspected karena statik tidak bisa memastikan cipher ini dipakai untuk data sensitif."),
              impact="Data yang dienkripsi dengan cipher ini bisa dibuka oleh siapa pun yang mendapatkan file atau backup-nya.",
              detail="\n".join(weak), highlight=weak)


def google_key_in_code_finding(facts: dict, re_facts: dict, F: Findings) -> None:
    keys = re_facts.get("dart_api_keys") or []
    if keys and "google_api_key" not in facts.get("res_keys", []):
        masked = [f"key AIza #{i} (nilai disembunyikan, {len(k)} karakter)" for i, k in enumerate(keys[:MAX_DART_KEYS], 1)]
        F.add_with_legacy(SRC_DEX, "medium", "suspected", "MSTG-PLATFORM-1", "API key Google tertanam di kode Kotlin/Java, tak terbukti dibatasi",
              DEX_LOCATION, f"{len(keys)} key AIza… di string kode (tak terlihat di resources)",
              "Batasi API key (Application+API restrictions di Google Cloud).", cwe="CWE-312", tags=["config"],
              cvss="GOOGLE_KEY", content=values_content(re_facts.get("dart_api_key_digests") or []),
              legacy_content=(re_facts.get("legacy_contents") or {}).get("dart_keys"),
              why=("Severity medium (suspected): key Google tertanam di kode dan tidak terbukti dibatasi. "
                   "Bukan high: key ini tidak membuka data dengan sendirinya, data tetap dijaga Rules. "
                   "Bukan low: tanpa batasan paket/SHA-1 bisa dipakai dari luar (kuota/biaya)."),
              impact="Tanpa batasan paket+SHA, key ini bisa dipakai orang lain dari app/skrip mereka, membebani kuota atau biaya proyek.",
              detail="\n".join(masked + dart.more_line(len(keys), len(masked))), highlight=masked)


def embedded_secret_finding(re_facts: dict, F: Findings) -> None:
    secs = re_facts.get("embedded_secrets") or []
    if secs:
        masked = dart.embedded_masked(secs)
        types = sorted({s["type"] for s in secs})
        F.add_with_legacy(SRC_DEX, "critical", "suspected", "MSTG-STORAGE-1", "Secret/kredensial tertanam di kode Kotlin/Java (DEX)",
              DEX_LOCATION, f"{len(secs)} secret: {', '.join(types)}",
              "Cabut & rotasi secret yang bocor; jangan hardcode di klien, pakai backend / secret manager.",
              cwe="CWE-798", tags=["secret"], cvss="EMBEDDED_SECRET",
              content=values_content(s.get("digest") for s in secs),
              legacy_content=(re_facts.get("legacy_contents") or {}).get("embedded"), **dart.embedded_no_mark(secs),
              why=("Severity critical (suspected): pola secret berketepatan tinggi (AWS/GitHub/Stripe/PEM, prefiks khas) "
                   "ada di string kode app (CVSS 9.3). Bukan high: pola ini jarang salah, siapa pun bisa mengambilnya "
                   "tanpa syarat, dan nilainya memberi akses penuh ke cloud/repo/pembayaran. "
                   "Tetap suspected karena statik tidak bisa memastikan key masih aktif."),
              impact="Siapa pun yang mengunduh APK bisa menarik nilai ini dari classes.dex dan memakainya untuk "
                     "mengakses sumber daya cloud/repo/pembayaran atas nama proyek.",
              detail="\n".join(masked), highlight=types)


def shared_pref_finding(re_facts: dict, F: Findings) -> None:
    keys = re_facts.get("sensitive_pref_keys") or []
    if re_facts.get("shared_prefs") and keys:
        F.add(SRC_DEX, "info", "needs-dynamic", "MSTG-STORAGE-1",
              "Nama key sensitif di kode yang menulis SharedPreferences, perlu konfirmasi dinamis",
              DEX_LOCATION + " + SharedPreferences", f"nama key mengandung kata: {', '.join(keys)}",
              "Simpan token/kredensial lewat Android Keystore (mis. EncryptedSharedPreferences atau DataStore + "
              "kunci Keystore), bukan SharedPreferences polos.",
              cwe="CWE-312", tags=["storage"],
              why="Severity info (needs-dynamic): app menulis SharedPreferences dan ada string bernama sensitif, tapi "
                  "statik tidak bisa memastikan string itu dipakai sebagai key yang nilainya plaintext.",
              impact="Bila token ditulis plaintext, di perangkat ter-root atau lewat backup isinya bisa dibaca.",
              detail="key bernama sensitif (belum tentu dipakai di SharedPreferences):\n"
                     + "\n".join(f"  {k}" for k in keys),
              highlight=keys)


def _good(F: Findings, cat: str, title: str, evidence: str, benefit: str) -> None:
    """Postur baik; tag = domain kategori (MSTG-CRYPTO-2 -> crypto)."""
    F.add(SRC_DEX, "info", "confirmed", cat, title, DEX_LOCATION, evidence,
          "Pertahankan; tidak perlu tindakan.", tags=[cat.split("-")[1].lower()], positive=True, why=benefit)


def dex_posture(re_facts: dict, F: Findings) -> None:
    """Postur baik dari kode native (positif, tanpa penalti)."""
    # Hanya AES-GCM: HMAC bukan enkripsi, dan HmacSHA256 sering datang dari library ber-R8 (review PR #34).
    if re_facts.get("aes_gcm"):
        _good(F, "MSTG-CRYPTO-2", "Enkripsi terotentikasi dipakai (AES-GCM)", "transformasi AES/GCM di string kode",
              "Mode terotentikasi menjamin keaslian data terenkripsi, perubahan ciphertext terdeteksi.")
    if re_facts.get("tls_pinning"):
        _good(F, "MSTG-NETWORK-4", "Certificate pinning di kode Kotlin/Java terdeteksi", "pin sha256/… (OkHttp CertificatePinner)",
              "Pinning di kode menyulitkan MITM meski CA jahat terpasang. Verifikasi pin dipakai di client yang benar.")


def good_secure_storage(re_facts: dict, F: Findings) -> None:
    if re_facts.get("secure_storage"):
        _good(F, "MSTG-STORAGE-1", "Android Keystore dipakai", "AndroidKeyStore / EncryptedSharedPreferences di kode",
              "Kunci di Keystore tak bisa diekstrak dari perangkat. Keberadaan ≠ jaminan semua data sensitif "
              "terlindungi; verifikasi penerapan.")


_FIXTURE_CLASSES = 1000   # jumlah kelas app buatan untuk tes rasio R8


def _native_fixture() -> dict:
    """Kode app native buatan: celah yang harus ketemu + string library yang tak boleh jadi temuan."""
    from dex_strings import facts_from_code
    aws = "AKIA" + "Q7Q7Q7Q7Q7Q7Q7Q7"   # dirakit: kode plugin tak boleh memuat key utuh
    strings = {"DES/ECB/PKCS5Padding", "SSL_RSA_WITH_DES_CBC_SHA", "AES", "MD5", "RSA/ECB/PKCS1Padding",
               "http://api.contoh.co.id", "http://www.", "http://.css", "http://javax.xml.XMLConstants",
               "http://ns.adobe.com", aws, "AES/GCM/NoPadding", "auth_token", "AndroidKeyStore",
               "sha256/" + "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "https://api.contoh.co.id/v1/login"}
    refs = {"Landroid/webkit/WebSettings;->setJavaScriptEnabled", "Landroid/webkit/WebView;->loadUrl",
            "Landroid/content/SharedPreferences$Editor;->putString"}
    return facts_from_code({"strings": strings, "refs": refs, "classes": _FIXTURE_CLASSES, "short": 0})


def _check_native_facts(rf: dict) -> None:
    assert rf["re_source"] == SRC_DEX and "readable_dart_pkgs" not in rf, "fakta native tanpa kunci Dart"
    assert rf["weak_ciphers"] == ["DES/ECB/PKCS5Padding"], rf["weak_ciphers"]   # cipher suite TLS & "AES" tak ikut
    assert rf["cleartext_urls"] == ["http://api.contoh.co.id"], rf["cleartext_urls"]   # pecahan library terbuang
    assert rf["rsa_pkcs1_java"] and rf["aes_gcm"] and rf["tls_pinning"] and rf["secure_storage"], rf
    assert rf["webview_js"] and rf["shared_prefs"] and rf["sensitive_pref_keys"] == ["token"], rf
    assert [s["type"] for s in rf["embedded_secrets"]] == ["AWS access key"], rf["embedded_secrets"]
    from dex_strings import _is_backend_host
    assert _is_backend_host("10.0.2.2:8080") and _is_backend_host("localhost"), "IP & loopback tetap host"
    assert not _is_backend_host("www.icon") and not _is_backend_host("www.C"), "pecahan library bukan host"


def _check_native_findings(rf: dict) -> None:
    from rules import apply_rules
    F = Findings()
    apply_rules({"is_flutter": False, "target_sdk": 34, "min_sdk": 26}, rf, [], F)
    by_title = {x["title"]: x for x in F.items}
    want = {"Algoritma enkripsi lemah dipakai (DES / RC4 / mode ECB)": "medium",
            "Secret/kredensial tertanam di kode Kotlin/Java (DEX)": "critical",
            "RSA memakai padding PKCS#1 v1.5 (rawan padding-oracle)": "high",
            "WebView dipakai dengan JavaScript aktif": "medium",
            "Kode Kotlin/Java TIDAK di-obfuscate (nama kelas terbaca)": "low"}
    for title, sev in want.items():
        assert by_title.get(title, {}).get("severity") == sev, (title, by_title.get(title))
    assert all(x["source"] in (SRC_DEX, SRC_MANIFEST) for x in F.items), {x["source"] for x in F.items}
    assert not [x["title"] for x in F.items if "Dart" in x["title"] + x["location"] or "flutter" in x["title"].lower()], \
        "aturan khusus Dart tak boleh muncul di app native"
    goods = {x["title"] for x in F.items if x.get("positive")}
    assert {"Enkripsi terotentikasi dipakai (AES-GCM)", "Android Keystore dipakai",
            "Certificate pinning di kode Kotlin/Java terdeteksi"} <= goods, goods


def _check_obfuscation_bands() -> None:
    """Tepat di ambang: OBF_MIN_RATIO = obfuscate, di bawah NOT_OBF_MAX_RATIO = tidak, di antaranya ambigu."""
    cases = ((OBF_MIN_RATIO, "info", True), (NOT_OBF_MAX_RATIO / 2, "low", None),
             ((NOT_OBF_MAX_RATIO + OBF_MIN_RATIO) / 2, "info", None))
    for ratio, sev, positive in cases:
        F = Findings()
        short = round(ratio * _FIXTURE_CLASSES)
        obfuscation_finding({"app_classes": _FIXTURE_CLASSES, "short_class_names": short}, F)
        assert F.items[0]["severity"] == sev and F.items[0].get("positive") == positive, (short, F.items[0])
    F = Findings()
    obfuscation_finding({"app_classes": 0}, F)
    assert not F.items, "tanpa kelas app jangan menilai obfuscation"


def _selfcheck() -> None:
    rf = _native_fixture()
    _check_native_facts(rf)
    _check_native_findings(rf)
    _check_obfuscation_bands()
    _check_native_controls(rf)
    _check_unreadable_dex()
    _check_review_pr34()
    _check_blind_native_report()
    print("rules_dex selfcheck OK")


def _check_native_controls(rf: dict) -> None:
    from controls import apk_controls
    ctl = {c["id"]: c for c in apk_controls({"is_flutter": False}, {**rf, "short_class_names": _FIXTURE_CLASSES}, "high")}
    assert ctl["obfuscation"]["label"].startswith("Obfuscation kode Kotlin/Java") and ctl["obfuscation"]["state"] == "present"
    assert ctl["pinning"]["state"] == "present" and ctl["secure_storage"]["state"] == "present", ctl
    blind = {c["id"]: c for c in apk_controls({"is_flutter": False}, {}, "high")}
    assert blind["obfuscation"]["state"] == "unknown" and "Kotlin/Java (DEX)" in blind["secure_storage"]["note"], blind


def _check_unreadable_dex() -> None:
    """DEX rusak / melewati batas: {} (kode tak terbaca), scan tak boleh crash."""
    import tempfile
    import zipfile
    from pathlib import Path

    import dex_strings
    with tempfile.TemporaryDirectory() as d:
        apk = Path(d, "rusak.apk")
        with zipfile.ZipFile(apk, "w") as z:
            z.writestr("classes.dex", b"dex\n035\0" + b"\xff" * len("header terlalu pendek"))
        assert dex_strings.mine_dex(str(apk)) == {}, "DEX rusak harus {} (bukan crash)"
        limit = dex_strings.MAX_DEX_BYTES
        dex_strings.MAX_DEX_BYTES = 1
        try:
            assert dex_strings._dex_names(str(apk)) == [], "DEX di atas batas harus dilewati"
        finally:
            dex_strings.MAX_DEX_BYTES = limit


def _check_review_pr34() -> None:
    """Review PR #34: kelas app di bawah prefix library tetap dibaca, nama `Log` bukan nama R8, HMAC bukan postur baik."""
    from dex_strings import _is_library, _simple_name, app_prefixes
    own = app_prefixes("org.contoh.app")
    assert _is_library("Lorg/apache/http/Client;", own), "library org.apache tetap dilewati"
    assert not _is_library("Lorg/contoh/app/MainActivity;", own), "kelas app di bawah Lorg/ harus dibaca"
    assert app_prefixes("id.contoh.pro.staging") == ("Lid/contoh/pro/staging/", "Lid/contoh/pro/"), "namespace staging"
    assert app_prefixes("com.example.app") == ("Lcom/example/app/",), "induk 2 segmen terlalu umum"
    assert app_prefixes(None) == () and app_prefixes("x") == (), "package tak terbaca = tanpa pengecualian"
    assert _simple_name("Lcom/x/Log;") == "Log" and _simple_name("Lcom/x/Lru$1;") == "Lru", "hanya penanda L dibuang"
    F = Findings()
    dex_posture({"hmac": True}, F)
    assert not F.items, "HMAC saja bukan 'enkripsi terotentikasi'"


def _check_blind_native_report() -> None:
    """DEX tak terbaca: tanpa skor, banner 'tidak terbaca' (bukan 'versi lama'), gate gagal dengan alasan."""
    import io
    from contextlib import redirect_stderr

    from cli import EXIT_CODE_LIMITED, fail_under_gate
    from findings import HIGH_FLOOR
    from mobilescan import UNSCORED_DEX_BLIND, build
    from render import render
    facts = {"is_flutter": False, "target_sdk": 34, "min_sdk": 26, "package": "com.x", "sig_v2": True,
             "allow_backup_attr": "false"}
    rep = build("n.apk", facts, {}, Findings())
    html = render(rep)
    assert "Kode Kotlin/Java tidak terbaca" in html and "versi lama" not in html, "banner DEX tak terbaca"
    assert "/100" not in html.split("</header>")[0], "tanpa angka skor"
    err = io.StringIO()
    with redirect_stderr(err):
        assert fail_under_gate(rep["summary"]["score"], HIGH_FLOOR, "n.apk", rep["summary"].get("unscored_reason")) == EXIT_CODE_LIMITED
    assert UNSCORED_DEX_BLIND in err.getvalue(), "pesan gate menyebut alasan sebenarnya"
