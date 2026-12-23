"""Aturan dari isi APK di luar manifest: resources, secret gitleaks, dan snapshot Dart (libapp.so).

Dipanggil berurutan oleh rules.apply_rules; urutan itu menentukan urutan temuan di laporan."""
from __future__ import annotations

from pathlib import Path

from facts import LOOPBACK_HOSTS, MAX_DART_KEYS, WEBVIEW_PLUGINS, first_per_type, shown_secrets
from findings import Findings, host_only
from firebase_guidance import MUST_CHECK_FIREBASE_DB, MUST_CHECK_FIREBASE_STORAGE
from gitleaks_run import values_content
from rules_manifest import SRC_MANIFEST

SRC_DART = "libapp-strings"   # sumber temuan kode Dart: string mentah libapp.so
HTTP_PREFIX = "http://"
READABLE_PKGS_NOT_OBF = 20    # path package:*.dart terbaca sebanyak ini = tidak di-obfuscate
EVIDENCE_HOSTS_SHOWN = 3      # host yang disebut di ringkasan bukti; daftar lengkap ada di detail


# Dart tanpa --obfuscate: low (bukan info) supaya skor turun & masuk rencana perbaikan;
# info gampang diabaikan user awam, padahal perbaikannya murah (satu flag build).
NOT_OBF_TITLE = "Kode Dart TIDAK di-obfuscate (nama paket/kelas terbaca)"
NOT_OBF_FIX = ("Build rilis dengan `flutter build apk --obfuscate --split-debug-info=<folder>`; "
               "simpan folder simbol itu untuk membaca stack trace crash.")
NOT_OBF_WHY = ("Severity low: nama paket/kelas Dart terbaca, jadi logika app & dependensinya mudah "
               "dipetakan saat reverse engineering. Perbaikannya murah (flag build).")


# Backend yang aksesnya diatur aturan di SERVER (Firebase Rules / Supabase RLS). Pengenal-nya
# (URL, nama bucket, key publik) memang publik by design; bahayanya ada di aturan akses yang tak
# terlihat dari APK. Keputusan 11 Des: medium + blok "Wajib dicek" di atas laporan;
# naik ke high hanya bila developer mengonfirmasi aturannya terbuka (lihat SKILL Langkah 3).
ACCESS_RULES_WHY = (
    "Severity medium (perlu dicek): app ini memakai {svc}, dan pengenalnya memang publik (ada di setiap app "
    "yang memakainya), jadi keberadaannya saja bukan celah. Bukan high: aman atau tidaknya ditentukan {rules} di "
    "server, yang tidak terlihat dari APK; menaikkan semua app ke high membuat high kehilangan arti. Bukan info: "
    "{rules} yang terbuka adalah salah satu sumber kebocoran data paling sering di app mobile dan dampaknya "
    "seluruh data, jadi wajib dicek. PERINGATAN: bila {rules} ternyata terbuka, skornya CVSS 9.1 (critical).")
MUST_CHECK_SUPABASE = (
    "Supabase dashboard > Authentication > Policies (atau Table Editor): pastikan RLS AKTIF di SEMUA tabel dan "
    "policy-nya membatasi per user (mis. `auth.uid() = user_id`). Tabel tanpa RLS bisa dibaca siapa pun yang "
    "memegang key publik.")


def _masked_of(keys: list[dict], kind: str) -> list[str]:
    return [k["masked"] for k in keys if k["kind"] == kind]


def more_line(total: int, shown: int) -> list[str]:
    """Baris penutup bila daftar dipotong: sisanya tetap dihitung (dan ikut ID temuan)."""
    return [f"... dan {total - shown} lainnya"] if total > shown else []


def _key_detail(keys: list[dict], kind: str) -> str:
    """Satu baris per key jenis `kind` (paling banyak 5 per tipe): tipe, role (bila ada), nilai tersamar."""
    shown = [k for k in first_per_type(keys) if k["kind"] == kind]
    lines = [f"{k['type']}" + (f" role={k['role']}" if k["role"] else "") + f": {k['masked']}" for k in shown]
    return "\n".join(lines + more_line(sum(k["kind"] == kind for k in keys), len(shown)))


def _content(keys: list[dict], kind: str) -> str | None:
    """ID ikut nilai key (hash bergaram): key diganti = temuan baru, tanda dicek aman lama tak menutupinya."""
    return values_content(k.get("digest") for k in keys if k["kind"] == kind)


def _backend_key_findings(keys: list[dict], src: str, F: Findings, loc: str = "libapp.so (Dart/biner)",
                          legacy: dict | None = None) -> None:
    """Key Supabase/JWT di snapshot Dart. Severity menurut jenis key, BUKAN sekadar ada:
    anon/publishable memang dirancang tertanam di klien (high = alarm palsu), tapi RLS wajib dicek (medium)."""
    secret, public, token = _masked_of(keys, "secret"), _masked_of(keys, "public"), _masked_of(keys, "token")
    shown = first_per_type(keys)
    old = legacy or {}
    if secret:
        F.add_with_legacy(src, "critical", "suspected", "MSTG-STORAGE-1",
              "Key admin backend (Supabase secret/service_role) tertanam di APK",
              loc, f"{len(secret)} key admin",
              "Cabut & rotasi key ini sekarang. Key admin hanya boleh di server/Edge Function, klien pakai anon/publishable.",
              cwe="CWE-798", tags=["secret"], cvss="ADMIN_KEY", content=_content(keys, "secret"),
              legacy_content=old.get("backend_secret"),
              why=("Severity critical (suspected): sb_secret_ / JWT role=service_role melewati RLS, jadi pemegangnya punya akses penuh ke database proyek. "
                  "Bukan high: key bisa diambil siapa pun lewat internet tanpa syarat dan memberi baca, ubah, hapus seluruh data, jadi semua faktor CVSS di titik terburuk. "
                  "Tetap suspected karena statik tidak bisa memastikan key masih aktif."),
              impact="Siapa pun yang mengunduh APK bisa membaca, mengubah, atau menghapus SEMUA data di database Supabase.",
              detail=_key_detail(keys, "secret"), highlight=_masked_of(shown, "secret"))
    if token:
        F.add_with_legacy(src, "medium", "suspected", "MSTG-STORAGE-1",
              "Token JWT tertanam di APK (peran tidak dikenal)",
              loc, f"{len(token)} JWT tanpa role anon/service_role",
              "Cek token ini dipakai untuk apa. Token akses jangan di-hardcode; ambil dari login/backend saat runtime.",
              cwe="CWE-798", tags=["secret"], cvss="JWT_TOKEN", content=_content(keys, "token"),
              legacy_content=old.get("backend_token"),
              why=("Severity medium (suspected): JWT yang di-hardcode bisa jadi token akses berumur panjang. "
                  "Bukan high: perannya tidak dikenal dan masa berlakunya tidak terlihat statik (bisa token uji yang sudah kedaluwarsa). "
                  "Bukan low: kalau masih berlaku, siapa pun yang punya APK bisa memakai akses yang sama."),
              impact="Bila token masih berlaku, siapa pun bisa memakai akses yang sama dengan app ini ke API terkait.",
              detail=_key_detail(keys, "token"), highlight=_masked_of(shown, "token"))
    if public:
        F.add_with_legacy(src, "medium", "needs-dynamic", "MSTG-STORAGE-1",
              "Supabase dipakai (key publik di APK): WAJIB cek RLS",
              loc, f"{len(public)} key publik",
              "Pastikan Row Level Security aktif di SEMUA tabel dan policy-nya membatasi per user.",
              cwe="CWE-284", tags=["config"],
              why=ACCESS_RULES_WHY.format(svc="database Supabase", rules="RLS (Row Level Security)"), cvss="ACCESS_RULES",
              content=_content(keys, "public"), legacy_content=old.get("backend_public"),
              must_check=MUST_CHECK_SUPABASE,
              impact="Bila ada tabel tanpa RLS, siapa pun yang memegang key ini bisa membaca/mengubah tabel tersebut.",
              detail=_key_detail(keys, "public"), highlight=_masked_of(shown, "public"))


def firebase_db_finding(facts: dict, re_facts: dict, F: Findings, src: str | None = None,
                        loc: str = "resources / libapp.so") -> None:
    if "firebase_database_url" in facts.get("res_keys", []):
        url = host_only(facts.get("firebase_url") or "")   # host saja, juga bila fakta datang dari luar facts.py
        F.add(src or (SRC_DART if re_facts else SRC_MANIFEST), "medium", "needs-dynamic", "MSTG-NETWORK-1",
              "Database Firebase dipakai: WAJIB cek aturan aksesnya", loc,
              "firebase_database_url hadir" + (f": {url}" if url else ""),
              "Pastikan Security Rules tidak terbuka (bukan read/write: true). Verifikasi di konsol.",
              cwe="CWE-306", tags=["backend"],
              why=ACCESS_RULES_WHY.format(svc="Realtime Database", rules="Security Rules"), cvss="ACCESS_RULES",
              must_check=MUST_CHECK_FIREBASE_DB,
              impact="URL ini ada di dalam APK, jadi siapa pun bisa menemukannya. Kalau aturan aksesnya longgar (read/write: true), orang luar bisa membaca atau mengubah SELURUH isi database tanpa perlu login.",
              detail=f"resources.arsc:\n  firebase_database_url = {url or '(ada, nilai tidak terbaca)'}\n"
                     + "\n".join(f"  {k} = (ada)" for k in facts.get("res_keys", []) if k != "firebase_database_url"),
              highlight=[url] if url else ["firebase_database_url"])


def google_key_finding(facts: dict, F: Findings) -> None:
    if "google_api_key" in facts.get("res_keys", []):
        F.add(SRC_MANIFEST, "medium", "suspected", "MSTG-PLATFORM-1", "API key Google tidak terbukti dibatasi",
              "resources.arsc (google_api_key)", "google_api_key hadir di resources",
              "Batasi API key (Application+API restrictions di Google Cloud).", cwe="CWE-312", tags=["config"],
              cvss="GOOGLE_KEY",
              why=("Severity medium: key Google/Firebase memang publik di klien, tapi tanpa batasan (paket+SHA-1, API tertentu) bisa dipakai dari luar. "
                  "Bukan high: key ini tidak membuka data dengan sendirinya, data tetap dijaga Rules. "
                  "Bukan low: penyalahgunaan bisa memakan kuota/biaya, dan statik tidak bisa melihat apakah key sudah dibatasi."),
              impact="Tanpa batasan paket+SHA, key ini bisa dipakai orang lain dari app/skrip mereka sendiri — membebani kuota atau menyalahgunakan layanan Google atas nama proyek ini (bisa jadi biaya).",
              detail="\n".join(f"{k} = (ada, nilai diredaksi)" for k in facts.get("res_keys", [])),
              highlight=["google_api_key"])


def gitleaks_findings(secrets: list[dict], F: Findings) -> None:
    # urutan gitleaks tak tetap: urutkan supaya ID temuan sama di setiap scan
    secrets = sorted(secrets, key=lambda s: (s.get("File") or "", s.get("StartLine") or 0, s.get("RuleID") or ""))
    for s in secrets:
        _gitleaks_finding(s, F)


def _gitleaks_finding(s: dict, F: Findings) -> None:
    """Satu cocokan gitleaks: artefak bawaan Sentry jadi info, selain itu medium suspected."""
    rule = s.get("RuleID", "secret")
    fpath = s.get("File", "")
    fname = Path(fpath).name
    det = (f"RuleID : {rule}\nFile   : {fpath}\nLine   : {s.get('StartLine', '?')}\n"
           f"Desc   : {s.get('Description', '')}\nMatch  : (nilai tidak pernah dibaca)")
    # peredam FP: verification.properties bawaan sentry-android = token build SDK, bukan secret klien
    if fname == "verification.properties" and "sentry" in fpath.lower():
        F.add("gitleaks", "info", "confirmed", "MSTG-STORAGE-1",
              "Token verifikasi SDK Sentry (artefak bawaan, bukan rahasia klien)",
              fname, f"gitleaks: {rule} di {fname} (artefak sentry-android)",
              "Abaikan — ini token verifikasi SDK pihak ketiga, bukan kredensial aplikasi.",
              tags=["secret", "false-positive"],
              why="Severity info: cocokan gitleaks ada di file bawaan SDK Sentry, bukan secret milik app → ditandai agar tak menyesatkan laporan.",
              detail=det, highlight=[fname])
        return
    F.add("gitleaks", "medium", "suspected", "MSTG-STORAGE-1", f"Kemungkinan secret tertanam ({rule})",
          f"{fpath}:{s.get('StartLine', '?')}", f"gitleaks: {rule} (nilai diredaksi)",
          "Verifikasi; pindahkan secret ke backend / build-time config.", cwe="CWE-798", tags=["secret"],
          cvss="GENERIC_SECRET", content=s.get("SecretHash"),
          why=(f"Severity medium (suspected): gitleaks mencocokkan pola '{rule}' di file APK. "
                  "Bukan high: pola ini sering cocok dengan token publik (client id, key Firebase), perlu dilihat manusia. "
                  "Bukan low: kalau ternyata rahasia sungguhan, siapa pun yang punya APK bisa mengambilnya."),
          impact="Kalau nilai yang tertangkap memang rahasia, siapa pun yang membongkar APK bisa memakainya untuk mengakses layanan terkait atas nama aplikasi.",
          detail=det, highlight=[rule, fname])


def obfuscation_findings(re_facts: dict, F: Findings) -> None:
    # obfuscation dari jumlah nama paket Dart yang terbaca. Tool TIDAK boleh diam soal ini
    # (diam = menyesatkan: kebaca seolah "tak dicek").
    # tanpa libapp.so (build debug / native) kode Dart tak terbaca -> jangan menilai obfuscation
    if re_facts:
        rp = re_facts.get("readable_dart_pkgs", 0)
        if rp >= READABLE_PKGS_NOT_OBF:
            F.add(SRC_MANIFEST, "low", "confirmed", "MSTG-RESILIENCE-2", NOT_OBF_TITLE,
                  "libapp.so (string)", f"{rp} path package:*.dart terbaca jelas",
                  NOT_OBF_FIX, tags=["resilience"], why=NOT_OBF_WHY)
        elif rp == 0:
            F.add(SRC_MANIFEST, "info", "confirmed", "MSTG-RESILIENCE-2",
                  "Kode Dart kemungkinan di-obfuscate (nama paket tak terbaca)",
                  "libapp.so (string)", "0 path package:*.dart terbaca",
                  "Pertahankan bila disengaja.", tags=["resilience"], positive=True,
                  why="Nama paket Dart tak muncul di string → indikasi --obfuscate (perlu konfirmasi dari konfigurasi build).")
        else:
            F.add(SRC_MANIFEST, "info", "needs-dynamic", "MSTG-RESILIENCE-2",
                  "Status obfuscation Dart tak dapat dipastikan",
                  "libapp.so", f"hanya {rp} path package:*.dart terbaca (ambigu)",
                  "Pastikan di konfigurasi build rilis: `flutter build apk --obfuscate --split-debug-info=<folder>`.", tags=["resilience"],
                  why="Sinyal string ambigu → jangan diasumsikan aman maupun tidak.")


def crypto_findings(re_facts: dict, F: Findings) -> None:
    if re_facts.get("aes_cbc") or re_facts.get("rsa_pkcs1"):
        # Token AES_CBC_PKCS7Padding / RSA_ECB_PKCS1Padding = nama enum cipher flutter_secure_storage
        # (default v9), BUKAN crypto buatan app. Dulu dicap high "AES/CBC tanpa MAC" -> alarm palsu
        # di app OSS (Immich). Risiko nyata kecil: kuncinya di Keystore, mengubah ciphertext butuh
        # akses tulis ke data privat app (root).
        found = [t for t, k in (("AES_CBC_PKCS7Padding", "aes_cbc"), ("RSA_ECB_PKCS1Padding", "rsa_pkcs1"))
                 if re_facts.get(k)]
        both = " (opsi GCM juga direferensikan; cek AndroidOptions yang dipakai)" if re_facts.get("aes_gcm") else ""
        F.add(SRC_DART, "low", "suspected", "MSTG-CRYPTO-2",
              "flutter_secure_storage memakai cipher default lama (AES-CBC / RSA PKCS#1)",
              "libapp.so (Dart)", ", ".join(found) + " terdeteksi" + both,
              "Upgrade flutter_secure_storage ke v10+ (default AES-GCM + RSA-OAEP), atau set "
              "AndroidOptions(storageCipherAlgorithm: AES_GCM_NoPadding, keyCipherAlgorithm: RSA_ECB_OAEPwithSHA_256andMGF1Padding).",
              cwe="CWE-326", tags=["crypto", "storage"],
              why="Severity low: nama cipher ini berasal dari pengaturan flutter_secure_storage (default versi 9), "
                  "bukan kode enkripsi buatan app. CBC tanpa MAC secara teori bisa diubah tanpa ketahuan, tapi kuncinya "
                  "tersimpan di Android Keystore dan file-nya ada di folder privat app.",
              impact="Penyerang perlu akses root ke HP untuk menyentuh data ini; dengan akses itu ia biasanya sudah bisa "
                     "melakukan hal yang lebih parah. Upgrade tetap disarankan karena murah.",
              detail="\n".join(re_facts.get("raw_crypto", [])) or ", ".join(found),
              highlight=found)
    rsa_pkcs1_finding(re_facts, F)


def rsa_pkcs1_finding(re_facts: dict, F: Findings, src: str = SRC_DART, loc: str = "libapp.so (Dart)") -> None:
    """Transformasi Java RSA/ECB/PKCS1: kode crypto app sungguhan (beda dari nama enum flutter_secure_storage)."""
    if re_facts.get("rsa_pkcs1_java"):
        F.add(src, "high", "suspected", "MSTG-CRYPTO-3", "RSA memakai padding PKCS#1 v1.5 (rawan padding-oracle)",
              loc, "transformasi RSA/ECB/PKCS1 terdeteksi",
              "Pakai RSA-OAEP (RSA/ECB/OAEPWithSHA-256) untuk enkripsi; untuk tanda tangan pakai RSASSA-PSS.",
              cwe="CWE-780", tags=["crypto"], cvss="RSA_PKCS1",
              why=("Severity high (suspected): RSA PKCS#1 v1.5 rawan padding-oracle (Bleichenbacher), CVSS 8.2. "
              "Bukan critical: serangan butuh oracle (selisih respons server saat padding salah) dan ribuan percobaan. "
              "Bukan medium: kalau oracle ada, plaintext seperti kunci sesi bisa dipulihkan tanpa private key. "
              "Tetap suspected karena statik tidak bisa memastikan RSA ini mengenkripsi data sensitif."),
              impact="Kalau RSA ini mengenkripsi data sensitif dan ada selisih respons saat padding salah, penyerang bisa memulihkan plaintext (mis. kunci sesi) tanpa tahu private key.",
              detail="\n".join(re_facts.get("raw_crypto", [])) or "RSA/ECB/PKCS1",
              highlight=["RSA/ECB/PKCS1"])


def firebase_storage_finding(re_facts: dict, F: Findings, src: str = SRC_DART, loc: str = "libapp.so (Dart)") -> None:
    if re_facts.get("fb_buckets"):
        buckets = re_facts["fb_buckets"]
        F.add(src, "medium", "needs-dynamic", "MSTG-NETWORK-1",
              "Firebase Storage dipakai: WAJIB cek aturan aksesnya",
              loc, "bucket: " + ", ".join(buckets),
              "Pastikan Storage Security Rules tidak terbuka (bukan allow read/write: if true). Verifikasi di konsol Firebase.",
              cwe="CWE-306", tags=["backend"],
              why=ACCESS_RULES_WHY.format(svc="Storage", rules="Storage Rules"), cvss="ACCESS_RULES",
              must_check=MUST_CHECK_FIREBASE_STORAGE,
              impact="Nama bucket ada di dalam APK sehingga mudah ditemukan. Kalau rules-nya longgar, orang luar bisa mengunduh atau menimpa seluruh file (dokumen, foto, backup) tanpa login.",
              detail="Firebase Storage bucket:\n" + "\n".join(f"  {b}" for b in buckets),
              highlight=buckets)


def dart_google_key_finding(facts: dict, re_facts: dict, F: Findings) -> None:
    dart_keys = re_facts.get("dart_api_keys", [])
    if dart_keys and "google_api_key" not in facts.get("res_keys", []):
        masked = [f"key AIza #{i} (nilai disembunyikan, {len(k)} karakter)" for i, k in enumerate(dart_keys[:MAX_DART_KEYS], 1)]
        F.add_with_legacy(SRC_DART, "medium", "suspected", "MSTG-PLATFORM-1", "API key Google tertanam di snapshot Dart — tak terbukti dibatasi",
              "libapp.so (Dart)", f"{len(dart_keys)} key AIza… di object pool (tak terlihat di resources)",
              "Batasi API key (Application+API restrictions di Google Cloud).", cwe="CWE-312", tags=["config"],
              cvss="GOOGLE_KEY", content=values_content(re_facts.get("dart_api_key_digests") or []),
              legacy_content=(re_facts.get("legacy_contents") or {}).get("dart_keys"),
              why=("Severity medium (suspected): key Google tertanam di kode Dart dan tidak terbukti dibatasi. "
                  "Bukan high: key ini tidak membuka data dengan sendirinya, data tetap dijaga Rules. "
                  "Bukan low: tanpa batasan paket/SHA-1 bisa dipakai dari luar (kuota/biaya), dan sering lolos review karena terkubur di libapp.so."),
              impact="Tanpa batasan paket+SHA, key ini bisa dipakai orang lain dari app/skrip mereka — membebani kuota atau menyalahgunakan layanan Google atas nama proyek ini (bisa jadi biaya).",
              detail="\n".join(masked + more_line(len(dart_keys), len(masked))),
              highlight=masked)


def embedded_secret_finding(re_facts: dict, F: Findings) -> None:
    # gap#2: secret berketepatan-tinggi di string libapp.so (AWS/GitHub/Stripe/PEM) — gitleaks
    # melewati biner .so jadi ini kelewat total walau nilainya ada di snapshot Dart.
    secs = re_facts.get("embedded_secrets") or []
    if secs:
        masked_s = embedded_masked(secs)
        types = sorted({s["type"] for s in secs})
        F.add_with_legacy(SRC_DART, "critical", "suspected", "MSTG-STORAGE-1",
              "Secret/kredensial tertanam di snapshot Dart (libapp.so)",
              "libapp.so (Dart/biner)", f"{len(secs)} secret: {', '.join(types)}",
              "Cabut & rotasi secret yang bocor; jangan hardcode di klien — pakai backend / secret manager.",
              cwe="CWE-798", tags=["secret"], cvss="EMBEDDED_SECRET",
              content=values_content(s.get("digest") for s in secs),
              legacy_content=(re_facts.get("legacy_contents") or {}).get("embedded"), **embedded_no_mark(secs),
              why=("Severity critical (suspected): pola secret berketepatan tinggi (AWS/GitHub/Stripe/PEM, prefiks khas) ada di libapp.so (CVSS 9.3). "
                  "Bukan high: pola ini jarang salah, siapa pun bisa mengambilnya tanpa syarat, dan nilainya memberi akses penuh ke cloud/repo/pembayaran. "
                  "Tetap suspected karena statik tidak bisa memastikan key masih aktif."),
              impact="Siapa pun yang mengunduh APK bisa menarik nilai ini (mis. `strings libapp.so`) dan memakainya untuk mengakses "
                     "sumber daya cloud/repo/pembayaran atas nama proyek — biaya atau kebocoran data.",
              detail="\n".join(masked_s),
              highlight=types)


def embedded_masked(secs: list[dict]) -> list[str]:
    """Baris tersamar per secret (paling banyak 5 per jenis / 10 total) + jumlah sisanya."""
    shown = shown_secrets(secs)
    return [f"{s['type']} #{i} ({_secret_note(s)})" for i, s in enumerate(shown, 1)] + more_line(len(secs), len(shown))


def _secret_note(s: dict) -> str:
    """Keterangan tanpa nilai: panjang nilai, atau keadaan key PEM (terpotong / header saja)."""
    if s.get("unreadable"):
        return "isi key tak terbaca utuh"
    return "header saja, tanpa isi key" if s.get("header_only") else f"nilai disembunyikan, {len(s['match'])} karakter"


def embedded_no_mark(secs: list[dict]) -> dict:
    """Ada key PEM yang isinya tak terbaca utuh: ID tak mengikuti nilainya, jadi temuan tak boleh ditandai dicek aman."""
    return {"no_mark": True} if any(s.get("unreadable") for s in secs) else {}


def cleartext_url_findings(re_facts: dict, ctp: dict, F: Findings, src: str = SRC_DART,
                           loc: str = "libapp.so (Dart)") -> None:
    """URL http:// di kode Dart, severity mengikuti apakah platform mengizinkan HTTP polos."""
    urls = re_facts.get("cleartext_urls") or []
    if ctp["loopback_only"]:   # URL localhost sudah dijelaskan temuan NSC info; jangan dihitung backend
        urls = [u for u in urls if u[len(HTTP_PREFIX):].split(":")[0] not in LOOPBACK_HOSTS]
    if urls:
        if ctp["blocked"]:
            # Platform memblokir cleartext -> URL http sisa kemungkinan tak terpakai sbg cleartext.
            # Turunkan ke LOW (hindari false-positive HIGH yg kontradiksi dgn "cleartext diblokir").
            F.add(src, "low", "needs-dynamic", "MSTG-NETWORK-2",
                  "URL http polos tertanam, tapi cleartext DIBLOKIR platform — risiko rendah",
                  f"{loc} + manifest", "URL http: " + ", ".join(urls) + " (cleartext diblokir default/NSC)",
                  "Bersihkan URL http sisa; jika host ini memang dipakai, pastikan via HTTPS.", cwe="CWE-319", tags=["network"],
                  why="Severity low: targetSdk>=28 atau usesCleartextTraffic=false memblokir koneksi cleartext dari app, jadi URL http:// ini kemungkinan besar TIDAK dipakai sebagai cleartext oleh app.",
                  impact="Risiko nyata hanya bila ada pengecualian cleartext di network_security_config untuk host ini, atau URL dibuka di luar app (browser/WebView eksternal). Jika tidak, dampaknya minim.",
                  detail="URL http tertanam (cleartext diblokir platform):\n" + "\n".join(f"  {u}" for u in urls),
                  highlight=urls)
        elif ctp["legacy_only"]:
            # Sejalan dengan temuan config "hanya Android 6 ke bawah" (low): jangan HIGH "tidak diblokir".
            F.add(src, "low", "needs-dynamic", "MSTG-NETWORK-2",
                  "URL http polos tertanam, cleartext hanya terbuka di Android 6 ke bawah (risiko rendah)",
                  f"{loc} + manifest",
                  "URL http: " + ", ".join(urls) + " (cleartext diblokir NSC di Android 7+, terbuka di Android 6 ke bawah)",
                  "Bersihkan URL http sisa; jika host ini memang dipakai, pastikan via HTTPS.", cwe="CWE-319", tags=["network"],
                  why=("Severity low: di Android 7 ke atas network_security_config memblokir HTTP polos, jadi URL http:// "
                       "ini hanya bisa dipakai sebagai cleartext di HP Android 6 ke bawah yang jumlahnya sudah sangat sedikit."),
                  impact="Di HP Android 6 ke bawah, bila URL ini dihubungi, datanya terkirim tanpa enkripsi dan bisa disadap.",
                  detail="URL http tertanam (cleartext hanya terbuka di Android 6 ke bawah):\n" + "\n".join(f"  {u}" for u in urls),
                  highlight=urls)
        else:
            F.add(src, "high", "needs-dynamic", "MSTG-NETWORK-2",
                  "Backend HTTP polos tertanam — cek apakah benar melayani cleartext saat runtime",
                  loc, "URL http polos: " + ", ".join(urls),
                  "Pindahkan backend ke HTTPS; hapus endpoint http.", cwe="CWE-319", tags=["network"], cvss="CLEARTEXT",
                  why=("Severity high (needs-dynamic): HTTP polos tidak diblokir platform dan ada URL http:// tertanam. "
                      "Bukan medium: kalau server itu dipakai, login dan token lewat tanpa enkripsi. "
                      "Tetap needs-dynamic karena statik tidak bisa memastikan URL itu benar-benar dihubungi."),
                  impact="Bila backend ini melayani cleartext, semua data (login, token) bisa disadap atau diubah penyerang di jaringan yang sama.",
                  detail="Endpoint http polos tertanam:\n" + "\n".join(f"  {u}" for u in urls),
                  highlight=urls)


def shared_pref_finding(re_facts: dict, F: Findings) -> None:
    # gap#3: JANGAN klaim "plaintext medium" cuma dari NAMA key. Nama seperti access_token/
    # refresh_token SERING konstanta SDK (mis. Supabase/gotrue) yang ada di SETIAP app pemakai
    # SDK → statik tak bisa bedakan app aman dari yang bocor (dulu FP medium di semua app).
    # Turunkan ke hint info/needs-dynamic; kepastian datang dari membaca kode penulisnya
    # (source) atau isi prefs di perangkat, bukan dari nama key.
    if re_facts.get("shared_prefs") and re_facts.get("sensitive_pref_keys"):
        keys = re_facts["sensitive_pref_keys"]
        F.add(SRC_DART, "info", "needs-dynamic", "MSTG-STORAGE-1",
              "Nama key sensitif terkait SharedPreferences — perlu konfirmasi dinamis",
              "libapp.so (Dart) + SharedPreferences", f"nama key mengandung kata: {', '.join(keys)}",
              "Pastikan token/kredensial disimpan di flutter_secure_storage (Keystore), bukan SharedPreferences polos. "
              "Cek di source: nilai ini ditulis lewat SharedPreferences.set* atau lewat secure storage?",
              cwe="CWE-312", tags=["storage"],
              why="Severity info (needs-dynamic): nama key ini SERING berasal dari konstanta SDK (mis. Supabase: "
                  "access_token/refresh_token) yang ada di setiap app pemakai SDK, BUKAN bukti nilai ditulis plaintext. "
                  "Statik tak bisa membedakan penyimpanan aman dari yang bocor → pastikan di kode yang menulis nilainya.",
              impact="Bila ternyata nilai ditulis plaintext, di perangkat ter-root/backup isi SharedPreferences bisa dibaca "
                     "(token/sesi bocor). Belum tentu demikian — pastikan lewat uji dinamis.",
              detail="SharedPreferences terdeteksi; key bernama sensitif (bisa dari SDK, bukan bukti plaintext):\n"
                     + "\n".join(f"  {k}" for k in keys),
              highlight=keys)


def endpoint_finding(re_facts: dict, F: Findings, src: str = SRC_DART, loc: str = "libapp.so") -> None:
    if re_facts.get("endpoints"):
        hosts = re_facts.get("hosts", [])
        n_eps = re_facts.get("endpoint_count") or len(re_facts.get("endpoints", []))
        F.add(src, "info", "confirmed", "MSTG-ARCH-2", "Seluruh daftar server & API bisa dibongkar dari APK",
              loc, f"{n_eps} jalur API, host: {', '.join(hosts[:EVIDENCE_HOSTS_SHOWN]) or 'tak terdeteksi'}",
              "Tegakkan otorisasi per-objek & per-role di server; jangan andalkan ketidaktahuan.", tags=["attack-surface"],
              why="Severity info: ini sifat semua app (kode bisa di-RE); jadi pengingat bahwa keamanan harus di server, bukan di 'rahasianya' alamat.",
              impact="Penyerang tahu persis semua alamat server dan jalur API yang dipakai app, jadi bisa langsung mencoba menyerang/menyalahgunakan server tanpa perlu menebak. Pertahanan HARUS di sisi server (otorisasi per-user), bukan mengandalkan alamat yang tersembunyi.",
              # daftar jalur sengaja TIDAK ditampilkan: laporan bisa beredar, jadi jangan jadi peta serangan
              detail="HOST:\n" + "\n".join(f"  {h}" for h in hosts)
                     + f"\n\n{n_eps} jalur API terbaca (daftarnya tidak ditampilkan di laporan).",
              highlight=hosts)


def sentry_findings(re_facts: dict, F: Findings) -> None:
    if re_facts.get("sentry_setuser"):
        if re_facts.get("sentry_disabled"):  # peredam noise: DSN kosong = tak ada data terkirim
            F.add(SRC_DART, "info", "confirmed", "MSTG-STORAGE-3", "Sentry terpasang tapi dinonaktifkan (DSN kosong)",
                  "Dart — Sentry", "setUser ada; build log: 'Sentry disabled: SENTRY_DSN tidak dikonfigurasi'",
                  "Aman selama DSN kosong. Bila nanti diaktifkan: pakai ID anonim & pastikan beforeSend menyensor PII.",
                  cwe="CWE-532", tags=["privacy"],
                  why="Severity info: SENTRY_DSN tidak dikonfigurasi di build ini → crash report (termasuk PII) tidak dikirim.",
                  impact="Praktis tak ada selama DSN kosong — tidak ada data yang dikirim ke Sentry. Risiko baru muncul kalau DSN diaktifkan di build berikutnya tanpa penyaringan PII.",
                  detail="\n".join(re_facts.get("raw_sentry", [])) or "Sentry disabled (DSN kosong)",
                  highlight=["Sentry disabled", "setUser"])
        else:
            F.add(SRC_DART, "low", "suspected", "MSTG-STORAGE-3", "Kemungkinan data pribadi terkirim ke layanan crash (Sentry)",
                  "Dart — Sentry.setUser", "setUser dipakai (periksa payload & beforeSend)",
                  "Pakai ID anonim; pastikan beforeSend menyensor token/PII.", cwe="CWE-532", tags=["privacy"],
                  why="Severity low: setUser bisa membawa PII; dampak bergantung isi payload & apakah beforeSend menyensor.",
                  impact="Bila setUser memuat email/nama dan beforeSend tak menyensor, data pribadi pengguna tersimpan di dashboard crash pihak ketiga — siapa pun yang punya akses dashboard itu bisa melihatnya.",
                  detail="\n".join(re_facts.get("raw_sentry", [])) or "setUser + Sentry (pola terdeteksi)",
                  highlight=["setUser", "beforeSend"])


def location_finding(re_facts: dict, F: Findings) -> None:
    if re_facts.get("loc_stream"):
        F.add(SRC_DART, "low", "suspected", "MSTG-PLATFORM-3", "Lokasi dipantau terus-menerus / berpotensi di background",
              "Dart (getPositionStream/Timer/WorkManager)", "mekanisme polling lokasi terdeteksi",
              "Pastikan lokasi hanya saat fitur aktif; hentikan di lifecycle; hindari background tanpa izin.", tags=["privacy"],
              cvss="LOCATION_STREAM",
              why=("Severity low: ini catatan privasi, bukan celah (CVSS 2.1). Lokasi hanya terkumpul setelah user memberi "
                  "izin lokasi dan tidak otomatis terbaca pihak lain. Tetap dicatat karena riwayat lokasi bisa mengungkap "
                  "rumah, kantor, dan kebiasaan pengguna."),
              impact="App bisa melacak posisi pengguna terus-menerus (bahkan saat tidak sedang dipakai) — risiko privasi dan boros baterai. Perlu dipastikan pelacakan berhenti saat fitur tidak aktif.",
              detail="\n".join(re_facts.get("raw_loc", [])) or "pola polling lokasi terdeteksi",
              highlight=["getPositionStream", "Timer.periodic", "WorkManager"])


def webview_finding(facts: dict, re_facts: dict, F: Findings, src: str = SRC_DART,
                    loc: str = "Dart (webview_flutter/InAppWebView)") -> None:
    plugins = facts.get("android_plugins")
    # String WebView di libapp.so juga muncul dari plugin desktop (desktop_webview_window) yang
    # tak jalan di Android -> wajib ada plugin WebView ber-implementasi Android (bila daftar terbaca).
    webview_on_android = plugins is None or bool(WEBVIEW_PLUGINS & set(plugins))
    if re_facts.get("webview") and webview_on_android:  # P2: WebView
        js = re_facts.get("webview_js")
        sev = "medium" if js else "low"
        F.add(src, sev, "suspected", "MSTG-PLATFORM-2",
              "WebView dipakai" + (" dengan JavaScript aktif" if js else ""),
              loc,
              "komponen WebView terdeteksi" + (" + JavaScript diaktifkan" if js else ""),
              "Muat hanya konten tepercaya; batasi JS & navigasi; jangan expose bridge/JS-channel sensitif; aktifkan allowlist URL.",
              cwe="CWE-749", tags=["webview"], cvss="WEBVIEW_JS" if js else None,
              why=("Severity medium: WebView dengan JavaScript aktif memperluas permukaan serangan (XSS bisa menjangkau "
                   "jembatan ke kode native). Bukan high: risiko nyata hanya bila WebView memuat konten yang bisa "
                   "dipengaruhi penyerang atau membuka JavaScript channel, dan itu tidak terlihat statik. Bukan low: "
                   "kalau kondisi itu ada, skrip jahat berjalan di dalam app.") if js else
                  ("Severity low: WebView tanpa JavaScript hanya menampilkan konten. Bukan medium: tanpa JS, skrip "
                   "jahat tidak bisa berjalan. Bukan info: tetap perlu dipastikan hanya memuat konten tepercaya."),
              impact=("Jika WebView memuat URL/konten yang bisa dipengaruhi penyerang dan JS aktif, skrip jahat bisa jalan di konteks app — "
                      "membaca data yang ditampilkan, atau menyalahgunakan JavaScript channel/bridge ke kode native." if js
                      else "Jika WebView memuat konten tak-tepercaya, pengguna bisa diarahkan ke halaman berbahaya di dalam app (phishing/clickjacking)."),
              detail="\n".join(re_facts.get("raw_webview", [])) or "WebView terdeteksi",
              highlight=["WebView", "Javascript", "javaScript"])
