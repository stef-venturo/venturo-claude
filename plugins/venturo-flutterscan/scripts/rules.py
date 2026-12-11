"""Aturan: fakta (facts.py) -> temuan ber-kategori MASVS/MSTG + severity."""
from __future__ import annotations

import re
from pathlib import Path

from facts import LOOPBACK_HOSTS, WEBVIEW_PLUGINS
from findings import DANGEROUS, Findings

# Dart tanpa --obfuscate: low (bukan info) supaya skor turun & masuk rencana perbaikan;
# info gampang diabaikan user awam, padahal perbaikannya murah (satu flag build).
NOT_OBF_TITLE = "Kode Dart TIDAK di-obfuscate (nama paket/kelas terbaca)"
NOT_OBF_FIX = ("Build rilis dengan `flutter build apk --obfuscate --split-debug-info=<folder>`; "
               "simpan folder simbol itu untuk membaca stack trace crash.")
NOT_OBF_WHY = ("Severity low: nama paket/kelas Dart terbaca, jadi logika app & dependensinya mudah "
               "dipetakan saat reverse engineering. Perbaikannya murah (flag build).")


# Provider ter-ekspor yang WAJIB dari library Flutter (developer tak bisa menutupnya tanpa
# membuang fitur). Severity berdasar perilaku kode library-nya, bukan sekadar "dari library":
# tiap entri wajib diverifikasi di source library pada versi yang dipakai app.
LIB_PROVIDERS = {
    # Dicek di super_native_extensions v0.8.24 & v0.10.0-dev.2 (DataProvider.java identik):
    # insert/update/delete melempar UnsupportedOperationException, query() -> null, hanya
    # openTypedAssetFile yang melayani data. Data = item copy/drag yang sedang terdaftar
    # (dihapus saat item dilepas). URI: content://<pkg>.SuperClipboardDataProvider/<id>, id
    # berurutan (Cell<i64> next_id) -> mudah ditebak.
    "com.superlist.super_native_extensions.DataProvider": (
        "super_native_extensions (super_clipboard / super_drag_and_drop)",
        "Severity medium: provider ini wajib dari library dan developer tidak bisa menutupnya tanpa membuang fitur. "
        "Bukan high: kode library-nya hanya-baca (tidak bisa menulis/menghapus) dan hanya melayani data yang sedang "
        "di-copy atau di-drag user, bukan database/file app. Bukan low: nomor alamatnya berurutan (mudah ditebak) "
        "sehingga app lain bisa membaca isi tersebut tanpa izin, melewati batasan Android 10+ yang biasanya melarang "
        "app di latar belakang membaca clipboard.",
        "App lain yang terpasang di HP bisa membaca isi yang sedang di-copy/di-drag lewat app ini (mis. teks, gambar). "
        "Tidak bisa mengubah atau menghapus data app.",
        "Provider ini wajib untuk fitur copy/drag library tersebut. Jangan taruh data sensitif (token, password, data "
        "pribadi) ke clipboard/drag lewat library ini; bila fitur tak dipakai di Android, buang dependensinya.",
    ),
}


def _is_plain_widget(tag: str | None, block: str) -> bool:
    """Receiver widget standar: punya meta-data android.appwidget.provider dan SEMUA action
    di intent-filter-nya android.appwidget.action.*. Ada action lain -> bukan widget polos."""
    if tag != "receiver" or "android.appwidget.provider" not in block:
        return False
    actions = re.findall(r'<action[^>]*android:name="([^"]+)"', block)
    return bool(actions) and all(a.startswith("android.appwidget.action.") for a in actions)


# ---------- aturan: fakta -> temuan ----------

# Backend yang aksesnya diatur aturan di SERVER (Firebase Rules / Supabase RLS). Pengenal-nya
# (URL, nama bucket, key publik) memang publik by design; bahayanya ada di aturan akses yang tak
# terlihat dari APK. Keputusan 11 Des: medium + blok "Wajib dicek" di atas laporan;
# naik ke high hanya bila developer mengonfirmasi aturannya terbuka (lihat SKILL Langkah 3).
ACCESS_RULES_WHY = (
    "Severity medium (perlu dicek): app ini memakai {svc}, dan pengenalnya memang publik (ada di setiap app "
    "yang memakainya), jadi keberadaannya saja bukan celah. Bukan high: aman atau tidaknya ditentukan {rules} di "
    "server, yang tidak terlihat dari APK; menaikkan semua app ke high membuat high kehilangan arti. Bukan info: "
    "{rules} yang terbuka adalah salah satu sumber kebocoran data paling sering di app mobile dan dampaknya "
    "seluruh data, jadi wajib dicek. Naik ke high bila developer memastikan aturannya terbuka.")
MUST_CHECK_FIREBASE_STORAGE = (
    "Firebase console > Storage > Rules. Bahaya bila ada `allow read, write: if true;` atau `if request.auth != null` "
    "tanpa cek pemilik file. Aturan aman membatasi path per user (mis. `request.auth.uid == userId`).")
MUST_CHECK_FIREBASE_DB = (
    "Firebase console > Realtime Database (dan Firestore bila dipakai) > Rules. Bahaya bila `\".read\": true` / "
    "`\".write\": true` atau `allow read, write: if true;`. Aturan aman membatasi data per user.")
MUST_CHECK_SUPABASE = (
    "Supabase dashboard > Authentication > Policies (atau Table Editor): pastikan RLS AKTIF di SEMUA tabel dan "
    "policy-nya membatasi per user (mis. `auth.uid() = user_id`). Tabel tanpa RLS bisa dibaca siapa pun yang "
    "memegang key publik.")


def _backend_key_findings(keys: list[dict], B: str, F: Findings) -> None:
    """Key Supabase/JWT di snapshot Dart. Severity menurut jenis key, BUKAN sekadar ada:
    anon/publishable memang dirancang tertanam di klien (high = alarm palsu), tapi RLS wajib dicek (medium)."""
    def _of(kind): return [k["masked"] for k in keys if k["kind"] == kind]
    def _label(k): return f"{k['type']}" + (f" role={k['role']}" if k["role"] else "") + f": {k['masked']}"
    secret, public, token = _of("secret"), _of("public"), _of("token")
    if secret:
        F.add(B, "high", "suspected", "MSTG-STORAGE-1",
              "Key admin backend (Supabase secret/service_role) tertanam di APK",
              "libapp.so (Dart/biner)", f"{len(secret)} key admin",
              "Cabut & rotasi key ini sekarang. Key admin hanya boleh di server/Edge Function, klien pakai anon/publishable.",
              cwe="CWE-798", tags=["secret"],
              why=("Severity high (suspected): sb_secret_ / JWT role=service_role melewati RLS, jadi pemegangnya punya akses penuh ke database proyek. "
                  "Bukan medium: key admin tidak boleh ada di klien sama sekali, jadi keberadaannya di APK sudah celah tanpa perlu bukti lain. "
                  "Tetap suspected karena statik tidak bisa memastikan key masih aktif."),
              impact="Siapa pun yang mengunduh APK bisa membaca, mengubah, atau menghapus SEMUA data di database Supabase.",
              detail="\n".join(_label(k) for k in keys if k["kind"] == "secret"), highlight=secret)
    if token:
        F.add(B, "medium", "suspected", "MSTG-STORAGE-1",
              "Token JWT tertanam di APK (peran tidak dikenal)",
              "libapp.so (Dart/biner)", f"{len(token)} JWT tanpa role anon/service_role",
              "Cek token ini dipakai untuk apa. Token akses jangan di-hardcode; ambil dari login/backend saat runtime.",
              cwe="CWE-798", tags=["secret"],
              why=("Severity medium (suspected): JWT yang di-hardcode bisa jadi token akses berumur panjang. "
                  "Bukan high: perannya tidak dikenal dan masa berlakunya tidak terlihat statik (bisa token uji yang sudah kedaluwarsa). "
                  "Bukan low: kalau masih berlaku, siapa pun yang punya APK bisa memakai akses yang sama."),
              impact="Bila token masih berlaku, siapa pun bisa memakai akses yang sama dengan app ini ke API terkait.",
              detail="\n".join(_label(k) for k in keys if k["kind"] == "token"), highlight=token)
    if public:
        F.add(B, "medium", "needs-dynamic", "MSTG-STORAGE-1",
              "Supabase dipakai (key publik di APK): WAJIB cek RLS",
              "libapp.so (Dart/biner)", f"{len(public)} key publik",
              "Pastikan Row Level Security aktif di SEMUA tabel dan policy-nya membatasi per user.",
              cwe="CWE-284", tags=["config"],
              why=ACCESS_RULES_WHY.format(svc="database Supabase", rules="RLS (Row Level Security)"),
              must_check=MUST_CHECK_SUPABASE,
              impact="Bila ada tabel tanpa RLS, siapa pun yang memegang key ini bisa membaca/mengubah tabel tersebut.",
              detail="\n".join(_label(k) for k in keys if k["kind"] == "public"), highlight=public)


def apply_rules(facts: dict, re_facts: dict, secrets: list[dict], F: Findings) -> None:
    A = "androguard"
    # RE penuh (Blutter) vs fallback string libapp.so: label harus jujur soal mana yang jalan
    B = "libapp-strings" if re_facts.get("re_source") == "strings" else "blutter"
    ct_attr = facts.get("cleartext_attr")   # "true"/"false"/None(absen)
    tsdk = facts.get("target_sdk") or 0
    # Cleartext diblokir platform bila usesCleartextTraffic=false ATAU targetSdk>=28 (default),
    # DAN NSC tak mengizinkan cleartext. Dipakai utk menilai risiko URL http:// yg tertanam:
    # kalau diblokir, app tak bisa konek cleartext -> URL http sisa = risiko rendah (kecuali
    # pengecualian NSC / dibuka di browser-WebView eksternal).
    _nsc_cb = facts.get("nsc") or {}
    _ct_domains = _nsc_cb.get("cleartext_domains")
    # NSC cuma membuka HTTP ke localhost -> trafik tak keluar HP, bukan celah jaringan
    nsc_loopback_only = bool(_ct_domains) and set(_ct_domains) <= LOOPBACK_HOSTS
    cleartext_blocked = ((ct_attr == "false") or (ct_attr is None and tsdk >= 28)) \
        and (not _nsc_cb.get("cleartext_permitted") or nsc_loopback_only)
    if ct_attr == "true":
        F.add(A, "high", "confirmed", "MSTG-NETWORK-2", "Lalu lintas HTTP polos diizinkan (bisa disadap)",
              "AndroidManifest (usesCleartextTraffic=true)", 'android:usesCleartextTraffic="true"',
              "Matikan cleartext; paksa HTTPS via network_security_config.", cwe="CWE-319", tags=["network"],
              why=("Severity high: manifest mengizinkan HTTP polos untuk semua domain, jadi data bisa disadap atau diubah di jaringan (MITM). "
                  "Bukan medium: terbukti dari konfigurasi (confirmed) dan berlaku global, bukan dugaan. "
                  "Catatan: app yang sengaja untuk server lokal/LAN tetap terdampak saat dipakai di WiFi publik."),
              impact="Penyerang di WiFi/jaringan yang sama bisa membaca & mengubah data yang dikirim app (login, data pesanan) karena tidak terenkripsi.")
    elif ct_attr is None and 0 < tsdk < 28:
        F.add(A, "medium", "suspected", "MSTG-NETWORK-2", "HTTP polos mungkin diizinkan (default targetSdk<28)",
              "AndroidManifest", f"usesCleartextTraffic tak di-set & targetSdk={tsdk} → default mengizinkan cleartext",
              "Naikkan targetSdk ke >=28 atau set network_security_config yang melarang cleartext.", cwe="CWE-319", tags=["network"],
              why=("Severity medium: pada targetSdk<28 Android mengizinkan HTTP polos secara default. "
                  "Bukan high: ini izin bawaan, belum tentu ada endpoint HTTP yang benar-benar dipakai. "
                  "Bukan low: izinnya berlaku ke semua domain dan sering tidak disadari karena tidak tertulis di manifest."),
              impact="Bila ada endpoint HTTP, datanya terkirim tanpa enkripsi dan bisa disadap/diubah di jaringan yang sama.")
    elif ct_attr is None and tsdk == 0:   # P4: targetSdk tak terbaca → jangan diam, tandai konservatif
        F.add(A, "low", "needs-dynamic", "MSTG-NETWORK-2", "Status cleartext tak dapat dipastikan (targetSdk tak terbaca)",
              "AndroidManifest", "usesCleartextTraffic absen & targetSdk tak terbaca → default tak dapat dipastikan",
              "Set network_security_config yang eksplisit melarang cleartext.", cwe="CWE-319", tags=["network"],
              why="Severity low (needs-dynamic): tanpa targetSdk, default cleartext tak bisa disimpulkan statis.",
              impact="Bila default ternyata mengizinkan cleartext dan ada endpoint HTTP, data bisa disadap. Perlu dipastikan via konfigurasi/uji.")
    if facts.get("debuggable"):
        F.add(A, "high", "confirmed", "MSTG-CODE-2", "Aplikasi rilis masih dalam mode debug",
              "AndroidManifest (debuggable=true)", "android:debuggable=true",
              "Rilis dengan debuggable=false.", cwe="CWE-489", tags=["code"],
              why=("Severity high: build rilis yang debuggable memungkinkan debugger disambungkan untuk membaca memori dan mengubah perilaku app. "
                  "Bukan medium: terbukti dari manifest (confirmed) dan tidak ada alasan sah untuk rilis debuggable."),
              impact="Siapa pun yang memegang HP (atau malware di HP itu) bisa menyambungkan debugger, membaca memori app, dan mengambil token/data saat app berjalan.")
    backup_attr = facts.get("allow_backup_attr")  # "true"/"false"/None(absen → default AKTIF)
    if backup_attr == "true":
        F.add(A, "medium", "confirmed", "MSTG-STORAGE-8", "Data app bisa di-backup & diekstrak (allowBackup aktif)",
              "AndroidManifest", 'android:allowBackup="true"',
              "Set allowBackup=false untuk data sensitif.", cwe="CWE-530", tags=["storage"],
              why=("Severity medium: data privat app bisa ditarik lewat adb backup tanpa root. "
                  "Bukan high: butuh akses fisik ke HP yang tidak terkunci dengan USB debugging aktif; app targetSdk 31+ "
                  "data-nya tidak lagi ikut adb backup. Bukan low: di HP/app lama isi data privat (token, cache) bisa keluar utuh."),
              impact="Lewat `adb backup` (tanpa root), isi data app bisa ditarik ke komputer dan dibaca — termasuk data yang dikira privat.")
    elif backup_attr is None:
        F.add(A, "medium", "suspected", "MSTG-STORAGE-8", "allowBackup tidak di-set — default platform AKTIF",
              "AndroidManifest", "atribut android:allowBackup absen → default = true (backup aktif)",
              "Set android:allowBackup=\"false\" secara eksplisit untuk data sensitif.", cwe="CWE-530", tags=["storage"],
              why=("Severity medium: atribut tidak di-set, jadi Android mengaktifkan backup secara default. "
                  "Bukan high: butuh akses fisik ke HP yang tidak terkunci dengan USB debugging aktif; app targetSdk 31+ "
                  "data-nya tidak lagi ikut adb backup. Bukan low: default ini sering tidak disadari dan di HP/app lama data privat bisa keluar utuh."),
              impact="Dengan default aktif, isi data app tetap bisa ditarik via `adb backup` di device tanpa root. Sering terlewat justru karena tak kelihatan di manifest.")
    if facts.get("sig_v1") and not (facts.get("sig_v2") or facts.get("sig_v3")):
        F.add(A, "medium", "confirmed", "MSTG-CODE-1", "Tanda tangan APK lawas saja (v1) — rawan disisipi",
              "META-INF", "v1-only signing", "Aktifkan signing v2/v3, nonaktifkan v1.",
              cwe="CWE-693", tags=["integrity"],
              why=("Severity medium: tanda tangan v1 saja rentan Janus (CVE-2017-13156), APK bisa disisipi tanpa merusak tanda tangan. "
                  "Bukan high: hanya berdampak di Android 5.0 sampai 8.0 yang belum ditambal, dan korban harus memasang APK palsu. "
                  "Bukan low: begitu terpasang, kode sisipan berjalan sebagai app asli."),
              impact="APK bisa disisipi kode jahat tanpa merusak tanda tangannya (celah Janus), lalu dipasang ke korban seolah-olah aplikasi asli.")
    nsc = facts.get("nsc") or {}
    if nsc.get("trust_user_ca"):
        F.add(A, "medium", "confirmed", "MSTG-NETWORK-3", "App memercayai sertifikat yang dipasang pengguna (user CA)",
              "network_security_config.xml", '<certificates src="user"/> di trust-anchors',
              "Hapus trust user-CA untuk koneksi sensitif; andalkan system CA + certificate pinning.",
              cwe="CWE-295", tags=["network"],
              why=("Severity medium: app memercayai sertifikat yang dipasang pengguna, jadi trafik HTTPS bisa disadap lewat proxy. "
                  "Bukan high: penyerang harus bisa memasang sertifikat di HP korban (akses fisik, MDM, atau membujuk korban). "
                  "Bukan low: setelah itu seluruh trafik HTTPS app terbaca tanpa perlu membongkar app."),
              impact="Sertifikat proxy yang dipasang di HP (mis. untuk menyadap, atau oleh malware) akan dipercaya app — MITM & pembacaan trafik HTTPS jadi mudah tanpa perlu membongkar pinning.",
              detail=nsc.get("raw", ""), highlight=['src="user"'])
    if nsc.get("cleartext_permitted") and nsc_loopback_only:
        F.add(A, "info", "confirmed", "MSTG-NETWORK-2", "HTTP polos hanya diizinkan ke localhost (tidak keluar HP)",
              "network_security_config.xml", "cleartext untuk: " + ", ".join(_ct_domains),
              "Tidak perlu tindakan selama daftar domain cleartext hanya localhost/127.0.0.1.", cwe="CWE-319", tags=["network"],
              why="Severity info: izin HTTP polos dibatasi ke alamat loopback (layanan di HP itu sendiri). "
                  "Trafiknya tidak lewat jaringan, jadi tidak bisa disadap dari WiFi.",
              detail=nsc.get("raw", ""), highlight=['cleartextTrafficPermitted="true"'])
    elif nsc.get("cleartext_permitted"):
        F.add(A, "high", "confirmed", "MSTG-NETWORK-2", "network_security_config mengizinkan HTTP polos",
              "network_security_config.xml", 'cleartextTrafficPermitted="true"',
              "Set cleartextTrafficPermitted=false; paksa HTTPS.", cwe="CWE-319", tags=["network"],
              why=("Severity high: network_security_config sengaja membuka HTTP polos ke server (global atau domain tertentu), terbukti dari konfigurasi. "
                  "Bukan medium: ini keputusan eksplisit, bukan default, dan data ke domain itu lewat tanpa enkripsi. "
                  "Izin yang hanya ke localhost dipisah jadi info."),
              impact="Untuk domain yang diizinkan, data app dikirim tanpa enkripsi — bisa dibaca/diubah siapa pun di jaringan yang sama.",
              detail=nsc.get("raw", ""), highlight=['cleartextTrafficPermitted="true"'])
    deeplinks = facts.get("deeplinks") or []
    custom_dl = [d for d in deeplinks if d["scheme"] not in ("http", "https")]
    web_dl = [d for d in deeplinks if d["scheme"] in ("http", "https") and not d["autoverify"]]
    if custom_dl:
        shown = ", ".join(sorted({d["scheme"] + "://" + (d["host"] or "*") for d in custom_dl}))
        F.add(A, "low", "suspected", "MSTG-PLATFORM-3", "Deeplink skema kustom bisa dipanggil app/web lain",
              "AndroidManifest (intent-filter VIEW+BROWSABLE)", f"skema kustom: {shown}",
              "Validasi semua parameter deeplink; jangan jalankan aksi sensitif tanpa autentikasi ulang.",
              cwe="CWE-939", tags=["platform"],
              why="Severity low: deeplink BROWSABLE bisa dipicu dari web/app lain; dampak tergantung aksi di baliknya.",
              impact="Aplikasi atau halaman web lain bisa membuka app ini lewat link tsb dan mengirim parameter pilihan mereka — kalau ada aksi sensitif (buka halaman, kirim data) tanpa cek ulang, bisa disalahgunakan.",
              detail="\n".join(f'{d["scheme"]}://{d["host"] or "*"}  (autoVerify={d["autoverify"]})' for d in deeplinks),
              highlight=sorted({d["scheme"] for d in custom_dl}))
    if web_dl:
        shown = ", ".join(sorted({(d["host"] or "*") for d in web_dl}))
        F.add(A, "low", "suspected", "MSTG-PLATFORM-3", "App Links http(s) tanpa android:autoVerify",
              "AndroidManifest (intent-filter VIEW+BROWSABLE)", f"host tanpa autoVerify: {shown}",
              "Set android:autoVerify=\"true\" + host assetlinks.json, agar link tak bisa dibajak app lain.",
              cwe="CWE-939", tags=["platform"],
              why="Severity low: tanpa autoVerify, link http(s) ini bisa diklaim app lain (disambiguasi) / dibajak.",
              impact="Aplikasi lain bisa mendaftar untuk menangani link yang sama; saat pengguna membuka link resmi, app jahat bisa muncul sebagai pilihan dan membajak alurnya.",
              detail="\n".join(f'{d["scheme"]}://{d["host"] or "*"}  (autoVerify={d["autoverify"]})' for d in deeplinks),
              highlight=[d["host"] for d in web_dl if d["host"]])
    if 0 < facts.get("min_sdk", 99) <= 24:
        F.add(A, "low", "confirmed", "MSTG-RESILIENCE-1",
              f"minSdk {facts['min_sdk']} — bisa dipasang di Android lama",
              "AndroidManifest", f"minSdk={facts['min_sdk']}, targetSdk={facts.get('target_sdk')}",
              "Naikkan minSdk bila basis pengguna memungkinkan.", cwe="CWE-919", tags=["platform"],
              why="Severity low: makin rendah minSdk, makin banyak versi OS tak ter-patch yang bisa menjalankan app.",
              impact="App masih bisa dipasang di Android lama (mis. 7.0) yang sudah tak dapat update keamanan, jadi kerentanan OS lama ikut membahayakan pengguna app ini.")
    guards = facts.get("exported_guard") or {}
    for comp in facts.get("exported", []):
        g = guards.get(comp, {})
        if g.get("tag") == "provider":
            continue  # ditangani aturan provider khusus di bawah
        block = facts.get("exported_xml", {}).get(comp, "")
        perm = g.get("permission")
        implicit = g.get("implicit")
        is_framework = comp.startswith(("androidx.", "com.google.android.", "io.flutter."))
        if is_framework:  # peredam noise: bawaan framework, bukan attack surface kustom
            F.add(A, "info", "confirmed", "MSTG-PLATFORM-1", "Komponen diekspor bawaan (framework) — wajar",
                  comp, f"exported (framework androidx): {comp}",
                  "Normal untuk komponen framework; verifikasi tak ada handler data kustom di dalamnya.",
                  cwe="CWE-926", tags=["platform"],
                  why="Severity info: komponen framework bawaan — wajar diekspor, bukan permukaan serangan kustom.",
                  impact="Praktis tak ada — komponen standar. Tetap pastikan tak ada parameter dari luar yang diproses tanpa divalidasi.",
                  detail=block, highlight=['exported="true"', comp])
        elif perm:  # ter-ekspor TAPI dijaga permission → permukaan terbatas (fix FP CTO)
            F.add(A, "info", "confirmed", "MSTG-PLATFORM-1", "Komponen diekspor tapi dilindungi permission",
                  comp, f"exported, android:permission={perm}",
                  "Pastikan level permission tepat (signature/privileged untuk internal).", cwe="CWE-926", tags=["platform"],
                  why="Severity info: ter-ekspor tapi hanya bisa dipicu pemegang permission → permukaan serangan terbatas.",
                  impact="Hanya aplikasi yang diberi permission ini yang bisa memanggil komponen. Risiko nyata hanya bila permission bukan signature/privileged sehingga app lain bisa mendapatkannya.",
                  detail=block, highlight=['exported="true"', "android:permission", comp])
        elif _is_plain_widget(g.get("tag"), block):
            F.add(A, "low", "suspected", "MSTG-PLATFORM-1", "Widget layar depan diekspor (wajib agar launcher bisa memakainya)",
                  comp, f"receiver widget (APPWIDGET_UPDATE + android.appwidget.provider): {comp}",
                  "Tidak perlu diubah. Bila class widget meng-override onReceive untuk aksi kustom, validasi aksi itu atau "
                  "pindahkan ke PendingIntent eksplisit.", cwe="CWE-926", tags=["platform"],
                  why="Severity low (bukan medium): receiver widget wajib diekspor supaya launcher bisa memanggilnya. "
                      "APPWIDGET_UPDATE bukan broadcast yang dilindungi sistem, jadi app lain memang bisa memicunya, tapi "
                      "efek bawaannya hanya menggambar ulang widget dari data app; datanya tampil di layar, tidak terkirim ke "
                      "pemanggil. Tidak info karena handler kustom di onReceive (tak terlihat dari manifest) bisa ikut terpicu.",
                  impact="App lain bisa memaksa widget refresh berulang (boros baterai). Risiko lebih besar hanya bila "
                         "widget memproses aksi kustom dari intent tanpa validasi.",
                  detail=block, highlight=['exported="true"', "APPWIDGET_UPDATE", comp])
        else:
            note = " (IMPLISIT: punya intent-filter, atribut exported tak di-set)" if implicit else ""
            F.add(A, "medium", "suspected", "MSTG-PLATFORM-1", "Komponen app bisa dipanggil aplikasi lain",
                  comp, f"exported component{note}: {comp}",
                  "Set exported=false bila tak perlu; lindungi dengan permission.", cwe="CWE-926", tags=["platform"],
                  why=("Severity medium: komponen buatan app diekspor tanpa permission, jadi app lain bisa memanggilnya langsung. "
                      "Bukan high: dampaknya tergantung apa yang dikerjakan komponen itu, yang tidak terlihat dari manifest. "
                      "Bukan low: komponen kustom sering memproses data dari intent tanpa validasi."
                      + (" Terekspor secara implisit (mudah terlewat)." if implicit else "")),
                  impact="Aplikasi lain (termasuk yang jahat) di HP yang sama bisa memanggil komponen ini langsung dan memicu aksinya tanpa melewati alur/izin normal app.",
                  detail=block, highlight=['exported="true"', comp])
    # P2: content provider ter-ekspor (akses data antar-app)
    for pv in facts.get("providers", []):
        name = pv["name"]
        block = facts.get("exported_xml", {}).get(name, "")
        if name.startswith(("androidx.", "com.google.")) or pv.get("permission"):
            F.add(A, "info", "confirmed", "MSTG-PLATFORM-2", "Content provider diekspor (bawaan / dilindungi permission)",
                  name, f"provider exported, {'android:permission=' + pv['permission'] if pv.get('permission') else 'komponen framework'}",
                  "Wajar bila framework atau dijaga permission; pastikan tak meng-expose data sensitif.",
                  cwe="CWE-926", tags=["platform"],
                  why="Severity info: provider framework atau dijaga permission → permukaan serangan terbatas.",
                  impact="Akses terbatas pada pemegang permission / komponen standar — risiko nyata hanya bila permission lemah atau provider memetakan data sensitif.",
                  detail=block, highlight=['exported="true"', "grantUriPermissions", name])
        elif name in LIB_PROVIDERS:
            lib, why, impact, fix = LIB_PROVIDERS[name]
            F.add(A, "medium", "suspected", "MSTG-PLATFORM-2", f"Content provider dari library {lib} diekspor tanpa proteksi",
                  name, f"provider exported{' + grantUriPermissions' if pv.get('grant') else ''}, tanpa permission (bawaan {lib})",
                  fix, cwe="CWE-926", tags=["platform", "storage"], why=why, impact=impact,
                  detail=block, highlight=['exported="true"', "grantUriPermissions", name])
        else:
            sev = "high" if pv.get("grant") else "medium"
            F.add(A, sev, "suspected", "MSTG-PLATFORM-2", "Content provider diekspor tanpa proteksi",
                  name, f"provider exported{' + grantUriPermissions' if pv.get('grant') else ''}, tanpa permission",
                  "Set exported=false; bila perlu berbagi, batasi dengan permission + path-permission & validasi URI.",
                  cwe="CWE-926", tags=["platform", "storage"],
                  why=(("Severity high: provider buatan app diekspor tanpa permission dan dengan grantUriPermissions; app lain bisa "
                       "membaca/menulis lewat ContentResolver dan mendapat akses file sementara. Bukan medium: provider adalah pintu "
                       "langsung ke data app dan tidak ada penjaga sama sekali.") if pv.get("grant") else
                      ("Severity medium: provider buatan app diekspor tanpa permission, app lain bisa query lewat ContentResolver. "
                       "Bukan high: tanpa grantUriPermissions akses file tidak diberikan, dan isi yang terjangkau tergantung "
                       "implementasi. Bukan low: provider adalah pintu langsung ke data app.")),
                  impact="Aplikasi lain bisa query/insert/delete lewat ContentResolver ke provider ini"
                         + (", dan grantUriPermissions bisa memberi akses file sementara ke data privat app." if pv.get("grant")
                            else ". Bila provider memetakan ke DB/file internal, datanya bisa bocor atau dimanipulasi."),
                  detail=block, highlight=['exported="true"', "grantUriPermissions", name])

    all_perms = facts.get("permissions", [])
    dang = [DANGEROUS[p] for p in all_perms if p in DANGEROUS]
    if dang:
        F.add(A, "info", "confirmed", "MSTG-PLATFORM-3", "Izin sensitif diminta",
              "AndroidManifest", "; ".join(dang),
              "Pastikan tiap izin dibutuhkan alur bisnis (least privilege); minta runtime saat fitur dipakai.", tags=["privacy"],
              why="Severity info: daftar izin saja belum tentu masalah; jadi catatan untuk cek least-privilege.",
              impact="Kalau ada izin yang sebenarnya tak dipakai fitur apa pun, itu memperbesar data/akses yang bisa disalahgunakan bila app atau akun diretas.",
              detail="\n".join(all_perms), highlight=[p for p in all_perms if p in DANGEROUS])
    if "android.permission.WRITE_EXTERNAL_STORAGE" in all_perms:
        F.add(A, "medium", "suspected", "MSTG-STORAGE-2", "Izin tulis penyimpanan bersama (usang & berisiko)",
              "AndroidManifest", "WRITE_EXTERNAL_STORAGE diminta",
              "Pindah ke scoped storage / penyimpanan internal; hapus bila tak perlu.", cwe="CWE-276", tags=["storage"],
              why=("Severity medium: izin tulis penyimpanan bersama membuat file app di sana bisa dibaca atau diganti app lain. "
                  "Bukan high: di Android 10+ (scoped storage) izin ini praktis tidak berlaku lagi, risikonya di HP lama. "
                  "Bukan low: di HP lama file yang ditulis app bisa ditukar dengan file palsu sebelum dipakai."),
              impact="File yang app tulis di penyimpanan bersama bisa dibaca atau diubah aplikasi lain — termasuk diganti dengan file palsu sebelum app memakainya.",
              detail="\n".join(all_perms), highlight=["android.permission.WRITE_EXTERNAL_STORAGE"])
    if "firebase_database_url" in facts.get("res_keys", []):
        url = facts.get("firebase_url") or ""
        F.add(B if re_facts else A, "medium", "needs-dynamic", "MSTG-NETWORK-1",
              "Database Firebase dipakai: WAJIB cek aturan aksesnya", "resources / libapp.so",
              "firebase_database_url hadir" + (f": {url}" if url else ""),
              "Pastikan Security Rules tidak terbuka (bukan read/write: true). Verifikasi di konsol.",
              cwe="CWE-306", tags=["backend"],
              why=ACCESS_RULES_WHY.format(svc="Realtime Database", rules="Security Rules"),
              must_check=MUST_CHECK_FIREBASE_DB,
              impact="URL ini ada di dalam APK, jadi siapa pun bisa menemukannya. Kalau aturan aksesnya longgar (read/write: true), orang luar bisa membaca atau mengubah SELURUH isi database tanpa perlu login.",
              detail=f"resources.arsc:\n  firebase_database_url = {url or '(ada, nilai tidak terbaca)'}\n"
                     + "\n".join(f"  {k} = (ada)" for k in facts.get("res_keys", []) if k != "firebase_database_url"),
              highlight=[url] if url else ["firebase_database_url"])
    if "google_api_key" in facts.get("res_keys", []):
        F.add(A, "medium", "suspected", "MSTG-PLATFORM-1", "API key Google tidak terbukti dibatasi",
              "resources.arsc (google_api_key)", "google_api_key hadir di resources",
              "Batasi API key (Application+API restrictions di Google Cloud).", cwe="CWE-312", tags=["config"],
              why=("Severity medium: key Google/Firebase memang publik di klien, tapi tanpa batasan (paket+SHA-1, API tertentu) bisa dipakai dari luar. "
                  "Bukan high: key ini tidak membuka data dengan sendirinya, data tetap dijaga Rules. "
                  "Bukan low: penyalahgunaan bisa memakan kuota/biaya, dan statik tidak bisa melihat apakah key sudah dibatasi."),
              impact="Tanpa batasan paket+SHA, key ini bisa dipakai orang lain dari app/skrip mereka sendiri — membebani kuota atau menyalahgunakan layanan Google atas nama proyek ini (bisa jadi biaya).",
              detail="\n".join(f"{k} = (ada, nilai diredaksi)" for k in facts.get("res_keys", [])),
              highlight=["google_api_key"])
    for s in secrets:
        rule = s.get("RuleID", "secret")
        fpath = s.get("File", "")
        fname = Path(fpath).name
        det = (f"RuleID : {rule}\nFile   : {fpath}\nLine   : {s.get('StartLine', '?')}\n"
               f"Desc   : {s.get('Description', '')}\nMatch  : {s.get('Match', '(redacted)')}")
        # peredam FP: verification.properties bawaan sentry-android = token build SDK, bukan secret klien
        if fname == "verification.properties" and "sentry" in fpath.lower():
            F.add("gitleaks", "info", "confirmed", "MSTG-STORAGE-1",
                  "Token verifikasi SDK Sentry (artefak bawaan, bukan rahasia klien)",
                  fname, f"gitleaks: {rule} di {fname} (artefak sentry-android)",
                  "Abaikan — ini token verifikasi SDK pihak ketiga, bukan kredensial aplikasi.",
                  tags=["secret", "false-positive"],
                  why="Severity info: cocokan gitleaks ada di file bawaan SDK Sentry, bukan secret milik app → ditandai agar tak menyesatkan laporan.",
                  detail=det, highlight=[fname])
            continue
        F.add("gitleaks", "medium", "suspected", "MSTG-STORAGE-1", f"Kemungkinan secret tertanam ({rule})",
              fname, f"gitleaks: {rule} (nilai diredaksi)",
              "Verifikasi; pindahkan secret ke backend / build-time config.", cwe="CWE-798", tags=["secret"],
              why=(f"Severity medium (suspected): gitleaks mencocokkan pola '{rule}' di file APK. "
                      "Bukan high: pola ini sering cocok dengan token publik (client id, key Firebase), perlu dilihat manusia. "
                      "Bukan low: kalau ternyata rahasia sungguhan, siapa pun yang punya APK bisa mengambilnya."),
              impact="Kalau nilai yang tertangkap memang rahasia, siapa pun yang membongkar APK bisa memakainya untuk mengakses layanan terkait atas nama aplikasi.",
              detail=det, highlight=[rule, fname])
    # dari Blutter (RE)
    if re_facts.get("obfuscated"):
        pct = round(re_facts.get("obf_ratio", 0) * 100)
        F.add(B, "info", "confirmed", "MSTG-RESILIENCE-2", "Kode Dart di-obfuscate (anti-RE)",
              "libapp.so (snapshot AOT)", f"~{pct}% simbol library kosong/diacak di output Blutter",
              "Pertahankan obfuscation pada rilis; tidak perlu tindakan.", tags=["resilience"], positive=True,
              why="Pertahanan yang baik: nama fungsi/library teracak → mempersulit reverse engineering & analisis dependensi dari biner.",
              detail="Dart --obfuscate membuang nama library/package dari snapshot, jadi:\n"
                     "  - peta dependensi + versi TIDAK bisa dipulihkan (cek CVE per-package mustahil dari biner)\n"
                     "  - nama fungsi/kelas teracak, mempersulit reverse engineering\n\nContoh header asm:\n"
                     + "\n".join(f"  {s}" for s in re_facts.get("obf_samples", [])),
              highlight=["// lib: ,"])
    elif re_facts.get("obfuscated") is False:
        pct = round((1 - re_facts.get("obf_ratio", 0)) * 100)
        F.add(B, "low", "confirmed", "MSTG-RESILIENCE-2", NOT_OBF_TITLE,
              "libapp.so (snapshot AOT)", f"~{pct}% nama library Dart terbaca di output Blutter",
              NOT_OBF_FIX, tags=["resilience"], why=NOT_OBF_WHY)
    elif "obfuscated" not in re_facts:
        # Blutter tak jalan (fallback string) → nilai obfuscation dari nama paket yg terbaca,
        # supaya tool TIDAK diam soal ini (diam = menyesatkan: kebaca seolah "tak dicek").
        rp = re_facts.get("readable_dart_pkgs", 0)
        if rp >= 20:
            F.add(A, "low", "confirmed", "MSTG-RESILIENCE-2", NOT_OBF_TITLE,
                  "libapp.so (string)", f"{rp} path package:*.dart terbaca jelas",
                  NOT_OBF_FIX, tags=["resilience"], why=NOT_OBF_WHY)
        elif rp == 0:
            F.add(A, "info", "confirmed", "MSTG-RESILIENCE-2",
                  "Kode Dart kemungkinan di-obfuscate (nama paket tak terbaca)",
                  "libapp.so (string)", "0 path package:*.dart terbaca",
                  "Pertahankan bila disengaja.", tags=["resilience"], positive=True,
                  why="Nama paket Dart tak muncul di string → indikasi --obfuscate (perlu konfirmasi; RE penuh tak tersedia).")
        else:
            F.add(A, "info", "needs-dynamic", "MSTG-RESILIENCE-2",
                  "Status obfuscation Dart tak dapat dipastikan (RE penuh tak tersedia)",
                  "libapp.so", f"hanya {rp} path package:*.dart terbaca; Blutter gagal utk versi Dart ini",
                  "Nilai manual / jalankan RE di lingkungan yang mendukung versi Dart-nya.", tags=["resilience"],
                  why="Blutter tak bisa membongkar app ini & sinyal string ambigu → jangan diasumsikan aman maupun tidak.")
    if re_facts.get("aes_cbc") or re_facts.get("rsa_pkcs1"):
        # Token AES_CBC_PKCS7Padding / RSA_ECB_PKCS1Padding = nama enum cipher flutter_secure_storage
        # (default v9), BUKAN crypto buatan app. Dulu dicap high "AES/CBC tanpa MAC" -> alarm palsu
        # di app OSS (Immich). Risiko nyata kecil: kuncinya di Keystore, mengubah ciphertext butuh
        # akses tulis ke data privat app (root).
        found = [t for t, k in (("AES_CBC_PKCS7Padding", "aes_cbc"), ("RSA_ECB_PKCS1Padding", "rsa_pkcs1"))
                 if re_facts.get(k)]
        both = " (opsi GCM juga direferensikan; cek AndroidOptions yang dipakai)" if re_facts.get("aes_gcm") else ""
        F.add(B, "low", "suspected", "MSTG-CRYPTO-2",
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
    if re_facts.get("rsa_pkcs1_java"):
        F.add(B, "medium", "suspected", "MSTG-CRYPTO-3", "RSA memakai padding PKCS#1 v1.5 (rawan padding-oracle)",
              "libapp.so (Dart)", "transformasi RSA/ECB/PKCS1 terdeteksi",
              "Pakai RSA-OAEP (RSA/ECB/OAEPWithSHA-256) untuk enkripsi; untuk tanda tangan pakai RSASSA-PSS.",
              cwe="CWE-780", tags=["crypto"],
              why=("Severity medium (suspected): RSA PKCS#1 v1.5 rawan padding-oracle (Bleichenbacher). "
              "Bukan high: serangan butuh oracle, yaitu selisih respons saat padding salah, yang belum tentu ada. "
              "Bukan low: kalau oracle ada, plaintext (mis. kunci sesi) bisa dipulihkan tanpa private key."),
              impact="Kalau RSA ini mengenkripsi data sensitif dan ada selisih respons saat padding salah, penyerang bisa memulihkan plaintext (mis. kunci sesi) tanpa tahu private key.",
              detail="\n".join(re_facts.get("raw_crypto", [])) or "RSA/ECB/PKCS1",
              highlight=["RSA/ECB/PKCS1"])
    if re_facts.get("fb_buckets"):
        buckets = re_facts["fb_buckets"]
        F.add(B, "medium", "needs-dynamic", "MSTG-NETWORK-1",
              "Firebase Storage dipakai: WAJIB cek aturan aksesnya",
              "libapp.so (Dart)", "bucket: " + ", ".join(buckets),
              "Pastikan Storage Security Rules tidak terbuka (bukan allow read/write: if true). Verifikasi di konsol Firebase.",
              cwe="CWE-306", tags=["backend"],
              why=ACCESS_RULES_WHY.format(svc="Storage", rules="Storage Rules"),
              must_check=MUST_CHECK_FIREBASE_STORAGE,
              impact="Nama bucket ada di dalam APK sehingga mudah ditemukan. Kalau rules-nya longgar, orang luar bisa mengunduh atau menimpa seluruh file (dokumen, foto, backup) tanpa login.",
              detail="Firebase Storage bucket:\n" + "\n".join(f"  {b}" for b in buckets),
              highlight=buckets)
    dart_keys = re_facts.get("dart_api_keys", [])
    if dart_keys and "google_api_key" not in facts.get("res_keys", []):
        masked = [f"{k[:10]}…{k[-4:]}" for k in dart_keys]
        F.add(B, "medium", "suspected", "MSTG-PLATFORM-1", "API key Google tertanam di snapshot Dart — tak terbukti dibatasi",
              "libapp.so (Dart)", f"{len(dart_keys)} key AIza… di object pool (tak terlihat di resources)",
              "Batasi API key (Application+API restrictions di Google Cloud).", cwe="CWE-312", tags=["config"],
              why=("Severity medium (suspected): key Google tertanam di kode Dart dan tidak terbukti dibatasi. "
                  "Bukan high: key ini tidak membuka data dengan sendirinya, data tetap dijaga Rules. "
                  "Bukan low: tanpa batasan paket/SHA-1 bisa dipakai dari luar (kuota/biaya), dan sering lolos review karena terkubur di libapp.so."),
              impact="Tanpa batasan paket+SHA, key ini bisa dipakai orang lain dari app/skrip mereka — membebani kuota atau menyalahgunakan layanan Google atas nama proyek ini (bisa jadi biaya).",
              detail="\n".join(masked),
              highlight=masked)
    # gap#2: secret berketepatan-tinggi di string libapp.so (AWS/GitHub/Stripe/PEM) — gitleaks
    # melewati biner .so jadi ini kelewat total walau nilainya ada di snapshot Dart.
    secs = re_facts.get("embedded_secrets") or []
    if secs:
        def _mask(s): return s if len(s) <= 10 else f"{s[:6]}…{s[-4:]}"
        masked_s = [f"{s['type']}: {_mask(s['match'])}" for s in secs]
        types = sorted({s["type"] for s in secs})
        F.add(B, "high", "suspected", "MSTG-STORAGE-1",
              "Secret/kredensial tertanam di snapshot Dart (libapp.so)",
              "libapp.so (Dart/biner)", f"{len(secs)} secret: {', '.join(types)}",
              "Cabut & rotasi secret yang bocor; jangan hardcode di klien — pakai backend / secret manager.",
              cwe="CWE-798", tags=["secret"],
              why=("Severity high (suspected): pola secret berketepatan tinggi (AWS/GitHub/Stripe/PEM, prefiks khas) ada di libapp.so. "
                  "Bukan medium: pola ini jarang salah, dan nilainya memberi akses langsung ke cloud/repo/pembayaran. "
                  "Tetap suspected karena statik tidak bisa memastikan key masih aktif."),
              impact="Siapa pun yang mengunduh APK bisa menarik nilai ini (mis. `strings libapp.so`) dan memakainya untuk mengakses "
                     "sumber daya cloud/repo/pembayaran atas nama proyek — biaya atau kebocoran data.",
              detail="\n".join(masked_s),
              highlight=[_mask(s["match"]) for s in secs])
    _backend_key_findings(re_facts.get("backend_keys") or [], B, F)
    urls = re_facts.get("cleartext_urls") or []
    if nsc_loopback_only:   # URL localhost sudah dijelaskan temuan NSC info; jangan dihitung backend
        urls = [u for u in urls if u[7:].split(":")[0] not in LOOPBACK_HOSTS]
    if urls:
        if cleartext_blocked:
            # Platform memblokir cleartext -> URL http sisa kemungkinan tak terpakai sbg cleartext.
            # Turunkan ke LOW (hindari false-positive HIGH yg kontradiksi dgn "cleartext diblokir").
            F.add(B, "low", "needs-dynamic", "MSTG-NETWORK-2",
                  "URL http polos tertanam, tapi cleartext DIBLOKIR platform — risiko rendah",
                  "libapp.so (Dart) + manifest", "URL http: " + ", ".join(urls) + " (cleartext diblokir default/NSC)",
                  "Bersihkan URL http sisa; jika host ini memang dipakai, pastikan via HTTPS.", cwe="CWE-319", tags=["network"],
                  why="Severity low: targetSdk>=28 atau usesCleartextTraffic=false memblokir koneksi cleartext dari app, jadi URL http:// ini kemungkinan besar TIDAK dipakai sebagai cleartext oleh app.",
                  impact="Risiko nyata hanya bila ada pengecualian cleartext di network_security_config untuk host ini, atau URL dibuka di luar app (browser/WebView eksternal). Jika tidak, dampaknya minim.",
                  detail="URL http tertanam (cleartext diblokir platform):\n" + "\n".join(f"  {u}" for u in urls),
                  highlight=urls)
        else:
            F.add(B, "high", "needs-dynamic", "MSTG-NETWORK-2",
                  "Backend HTTP polos tertanam — cek apakah benar melayani cleartext saat runtime",
                  "libapp.so (Dart)", "URL http polos: " + ", ".join(urls),
                  "Pindahkan backend ke HTTPS; hapus endpoint http.", cwe="CWE-319", tags=["network"],
                  why=("Severity high (needs-dynamic): HTTP polos tidak diblokir platform dan ada URL http:// tertanam. "
                      "Bukan medium: kalau server itu dipakai, login dan token lewat tanpa enkripsi. "
                      "Tetap needs-dynamic karena statik tidak bisa memastikan URL itu benar-benar dihubungi."),
                  impact="Bila backend ini melayani cleartext, semua data (login, token) bisa disadap atau diubah penyerang di jaringan yang sama.",
                  detail="Endpoint http polos tertanam:\n" + "\n".join(f"  {u}" for u in urls),
                  highlight=urls)
    # gap#3: JANGAN klaim "plaintext medium" cuma dari NAMA key. Nama seperti access_token/
    # refresh_token SERING konstanta SDK (mis. Supabase/gotrue) yang ada di SETIAP app pemakai
    # SDK → statik tak bisa bedakan app aman dari yang bocor (dulu FP medium di semua app).
    # Turunkan ke hint info/needs-dynamic; kepastian datang dari membaca kode penulisnya
    # (source) atau isi prefs di perangkat, bukan dari nama key.
    if re_facts.get("shared_prefs") and re_facts.get("sensitive_pref_keys"):
        keys = re_facts["sensitive_pref_keys"]
        F.add(B, "info", "needs-dynamic", "MSTG-STORAGE-1",
              "Nama key sensitif terkait SharedPreferences — perlu konfirmasi dinamis",
              "libapp.so (Dart) + SharedPreferences", f"key bernama sensitif: {', '.join(keys)}",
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
    if re_facts.get("endpoints"):
        hosts = re_facts.get("hosts", [])
        eps = re_facts.get("endpoints", [])
        F.add(B, "info", "confirmed", "MSTG-ARCH-2", "Seluruh daftar server & API bisa dibongkar dari APK",
              "libapp.so", f"{len(eps)} endpoint, host: {', '.join(hosts[:3])}",
              "Tegakkan otorisasi per-objek & per-role di server; jangan andalkan ketidaktahuan.", tags=["attack-surface"],
              why="Severity info: ini sifat semua app (kode bisa di-RE); jadi pengingat bahwa keamanan harus di server, bukan di 'rahasianya' alamat.",
              impact="Penyerang tahu persis semua alamat server dan jalur API yang dipakai app, jadi bisa langsung mencoba menyerang/menyalahgunakan server tanpa perlu menebak. Pertahanan HARUS di sisi server (otorisasi per-user), bukan mengandalkan alamat yang tersembunyi.",
              detail="HOST:\n" + "\n".join(f"  {h}" for h in hosts) + "\n\nENDPOINT:\n"
                     + "\n".join(f"  {e}" for e in eps),
              highlight=hosts)
    if re_facts.get("sentry_setuser"):
        if re_facts.get("sentry_disabled"):  # peredam noise: DSN kosong = tak ada data terkirim
            F.add(B, "info", "confirmed", "MSTG-STORAGE-3", "Sentry terpasang tapi dinonaktifkan (DSN kosong)",
                  "Dart — Sentry", "setUser ada; build log: 'Sentry disabled: SENTRY_DSN tidak dikonfigurasi'",
                  "Aman selama DSN kosong. Bila nanti diaktifkan: pakai ID anonim & pastikan beforeSend menyensor PII.",
                  cwe="CWE-532", tags=["privacy"],
                  why="Severity info: SENTRY_DSN tidak dikonfigurasi di build ini → crash report (termasuk PII) tidak dikirim.",
                  impact="Praktis tak ada selama DSN kosong — tidak ada data yang dikirim ke Sentry. Risiko baru muncul kalau DSN diaktifkan di build berikutnya tanpa penyaringan PII.",
                  detail="\n".join(re_facts.get("raw_sentry", [])) or "Sentry disabled (DSN kosong)",
                  highlight=["Sentry disabled", "setUser"])
        else:
            F.add(B, "low", "suspected", "MSTG-STORAGE-3", "Kemungkinan data pribadi terkirim ke layanan crash (Sentry)",
                  "Dart — Sentry.setUser", "setUser dipakai (periksa payload & beforeSend)",
                  "Pakai ID anonim; pastikan beforeSend menyensor token/PII.", cwe="CWE-532", tags=["privacy"],
                  why="Severity low: setUser bisa membawa PII; dampak bergantung isi payload & apakah beforeSend menyensor.",
                  impact="Bila setUser memuat email/nama dan beforeSend tak menyensor, data pribadi pengguna tersimpan di dashboard crash pihak ketiga — siapa pun yang punya akses dashboard itu bisa melihatnya.",
                  detail="\n".join(re_facts.get("raw_sentry", [])) or "setUser + Sentry (pola terdeteksi)",
                  highlight=["setUser", "beforeSend"])
    if re_facts.get("loc_stream"):
        F.add(B, "medium", "suspected", "MSTG-PLATFORM-3", "Lokasi dipantau terus-menerus / berpotensi di background",
              "Dart (getPositionStream/Timer/WorkManager)", "mekanisme polling lokasi terdeteksi",
              "Pastikan lokasi hanya saat fitur aktif; hentikan di lifecycle; hindari background tanpa izin.", tags=["privacy"],
              why=("Severity medium: pemantauan lokasi terus-menerus adalah data pribadi sensitif dan bisa jalan tanpa disadari. "
                  "Bukan high: butuh izin lokasi dari user dan tidak otomatis terkirim keluar. "
                  "Bukan low: riwayat lokasi bisa mengungkap rumah, kantor, dan kebiasaan pengguna."),
              impact="App bisa melacak posisi pengguna terus-menerus (bahkan saat tidak sedang dipakai) — risiko privasi dan boros baterai. Perlu dipastikan pelacakan berhenti saat fitur tidak aktif.",
              detail="\n".join(re_facts.get("raw_loc", [])) or "pola polling lokasi terdeteksi",
              highlight=["getPositionStream", "Timer.periodic", "WorkManager"])
    plugins = facts.get("android_plugins")
    # String WebView di libapp.so juga muncul dari plugin desktop (desktop_webview_window) yang
    # tak jalan di Android -> wajib ada plugin WebView ber-implementasi Android (bila daftar terbaca).
    webview_on_android = plugins is None or bool(WEBVIEW_PLUGINS & set(plugins))
    if re_facts.get("webview") and webview_on_android:  # P2: WebView
        js = re_facts.get("webview_js")
        sev = "medium" if js else "low"
        F.add(B, sev, "suspected", "MSTG-PLATFORM-2",
              "WebView dipakai" + (" dengan JavaScript aktif" if js else ""),
              "Dart (webview_flutter/InAppWebView)",
              "komponen WebView terdeteksi" + (" + JavaScript diaktifkan" if js else ""),
              "Muat hanya konten tepercaya; batasi JS & navigasi; jangan expose bridge/JS-channel sensitif; aktifkan allowlist URL.",
              cwe="CWE-749", tags=["webview"],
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

    # ---------- postur baik (temuan positif, info, tanpa penalti) ----------
    def good(cat, title, location, evidence, benefit, tags=None):
        F.add(A, "info", "confirmed", cat, title, location, evidence,
              "Pertahankan; tidak perlu tindakan.", tags=tags or [], positive=True, why=benefit)

    nsc = facts.get("nsc") or {}
    ct_attr = facts.get("cleartext_attr")
    tsdk_g = facts.get("target_sdk") or 0
    cleartext_blocked = (ct_attr == "false") or (ct_attr is None and tsdk_g >= 28)
    if cleartext_blocked and not nsc.get("cleartext_permitted"):
        basis = ('usesCleartextTraffic="false"' if ct_attr == "false"
                 else f"default pada targetSdk {tsdk_g} (>=28 memblokir cleartext)")
        good("MSTG-NETWORK-2", "Trafik dipaksa HTTPS (tak ada HTTP polos)", "AndroidManifest / NSC",
             "cleartext diblokir: " + basis + (" + NSC tak mengizinkan cleartext" if nsc.get("found") else ""),
             "HTTP polos tidak diizinkan → data transit terenkripsi, mempersempit peluang penyadapan/MITM.", ["network"])
    if not facts.get("debuggable"):
        good("MSTG-CODE-2", "Build rilis non-debuggable", "AndroidManifest", "android:debuggable tidak di-set true",
             "Debugger tidak bisa di-attach ke app rilis → memori proses & token tidak mudah dibaca.", ["code"])
    if facts.get("sig_v2") or facts.get("sig_v3"):
        vers = ", ".join(v for v, ok in (("v2", facts.get("sig_v2")), ("v3", facts.get("sig_v3"))) if ok)
        good("MSTG-CODE-1", f"Ditandatangani skema modern ({vers})", "META-INF", f"signature {vers} hadir",
             "Signing v2/v3 melindungi integritas seluruh APK — tidak rawan penyisipan Janus seperti v1-only.", ["integrity"])
    if facts.get("allow_backup_attr") == "false":
        good("MSTG-STORAGE-8", "Backup aplikasi dimatikan eksplisit", "AndroidManifest", 'android:allowBackup="false"',
             "Isi data app tidak bisa ditarik lewat adb backup biasa → mempersempit kebocoran di device tanpa root.", ["storage"])
    if nsc.get("pinning"):
        good("MSTG-NETWORK-4", "Certificate pinning dikonfigurasi", "network_security_config.xml", "<pin-set> ditemukan",
             "Koneksi hanya dipercaya ke sertifikat yang dipin → MITM lebih sulit meski ada CA jahat terpasang.", ["network"])
    # gap#1: lib keamanan native (RASP/anti-tamper) sering hidup di .so TERPISAH (libts.so
    # Talsec, libtoolChecker.so RootBeer) → luput dari string-mine libapp.so. Kenali
    # by-filename & gabung ke sinyal rasp supaya finding/control/summary konsisten.
    nat_res = [l for l in (facts.get("security_libs") or []) if l["cls"] == "resilience"]
    if nat_res:
        re_facts["rasp"] = True
        re_facts["rasp_signals"] = sorted(set((re_facts.get("rasp_signals") or [])
                                              + [l["label"].lower() for l in nat_res]))[:8]
        re_facts["raw_rasp"] = ((re_facts.get("raw_rasp") or [])
                                + [f"{l['so']} ({l['label']})" for l in nat_res])[:10]
    if re_facts.get("rasp"):
        sigs = ", ".join(re_facts.get("rasp_signals") or []) or "pola RASP"
        loc = "libapp.so (Dart)" + (" + " + ", ".join(l["so"] for l in nat_res) if nat_res else "")
        F.add(A, "info", "confirmed", "MSTG-RESILIENCE-4",
              "Proteksi runtime (RASP/anti-tamper) terdeteksi", loc,
              f"sinyal: {sigs}", "Pertahankan; ini pertahanan yang baik.",
              tags=["resilience"], positive=True,
              why="RASP (mis. freeRASP/Talsec, RootBeer) mendeteksi root, debugger, emulator, dan alat "
                  "instrumentasi seperti frida saat app berjalan. Ini pertahanan yang baik. Catatan untuk "
                  "tim security: uji dinamis terhadap app ini perlu menangani RASP lebih dulu.",
              detail="\n".join(re_facts.get("raw_rasp", [])) or None,
              highlight=["freerasp", "talsec", "frida", "RootBeer", "magisk"])
    if re_facts.get("aes_gcm") or re_facts.get("hmac"):
        algo = "AES-GCM" if re_facts.get("aes_gcm") else "HMAC (encrypt-then-MAC)"
        good("MSTG-CRYPTO-2", f"Enkripsi terotentikasi tersedia ({algo})", "libapp.so (Dart)",
             f"{algo} terdeteksi di object pool",
             "Mode terotentikasi menjamin keaslian data terenkripsi → perubahan ciphertext terdeteksi (beda dari CBC telanjang).", ["crypto"])
    if re_facts.get("tls_pinning"):  # P2: pinning level-Dart (dulu kebaca "tak ada" krn cuma cek NSC)
        good("MSTG-NETWORK-4", "Certificate pinning di level kode Dart terdeteksi", "libapp.so (Dart)",
             "pola pinning (dio/http/plugin) ditemukan di object pool",
             "Pinning di kode Dart menyulitkan MITM meski CA jahat terpasang. Verifikasi benar diterapkan (bukan sekadar dependensi).",
             ["network"])
    # Pinning TAK terdeteksi & app berkomunikasi ke jaringan → jangan DIAM; sampaikan sbg
    # "perlu konfirmasi dinamis" (absennya deteksi BUKAN bukti tak ada pinning, apalagi bila RE gagal).
    if not nsc.get("pinning") and not re_facts.get("tls_pinning") and (re_facts.get("hosts") or re_facts.get("endpoints")):
        re_note = " (RE penuh tak tersedia — deteksi terbatas ke string, bisa terlewat)" \
            if re_facts.get("re_source") == "strings" else ""
        trust_note = ("; ada setTrustedCertificatesBytes (bisa pinning, bisa sekadar menambah CA: "
                      "pastikan dinamis)") if re_facts.get("custom_trust") else ""
        F.add(A, "info", "needs-dynamic", "MSTG-NETWORK-4",
              "Certificate pinning TIDAK terdeteksi secara statis — konfirmasi dinamis",
              "manifest/NSC + libapp.so", "tak ada <pin-set> NSC maupun pola pinning Dart" + re_note + trust_note,
              "Bila data sensitif, terapkan certificate pinning; pastikan status sebenarnya dengan uji MITM dinamis.",
              cwe="CWE-295", tags=["network"],
              why="App berkomunikasi ke jaringan tapi tak ada tanda pinning statis. Absennya deteksi BUKAN bukti tak ada pinning (bisa terlewat, apalagi bila RE gagal) → perlu konfirmasi dinamis.",
              impact="Tanpa pinning, proxy/CA jahat yang terpasang di perangkat bisa menyadap HTTPS (MITM). Perlu dipastikan saat runtime.")
    if re_facts.get("secure_storage"):
        good("MSTG-STORAGE-1", "Penyimpanan aman tersedia (flutter_secure_storage)", "libapp.so (Dart)",
             "FlutterSecureStorage terdeteksi (indikasi dependensi — verifikasi dipakai utk data sensitif)",
             "flutter_secure_storage memakai Keystore/Keychain. Keberadaan ≠ jaminan semua data sensitif disimpan di sana; verifikasi penerapan.", ["storage"])
    # gap#1: SQLCipher (DB terenkripsi) = .so native terpisah; postur baik bila ter-link.
    for l in (facts.get("security_libs") or []):
        if l["cls"] == "storage":
            good("MSTG-STORAGE-2", f"Database lokal terenkripsi tersedia ({l['label'].split(' (')[0]})",
                 f"lib/*/{l['so']}", f"{l['so']} ter-link",
                 "SQLCipher mengenkripsi DB SQLite di disk. Keberadaan lib ≠ jaminan dipakai utk data sensitif; verifikasi penerapan.",
                 ["storage", "crypto"])
