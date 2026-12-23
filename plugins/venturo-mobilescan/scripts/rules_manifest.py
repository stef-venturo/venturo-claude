"""Aturan dari manifest, sertifikat, dan network_security_config APK: fakta -> temuan.

Dipanggil berurutan oleh rules.apply_rules; urutan itu menentukan urutan temuan di laporan."""
from __future__ import annotations

import re

from facts import LOOPBACK_HOSTS
from findings import DANGEROUS, Findings

SRC_MANIFEST = "androguard"   # sumber temuan: manifest/sertifikat/resources lewat androguard


# Batas versi Android dari dokumentasi resmi (developer.android.com):
ADB_BACKUP_EXCLUDED_SDK = 31     # behavior-changes-12: di HP Android 12+, adb backup tak membawa data app targetSdk 31+
SCOPED_STORAGE_MIN_SDK = 29      # Android 10: scoped storage diperkenalkan
DEBUG_CERT_CN = "Android Debug"  # CN persis keystore debug SDK; "Android" saja (org Google) BUKAN debug
SCOPED_STORAGE_TARGET_SDK = 30   # Android 11: scoped storage wajib, requestLegacyExternalStorage diabaikan
CLEARTEXT_DEFAULT_OFF_SDK = 28   # Android 9: targetSdk 28+ memblokir HTTP polos secara default
OLD_ANDROID_MIN_SDK = 24         # minSdk sampai Android 7.0: masih bisa dipasang di HP tanpa update keamanan

LEGACY_NSC_API = 24   # NSC berlaku mulai Android 7; di bawahnya hanya usesCleartextTraffic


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


def _deeplink_detail(deeplinks: list[dict]) -> str:
    return "\n".join(f'{d["scheme"]}://{d["host"] or "*"}  (autoVerify={d["autoverify"]})' for d in deeplinks)


def _nsc_permits_modern(nsc: dict, tsdk: int, loopback_only: bool) -> bool:
    """Android 7+ dengan NSC: atribut cleartext base-config, atau default targetSdk bila tak di-set."""
    base = nsc.get("base_cleartext")   # "true"/"false"/None (ikut default targetSdk)
    return ((base is None and tsdk < CLEARTEXT_DEFAULT_OFF_SDK)
            or (bool(nsc.get("cleartext_permitted")) and not loopback_only))


def cleartext_policy(facts: dict) -> dict:
    """Izin HTTP polos efektif. Mulai API 24, NSC yang ada menimpa usesCleartextTraffic
    (atribut base-config, atau default targetSdk bila tak di-set); di bawah API 24 hanya
    manifest yang berlaku. `blocked` = tak ada HP yang bisa memasang app ini yang mengizinkan."""
    ct_attr = facts.get("cleartext_attr")
    tsdk = facts.get("target_sdk") or 0
    nsc = facts.get("nsc") or {}
    domains = nsc.get("cleartext_domains")
    # NSC cuma membuka HTTP ke localhost -> trafik tak keluar HP, bukan celah jaringan
    loopback_only = bool(domains) and set(domains) <= LOOPBACK_HOSTS
    manifest_permits = ct_attr == "true" or (ct_attr is None and tsdk < CLEARTEXT_DEFAULT_OFF_SDK)
    modern = _nsc_permits_modern(nsc, tsdk, loopback_only) if nsc.get("found") else manifest_permits
    legacy = manifest_permits and (facts.get("min_sdk") or 0) < LEGACY_NSC_API
    return {"modern_permits": modern, "legacy": legacy, "legacy_only": legacy and not modern,
            "blocked": not modern and not legacy, "loopback_only": loopback_only}


def cleartext_config_findings(facts: dict, F: Findings) -> None:
    """Izin HTTP polos dari manifest + NSC: paling banyak satu temuan, menurut versi Android yang terdampak."""
    ctp = cleartext_policy(facts)
    nsc = facts.get("nsc") or {}
    nsc_opens = bool(nsc.get("cleartext_permitted")) and not ctp["loopback_only"]   # NSC membuka HTTP ke server
    if ctp["legacy_only"]:
        _legacy_only_finding(facts, F)
    elif not ctp["modern_permits"]:
        return   # NSC melarang cleartext & minSdk>=24: usesCleartextTraffic diabaikan Android
    elif nsc_opens:
        # Android 7+ memakai NSC (temuan NSC di bawah melaporkan domain yang dibuka), manifest diabaikan.
        if ctp["legacy"]:
            _legacy_all_domains_finding(facts, F)
    else:
        _manifest_cleartext_findings(facts, bool(nsc.get("found")), F)


def _legacy_only_finding(facts: dict, F: Findings) -> None:
    F.add(SRC_MANIFEST, "low", "confirmed", "MSTG-NETWORK-2", "HTTP polos hanya diizinkan di Android 6 ke bawah",
          "AndroidManifest + network_security_config",
          f"manifest mengizinkan cleartext, tapi NSC melarangnya; minSdk={facts.get('min_sdk') or '?'} < 24",
          "Set android:usesCleartextTraffic=\"false\" supaya HP Android 6 ke bawah ikut terlindungi, "
          "atau naikkan minSdk ke 24.", cwe="CWE-319", tags=["network"],
          why=("Severity low: mulai Android 7 (API 24) network_security_config menimpa usesCleartextTraffic, "
               "dan NSC app ini melarang HTTP polos. Celahnya tinggal di HP Android 6 ke bawah yang masih bisa "
               "memasang app ini, yang jumlahnya sudah sangat sedikit."),
          impact="Di HP Android 6 ke bawah, data yang lewat HTTP bisa disadap atau diubah di jaringan yang sama.")


def _legacy_all_domains_finding(facts: dict, F: Findings) -> None:
    F.add(SRC_MANIFEST, "low", "confirmed", "MSTG-NETWORK-2", "HTTP polos ke semua domain di Android 6 ke bawah",
          "AndroidManifest + network_security_config",
          f"manifest mengizinkan cleartext untuk semua domain; NSC hanya berlaku mulai Android 7; "
          f"minSdk={facts.get('min_sdk') or '?'} < 24",
          "Set android:usesCleartextTraffic=\"false\" supaya HP Android 6 ke bawah ikut terlindungi, "
          "atau naikkan minSdk ke 24.", cwe="CWE-319", tags=["network"],
          why=("Severity low: di Android 7 ke atas izin HTTP polos mengikuti network_security_config "
               "(dilaporkan terpisah). Izin ke semua domain dari manifest tinggal berlaku di HP Android 6 "
               "ke bawah yang masih bisa memasang app ini, yang jumlahnya sudah sangat sedikit."),
          impact="Di HP Android 6 ke bawah, data ke domain mana pun yang lewat HTTP bisa disadap atau diubah.")


def _manifest_cleartext_findings(facts: dict, nsc_found: bool, F: Findings) -> None:
    """Cleartext dari atribut manifest atau default targetSdk (NSC tidak membuka domain apa pun)."""
    ct_attr = facts.get("cleartext_attr")   # "true"/"false"/None(absen)
    tsdk = facts.get("target_sdk") or 0
    if ct_attr == "true" and not nsc_found:
        F.add(SRC_MANIFEST, "high", "confirmed", "MSTG-NETWORK-2", "Lalu lintas HTTP polos diizinkan (bisa disadap)",
              "AndroidManifest (usesCleartextTraffic=true)", 'android:usesCleartextTraffic="true"',
              "Matikan cleartext; paksa HTTPS via network_security_config.", cwe="CWE-319", tags=["network"], cvss="CLEARTEXT",
              why=("Severity high: manifest mengizinkan HTTP polos untuk semua domain, jadi data bisa disadap atau diubah di jaringan (MITM). "
                  "Bukan medium: terbukti dari konfigurasi (confirmed) dan berlaku global, bukan dugaan. "
                  "Catatan: app yang sengaja untuk server lokal/LAN tetap terdampak saat dipakai di WiFi publik."),
              impact="Penyerang di WiFi/jaringan yang sama bisa membaca & mengubah data yang dikirim app (login, data pesanan) karena tidak terenkripsi.")
    elif ct_attr is None and 0 < tsdk < CLEARTEXT_DEFAULT_OFF_SDK:
        F.add(SRC_MANIFEST, "high", "suspected", "MSTG-NETWORK-2", "HTTP polos mungkin diizinkan (default targetSdk<28)",
              "AndroidManifest", f"usesCleartextTraffic tak di-set & targetSdk={tsdk} → default mengizinkan cleartext",
              "Naikkan targetSdk ke >=28 atau set network_security_config yang melarang cleartext.", cwe="CWE-319", tags=["network"],
              cvss="CLEARTEXT",
              why=("Severity high (suspected): pada targetSdk<28 Android mengizinkan HTTP polos ke semua domain secara default; "
                  "dampaknya sama dengan cleartext yang diizinkan eksplisit (CVSS 7.6). "
                  "Bukan medium: izin bawaan tetap izin, data yang lewat HTTP bisa dibaca dan diubah di jaringan. "
                  "Tetap suspected karena statik belum tentu melihat endpoint HTTP yang benar-benar dipakai."),
              impact="Bila ada endpoint HTTP, datanya terkirim tanpa enkripsi dan bisa disadap/diubah di jaringan yang sama.")
    elif nsc_found and 0 < tsdk < CLEARTEXT_DEFAULT_OFF_SDK:   # NSC ada tapi base-config tak menulis atribut cleartext
        F.add(SRC_MANIFEST, "high", "suspected", "MSTG-NETWORK-2", "HTTP polos mungkin diizinkan (NSC ikut default targetSdk<28)",
              "AndroidManifest + network_security_config",
              f"network_security_config tanpa cleartextTrafficPermitted & targetSdk={tsdk} → default mengizinkan cleartext "
              f"(usesCleartextTraffic={ct_attr or 'tak di-set'} diabaikan di Android 7+)",
              "Tulis cleartextTrafficPermitted=\"false\" di base-config network_security_config, atau naikkan targetSdk ke >=28.",
              cwe="CWE-319", tags=["network"], cvss="CLEARTEXT",
              why=("Severity high (suspected): mulai Android 7, network_security_config menimpa usesCleartextTraffic. "
                   "Base-config app ini tidak menulis cleartextTrafficPermitted, jadi ikut default targetSdk<28 yang "
                   "mengizinkan HTTP polos ke semua domain (CVSS 7.6). Setelan usesCleartextTraffic di manifest tidak menolong. "
                   "Bukan medium: izin bawaan tetap izin, data yang lewat HTTP bisa dibaca dan diubah di jaringan. "
                   "Tetap suspected karena statik belum tentu melihat endpoint HTTP yang benar-benar dipakai."),
              impact="Bila ada endpoint HTTP, datanya terkirim tanpa enkripsi dan bisa disadap/diubah di jaringan yang sama.")
    else:
        _unknown_sdk_cleartext_finding(ct_attr, tsdk, nsc_found, F)


def _unknown_sdk_cleartext_finding(ct_attr: str | None, tsdk: int, nsc_found: bool, F: Findings) -> None:
    if not ((ct_attr is None or nsc_found) and tsdk == 0):   # P4: targetSdk tak terbaca → jangan diam, tandai konservatif
        return
    F.add(SRC_MANIFEST, "low", "needs-dynamic", "MSTG-NETWORK-2", "Status cleartext tak dapat dipastikan (targetSdk tak terbaca)",
          "AndroidManifest", ("network_security_config tanpa atribut cleartext" if nsc_found else "usesCleartextTraffic absen")
          + " & targetSdk tak terbaca → default tak dapat dipastikan",
          "Set network_security_config yang eksplisit melarang cleartext.", cwe="CWE-319", tags=["network"],
          why="Severity low (needs-dynamic): tanpa targetSdk, default cleartext tak bisa disimpulkan statis.",
          impact="Bila default ternyata mengizinkan cleartext dan ada endpoint HTTP, data bisa disadap. Perlu dipastikan via konfigurasi/uji.")


def debuggable_finding(facts: dict, F: Findings) -> None:
    if facts.get("debuggable"):
        F.add(SRC_MANIFEST, "medium", "confirmed", "MSTG-CODE-2", "Aplikasi rilis masih dalam mode debug",
              "AndroidManifest (debuggable=true)", "android:debuggable=true",
              "Rilis dengan debuggable=false.", cwe="CWE-489", tags=["code"], cvss="DEBUGGABLE",
              why=("Severity medium: build rilis yang debuggable memungkinkan debugger disambungkan untuk membaca memori dan mengubah perilaku app. "
                  "Bukan high: debugger hanya bisa disambungkan lewat adb, jadi penyerang harus memegang HP korban secara fisik (CVSS 6.8); "
                  "malware di HP tidak bisa melakukannya. Bukan low: begitu tersambung, token dan data di memori terbuka penuh, "
                  "dan tidak ada alasan sah untuk rilis debuggable."),
              impact="Siapa pun yang memegang HP bisa menyambungkan debugger, membaca memori app, dan mengambil token/data saat app berjalan.")


def backup_findings(facts: dict, F: Findings) -> None:
    tsdk = facts.get("target_sdk") or 0
    backup_attr = facts.get("allow_backup_attr")  # "true"/"false"/None(absen → default AKTIF)
    backup_on = backup_attr in ("true", None)
    # Perilaku Android 12 (adb backup tanpa data app) hanya berlaku di HP Android 12+ untuk app targetSdk 31+.
    # App yang masih bisa dipasang di Android 11- (minSdk < 31) tetap bisa di-backup di HP lama itu.
    adb_excluded_on = tsdk >= ADB_BACKUP_EXCLUDED_SDK
    min_sdk = facts.get("min_sdk") or 0
    if backup_on and adb_excluded_on and min_sdk >= ADB_BACKUP_EXCLUDED_SDK:
        F.add(SRC_MANIFEST, "info", "confirmed", "MSTG-STORAGE-8",
              "Backup aktif, tapi data app tidak ikut adb backup (min & targetSdk 31+)",
              "AndroidManifest", f"allowBackup={backup_attr or 'absen (default aktif)'}, minSdk={min_sdk}, targetSdk={tsdk}",
              "Opsional: set allowBackup=false atau dataExtractionRules bila data tak boleh ikut backup cloud.",
              cwe="CWE-530", tags=["storage"],
              why=("Severity info: app hanya bisa dipasang di Android 12+ dan menarget API 31+, jadi `adb backup` tidak "
                  "membawa data app. Backup cloud Google tetap terenkripsi dan terikat akun user."))
    elif backup_on:
        _backup_enabled_finding(backup_attr, tsdk, min_sdk, F)


def _backup_enabled_finding(backup_attr: str | None, tsdk: int, min_sdk: int, F: Findings) -> None:
    """allowBackup aktif (eksplisit atau default) dan adb backup masih membawa data app di sebagian HP."""
    adb_excluded_on = tsdk >= ADB_BACKUP_EXCLUDED_SDK
    explicit = backup_attr == "true"
    cond = (f"hanya di HP Android 11 ke bawah (targetSdk {tsdk} membuat Android 12+ tidak menyertakan data app)"
            if adb_excluded_on else f"di semua versi Android (targetSdk {tsdk or '?'} di bawah 31)")
    F.add(SRC_MANIFEST, "medium", "confirmed" if explicit else "suspected", "MSTG-STORAGE-8",
          "Data app bisa di-backup & diekstrak (allowBackup aktif)" if explicit
          else "allowBackup tidak di-set — default platform AKTIF",
          "AndroidManifest", ('android:allowBackup="true"' if explicit
                              else "atribut android:allowBackup absen → default = true (backup aktif)")
          + f", minSdk={min_sdk or '?'}, targetSdk={tsdk or '?'}",
          "Set android:allowBackup=\"false\" secara eksplisit untuk data sensitif.",
          cwe="CWE-530", tags=["storage"], cvss="ALLOW_BACKUP_OLD_ANDROID" if adb_excluded_on else "ALLOW_BACKUP",
          why=(("Severity medium: data privat app bisa ditarik lewat adb backup tanpa root, " if explicit else
                "Severity medium: atribut tidak di-set, jadi Android mengaktifkan backup secara default; data bisa ditarik lewat adb backup, ")
               + cond + ". Bukan high: butuh HP korban secara fisik dan hanya membaca data, tidak mengubah. "
               "Bukan low: isi data privat seperti token dan cache bisa keluar utuh."),
          impact="Lewat `adb backup` (tanpa root), isi data app bisa ditarik ke komputer dan dibaca, termasuk data yang dikira privat.")


def signing_findings(facts: dict, F: Findings) -> None:
    if facts.get("sig_v1") and not (facts.get("sig_v2") or facts.get("sig_v3")):
        F.add(SRC_MANIFEST, "high", "confirmed", "MSTG-CODE-1", "Tanda tangan APK lawas saja (v1) — rawan disisipi",
              "META-INF", "v1-only signing", "Aktifkan signing v2/v3, nonaktifkan v1.",
              cwe="CWE-693", tags=["integrity"], cvss="JANUS",
              why=("Severity high: tanda tangan v1 saja rentan Janus (CVE-2017-13156), APK bisa disisipi tanpa merusak tanda tangan (CVSS 7.5). "
                  "Bukan critical: hanya berhasil di Android 5.0 sampai 8.0 yang belum ditambal, dan korban harus memasang APK palsu sendiri. "
                  "Bukan medium: begitu terpasang, kode sisipan berjalan sebagai app asli dengan seluruh data dan izinnya."),
              impact="APK bisa disisipi kode jahat tanpa merusak tanda tangannya (celah Janus), lalu dipasang ke korban seolah-olah aplikasi asli.")
    if DEBUG_CERT_CN in (facts.get("signer_cns") or []):
        F.add(SRC_MANIFEST, "high", "confirmed", "MSTG-CODE-1", "APK di-sign dengan kunci debug, bukan kunci rilis",
              "META-INF (sertifikat penanda tangan)", f'CN="{DEBUG_CERT_CN}" (sertifikat debug bawaan Android SDK)',
              "Buat keystore rilis (keytool), set signingConfigs.release di android/app/build.gradle, lalu build ulang. "
              "Simpan keystore + password di luar repo.", cwe="CWE-321", tags=["integrity"], cvss="DEBUG_SIGNED",
              why=("Severity high: APK ditandatangani kunci debug yang dibuat otomatis oleh Android SDK di laptop "
                   "developer, tersimpan tanpa perlindungan dengan password bawaan `android` (CVSS 7.5). "
                   "Bukan critical: penyerang harus lebih dulu mendapat file keystore itu, dan korban harus memasang "
                   "update palsunya. Bukan medium: begitu kunci didapat, update palsu diterima HP sebagai app yang sama "
                   "dan mewarisi seluruh data serta izinnya. Dicek dari sertifikat APK, bukan dari build.gradle: "
                   "konfigurasi gradle sering tak sama dengan APK yang benar-benar dirilis."),
              impact="Siapa pun yang memegang file debug.keystore developer bisa menerbitkan versi palsu app ini yang "
                     "terpasang sebagai update resmi (di luar Play Store) dan membaca seluruh data app. Play Store juga "
                     "menolak APK berkunci debug, jadi ini tanda build yang belum siap rilis.",
              detail="CN penanda tangan: " + ", ".join(facts.get("signer_cns") or []), highlight=[DEBUG_CERT_CN])


def nsc_findings(facts: dict, F: Findings) -> None:
    nsc = facts.get("nsc") or {}
    nsc_loopback_only = cleartext_policy(facts)["loopback_only"]
    ct_domains = nsc.get("cleartext_domains")
    if nsc.get("trust_user_ca"):
        F.add(SRC_MANIFEST, "high", "confirmed", "MSTG-NETWORK-3", "App memercayai sertifikat yang dipasang pengguna (user CA)",
              "network_security_config.xml", '<certificates src="user"/> di trust-anchors',
              "Hapus trust user-CA untuk koneksi sensitif; andalkan system CA + certificate pinning.",
              cwe="CWE-295", tags=["network"], cvss="USER_CA",
              why=("Severity high: app memercayai sertifikat yang dipasang pengguna, jadi trafik HTTPS bisa disadap lewat proxy (CVSS 7.2). "
                  "Bukan critical: penyerang harus satu jaringan dan korban harus memasang sertifikatnya (dibujuk, MDM, atau akses fisik). "
                  "Bukan medium: setelah itu seluruh trafik HTTPS app, termasuk login dan token, terbaca dan bisa diubah."),
              impact="Sertifikat proxy yang dipasang di HP (mis. untuk menyadap, atau oleh malware) akan dipercaya app — MITM & pembacaan trafik HTTPS jadi mudah tanpa perlu membongkar pinning.",
              detail=nsc.get("raw", ""), highlight=['src="user"'])
    if nsc.get("cleartext_permitted") and nsc_loopback_only:
        F.add(SRC_MANIFEST, "info", "confirmed", "MSTG-NETWORK-2", "HTTP polos hanya diizinkan ke localhost (tidak keluar HP)",
              "network_security_config.xml", "cleartext untuk: " + ", ".join(ct_domains),
              "Tidak perlu tindakan selama daftar domain cleartext hanya localhost/127.0.0.1.", cwe="CWE-319", tags=["network"],
              why="Severity info: izin HTTP polos dibatasi ke alamat loopback (layanan di HP itu sendiri). "
                  "Trafiknya tidak lewat jaringan, jadi tidak bisa disadap dari WiFi.",
              detail=nsc.get("raw", ""), highlight=['cleartextTrafficPermitted="true"'])
    elif nsc.get("cleartext_permitted"):
        F.add(SRC_MANIFEST, "high", "confirmed", "MSTG-NETWORK-2", "network_security_config mengizinkan HTTP polos",
              "network_security_config.xml", 'cleartextTrafficPermitted="true"',
              "Set cleartextTrafficPermitted=false; paksa HTTPS.", cwe="CWE-319", tags=["network"], cvss="CLEARTEXT",
              why=("Severity high: network_security_config sengaja membuka HTTP polos ke server (global atau domain tertentu), terbukti dari konfigurasi. "
                  "Bukan medium: ini keputusan eksplisit, bukan default, dan data ke domain itu lewat tanpa enkripsi. "
                  "Izin yang hanya ke localhost dipisah jadi info."),
              impact="Untuk domain yang diizinkan, data app dikirim tanpa enkripsi — bisa dibaca/diubah siapa pun di jaringan yang sama.",
              detail=nsc.get("raw", ""), highlight=['cleartextTrafficPermitted="true"'])


def deeplink_findings(facts: dict, F: Findings) -> None:
    deeplinks = facts.get("deeplinks") or []
    custom_dl = [d for d in deeplinks if d["scheme"] not in ("http", "https")]
    web_dl = [d for d in deeplinks if d["scheme"] in ("http", "https") and not d["autoverify"]]
    if custom_dl:
        _custom_deeplink_finding(custom_dl, deeplinks, F)
    if web_dl:
        _web_deeplink_finding(web_dl, deeplinks, F)


def _custom_deeplink_finding(custom_dl: list[dict], deeplinks: list[dict], F: Findings) -> None:
    shown = ", ".join(sorted({d["scheme"] + "://" + (d["host"] or "*") for d in custom_dl}))
    F.add(SRC_MANIFEST, "low", "suspected", "MSTG-PLATFORM-3", "Deeplink skema kustom bisa dipanggil app/web lain",
          "AndroidManifest (intent-filter VIEW+BROWSABLE)", f"skema kustom: {shown}",
          "Validasi semua parameter deeplink; jangan jalankan aksi sensitif tanpa autentikasi ulang.",
          cwe="CWE-939", tags=["platform"],
          why="Severity low: deeplink BROWSABLE bisa dipicu dari web/app lain; dampak tergantung aksi di baliknya.",
          impact="Aplikasi atau halaman web lain bisa membuka app ini lewat link tsb dan mengirim parameter pilihan mereka — kalau ada aksi sensitif (buka halaman, kirim data) tanpa cek ulang, bisa disalahgunakan.",
          detail=_deeplink_detail(deeplinks),
          highlight=sorted({d["scheme"] for d in custom_dl}))


def _web_deeplink_finding(web_dl: list[dict], deeplinks: list[dict], F: Findings) -> None:
    shown = ", ".join(sorted({(d["host"] or "*") for d in web_dl}))
    F.add(SRC_MANIFEST, "low", "suspected", "MSTG-PLATFORM-3", "App Links http(s) tanpa android:autoVerify",
          "AndroidManifest (intent-filter VIEW+BROWSABLE)", f"host tanpa autoVerify: {shown}",
          "Set android:autoVerify=\"true\" + host assetlinks.json, agar link tak bisa dibajak app lain.",
          cwe="CWE-939", tags=["platform"],
          why="Severity low: tanpa autoVerify, link http(s) ini bisa diklaim app lain (disambiguasi) / dibajak.",
          impact="Aplikasi lain bisa mendaftar untuk menangani link yang sama; saat pengguna membuka link resmi, app jahat bisa muncul sebagai pilihan dan membajak alurnya.",
          detail=_deeplink_detail(deeplinks),
          highlight=[d["host"] for d in web_dl if d["host"]])


def min_sdk_finding(facts: dict, F: Findings) -> None:
    if 0 < (facts.get("min_sdk") or 0) <= OLD_ANDROID_MIN_SDK:
        F.add(SRC_MANIFEST, "low", "confirmed", "MSTG-RESILIENCE-1",
              f"minSdk {facts['min_sdk']} — bisa dipasang di Android lama",
              "AndroidManifest", f"minSdk={facts['min_sdk']}, targetSdk={facts.get('target_sdk')}",
              "Naikkan minSdk bila basis pengguna memungkinkan.", cwe="CWE-919", tags=["platform"],
              why="Severity low: makin rendah minSdk, makin banyak versi OS tak ter-patch yang bisa menjalankan app.",
              impact="App masih bisa dipasang di Android lama (mis. 7.0) yang sudah tak dapat update keamanan, jadi kerentanan OS lama ikut membahayakan pengguna app ini.")


def exported_findings(facts: dict, F: Findings) -> None:
    guards = facts.get("exported_guard") or {}
    for comp in facts.get("exported", []):
        g = guards.get(comp, {})
        if g.get("tag") == "provider":
            continue  # ditangani aturan provider khusus di bawah
        block = facts.get("exported_xml", {}).get(comp, "")
        _component_finding(comp, g, block, F)


def _component_finding(comp: str, g: dict, block: str, F: Findings) -> None:
    """Satu komponen ter-ekspor selain provider: bawaan framework, berizin, widget, atau buatan app."""
    perm = g.get("permission")
    implicit = g.get("implicit")
    is_framework = comp.startswith(("androidx.", "com.google.android.", "io.flutter."))
    if is_framework:  # peredam noise: bawaan framework, bukan attack surface kustom
        F.add(SRC_MANIFEST, "info", "confirmed", "MSTG-PLATFORM-1", "Komponen diekspor bawaan (framework) — wajar",
              comp, f"exported (framework androidx): {comp}",
              "Normal untuk komponen framework; verifikasi tak ada handler data kustom di dalamnya.",
              cwe="CWE-926", tags=["platform"],
              why="Severity info: komponen framework bawaan — wajar diekspor, bukan permukaan serangan kustom.",
              impact="Praktis tak ada — komponen standar. Tetap pastikan tak ada parameter dari luar yang diproses tanpa divalidasi.",
              detail=block, highlight=['exported="true"', comp])
    elif perm:  # ter-ekspor TAPI dijaga permission → permukaan terbatas (fix FP CTO)
        F.add(SRC_MANIFEST, "info", "confirmed", "MSTG-PLATFORM-1", "Komponen diekspor tapi dilindungi permission",
              comp, f"exported, android:permission={perm}",
              "Pastikan level permission tepat (signature/privileged untuk internal).", cwe="CWE-926", tags=["platform"],
              why="Severity info: ter-ekspor tapi hanya bisa dipicu pemegang permission → permukaan serangan terbatas.",
              impact="Hanya aplikasi yang diberi permission ini yang bisa memanggil komponen. Risiko nyata hanya bila permission bukan signature/privileged sehingga app lain bisa mendapatkannya.",
              detail=block, highlight=['exported="true"', "android:permission", comp])
    elif _is_plain_widget(g.get("tag"), block):
        F.add(SRC_MANIFEST, "low", "suspected", "MSTG-PLATFORM-1", "Widget layar depan diekspor (wajib agar launcher bisa memakainya)",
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
        F.add(SRC_MANIFEST, "medium", "suspected", "MSTG-PLATFORM-1", "Komponen app bisa dipanggil aplikasi lain",
              comp, f"exported component{note}: {comp}",
              "Set exported=false bila tak perlu; lindungi dengan permission.", cwe="CWE-926", tags=["platform"],
              cvss="EXPORTED_COMPONENT",
              why=("Severity medium: komponen buatan app diekspor tanpa permission, jadi app lain bisa memanggilnya langsung. "
                  "Bukan high: dampaknya tergantung apa yang dikerjakan komponen itu, yang tidak terlihat dari manifest. "
                  "Bukan low: komponen kustom sering memproses data dari intent tanpa validasi."
                  + (" Terekspor secara implisit (mudah terlewat)." if implicit else "")),
              impact="Aplikasi lain (termasuk yang jahat) di HP yang sama bisa memanggil komponen ini langsung dan memicu aksinya tanpa melewati alur/izin normal app.",
              detail=block, highlight=['exported="true"', comp])


def provider_findings(facts: dict, F: Findings) -> None:
    # P2: content provider ter-ekspor (akses data antar-app)
    for pv in facts.get("providers", []):
        name = pv["name"]
        block = facts.get("exported_xml", {}).get(name, "")
        _provider_finding(pv, name, block, F)


def _provider_finding(pv: dict, name: str, block: str, F: Findings) -> None:
    if name.startswith(("androidx.", "com.google.")) or pv.get("permission"):
        F.add(SRC_MANIFEST, "info", "confirmed", "MSTG-PLATFORM-2", "Content provider diekspor (bawaan / dilindungi permission)",
              name, f"provider exported, {'android:permission=' + pv['permission'] if pv.get('permission') else 'komponen framework'}",
              "Wajar bila framework atau dijaga permission; pastikan tak meng-expose data sensitif.",
              cwe="CWE-926", tags=["platform"],
              why="Severity info: provider framework atau dijaga permission → permukaan serangan terbatas.",
              impact="Akses terbatas pada pemegang permission / komponen standar — risiko nyata hanya bila permission lemah atau provider memetakan data sensitif.",
              detail=block, highlight=['exported="true"', "grantUriPermissions", name])
    elif name in LIB_PROVIDERS:
        lib, why, impact, fix = LIB_PROVIDERS[name]
        F.add(SRC_MANIFEST, "medium", "suspected", "MSTG-PLATFORM-2", f"Content provider dari library {lib} diekspor tanpa proteksi",
              name, f"provider exported{' + grantUriPermissions' if pv.get('grant') else ''}, tanpa permission (bawaan {lib})",
              fix, cwe="CWE-926", tags=["platform", "storage"], why=why, impact=impact, cvss="LIB_PROVIDER",
              detail=block, highlight=['exported="true"', "grantUriPermissions", name])
    else:
        sev = "high" if pv.get("grant") else "medium"
        F.add(SRC_MANIFEST, sev, "suspected", "MSTG-PLATFORM-2", "Content provider diekspor tanpa proteksi",
              name, f"provider exported{' + grantUriPermissions' if pv.get('grant') else ''}, tanpa permission",
              "Set exported=false; bila perlu berbagi, batasi dengan permission + path-permission & validasi URI.",
              cwe="CWE-926", tags=["platform", "storage"],
              cvss="PROVIDER_GRANT" if pv.get("grant") else "PROVIDER_OPEN",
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


def permission_findings(facts: dict, F: Findings) -> None:
    all_perms = facts.get("permissions", [])
    dang = [DANGEROUS[p] for p in all_perms if p in DANGEROUS]
    if dang:
        F.add(SRC_MANIFEST, "info", "confirmed", "MSTG-PLATFORM-3", "Izin sensitif diminta",
              "AndroidManifest", "; ".join(dang),
              "Pastikan tiap izin dibutuhkan alur bisnis (least privilege); minta runtime saat fitur dipakai.", tags=["privacy"],
              why="Severity info: daftar izin saja belum tentu masalah; jadi catatan untuk cek least-privilege.",
              impact="Kalau ada izin yang sebenarnya tak dipakai fitur apa pun, itu memperbesar data/akses yang bisa disalahgunakan bila app atau akun diretas.",
              detail="\n".join(all_perms), highlight=[p for p in all_perms if p in DANGEROUS])
    if "android.permission.WRITE_EXTERNAL_STORAGE" in all_perms:
        _write_external_finding(facts, all_perms, F)


def _write_external_finding(facts: dict, all_perms: list[str], F: Findings) -> None:
    tsdk = facts.get("target_sdk") or 0
    # scoped storage dipaksa bila app tak bisa jalan di Android <=9 dan targetSdk >= 30
    no_effect = (facts.get("min_sdk") or 0) >= SCOPED_STORAGE_MIN_SDK and tsdk >= SCOPED_STORAGE_TARGET_SDK
    F.add(SRC_MANIFEST, "info" if no_effect else "low", "confirmed" if no_effect else "suspected", "MSTG-STORAGE-2",
          "Izin tulis penyimpanan bersama diminta" + (" (tidak berpengaruh di app ini)" if no_effect else " (berisiko di Android 9 ke bawah)"),
          "AndroidManifest", f"WRITE_EXTERNAL_STORAGE diminta, minSdk={facts.get('min_sdk') or '?'}, targetSdk={tsdk}",
          "Hapus izin bila tak perlu; pakai scoped storage / penyimpanan internal.", cwe="CWE-276", tags=["storage"],
          cvss=None if no_effect else "WRITE_EXTERNAL",
          why=("Severity info: minSdk 29+ dan targetSdk 30+ berarti scoped storage selalu berlaku, izin ini tidak "
               "memberi akses penyimpanan bersama (developer.android.com/training/data-storage)." if no_effect else
               "Severity low (CVSS 2.1): file app di penyimpanan bersama bisa dibaca atau ditukar app lain, tapi hanya "
               "di HP Android 9 ke bawah. Di Android 10+ scoped storage membuat izin ini praktis tak berlaku."),
          **({} if no_effect else {"impact": "Di HP lama, file yang app tulis di penyimpanan bersama bisa dibaca atau "
                                              "diganti app lain sebelum app memakainya."}),
          detail="\n".join(all_perms), highlight=["android.permission.WRITE_EXTERNAL_STORAGE"])
