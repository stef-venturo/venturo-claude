"""Generate executive corporate-styled Markdown, JSON, HTML, and PDF pentest reports."""

from __future__ import annotations

import html
import json
import os
import platform
import re
import shutil
import subprocess
import sys
from datetime import datetime
from pathlib import Path
from typing import List, Optional, Tuple
from urllib.parse import urlsplit

from .common import Finding, ScanSummary, group_discovered_endpoints


def _app_display_name(summary: ScanSummary) -> str:
    return (
        summary.app_name.strip()
        or (Path(summary.target_path).stem if summary.target_path else "")
        or summary.package_name.strip()
        or "Aplikasi Mobile"
    )


def _framework_display(summary: ScanSummary) -> str:
    if summary.metadata.get("scan_mode") in ("http-coverage", "runtime-log"):
        return summary.metadata.get("framework") or "Belum diketahui"
    return "Flutter" if summary.is_flutter else "Native"


def _classify_server_role(url: str) -> str:
    low = url.lower()
    if "sentry" in low:
        return "Pelaporan Error & Crash (Sentry)"
    if "firebase" in low:
        return "Backend / Layanan Firebase"
    if "googleapis.com" in low or "google.com" in low:
        return "Layanan / SDK Google"
    if "github.com" in low or "googlesource" in low or "tensorflow.org" in low:
        return "Referensi / Library Eksternal"
    return "API Backend Aplikasi"


def load_summary_from_json(json_path: Path) -> Tuple[ScanSummary, Optional[dict]]:
    """Reconstruct ScanSummary and optional precomputed core_profile from report JSON."""
    payload = json.loads(Path(json_path).read_text(encoding="utf-8"))
    findings: List[Finding] = []
    for raw in payload.get("findings") or []:
        findings.append(
            Finding(
                rule_id=str(raw.get("rule_id") or ""),
                title=str(raw.get("title") or ""),
                severity=str(raw.get("severity") or "INFO"),
                masvs=str(raw.get("masvs") or ""),
                location=str(raw.get("location") or "-"),
                description=str(raw.get("description") or ""),
                evidence=str(raw.get("evidence") or ""),
                recommendation=str(raw.get("recommendation") or ""),
                code_snippet=str(raw.get("code_snippet") or ""),
            )
        )

    summary = ScanSummary(
        platform=str(payload.get("platform") or "android"),
        target_path=str(payload.get("target_path") or ""),
        app_name=str(payload.get("app_name") or ""),
        package_name=str(payload.get("package_name") or ""),
        version=str(payload.get("version") or ""),
        is_flutter=bool(payload.get("is_flutter", False)),
        findings=findings,
        discovered_urls=list(payload.get("discovered_urls") or []),
        flutter_signals=list(payload.get("flutter_signals") or []),
        tools_used=list(payload.get("tools_used") or []),
        tools_missing=list(payload.get("tools_missing") or []),
        metadata=dict(payload.get("metadata") or {}),
    )
    core_profile = payload.get("core_profile")
    return summary, core_profile if isinstance(core_profile, dict) else None


def _derive_core_profile(summary: ScanSummary) -> dict:
    """Distill technical metadata and Blutter/iOS Mach-O output into plain-language highlights."""
    meta = summary.metadata or {}
    blutter = meta.get("blutter_summary") or meta.get("ios_dart_summary") or {}

    capabilities: List[str] = list(blutter.get("security_capabilities") or [])
    lower_sig = "\n".join(summary.flutter_signals).lower()

    if not capabilities:
        if "ssl_verify" in lower_sig or "pinning" in lower_sig or "cert_fingerprint" in lower_sig:
            capabilities.append("SSL Pinning")
        if "fluttersecurestorage" in lower_sig:
            extras = []
            if "encryptedsharedpreferences" in lower_sig:
                extras.append("encryptedSharedPreferences")
            if "aes_gcm" in lower_sig:
                extras.append("AES_GCM")
            suffix = f" ({', '.join(extras)})" if extras else ""
            capabilities.append(f"Secure Storage (FlutterSecureStorage{suffix})")
        if "freerasp" in lower_sig or "talsec" in lower_sig or "jailbreak" in lower_sig:
            capabilities.append("Anti-Tamper / RASP (freeRASP / Talsec)")
        if "bearer " in lower_sig:
            capabilities.append("Bearer Token Authentication")

    positives: List[Tuple[str, str]] = []
    if any("SSL Pinning" in c for c in capabilities):
        positives.append(
            (
                "Koneksi Server Terlindungi (SSL Pinning)",
                "Aplikasi memvalidasi sertifikat server agar lalu lintas data tidak mudah disadap.",
            )
        )
    if any("Secure Storage" in c or "FlutterSecureStorage" in c for c in capabilities):
        positives.append(
            (
                "Penyimpanan Data Lokal Terenkripsi",
                "Data sensitif lokal memakai FlutterSecureStorage dengan enkripsi AES-GCM.",
            )
        )
    if any("RASP" in c or "freeRASP" in c for c in capabilities):
        positives.append(
            (
                "Proteksi Anti-Pembajakan Aktif (freeRASP)",
                "Aplikasi dilengkapi deteksi perangkat root, emulator, dan modifikasi runtime.",
            )
        )
    if blutter.get("dart_obfuscated"):
        positives.append(
            (
                "Kode Aplikasi Sudah Diacak (Obfuscation)",
                "Nama fungsi dan class internal Dart sudah disamarkan agar sulit dibaca pihak luar.",
            )
        )
    signing = meta.get("signing_schemes") or meta.get("signing_schemes_heuristic") or {}
    if summary.platform == "android" and (signing.get("v2_or_v3_block") or signing.get("v2") or signing.get("v3")):
        positives.append(
            (
                "Tanda Tangan Paket Modern (APK v2/v3)",
                "File APK sudah dilindungi skema signature modern terhadap modifikasi paket.",
            )
        )
    if summary.platform == "android" and not meta.get("deep_links"):
        positives.append(
            (
                "Tidak Ada Deep Link Terbuka",
                "Tidak ditemukan custom URL scheme/deep link yang rawan disalahgunakan aplikasi lain.",
            )
        )

    if blutter.get("asm_file_count"):
        obf_label = "Aktif" if blutter.get("dart_obfuscated") else "Tidak / Parsial"
        capabilities.append(f"Dart Obfuscation: {obf_label} ({blutter['asm_file_count']} file)")

    counts = summary.counts_by_severity()
    if counts["HIGH"] > 0:
        verdict = {
            "level": "high",
            "label": "Perlu Perbaikan Segera",
            "summary": (
                f"Ditemukan {counts['HIGH']} temuan risiko tinggi dan {counts['MEDIUM']} risiko sedang "
                "yang perlu ditangani sebelum rilis."
            ),
        }
    elif counts["MEDIUM"] > 0:
        verdict = {
            "level": "medium",
            "label": "Cukup Baik — Perlu Tindak Lanjut Ringan",
            "summary": (
                f"Tidak ditemukan celah risiko tinggi pada paket aplikasi. Terdapat {counts['MEDIUM']} poin "
                "risiko sedang yang perlu diverifikasi dan ditindaklanjuti."
            ),
        }
    else:
        verdict = {
            "level": "good",
            "label": "Baik — Tidak Ada Temuan Kritis",
            "summary": "Tidak ditemukan celah tinggi maupun sedang pada pemeriksaan statis paket aplikasi.",
        }

    next_actions: List[str] = []
    rule_ids = {f.rule_id for f in summary.findings}
    if "DYN-BROKEN-AUTH" in rule_ids or "DYN-IDOR-CANDIDATE" in rule_ids:
        next_actions.append(
            "Tim Backend (Prioritas Tinggi): Perketat pengecekan token login dan kepemilikan data (authorization/ownership) di API staging sebelum rilis."
        )
    if "DYN-FIREBASE-PUBLIC" in rule_ids:
        next_actions.append(
            "Tim Backend / Dev (Prioritas Tinggi): Segera kunci Security Rules Firebase Realtime Database agar tidak bisa diakses publik."
        )
    if "DYN-STORAGE-PLAINTEXT-JWT" in rule_ids or "DYN-STORAGE-PLAINTEXT-CRED" in rule_ids:
        next_actions.append(
            "Tim Mobile Dev (Prioritas Tinggi): Pindahkan token/kredensial dari SharedPreferences biasa ke FlutterSecureStorage / Keychain terenkripsi."
        )
    if "AND-PERM-EXT-STORAGE" in rule_ids:
        next_actions.append(
            "Tim Mobile Dev: Hapus izin WRITE_EXTERNAL_STORAGE jika tidak dipakai atau pindahkan ke penyimpanan privat aplikasi (scoped storage)."
        )
    if "FIREBASE-RTDB-FOUND" in rule_ids:
        next_actions.append(
            "Tim Backend / Dev: Pastikan aturan akses (Security Rules) Firebase Realtime Database tidak terbuka untuk publik."
        )
    if (
        "CRYPTO-WEAK-AES-CBC" in rule_ids
        or "SEMGREP:rules.android-aes-cbc-padding" in rule_ids
    ):
        next_actions.append(
            "Tim Mobile Dev: Pastikan mode enkripsi lama (AES-CBC) pada library penyimpanan tidak dipakai dan tetap memakai AES-GCM."
        )
    if summary.is_flutter and summary.platform == "android" and not any("SSL Pinning" in c for c in capabilities):
        next_actions.append(
            "Tim Mobile Dev: Pertimbangkan mengaktifkan SSL Pinning pada koneksi API utama untuk mencegah penyadapan lalu lintas."
        )
    if any("SSL Pinning" in c for c in capabilities) or any("RASP" in c for c in capabilities):
        next_actions.append(
            "Tim QA / Security (Tahap Lanjut): Siapkan build staging khusus QA agar pengujian trafik API (dynamic test) dapat berjalan tanpa terblokir proteksi anti-tamper/pinning."
        )
    if blutter.get("api_paths"):
        next_actions.append(
            f"Tahap Uji API (Dynamic): Lakukan uji hak akses (IDOR / autentikasi) pada {len(blutter['api_paths'])} endpoint API di lingkungan staging berizin."
        )
    if not next_actions:
        next_actions.append(
            "Tim QA / Security: Lanjutkan verifikasi endpoint dan otorisasi API di environment staging berizin."
        )

    return {
        "verdict": verdict,
        "positives": positives,
        "capabilities": capabilities,
        "api_paths": list(blutter.get("api_paths") or []),
        "app_routes": list(blutter.get("app_routes") or []),
        "asm_file_count": blutter.get("asm_file_count", 0),
        "dart_obfuscated": blutter.get("dart_obfuscated"),
        "frida_script_ready": bool(blutter.get("frida_script_ready")),
        "next_actions": next_actions,
    }


def _plain_finding_view(f) -> Tuple[str, str, str]:
    """Return (plain_title, plain_impact, plain_action) understandable by all audiences."""
    mapping = {
        "FIREBASE-RTDB-FOUND": (
            "Alamat Database Firebase Terlihat di Aplikasi",
            "Aplikasi terhubung ke Firebase Realtime Database. Alamatnya memang ada di aplikasi, tetapi jika izin di server Firebase belum dikunci, data berisiko bisa dibaca pihak luar.",
            "Cek pengaturan Security Rules di Firebase Console dan pastikan hanya pengguna berizin yang bisa membaca/menulis data.",
        ),
        "SEMGREP:rules.android-aes-cbc-padding": (
            "Penggunaan Mode Enkripsi Lama (AES-CBC) di Kode Android",
            "Ditemukan penggunaan kode enkripsi mode lama (AES-CBC dengan PKCS5/PKCS7) di komponen penyimpanan. Mode ini lebih lemah dibanding AES-GCM jika dipakai untuk mengenkripsi data sensitif.",
            "Pastikan penyimpanan data sensitif selalu memakai mode modern (AES-GCM / EncryptedSharedPreferences) dan tidak memakai mode AES-CBC.",
        ),
        "CRYPTO-WEAK-AES-CBC": (
            "Referensi Mode Enkripsi Lama (AES-CBC / PKCS7) Terdeteksi di Biner",
            "Ditemukan tanda penggunaan metode enkripsi lama (AES-CBC/PKCS7) di komponen aplikasi. Mode ini lebih lemah dibanding AES-GCM jika dipakai untuk mengenkripsi data sensitif.",
            "Pastikan data sensitif hanya dienkripsi memakai mode modern (AES-GCM atau ChaCha20-Poly1305) dan bukan fallback lama.",
        ),
        "AND-PERM-EXT-STORAGE": (
            "Izin Tulis Penyimpanan Eksternal Lama (WRITE_EXTERNAL_STORAGE)",
            "Aplikasi masih meminta izin menulis ke penyimpanan luar perangkat. Izin ini sudah usang sejak Android 10 dan berisiko membuat file lebih mudah diakses aplikasi lain.",
            "Hapus izin WRITE_EXTERNAL_STORAGE dari AndroidManifest jika tidak diperlukan, atau gunakan penyimpanan privat aplikasi (scoped storage).",
        ),
        "SEC-SENTRY-DSN": (
            "Konfigurasi Pelaporan Error Sentry Terpasang",
            "Aplikasi mengirim laporan error otomatis ke server Sentry. Perlu dipastikan log crash tidak ikut membawa data pribadi pengguna (PII) atau token login.",
            "Aktifkan filter penghapus data sensitif (PII scrubbing) sebelum laporan dikirim ke Sentry.",
        ),
        "SEC-PII-LOGGING": (
            "Indikasi Pencatatan Data Pengguna (PII) ke SDK Crash/Log",
            "Terdeteksi pemanggilan fungsi identitas pengguna pada SDK pelaporan crash (seperti Sentry atau Crashlytics). Jika berisi email, nomor telepon, atau ID sensitif tanpa penyamaran, data pribadi bisa terekam di log pihak ketiga.",
            "Hindari mengirim PII mentah ke telemetry/crash logger, gunakan ID anonim/hash dan aktifkan sendDefaultPii: false.",
        ),
        "NET-CLEARTEXT-URL": (
            "Terdapat Alamat Koneksi Tanpa Enkripsi (HTTP Biasa)",
            "Komunikasi lewat HTTP biasa tanpa TLS/HTTPS bisa dibaca atau diubah di jaringan publik.",
            "Pindahkan seluruh koneksi server aplikasi agar wajib memakai HTTPS.",
        ),
        "AND-JANUS-V1-ONLY": (
            "Tanda Tangan Paket APK Masih Memakai Versi Lama (v1)",
            "Skema signature v1 tanpa v2/v3 lebih rentan terhadap modifikasi file APK pada Android versi lama.",
            "Aktifkan skema penandatanganan APK v2 dan v3 saat proses build release.",
        ),
        "AND-MINSDK-OLD": (
            "Masih Mendukung Android Versi Lama (Android 7 / API 24)",
            "Aplikasi masih bisa dipasang di perangkat Android lama yang sudah tidak mendapat pembaruan keamanan dari Google.",
            "Jika seluruh pengguna sudah memakai Android 8 ke atas, pertimbangkan menaikkan batas minimum Android.",
        ),
        "SEC-FIREBASE-APIKEY": (
            "Kunci API Google / Firebase Terdeteksi (Normal, Perlu Pembatasan)",
            "Kunci ini memang wajar ada di aplikasi yang memakai layanan Google/Firebase, namun harus dibatasi agar tidak bisa dipakai aplikasi lain.",
            "Pastikan pembatasan aplikasi (Package Name + SHA-1 / Bundle ID) aktif di Google Cloud Console.",
        ),
        "AND-DEBUGGABLE": (
            "Mode Debug Masih Aktif di Aplikasi",
            "Aplikasi dibangun dalam mode debug sehingga pihak luar lebih mudah membongkar dan membaca memori aplikasi.",
            "Pastikan mode debug dimatikan (debuggable=false) sebelum aplikasi dirilis.",
        ),
        "AND-ALLOW-BACKUP": (
            "Data Aplikasi Bisa Di-backup Lewat Kabel USB (allowBackup)",
            "Pengaturan allowBackup masih aktif sehingga data lokal berpotensi disalin dari perangkat.",
            "Nonaktifkan allowBackup=false atau batasi data yang boleh di-backup.",
        ),
        "AND-NSC-CLEARTEXT": (
            "Network Security Config Mengizinkan Koneksi HTTP (Cleartext)",
            "Berkas network_security_config.xml mengizinkan lalu lintas HTTP tanpa enkripsi sehingga data rentan disadap di jaringan publik.",
            "Setel cleartextTrafficPermitted=\"false\" pada base-config dan gunakan HTTPS sepenuhnya untuk endpoint produksi.",
        ),
        "AND-NSC-USER-CA": (
            "Network Security Config Mempercayai Sertifikat User (User CA)",
            "Berkas network_security_config.xml mempercayai sertifikat CA buatan pengguna sehingga lalu lintas HTTPS lebih mudah diintersepsi lewat proxy pada rilis produksi.",
            "Hapus <certificates src=\"user\"/> dari konfigurasi rilis produksi (gunakan hanya untuk build debug).",
        ),
        "IOS-ATS-ARBITRARY-LOADS": (
            "Aplikasi iOS Mengizinkan Koneksi Tanpa Enkripsi (HTTP)",
            "Pengaturan App Transport Security (ATS) dimatikan sehingga koneksi berisiko disadap di jaringan publik.",
            "Aktifkan kembali ATS (NSAllowsArbitraryLoads = false) dan wajibkan HTTPS.",
        ),
        "IOS-ATS-WEB-ARBITRARY-LOADS": (
            "WebView iOS Mengizinkan Koneksi Tanpa Enkripsi (HTTP)",
            "Pengaturan NSAllowsArbitraryLoadsInWebContent aktif sehingga halaman WebView dapat memuat URL HTTP biasa yang rawan disadap.",
            "Matikan NSAllowsArbitraryLoadsInWebContent (set false) dan pastikan seluruh URL WebView memakai HTTPS.",
        ),
        "IOS-ATS-EXCEPTIONS": (
            "Pengecualian Keamanan Koneksi (NSExceptionDomains) di Info.plist",
            "Ada domain tertentu yang diberi pengecualian dari aturan enkripsi ATS standar Apple. Jika mengizinkan HTTP biasa, trafik ke domain tersebut berisiko disadap.",
            "Periksa daftar domain pada NSExceptionDomains dan hapus pengecualian HTTP jika server sudah mendukung HTTPS TLS 1.2+.",
        ),
        "IOS-FILE-SHARING-ENABLED": (
            "Berbagi File Lokal Aplikasi Aktif (UIFileSharingEnabled)",
            "Folder Documents aplikasi iOS terbuka untuk diakses lewat Finder, iTunes, atau aplikasi Files. Berisiko jika aplikasi menyimpan dokumen atau cache sensitif di folder tersebut.",
            "Matikan UIFileSharingEnabled dan LSSupportsOpeningDocumentsInPlace di Info.plist bila fitur ekspor file lewat Finder/Files tidak dibutuhkan.",
        ),
        "IOS-URL-SCHEMES": (
            "Custom URL Scheme Terdaftar di Aplikasi iOS",
            "Custom URL scheme bisa dipanggil oleh aplikasi lain di perangkat yang sama. Jika dipakai untuk callback login/OAuth tanpa validasi, berisiko dibajak aplikasi lain.",
            "Gunakan Universal Links (Associated Domains) untuk alur sensitif seperti login/OAuth dan validasi seluruh parameter yang masuk.",
        ),
        "IOS-NO-PIE": (
            "Proteksi Acak Memori (PIE / ASLR) Tidak Aktif di Binary iOS",
            "Binary utama iOS tidak dikompilasi dengan flag PIE sehingga alamat memorinya lebih mudah ditebak jika terjadi eksploitasi memori.",
            "Pastikan pengaturan Xcode Generate Position-Dependent Code diset ke NO pada build release.",
        ),
        "IOS-NO-STACK-CANARY": (
            "Proteksi Stack Canary Tidak Terdeteksi di Binary iOS",
            "Simbol pelindung stack overflow tidak terlihat pada binary utama iOS (umum terjadi bila stub native sangat minimal atau flag proteksi belum aktif).",
            "Pastikan flag proteksi stack compiler (-fstack-protector-strong / -fstack-protector-all) aktif bila ada kode C/Objective-C kustom.",
        ),
        "IOS-MINOS-OLD": (
            "Masih Mendukung iOS Versi Lama (MinimumOSVersion)",
            "Aplikasi masih dapat dipasang pada perangkat iOS versi lama yang sudah tidak mendapat pembaruan keamanan resmi dari Apple.",
            "Jika seluruh pengguna sudah memakai iOS 13 atau 14 ke atas, pertimbangkan menaikkan MinimumOSVersion di Xcode.",
        ),
        "IOS-GET-TASK-ALLOW": (
            "Aplikasi iOS Masih Memakai Build Debug (get-task-allow)",
            "Build iOS ini mengizinkan debugger menempel ke aplikasi; tidak boleh dipakai untuk rilis produksi.",
            "Gunakan profil distribusi/release saat build IPA untuk pengguna.",
        ),
        "IOS-NATIVE-SSL-BYPASS": (
            "Bypass Validasi Sertifikat SSL Terdeteksi di Kode Native iOS",
            "Di dalam biner aplikasi atau plugin native ditemukan method yang mengizinkan semua sertifikat HTTPS tanpa verifikasi. Koneksi rawan disadap di jaringan publik.",
            "Hapus fungsi bypass sertifikat tersebut dan gunakan validasi TLS standar OS atau SSL Pinning.",
        ),
        "IOS-NATIVE-UIWEBVIEW": (
            "Aplikasi atau Plugin iOS Masih Memakai UIWebView Usang",
            "UIWebView sudah ditinggalkan Apple dan memiliki isolasi keamanan lebih lemah dibanding WKWebView.",
            "Perbarui plugin terkait atau migrasikan tampilan web native dari UIWebView ke WKWebView.",
        ),
        "IOS-NATIVE-WEAK-CRYPTO": (
            "Algoritma Hash / Enkripsi Lemah (MD5 / SHA1 / ECB) di Plugin Native iOS",
            "Plugin native iOS mengimpor fungsi kriptografi lama (MD5, SHA1, atau mode ECB) yang tidak lagi aman untuk melindungi data sensitif atau token.",
            "Pastikan data sensitif dan verifikasi integritas memakai SHA-256+ serta mode enkripsi modern (AES-GCM).",
        ),
        "IOS-NATIVE-KEYCHAIN-ACCESSIBLE": (
            "Atribut Penyimpanan Keychain Terlalu Longgar (kSecAttrAccessibleAlways)",
            "Data di iOS Keychain disetel agar tetap dapat dibaca bahkan saat perangkat terkunci, sehingga lebih berisiko jika perangkat diakses fisik.",
            "Ubah atribut Keychain menjadi kSecAttrAccessibleWhenUnlockedThisDeviceOnly atau kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly.",
        ),
        "IOS-NATIVE-INSECURE-RANDOM": (
            "Generator Angka Acak Standar (rand/random) di Plugin Native iOS",
            "Fungsi acak C standar tidak aman secara kriptografis bila dipakai untuk membuat token, PIN, atau kunci enkripsi.",
            "Gunakan SecRandomCopyBytes atau CCRandomGenerateBytes untuk seluruh nilai acak sensitif.",
        ),
        "IOS-NATIVE-BANNED-API": (
            "Fungsi C Rawan Memory Corruption (strcpy / sprintf / gets) di Biner iOS",
            "Ditemukan fungsi manipulasi string C lama tanpa batas panjang yang berisiko memicu buffer overflow bila menerima input tidak tervalidasi.",
            "Ganti dengan fungsi berbatas panjang seperti strlcpy atau snprintf pada kode C/Objective-C kustom.",
        ),
        "FLUTTER-ENV-FILE": (
            "File Konfigurasi (.env) Ikut Terbawa ke Dalam Aplikasi",
            "Siapa pun yang membongkar file APK/IPA bisa membaca isi file .env tersebut.",
            "Jangan menyimpan password atau kunci rahasia server di dalam file .env aplikasi mobile.",
        ),
        "DYN-BROKEN-AUTH": (
            "Endpoint API Bisa Diakses Tanpa Login / Token (Broken Auth)",
            "Saat diuji ulang tanpa token login, server tetap mengembalikan data (HTTP 200). Pihak luar berisiko mengambil data tanpa akun.",
            "Wajibkan validasi token sesi di server untuk endpoint ini.",
        ),
        "DYN-IDOR-CANDIDATE": (
            "Akun Lain Bisa Membaca Data Milik Akun Berbeda (Indikasi IDOR)",
            "Request ber-ID milik Akun A tetap berhasil dibuka saat memakai token Akun B. Berisiko terjadi kebocoran data antar-pengguna.",
            "Tambahkan validasi kepemilikan data (ownership check) di server agar user hanya bisa melihat datanya sendiri.",
        ),
        "DYN-FIREBASE-PUBLIC": (
            "Database Firebase Terbuka untuk Umum (/.json)",
            "Saat diakses langsung lewat HTTPS, database Firebase mengembalikan data tanpa perlu login.",
            "Ubah Security Rules Firebase agar hanya pengguna terautentikasi yang diizinkan membaca/menulis data.",
        ),
        "DYN-STORAGE-PLAINTEXT-JWT": (
            "Token Login (JWT) Tersimpan Tanpa Enkripsi di Perangkat",
            "Saat aplikasi berjalan, token sesi tersimpan terbuka di penyimpanan lokal dan mudah dibaca bila perangkat diakses.",
            "Simpan seluruh token sesi hanya di FlutterSecureStorage (AES-GCM) atau iOS Keychain.",
        ),
        "DYN-STORAGE-PLAINTEXT-CRED": (
            "Kredensial Tersimpan Tanpa Enkripsi di SharedPreferences",
            "Password atau token tersimpan sebagai teks biasa di file XML perangkat.",
            "Ganti ke penyimpanan terenkripsi (FlutterSecureStorage / EncryptedSharedPreferences).",
        ),
        "DYN-CLEARTEXT-TRAFFIC": (
            "Aplikasi Mengirim Data API Lewat HTTP Tanpa Enkripsi",
            "Lalu lintas data ke server berjalan tanpa HTTPS sehingga bisa disadap di jaringan Wi-Fi publik.",
            "Aktifkan HTTPS TLS 1.2+ untuk seluruh endpoint backend.",
        ),
        "DYN-CORS-WILDCARD-CREDS": (
            "Server Mengizinkan Akses Lintas Domain Terlalu Longgar (CORS)",
            "Header Access-Control-Allow-Origin: * digabungkan dengan Allow-Credentials: true membuka celah akses lintas situs.",
            "Batasi Access-Control-Allow-Origin hanya ke domain resmi yang dipercaya.",
        ),
        "DYN-VERBOSE-ERROR": (
            "Server Menampilkan Detail Error Internal / Stack Trace",
            "Respons API menyertakan stack trace atau detail database yang membantu penyerang memetakan backend.",
            "Matikan mode debug pada API server dan kembalikan pesan error generik.",
        ),
        "DYN-SENSITIVE-QUERY-PARAM": (
            "Token atau Kredensial Dikirim Melalui Parameter URL",
            "Data sensitif di URL query mudah terekam di log proxy, riwayat jaringan, dan server access log.",
            "Pindahkan token atau kunci ke header Authorization atau body permintaan HTTPS POST.",
        ),
    }
    if f.rule_id in mapping:
        return mapping[f.rule_id]
    return (f.title, f.description, f.recommendation)


def _finding_audit_meta(f) -> dict:
    """Return structured pentest metadata (cvss, cwe, category, status, short_loc) for a finding."""
    # Exact rule_id -> (cvss, cwe, category, status)
    exact = {
        "DYN-BROKEN-AUTH": ("8.6", "CWE-306", "Autentikasi", "Terbuka"),
        "DYN-IDOR-CANDIDATE": ("7.5", "CWE-639", "Otorisasi", "Terbuka"),
        "DYN-FIREBASE-PUBLIC": ("8.2", "CWE-284", "Otorisasi", "Terbuka"),
        "DYN-STORAGE-PLAINTEXT-JWT": ("7.1", "CWE-312", "Penyimpanan Data", "Terbuka"),
        "DYN-STORAGE-PLAINTEXT-CRED": ("7.1", "CWE-312", "Manajemen Kredensial", "Terbuka"),
        "DYN-CLEARTEXT-TRAFFIC": ("5.9", "CWE-319", "Komunikasi Jaringan", "Terbuka"),
        "DYN-CORS-WILDCARD-CREDS": ("6.5", "CWE-942", "Komunikasi Jaringan", "Terbuka"),
        "DYN-VERBOSE-ERROR": ("4.3", "CWE-209", "Kebocoran Informasi", "Terbuka"),
        "DYN-SENSITIVE-QUERY-PARAM": ("5.3", "CWE-598", "Komunikasi Jaringan", "Terbuka"),
        "SEC-PRIVATE-KEY": ("8.2", "CWE-798", "Manajemen Kredensial", "Terbuka"),
        "SEC-AWS-KEY": ("7.8", "CWE-798", "Manajemen Kredensial", "Terbuka"),
        "SEC-GENERIC-SECRET": ("6.5", "CWE-798", "Manajemen Kredensial", "Perlu Verifikasi"),
        "SEC-FIREBASE-APIKEY": ("-", "CWE-798", "Manajemen Kredensial", "Perlu Verifikasi"),
        "SEC-SENTRY-DSN": ("-", "CWE-532", "Kebocoran Informasi", "Perlu Verifikasi"),
        "SEC-PII-LOGGING": ("3.7", "CWE-532", "Privasi & Logging", "Perlu Verifikasi"),
        "FIREBASE-RTDB-FOUND": ("5.3", "CWE-284", "Otorisasi", "Perlu Verifikasi"),
        "FIREBASE-STORAGE-FOUND": ("5.3", "CWE-284", "Penyimpanan Data", "Perlu Verifikasi"),
        "CRYPTO-WEAK-AES-CBC": ("4.8", "CWE-327", "Kriptografi", "Perlu Verifikasi"),
        "SEMGREP:rules.android-aes-cbc-padding": ("4.8", "CWE-327", "Kriptografi", "Perlu Verifikasi"),
        "SEMGREP:rules.android-permissive-hostname-verifier": ("7.4", "CWE-295", "Komunikasi Jaringan", "Terbuka"),
        "SEMGREP:rules.android-webview-js-enabled": ("5.4", "CWE-749", "Konfigurasi Build", "Perlu Verifikasi"),
        "NET-CLEARTEXT-URL": ("5.3", "CWE-319", "Komunikasi Jaringan", "Terbuka"),
        "AND-DEBUGGABLE": ("7.5", "CWE-489", "Konfigurasi Build", "Terbuka"),
        "AND-CLEARTEXT": ("5.9", "CWE-319", "Komunikasi Jaringan", "Terbuka"),
        "AND-NSC-CLEARTEXT": ("5.9", "CWE-319", "Komunikasi Jaringan", "Terbuka"),
        "AND-NSC-USER-CA": ("5.3", "CWE-295", "Validasi Sertifikat", "Terbuka"),
        "AND-ALLOW-BACKUP": ("4.6", "CWE-921", "Penyimpanan Data", "Terbuka"),
        "AND-EXPORTED-PROVIDER": ("6.1", "CWE-926", "Konfigurasi Build", "Terbuka"),
        "AND-PERM-EXT-STORAGE": ("4.3", "CWE-276", "Penyimpanan Data", "Terbuka"),
        "AND-JANUS-V1-ONLY": ("6.8", "CWE-347", "Konfigurasi Build", "Terbuka"),
        "AND-V1-ENABLED": ("-", "CWE-347", "Konfigurasi Build", "Info"),
        "AND-MINSDK-OLD": ("3.1", "CWE-1104", "Konfigurasi Build", "Terbuka"),
        "AND-DEEPLINKS-INFO": ("-", "CWE-939", "Konfigurasi Build", "Info"),
        "FLUTTER-ENV-FILE": ("5.5", "CWE-200", "Kebocoran Informasi", "Terbuka"),
        "IOS-GET-TASK-ALLOW": ("7.5", "CWE-489", "Konfigurasi Build", "Terbuka"),
        "IOS-ATS-ARBITRARY-LOADS": ("7.4", "CWE-319", "Komunikasi Jaringan", "Terbuka"),
        "IOS-ATS-WEB-ARBITRARY-LOADS": ("5.9", "CWE-319", "Komunikasi Jaringan", "Terbuka"),
        "IOS-ATS-EXCEPTIONS": ("4.8", "CWE-295", "Komunikasi Jaringan", "Perlu Verifikasi"),
        "IOS-FILE-SHARING-ENABLED": ("4.6", "CWE-921", "Penyimpanan Data", "Terbuka"),
        "IOS-MINOS-OLD": ("3.1", "CWE-1104", "Konfigurasi Build", "Terbuka"),
        "IOS-URL-SCHEMES": ("-", "CWE-939", "Konfigurasi Build", "Info"),
        "IOS-NO-PIE": ("5.3", "CWE-119", "Proteksi Runtime", "Terbuka"),
        "IOS-NO-STACK-CANARY": ("4.3", "CWE-120", "Proteksi Runtime", "Terbuka"),
        "IOS-NATIVE-SSL-BYPASS": ("7.4", "CWE-295", "Komunikasi Jaringan", "Terbuka"),
        "IOS-NATIVE-UIWEBVIEW": ("5.3", "CWE-749", "Konfigurasi Build", "Terbuka"),
        "IOS-NATIVE-WEAK-CRYPTO": ("5.3", "CWE-327", "Kriptografi", "Perlu Verifikasi"),
        "IOS-NATIVE-KEYCHAIN-ACCESSIBLE": ("5.5", "CWE-312", "Penyimpanan Data", "Terbuka"),
        "IOS-NATIVE-INSECURE-RANDOM": ("3.7", "CWE-338", "Kriptografi", "Perlu Verifikasi"),
        "IOS-NATIVE-BANNED-API": ("3.7", "CWE-120", "Konfigurasi Build", "Perlu Verifikasi"),
        "DYN-BROKEN-AUTH": ("8.6", "CWE-306", "Autentikasi", "Terbuka"),
        "DYN-IDOR-CANDIDATE": ("7.5", "CWE-639", "Otorisasi", "Terbuka"),
        "DYN-SESSION-NOT-REVOKED": ("7.4", "CWE-613", "Autentikasi", "Terbuka"),
        "DYN-FIREBASE-PUBLIC": ("8.6", "CWE-284", "Otorisasi", "Terbuka"),
        "DYN-FIREBASE-STORAGE-PUBLIC": ("8.2", "CWE-284", "Penyimpanan Data", "Terbuka"),
        "DYN-CLEARTEXT-TRAFFIC": ("5.9", "CWE-319", "Komunikasi Jaringan", "Terbuka"),
        "DYN-CORS-WILDCARD-CREDS": ("5.4", "CWE-942", "Komunikasi Jaringan", "Terbuka"),
        "DYN-SENSITIVE-QUERY-PARAM": ("5.3", "CWE-598", "Komunikasi Jaringan", "Terbuka"),
        "DYN-SERVER-TECH-DISCLOSURE": ("3.1", "CWE-200", "Komunikasi Jaringan", "Terbuka"),
        "DYN-LONG-LIVED-JWT": ("3.7", "CWE-613", "Autentikasi", "Perlu Verifikasi"),
        "DYN-RUNTIME-LOGCAT-SECRET": ("7.1", "CWE-532", "Penyimpanan Data", "Terbuka"),
        "DYN-NO-SSL-PINNING": ("5.9", "CWE-295", "Komunikasi Jaringan", "Terbuka"),
        "DYN-CORS-ORIGIN-REFLECTION": ("6.5", "CWE-942", "Komunikasi Jaringan", "Terbuka"),
        "DYN-MISSING-SECURITY-HEADERS": ("-", "CWE-693", "Komunikasi Jaringan", "Informasi"),
    }
    if f.rule_id in exact:
        cvss, cwe, category, status = exact[f.rule_id]
    elif f.rule_id.startswith("GITLEAKS:"):
        cvss, cwe, category, status = ("7.5", "CWE-798", "Manajemen Kredensial", "Perlu Verifikasi")
    elif f.rule_id.startswith("NUCLEI:"):
        sev_cvss = {"HIGH": "7.5", "MEDIUM": "5.3", "LOW": "3.1", "INFO": "-"}
        cvss = sev_cvss.get(f.severity, "5.0")
        cwe, category, status = ("CWE-200", "Komunikasi Jaringan", "Terbuka")
    else:
        sev_cvss = {"HIGH": "7.5", "MEDIUM": "5.3", "LOW": "3.1", "INFO": "-"}
        masvs_cat = {
            "MASVS-STORAGE": "Penyimpanan Data",
            "MASVS-CRYPTO": "Kriptografi",
            "MASVS-AUTH": "Autentikasi",
            "MASVS-NETWORK": "Komunikasi Jaringan",
            "MASVS-PLATFORM": "Konfigurasi Build",
            "MASVS-CODE": "Konfigurasi Build",
            "MASVS-RESILIENCE": "Proteksi Runtime",
        }
        cvss = sev_cvss.get(f.severity, "5.0")
        cwe = "-"
        category = masvs_cat.get(f.masvs.split("/")[0].strip(), "Konfigurasi Build")
        status = "Info" if f.severity == "INFO" else "Terbuka"

    loc = str(f.location or "-")
    if " (blutter " in loc:
        short_loc = loc.replace("lib/arm64-v8a/", "").replace("lib/armeabi-v7a/", "")
    elif loc.startswith("sources/"):
        short_loc = loc.replace("sources/", "")
    else:
        short_loc = loc

    return {
        "cvss": cvss,
        "cwe": cwe,
        "category": category,
        "status": status,
        "short_loc": short_loc,
    }


def _dynamic_coverage_rows(summary: ScanSummary) -> List[Tuple[str, str]]:
    """Build key/value metadata rows for dynamic scan scope, traffic & storage audit."""
    meta = summary.metadata or {}
    allowed_domains = [str(d) for d in (meta.get("allowed_domains") or []) if str(d).strip()]
    dyn_stats = meta.get("dynamic_stats") if isinstance(meta.get("dynamic_stats"), dict) else {}

    rows: List[Tuple[str, str]] = []
    if allowed_domains:
        rows.append(("Scope Domain", ", ".join(allowed_domains)))
    visited_pages = [str(page) for page in (meta.get("ui_pages_visited") or []) if str(page).strip()]
    if visited_pages:
        rows.append(("Halaman Dikunjungi", ", ".join(visited_pages)))
    if not dyn_stats:
        return rows

    cap_total = int(dyn_stats.get("captured_requests", 0) or 0)
    if meta.get("scan_mode") == "http-coverage":
        rows.extend([("Aplikasi", _app_display_name(summary)), ("Package", summary.package_name),
                     ("Platform", "Android"), ("Versi aplikasi", summary.version or "Belum diketahui")])
        if "scoped_connects" in dyn_stats:
            rows.append(("Koneksi CONNECT ke domain", str(dyn_stats["scoped_connects"])))
        if "tls_client_failures" in dyn_stats:
            rows.append(("Handshake TLS klien gagal dalam scope", str(dyn_stats["tls_client_failures"])))
        if dyn_stats.get("session_status") == "interrupted":
            rows.append(("Status sesi", "Rekaman terputus. Angka yang ditampilkan adalah hasil parsial."))
        if not cap_total:
            rows.append(("Cakupan HTTP", "Belum terverifikasi."))
        for warning in dyn_stats.get("cleanup_warnings", []):
            rows.append(("Pemulihan proxy", warning))
        rows.append(("Trafik emulator dalam scope", f"{cap_total} request"))
        rows.append(("Cakupan", "Penghitungan HTTP pasif. Keamanan endpoint dan autentikasi belum diuji."))
        return rows
    cap_auth = int(dyn_stats.get("captured_auth_requests", 0) or 0)
    replayed = int(dyn_stats.get("auth_replay_requests", 0) or 0)
    has_token_a = bool(dyn_stats.get("has_token_a"))
    has_token_b = bool(dyn_stats.get("has_token_b"))
    unauth_count = dyn_stats.get("no_auth_replay_requests")
    idor_count = dyn_stats.get("idor_replay_requests")

    rows.append(
        (
            "Trafik Dalam Scope",
            f"{cap_total} request tertangkap ({cap_auth} ber-autentikasi / has_auth)",
        )
    )
    if cap_auth == 0 and not has_token_a:
        auth_note = (
            "0 endpoint ber-autentikasi (has_auth=True) tertangkap — "
            "uji Broken Auth & IDOR belum dijalankan (baru endpoint publik/pra-login yang teruji)."
        )
    elif unauth_count is not None and idor_count is not None:
        other_count = max(0, replayed - int(unauth_count) - int(idor_count))
        auth_note = (
            f"{int(unauth_count)} replay tanpa kredensial; {int(idor_count)} replay Akun B; "
            f"{other_count} pemeriksaan API lain."
        )
        if not has_token_b:
            auth_note += " IDOR lintas akun belum diuji karena Akun B tidak tersedia."
    elif replayed > 0 and not has_token_b:
        auth_note = (
            f"{replayed} request diuji (Broken Auth & scope checks aktif; "
            "uji IDOR lintas user membutuhkan --token-b)."
        )
    else:
        auth_note = f"{replayed} request otorisasi & scope aktif diuji."
    rows.append(("Pengujian Otorisasi", auth_note))
    write_skipped = int(dyn_stats.get("write_routes_not_replayed", 0) or 0)
    if write_skipped:
        rows.append(("Metode Tulis", f"{write_skipped} rute terautentikasi tidak di-replay untuk menghindari perubahan data."))
    if cap_total == 0:
        rows.append(("Status Perekaman", "Belum ada respons dalam scope. Penyebab memerlukan pemeriksaan koneksi, proxy, TLS, dan status proses aplikasi."))
    else:
        rows.append(("Status Perekaman", "Respons HTTP dalam scope teramati"))
    rows.append(("Observasi TLS", str(dyn_stats.get("ssl_validation") or "belum diukur")))
    rows.append(("Audit Log Runtime", str(dyn_stats.get("logcat_audit") or "tidak dijalankan")))

    logout_rev = str(dyn_stats.get("logout_revocation") or "").strip()
    if logout_rev:
        rows.append(("Validasi Logout", logout_rev))

    storage_note = str(dyn_stats.get("storage_audit") or "").strip()
    if storage_note:
        rows.append(("Audit Penyimpanan", storage_note))
    return rows


def _grouped_url_inventory(urls: List[str]) -> Tuple[List[dict], str]:
    """Group repeated pagination/ID URLs and build a concise inventory count label."""
    grouped = group_discovered_endpoints(urls)
    label = (
        f"{len(grouped)} unik dari {len(urls)}"
        if len(urls) > len(grouped)
        else str(len(grouped))
    )
    return grouped, label


def _scan_coverage_data(summary: ScanSummary) -> dict:
    """Build consistent coverage & target details for the findings report."""
    target_label = summary.package_name or (Path(summary.target_path).name if summary.target_path else "-")
    tools_text = ", ".join(summary.tools_used) if summary.tools_used else "-"

    rows: List[Tuple[str, str]] = [("Target / Package", target_label)]
    rows.extend(_dynamic_coverage_rows(summary))
    rows.append(("Tools Dijalankan", tools_text))
    if summary.tools_missing:
        rows.append(("Tools Belum Terpasang", ", ".join(summary.tools_missing)))

    urls = set()
    for url in summary.discovered_urls or []:
        try:
            parsed = urlsplit(url)
        except ValueError:
            continue
        if parsed.scheme and parsed.hostname:
            host = parsed.netloc.rsplit("@", 1)[-1]
            urls.add(parsed._replace(netloc=host, query="", fragment="").geturl())
    def alphabetical_key(url: str) -> tuple[str, str, str]:
        parsed = urlsplit(url)
        return parsed.netloc.casefold(), parsed.path.casefold(), url

    dart_summary = summary.metadata.get("blutter_summary") or summary.metadata.get("ios_dart_summary") or {}
    def clean_paths(values: list[str]) -> set[str]:
        return {
            path.split("?", 1)[0].split("#", 1)[0]
            for path in values
            if isinstance(path, str) and path.startswith("/") and not path.startswith("//")
        }

    api_paths = clean_paths(dart_summary.get("api_paths") or [])
    unclassified_paths = clean_paths(dart_summary.get("app_routes") or []) - api_paths
    domains = {urlsplit(url).hostname for url in urls}
    secrets = {
        f"{finding.title} [{finding.severity}] — {finding.location}"
        for finding in summary.findings
        if finding.rule_id.startswith(("SEC-", "GITLEAKS:"))
    }

    inventories = [
        ("Domain yang terdeteksi", sorted(domains, key=str.casefold)),
        ("Inventaris URL", sorted(urls, key=alphabetical_key)),
        ("Path API relatif", sorted(api_paths, key=lambda path: (path.casefold(), path))),
        ("Path lain (API atau navigasi, perlu verifikasi)", sorted(unclassified_paths, key=lambda path: (path.casefold(), path))),
        ("Temuan API key & secret (nilai disamarkan)", sorted(secrets, key=str.casefold)),
    ]
    return {"rows": rows, "inventories": inventories}


def _coverage_markdown_lines(summary: ScanSummary) -> List[str]:
    cov = _scan_coverage_data(summary)
    out = ["## Ringkasan Cakupan & Target Pengujian"]
    for label, val in cov["rows"]:
        out.append(f"- **{label}:** {val}")
    for label, items in cov["inventories"]:
        out.extend(["", f"### {label} ({len(items)})"])
        out.extend([f"- `{item}`" for item in items] or ["- Tidak ada yang terdeteksi pada sesi ini."])
    return out


def _coverage_html_section(summary: ScanSummary) -> str:
    cov = _scan_coverage_data(summary)
    cov_rows_html = "".join(
        f"<tr><th>{_esc(k)}</th><td>{_esc(v)}</td></tr>" for k, v in cov["rows"]
    )
    inventory_sections = []
    for label, values in cov["inventories"]:
        items = "".join(f"<li><code>{_esc(value)}</code></li>" for value in values)
        inventory_sections.append(f'<div class="sub-heading">{_esc(label)} ({len(values)})</div>')
        inventory_sections.append(f"<ul>{items}</ul>" if items else "<p>Tidak ada yang terdeteksi pada sesi ini.</p>")
    inventories_html = "".join(inventory_sections)
    return f"""
        <section class="section-card allow-split">
          <div class="section-head"><h2 class="section-title">Ringkasan Cakupan &amp; Target Pengujian</h2></div>
          <div class="section-body">
            <table class="detail-grid">{cov_rows_html}</table>
            {inventories_html}
          </div>
        </section>
    """


def render_markdown(summary: ScanSummary) -> str:
    counts = summary.counts_by_severity()
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    app_display = _app_display_name(summary)
    platform_display = summary.platform.replace("dynamic-", "Dynamic ").upper()
    framework_display = _framework_display(summary)
    sorted_findings = summary.sorted_findings()

    lines = [
        f"# Laporan Temuan Keamanan — {app_display}",
        "",
        f"- **Package:** `{summary.package_name or '-'}` (`{platform_display}` / `{framework_display}`)",
        f"- **Versi:** `{summary.version or '-'}` | **Waktu Uji:** {now_str}",
        f"- **Ringkasan Temuan:** `Total: {len(sorted_findings)} | Tinggi: {counts['HIGH']} | Sedang: {counts['MEDIUM']} | Rendah: {counts['LOW']} | Info: {counts['INFO']}`",
        "",
    ]

    if not sorted_findings:
        lines.append(
            "Belum ada temuan pada pemeriksaan yang dijalankan. Lihat cakupan pengujian di bawah ini."
            if summary.platform.startswith("dynamic-")
            else "Tidak ditemukan celah atau temuan keamanan pada pengujian ini."
        )
        lines.append("")
    else:
        for idx, f in enumerate(sorted_findings, start=1):
            p_title, p_impact, p_action = _plain_finding_view(f)
            am = _finding_audit_meta(f)
            fnd_id = f"FND-{idx:02d}"
            lines.extend(
                [
                    f"## {fnd_id} — [{f.severity}] {p_title}",
                    f"- **Lokasi / File:** `{f.location}`",
                    f"- **Metadata:** `CVSS: {am['cvss']}` | `CWE: {am['cwe']}` | `Status: {am['status']}` | `Rule: {f.rule_id}` (`{f.masvs}`)",
                    f"- **Penjelasan & Dampak:** {p_impact}",
                    f"- **Cara Perbaikan:** {p_action}",
                ]
            )
            if f.evidence:
                lines.append(f"- **Bukti:** `{f.evidence}`")
            if f.code_snippet:
                safe_snippet = f.code_snippet.replace("```", "'''").strip()
                lines.extend(
                    [
                        "- **Cuplikan Kode / Konfigurasi:**",
                        "```",
                        safe_snippet,
                        "```",
                    ]
                )
            lines.append("")
    lines.extend(_coverage_markdown_lines(summary))

    return "\n".join(lines)


def _esc(val: object) -> str:
    return html.escape(str(val or "-"), quote=True)


def _css_str(val: object) -> str:
    return str(val or "-").replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")


_HIGHLIGHT_KEYWORDS = (
    "cleartextTrafficPermitted",
    "usesCleartextTraffic",
    "NSAllowsArbitraryLoads",
    "kSecAttrAccessibleAlways",
    "AES_CBC_PKCS7Padding",
    'src="user"',
    "setUserIdentifier",
    "setUser",
    "allowBackup",
    "UIWebView",
)


def _highlight_snippet_html(snippet: str, evidence: str = "") -> str:
    """Escape snippet HTML safely and highlight key evidence/config tokens."""
    escaped = html.escape(str(snippet or "-"), quote=True)
    candidates = list(_HIGHLIGHT_KEYWORDS)
    ev = (evidence or "").strip()
    if ev and "***" not in ev and len(ev) <= 100 and len(ev) >= 5:
        candidates.append(ev)
        # Also try unquoted/split pieces if evidence has separators like '=' or ':'
        for part in re.split(r"[\s=:,]+", ev):
            part = part.strip("\"'()[]{}")
            if len(part) >= 6 and part.lower() not in {"https", "http", "true", "false"}:
                candidates.append(part)

    escaped_terms = []
    for term in candidates:
        esc_term = html.escape(term, quote=True)
        if len(esc_term) >= 5 and esc_term not in escaped_terms:
            escaped_terms.append(esc_term)

    if not escaped_terms:
        return escaped

    escaped_terms.sort(key=len, reverse=True)
    pattern = re.compile("|".join(re.escape(t) for t in escaped_terms), re.IGNORECASE)
    return pattern.sub(lambda m: f'<mark class="hl">{m.group(0)}</mark>', escaped)


def _wrap_html_document(
    summary: ScanSummary,
    *,
    doc_title: str,
    eyebrow: str,
    footer_label: str,
    strip_left: str,
    main_html: str,
) -> str:
    """Shared corporate-navy A4 HTML shell for both findings and technical-profile reports."""
    counts = summary.counts_by_severity()
    sec_score = max(0, 100 - counts["HIGH"] * 15 - counts["MEDIUM"] * 7 - counts["LOW"] * 2)
    score_label = f"Temuan: {len(summary.findings)}" if summary.platform.startswith("dynamic-") else f"Skor: {sec_score}/100"
    now_date = datetime.now().strftime("%d %b %Y")
    app_title = _app_display_name(summary)
    platform_display = summary.platform.replace("dynamic-", "Dynamic ").upper()
    framework_display = _framework_display(summary)

    return f"""<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{_esc(app_title)} - {_esc(doc_title)}</title>
<style>
  @page {{
    size: A4;
    margin: 15mm 14mm 17mm 14mm;
    @top-right {{
      content: "{_css_str(app_title)} ({_css_str(summary.package_name or '-')})";
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
      font-size: 7.5pt;
      color: #64748b;
    }}
    @bottom-left {{
      content: "{_css_str(app_title)} · {_css_str(footer_label)}";
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
      font-size: 7.5pt;
      color: #64748b;
    }}
    @bottom-right {{
      content: "Halaman " counter(page) " dari " counter(pages);
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
      font-size: 7.5pt;
      color: #64748b;
    }}
  }}
  @page :first {{
    @top-right {{ content: none; }}
  }}
  * {{ box-sizing: border-box; }}
  body {{
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    color: #1e293b;
    background: #f8fafc;
    font-size: 8.9pt;
    line-height: 1.46;
    margin: 0;
    padding: 0;
    -webkit-print-color-adjust: exact;
    print-color-adjust: exact;
  }}
  .page-wrap {{
    max-width: 960px;
    margin: 0 auto;
    padding: 28px 32px 44px 32px;
  }}
  @media (max-width: 640px) {{
    .page-wrap {{
      padding: 16px 16px 28px 16px;
    }}
  }}
  @media print {{
    body {{
      background: #ffffff;
    }}
    .page-wrap {{
      max-width: none;
      margin: 0;
      padding: 0;
    }}
    .filter-bar {{
      display: none !important;
    }}
  }}

  /* Simple Corporate Navy Top Header */
  .report-header {{
    border: 1px solid #cbd5e1;
    border-radius: 6px;
    overflow: hidden;
    margin-bottom: 14px;
    break-inside: avoid;
  }}
  .header-banner {{
    background: linear-gradient(145deg, #133963 0%, #154d84 58%, #1c5f9b 100%);
    color: #ffffff;
    padding: 14px 18px 13px 18px;
  }}
  .header-eyebrow {{
    font-size: 7.2pt;
    font-weight: 600;
    letter-spacing: 0.16em;
    text-transform: uppercase;
    color: #b7cde4;
    margin-bottom: 4px;
  }}
  .header-title-row {{
    display: flex;
    align-items: baseline;
    justify-content: space-between;
    gap: 12px;
  }}
  h1.report-title {{
    font-size: 17.5pt;
    font-weight: 700;
    color: #ffffff;
    margin: 0;
    line-height: 1.18;
    word-break: break-word;
  }}
  .score-pill {{
    font-size: 8.6pt;
    font-weight: 700;
    color: #ffffff;
    background: rgba(255, 255, 255, 0.14);
    border: 1px solid rgba(255, 255, 255, 0.28);
    padding: 3px 10px;
    border-radius: 999px;
    white-space: nowrap;
  }}
  .header-accent {{
    width: 34px;
    height: 2.5px;
    background: #67aee8;
    margin: 7px 0;
  }}
  .header-meta {{
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 4px 18px;
    font-size: 8pt;
    color: #dbeafe;
    line-height: 1.4;
  }}
  .meta-item {{
    white-space: nowrap;
  }}
  .header-meta strong {{
    color: #ffffff;
    font-weight: 600;
  }}

  /* Compact Summary Strip */
  .summary-strip {{
    background: #f5f7fa;
    padding: 8px 18px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 8px;
    border-top: 1px solid #dbe4ee;
    font-size: 8.2pt;
  }}
  .summary-total {{
    font-weight: 700;
    color: #133963;
  }}
  .summary-counts {{
    display: flex;
    align-items: center;
    gap: 14px;
    flex-wrap: wrap;
  }}
  .cnt-item {{
    display: inline-flex;
    align-items: center;
    gap: 5px;
    color: #334155;
    font-weight: 500;
  }}
  .cnt-item strong {{
    color: #0f172a;
    font-weight: 700;
  }}
  .dot {{
    width: 8px;
    height: 8px;
    border-radius: 50%;
    display: inline-block;
  }}
  .dot-high {{ background: #b91c1c; }}
  .dot-medium {{ background: #c2410c; }}
  .dot-low {{ background: #1d4ed8; }}
  .dot-info {{ background: #475569; }}

  /* Unified Cards & Sections */
  .findings-list {{
    display: block;
  }}
  .finding-card, .section-card {{
    border: 1px solid #dbe4ee;
    border-radius: 6px;
    overflow: hidden;
    margin-bottom: 12px;
    background: #ffffff;
    break-inside: avoid;
  }}
  .section-card.allow-split {{
    break-inside: auto;
  }}
  .section-card.allow-split > .section-head {{
    break-after: avoid;
  }}
  .finding-head, .section-head {{
    background: #f5f7fa;
    border-bottom: 1px solid #dbe4ee;
    padding: 9px 13px 8px 13px;
    display: flex;
    flex-direction: column;
    gap: 6px;
  }}
  .section-head {{
    flex-direction: row;
    align-items: center;
    justify-content: space-between;
  }}
  .section-title {{
    font-size: 9.8pt;
    font-weight: 700;
    color: #133963;
    margin: 0;
  }}
  .section-body {{
    padding: 10px 14px 12px 14px;
  }}
  .finding-head-top {{
    display: flex;
    align-items: baseline;
    gap: 8px;
    width: 100%;
  }}
  .finding-head-tags {{
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 6px;
  }}
  .fnd-id {{
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    font-size: 8pt;
    font-weight: 700;
    color: #154d84;
    flex-shrink: 0;
  }}
  h2.finding-title {{
    font-size: 9.7pt;
    font-weight: 700;
    color: #0f172a;
    margin: 0;
    line-height: 1.28;
  }}
  .badge {{
    display: inline-block;
    font-size: 6.8pt;
    font-weight: 700;
    padding: 2px 7px;
    border-radius: 3px;
    color: #ffffff;
    letter-spacing: 0.05em;
    text-transform: uppercase;
    flex-shrink: 0;
  }}
  .badge-high {{ background: #b91c1c; }}
  .badge-medium {{ background: #c2410c; }}
  .badge-low {{ background: #1d4ed8; }}
  .badge-info {{ background: #475569; }}

  .meta-chip {{
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    font-size: 7.2pt;
    color: #334155;
    background: #ffffff;
    border: 1px solid #cbd5e1;
    border-radius: 3px;
    padding: 1px 5px;
    white-space: nowrap;
  }}
  .status-pill {{
    font-size: 7.2pt;
    font-weight: 600;
    padding: 1px 6px;
    border-radius: 3px;
    white-space: nowrap;
  }}
  .status-open {{
    color: #991b1b;
    background: #fef2f2;
    border: 1px solid #fecaca;
  }}
  .status-verify {{
    color: #9a3412;
    background: #fff7ed;
    border: 1px solid #fed7aa;
  }}
  .status-info {{
    color: #475569;
    background: #f1f5f9;
    border: 1px solid #cbd5e1;
  }}

  .finding-body {{
    padding: 9px 13px 11px 13px;
  }}
  .finding-loc {{
    font-size: 7.6pt;
    color: #475569;
    margin-bottom: 7px;
    padding-bottom: 6px;
    border-bottom: 1px solid #f1f5f9;
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 3px 8px;
    overflow-wrap: anywhere;
  }}
  .loc-label {{
    font-weight: 600;
    color: #154d84;
  }}
  .loc-sep {{
    color: #94a3b8;
  }}
  .loc-rule {{
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    font-size: 7.2pt;
    color: #64748b;
  }}

  table.detail-grid {{
    width: 100%;
    border-collapse: collapse;
    font-size: 8.6pt;
  }}
  table.detail-grid th {{
    width: 23%;
    text-align: left;
    vertical-align: top;
    padding: 3px 10px 4px 0;
    color: #154d84;
    font-weight: 700;
    font-size: 8.1pt;
  }}
  table.detail-grid td {{
    vertical-align: top;
    padding: 3px 0 4px 0;
    color: #1e293b;
  }}

  table.data-table {{
    width: 100%;
    border-collapse: collapse;
    font-size: 8.3pt;
  }}
  table.data-table th {{
    background: #f8fafc;
    color: #133963;
    font-weight: 700;
    text-align: left;
    padding: 6px 9px;
    border: 1px solid #dbe4ee;
  }}
  table.data-table td {{
    padding: 6px 9px;
    border: 1px solid #e2e8f0;
    vertical-align: top;
    overflow-wrap: anywhere;
  }}

  .verdict-banner {{
    border-radius: 6px;
    padding: 10px 14px;
    margin-bottom: 12px;
    border: 1px solid #cbd5e1;
    break-inside: avoid;
  }}
  .verdict-good {{ background: #f0fdf4; border-color: #86efac; }}
  .verdict-medium {{ background: #fefce8; border-color: #fde047; }}
  .verdict-high {{ background: #fef2f2; border-color: #fca5a5; }}
  .verdict-title {{ font-weight: 700; font-size: 9.4pt; color: #0f172a; margin-bottom: 2px; }}
  .verdict-desc {{ font-size: 8.5pt; color: #334155; }}

  ul.positives-list {{
    margin: 0;
    padding-left: 18px;
  }}
  ul.positives-list li {{
    margin-bottom: 5px;
  }}
  .chip-wrap {{
    display: flex;
    flex-wrap: wrap;
    gap: 5px;
  }}
  .mono-chip {{
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    font-size: 7.4pt;
    background: #f1f5f9;
    border: 1px solid #cbd5e1;
    border-radius: 4px;
    padding: 2px 7px;
    color: #0f172a;
    overflow-wrap: anywhere;
  }}
  .sub-heading {{
    font-size: 8.4pt;
    font-weight: 700;
    color: #154d84;
    margin: 10px 0 5px 0;
  }}
  .sub-heading:first-child {{
    margin-top: 0;
  }}

  code {{
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    font-size: 7.7pt;
    background: #f1f5f9;
    padding: 1px 4px;
    border-radius: 3px;
    color: #0f172a;
  }}

  .finding-tech {{
    margin-top: 7px;
    background: #f5f7fa;
    border: 1px solid #dbe4ee;
    border-left: 3px solid #154d84;
    border-radius: 4px;
    padding: 6px 10px;
  }}
  .evidence-line {{
    font-size: 7.8pt;
    color: #334155;
    margin-bottom: 4px;
    overflow-wrap: anywhere;
  }}
  .evidence-line:last-child {{
    margin-bottom: 0;
  }}
  .tech-label {{
    font-weight: 700;
    color: #133963;
  }}
  .snippet-wrap {{
    margin-top: 4px;
  }}
  .snippet-wrap:first-child {{
    margin-top: 0;
  }}
  .snippet-label {{
    font-size: 7pt;
    font-weight: 700;
    letter-spacing: 0.06em;
    text-transform: uppercase;
    color: #475569;
    margin-bottom: 3px;
  }}
  pre.snippet-box {{
    margin: 0;
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    font-size: 7.4pt;
    line-height: 1.4;
    color: #0f172a;
    white-space: pre-wrap;
    word-break: break-word;
    overflow-wrap: anywhere;
  }}

  mark.hl {{
    background: #fef08a;
    color: #713f12;
    padding: 0 2px;
    border-radius: 2px;
    font-weight: 600;
  }}

  .empty-state {{
    border: 1px solid #dbe4ee;
    background: #f5f7fa;
    border-radius: 6px;
    padding: 16px;
    text-align: center;
    color: #334155;
    font-weight: 500;
  }}
  .filter-bar {{
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 6px;
    margin: 0 0 12px 0;
  }}
  .filter-lbl {{
    font-size: 8pt;
    color: #475569;
    font-weight: 600;
    margin-right: 4px;
  }}
  .f-pill {{
    border: 1px solid #cbd5e1;
    background: #ffffff;
    color: #133963;
    border-radius: 999px;
    padding: 3px 10px;
    font-size: 7.8pt;
    font-weight: 600;
    cursor: pointer;
  }}
  .f-pill[aria-pressed="true"] {{
    background: #133963;
    color: #ffffff;
    border-color: #133963;
  }}
</style>
</head>
<body>
  <div class="page-wrap">
  <header class="report-header">
    <div class="header-banner">
      <div class="header-eyebrow">{_esc(eyebrow)}</div>
      <div class="header-title-row">
        <h1 class="report-title">{_esc(app_title)}</h1>
        <span class="score-pill">{_esc(score_label)}</span>
      </div>
      <div class="header-accent"></div>
      <div class="header-meta">
        <span class="meta-item"><strong>Package:</strong> {_esc(summary.package_name or '-')}</span>
        <span class="meta-item"><strong>Platform:</strong> {_esc(platform_display)} ({_esc(framework_display)}) v{_esc(summary.version or '-')}</span>
        <span class="meta-item"><strong>Tanggal:</strong> {_esc(now_date)}</span>
      </div>
    </div>
    <div class="summary-strip">
      <div class="summary-total">{strip_left}</div>
      <div class="summary-counts">
        <span class="cnt-item"><span class="dot dot-high"></span> Tinggi: <strong>{counts['HIGH']}</strong></span>
        <span class="cnt-item"><span class="dot dot-medium"></span> Sedang: <strong>{counts['MEDIUM']}</strong></span>
        <span class="cnt-item"><span class="dot dot-low"></span> Rendah: <strong>{counts['LOW']}</strong></span>
        <span class="cnt-item"><span class="dot dot-info"></span> Info: <strong>{counts['INFO']}</strong></span>
      </div>
    </div>
  </header>

  <main class="findings-list">
    {main_html}
  </main>
  </div>
  <script>
    (function() {{
      var pills = document.querySelectorAll('.f-pill');
      var sections = document.querySelectorAll('[data-report-section]');
      if (!pills.length || !sections.length) return;
      pills.forEach(function(p) {{
        p.addEventListener('click', function() {{
          var f = p.getAttribute('data-f');
          pills.forEach(function(x) {{ x.setAttribute('aria-pressed', x === p ? 'true' : 'false'); }});
          sections.forEach(function(section) {{
            section.hidden = f !== 'all' && section.getAttribute('data-report-section') !== f;
          }});
        }});
      }});
    }})();
  </script>
</body>
</html>
"""


def render_html(summary: ScanSummary) -> str:
    """Render a clean corporate-navy A4 report: simple top header followed directly by unified findings."""
    sev_label_id = {
        "HIGH": "TINGGI",
        "MEDIUM": "SEDANG",
        "LOW": "RENDAH",
        "INFO": "INFO",
    }

    sorted_findings = summary.sorted_findings()
    total_findings = len(sorted_findings)
    counts = summary.counts_by_severity()

    if sorted_findings:
        finding_cards = []
        for idx, f in enumerate(sorted_findings, start=1):
            am = _finding_audit_meta(f)
            fnd_id = f"FND-{idx:02d}"
            sev_cls = f.severity.lower()
            sev_txt = sev_label_id.get(f.severity, f.severity)
            p_title, p_impact, p_action = _plain_finding_view(f)

            status_cls = (
                "status-verify"
                if am["status"] == "Perlu Verifikasi"
                else ("status-info" if am["status"] == "Info" else "status-open")
            )

            tech_parts = []
            if f.evidence:
                tech_parts.append(
                    f'<div class="evidence-line"><span class="tech-label">Bukti:</span> <code>{_esc(f.evidence)}</code></div>'
                )
            if f.code_snippet:
                tech_parts.append(
                    '<div class="snippet-wrap">'
                    '<div class="snippet-label">Cuplikan Kode / Konfigurasi</div>'
                    f'<pre class="snippet-box">{_highlight_snippet_html(f.code_snippet, f.evidence)}</pre>'
                    "</div>"
                )
            tech_block_html = (
                f'<div class="finding-tech">{"".join(tech_parts)}</div>' if tech_parts else ""
            )

            cvss_chip = (
                f'<span class="meta-chip">CVSS {_esc(am["cvss"])}</span>'
                if am["cvss"] != "-"
                else ""
            )

            finding_cards.append(
                f"""
                <article class="finding-card" data-sev="{_esc(sev_cls)}">
                  <div class="finding-head">
                    <div class="finding-head-top">
                      <span class="fnd-id">{_esc(fnd_id)}</span>
                      <h2 class="finding-title">{_esc(p_title)}</h2>
                    </div>
                    <div class="finding-head-tags">
                      <span class="badge badge-{sev_cls}">{_esc(sev_txt)}</span>
                      {cvss_chip}
                      <span class="meta-chip">{_esc(am['cwe'])}</span>
                      <span class="status-pill {status_cls}">{_esc(am['status'])}</span>
                    </div>
                  </div>
                  <div class="finding-body">
                    <div class="finding-loc">
                      <span class="loc-label">Lokasi / File:</span> <code>{_esc(f.location)}</code>
                      <span class="loc-sep">·</span>
                      <span class="loc-rule">{_esc(f.rule_id)} ({_esc(f.masvs)})</span>
                    </div>
                    <table class="detail-grid">
                      <tr>
                        <th>Penjelasan &amp; Dampak</th>
                        <td>{_esc(p_impact)}</td>
                      </tr>
                      <tr>
                        <th>Cara Perbaikan</th>
                        <td>{_esc(p_action)}</td>
                      </tr>
                    </table>
                    {tech_block_html}
                  </div>
                </article>
                """
            )
        findings_html = "\n".join(finding_cards)
    else:
        verdict_title = (
            "Belum ada temuan pada pemeriksaan yang dijalankan."
            if summary.platform.startswith("dynamic-")
            else "Tidak ditemukan celah atau temuan keamanan pada pengujian ini."
        )
        verdict_desc = (
            "Lihat cakupan di bawah ini untuk mengetahui pemeriksaan yang selesai dan yang belum diuji."
            if summary.platform.startswith("dynamic-")
            else "Seluruh pemeriksaan aktif dan pasif pada cakupan di bawah ini selesai dijalankan tanpa indikasi kerentanan yang terpicu."
        )
        findings_html = f"""
        <div class="verdict-banner verdict-good">
          <div class="verdict-title">{_esc(verdict_title)}</div>
          <div class="verdict-desc">{_esc(verdict_desc)}</div>
        </div>
        """

    report_html = f"""
    <div class="filter-bar" role="group" aria-label="Tampilan laporan">
      <button type="button" class="f-pill" data-f="all" aria-pressed="true">Semua</button>
      <button type="button" class="f-pill" data-f="findings" aria-pressed="false">Temuan</button>
      <button type="button" class="f-pill" data-f="summary" aria-pressed="false">Summary</button>
    </div>
    <div data-report-section="findings">{findings_html}</div>
    <div data-report-section="summary">{_coverage_html_section(summary)}</div>
    """
    return _wrap_html_document(
        summary,
        doc_title="Laporan Temuan Keamanan",
        eyebrow="Laporan Temuan Keamanan Aplikasi",
        footer_label="Laporan Temuan Keamanan Aplikasi",
        strip_left=f"Daftar Temuan ({total_findings} Item)",
        main_html=report_html,
    )


def render_summary_markdown(
    summary: ScanSummary, core_profile: Optional[dict] = None
) -> str:
    """Render profile, defenses, action plan & technical appendix (without individual findings)."""
    profile = core_profile or _derive_core_profile(summary)
    app_display = _app_display_name(summary)
    counts = summary.counts_by_severity()
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    meta = summary.metadata or {}

    lines = [
        f"# Profil Keamanan & Lampiran Teknis — {app_display}",
        "",
        f"- **Package:** `{summary.package_name or '-'}` (`{summary.platform.upper()}` / `{_framework_display(summary)}`)",
        f"- **File Target:** `{Path(summary.target_path).name if summary.target_path else '-'}` | **Versi:** `{summary.version or '-'}` | **Waktu Uji:** {now_str}",
        f"- **Status Keamanan:** {profile['verdict']['label']} — {profile['verdict']['summary']}",
        f"- **Ringkasan Angka Temuan:** `Tinggi: {counts['HIGH']} | Sedang: {counts['MEDIUM']} | Rendah: {counts['LOW']} | Info: {counts['INFO']}` *(detail tiap temuan ada di laporan temuan terpisah)*",
        "",
        "## 1. Pertahanan Keamanan yang Sudah Berjalan Baik",
    ]
    positives = profile.get("positives") or []
    if positives:
        for title, desc in positives:
            lines.append(f"- **{title}:** {desc}")
    else:
        lines.append("- Belum terdeteksi kontrol keamanan khusus (SSL Pinning / RASP / Secure Storage) secara statis.")

    caps = profile.get("capabilities") or []
    if caps:
        lines.extend(["", "### Kapabilitas Terdeteksi", *[f"- `{c}`" for c in caps]])

    lines.extend(["", "## 2. Rencana Tindak Lanjut"])
    for idx, act in enumerate(profile.get("next_actions") or [], start=1):
        lines.append(f"{idx}. {act}")

    lines.extend(["", "## 3. Lampiran Teknis: Server, Endpoint & Arsitektur"])
    lines.append(f"- **Tools Aktif:** {', '.join(summary.tools_used) if summary.tools_used else '-'}")
    if summary.platform == "android":
        lines.append(f"- **SDK Android:** `minSdk {meta.get('minSdkVersion', '-')}` / `targetSdk {meta.get('targetSdkVersion', '-')}`")
        if meta.get("architectures"):
            lines.append(f"- **Arsitektur Native:** `{', '.join(meta['architectures'])}`")
    elif summary.platform == "ios":
        lines.append(f"- **MinimumOSVersion:** `{meta.get('MinimumOSVersion', '-')}` | **Mach-O Encrypted:** `{meta.get('macho_encrypted', '-')}`")
    elif summary.platform.startswith("dynamic-"):
        for k, v in _dynamic_coverage_rows(summary):
            lines.append(f"- **{k}:** {v}")

    grouped_urls, sum_url_label = _grouped_url_inventory(summary.discovered_urls)
    lines.extend(["", f"### Alamat Server / Backend ({sum_url_label})"])
    if grouped_urls:
        for item in grouped_urls:
            lines.append(f"- `{item['label']}` — {_classify_server_role(item['display_url'])}")
    else:
        lines.append("- Tidak ada URL backend yang terekstrak.")

    api_paths = profile.get("api_paths") or []
    app_routes = profile.get("app_routes") or []
    lines.extend(["", f"### Endpoint API Aplikasi ({len(api_paths)})"])
    lines.extend([f"- `{p}`" for p in api_paths] if api_paths else ["- Tidak ada path API terekstrak."])

    if app_routes:
        lines.extend(["", f"### Rute / Halaman Aplikasi ({len(app_routes)})"])
        lines.extend([f"- `{r}`" for r in app_routes])

    lines.append("")
    return "\n".join(lines)


def render_summary_html(
    summary: ScanSummary, core_profile: Optional[dict] = None
) -> str:
    """Render HTML executive profile, good defenses, action plan & technical appendix (no finding cards)."""
    profile = core_profile or _derive_core_profile(summary)
    meta = summary.metadata or {}
    verdict = profile.get("verdict") or {"level": "medium", "label": "Perlu Verifikasi", "summary": ""}
    verdict_cls = f"verdict-{verdict.get('level', 'medium')}"

    positives = profile.get("positives") or []
    if positives:
        pos_items = "".join(
            f"<li><strong>{_esc(title)}:</strong> {_esc(desc)}</li>"
            for title, desc in positives
        )
        positives_html = f'<ul class="positives-list">{pos_items}</ul>'
    else:
        positives_html = '<div class="sub-note">Belum terdeteksi kontrol keamanan khusus (SSL Pinning / RASP / Secure Storage) secara statis.</div>'

    caps = profile.get("capabilities") or []
    caps_html = (
        '<div class="sub-heading">Kapabilitas Terdeteksi</div>'
        '<div class="chip-wrap">'
        + "".join(f'<span class="mono-chip">{_esc(c)}</span>' for c in caps)
        + "</div>"
        if caps
        else ""
    )

    action_rows = []
    for idx, act in enumerate(profile.get("next_actions") or [], start=1):
        if ":" in act:
            owner, task = act.split(":", 1)
        else:
            owner, task = "Tim Terkait", act
        action_rows.append(
            f"<tr><td>{idx}</td><td><strong>{_esc(owner.strip())}</strong></td><td>{_esc(task.strip())}</td></tr>"
        )
    actions_html = (
        '<table class="data-table">'
        "<thead><tr><th style='width:6%'>No.</th><th style='width:28%'>Pihak Terkait</th><th>Langkah Perbaikan / Verifikasi</th></tr></thead>"
        f"<tbody>{''.join(action_rows)}</tbody>"
        "</table>"
        if action_rows
        else "<p>-</p>"
    )

    grouped_urls, sum_url_label = _grouped_url_inventory(summary.discovered_urls)
    url_rows = "".join(
        f"<tr><td><code>{_esc(item['label'])}</code></td><td>{_esc(_classify_server_role(item['display_url']))}</td></tr>"
        for item in grouped_urls
    )
    urls_html = (
        '<table class="data-table">'
        "<thead><tr><th>Alamat Server / Backend</th><th style='width:34%'>Peran Layanan</th></tr></thead>"
        f"<tbody>{url_rows}</tbody>"
        "</table>"
        if url_rows
        else "<p>Tidak ada URL backend yang terekstrak.</p>"
    )

    api_paths = profile.get("api_paths") or []
    api_html = (
        '<div class="chip-wrap">'
        + "".join(f'<span class="mono-chip">{_esc(p)}</span>' for p in api_paths)
        + "</div>"
        if api_paths
        else "<p>Tidak ada path endpoint API yang terekstrak.</p>"
    )

    app_routes = profile.get("app_routes") or []
    routes_html = (
        '<div class="sub-heading">Rute / Halaman Aplikasi (' + str(len(app_routes)) + ')</div>'
        '<div class="chip-wrap">'
        + "".join(f'<span class="mono-chip">{_esc(r)}</span>' for r in app_routes)
        + "</div>"
        if app_routes
        else ""
    )

    # Technical build metadata summary
    tech_rows: List[Tuple[str, str]] = [
        ("File Target", Path(summary.target_path).name if summary.target_path else "-"),
        ("Tools Aktif", ", ".join(summary.tools_used) if summary.tools_used else "-"),
    ]
    if summary.platform == "android":
        tech_rows.append(
            ("SDK Android", f"minSdk {meta.get('minSdkVersion', '-')} / targetSdk {meta.get('targetSdkVersion', '-')}")
        )
        if meta.get("architectures"):
            tech_rows.append(("Arsitektur ABI", ", ".join(meta["architectures"])))
        if meta.get("sensitive_permissions"):
            tech_rows.append(("Izin Sensitif", ", ".join(meta["sensitive_permissions"])))
    elif summary.platform == "ios":
        tech_rows.append(("MinimumOSVersion", str(meta.get("MinimumOSVersion", "-"))))
        tech_rows.append(("Mach-O Encrypted", str(meta.get("macho_encrypted", "-"))))
        if meta.get("privacy_usage_keys"):
            tech_rows.append(("Privacy Keys", ", ".join(meta["privacy_usage_keys"])))
    elif summary.platform.startswith("dynamic-"):
        tech_rows.extend(_dynamic_coverage_rows(summary))

    tech_table_rows = "".join(
        f"<tr><th>{_esc(k)}</th><td>{_esc(v)}</td></tr>" for k, v in tech_rows
    )

    body_html = f"""
    <div class="verdict-banner {verdict_cls}">
      <div class="verdict-title">Status Keamanan: {_esc(verdict.get('label', '-'))}</div>
      <div class="verdict-desc">{_esc(verdict.get('summary', ''))} Detail kartu temuan tersedia terpisah di dokumen laporan temuan.</div>
    </div>

    <section class="section-card">
      <div class="section-head"><h2 class="section-title">1. Pertahanan Keamanan yang Sudah Berjalan Baik</h2></div>
      <div class="section-body">
        {positives_html}
        {caps_html}
      </div>
    </section>

    <section class="section-card">
      <div class="section-head"><h2 class="section-title">2. Rencana Tindak Lanjut</h2></div>
      <div class="section-body">{actions_html}</div>
    </section>

    <section class="section-card allow-split">
      <div class="section-head"><h2 class="section-title">3. Lampiran Teknis: Server, Endpoint &amp; Build</h2></div>
      <div class="section-body">
        <div class="sub-heading">Ringkasan Lingkungan &amp; Build</div>
        <table class="detail-grid">{tech_table_rows}</table>

        <div class="sub-heading">Alamat Server / Backend Terdeteksi ({_esc(sum_url_label)})</div>
        {urls_html}

        <div class="sub-heading">Daftar Endpoint API Aplikasi ({len(api_paths)})</div>
        {api_html}

        {routes_html}
      </div>
    </section>
    """

    return _wrap_html_document(
        summary,
        doc_title="Profil Keamanan & Lampiran Teknis",
        eyebrow="Profil Keamanan & Lampiran Teknis Aplikasi",
        footer_label="Profil Keamanan & Lampiran Teknis",
        strip_left=f"Status: {_esc(verdict.get('label', '-'))}",
        main_html=body_html,
    )


def _find_chrome_binary() -> Optional[str]:
    candidates = [
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        "/Applications/Chromium.app/Contents/MacOS/Chromium",
        shutil.which("google-chrome"),
        shutil.which("chromium"),
    ]
    for cand in candidates:
        if cand and Path(cand).exists():
            return str(cand)
    return None


def convert_html_to_pdf(html_path: Path, pdf_path: Path) -> Tuple[bool, str]:
    """Convert generated HTML report into an A4 PDF using local Chrome headless or WeasyPrint/wkhtmltopdf."""
    chrome = _find_chrome_binary()
    if chrome:
        proc = subprocess.run(
            [
                chrome,
                "--headless=new",
                "--disable-gpu",
                "--no-pdf-header-footer",
                f"--print-to-pdf={pdf_path}",
                html_path.resolve().as_uri(),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=60,
            check=False,
        )
        if proc.returncode == 0 and pdf_path.exists() and pdf_path.stat().st_size > 0:
            return True, "chrome-headless"

    weasy = shutil.which("weasyprint")
    if weasy:
        proc = subprocess.run(
            [weasy, str(html_path), str(pdf_path)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=60,
            check=False,
        )
        if proc.returncode == 0 and pdf_path.exists():
            return True, "weasyprint"

    wkhtml = shutil.which("wkhtmltopdf")
    if wkhtml:
        proc = subprocess.run(
            [wkhtml, "--quiet", str(html_path), str(pdf_path)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=60,
            check=False,
        )
        if proc.returncode == 0 and pdf_path.exists():
            return True, "wkhtmltopdf"

    return False, "Tidak ditemukan Chrome headless / weasyprint / wkhtmltopdf untuk cetak PDF"


def format_report_base_name(summary: ScanSummary) -> str:
    """Return sanitized '<App Name> (<Platform>)' stem for output folder and report files."""
    raw_app = (
        summary.app_name.strip()
        or (Path(summary.target_path).stem if summary.target_path else "")
        or summary.package_name.strip()
        or "Mobile App"
    )
    safe_app = re.sub(r'[<>:"/\\|?*\x00-\x1f]+', " ", raw_app)
    safe_app = re.sub(r"\s+", " ", safe_app).strip(" .") or "Mobile App"

    plat_map = {
        "android": "Android",
        "ios": "iOS",
        "dynamic-android": "Dynamic Android",
        "dynamic-ios": "Dynamic iOS",
    }
    plat_label = plat_map.get(summary.platform.lower(), summary.platform.title())
    return f"{safe_app} ({plat_label})"


def _write_report_bundle(
    out_dir: Path,
    base_name: str,
    md_text: str,
    html_text: str,
    payload: dict,
    generate_pdf: bool = True,
) -> dict[str, Optional[Path]]:
    out_dir.mkdir(parents=True, exist_ok=True)
    md_path = out_dir / f"{base_name}.md"
    json_path = out_dir / f"{base_name}.json"
    html_path = out_dir / f"{base_name}.html"
    pdf_path: Optional[Path] = out_dir / f"{base_name}.pdf"

    md_path.write_text(md_text, encoding="utf-8")
    html_path.write_text(html_text, encoding="utf-8")
    json_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")

    pdf_engine = None
    if generate_pdf and pdf_path is not None:
        ok, engine_or_err = convert_html_to_pdf(html_path, pdf_path)
        if ok:
            pdf_engine = engine_or_err
        else:
            pdf_path = None
    else:
        pdf_path = None

    return {
        "md": md_path,
        "json": json_path,
        "html": html_path,
        "pdf": pdf_path,
        "pdf_engine": pdf_engine,  # type: ignore[dict-item]
    }


def _base_json_payload(summary: ScanSummary, core_profile: Optional[dict] = None) -> dict:
    return {
        "platform": summary.platform,
        "target_path": summary.target_path,
        "app_name": summary.app_name,
        "package_name": summary.package_name,
        "version": summary.version,
        "is_flutter": summary.is_flutter,
        "severity_counts": summary.counts_by_severity(),
        "tools_used": summary.tools_used,
        "tools_missing": summary.tools_missing,
        "metadata": summary.metadata,
        "core_profile": core_profile or _derive_core_profile(summary),
        "discovered_urls": summary.discovered_urls,
        "flutter_signals": summary.flutter_signals,
    }


def write_summary_reports(
    summary: ScanSummary,
    out_dir: Path,
    generate_pdf: bool = True,
    core_profile: Optional[dict] = None,
) -> dict[str, Optional[Path]]:
    """Write '<App Name> (<Platform>) - Summary.md/.json/.html/.pdf' without finding cards."""
    profile = core_profile or _derive_core_profile(summary)
    base_name = f"{format_report_base_name(summary)} - Summary"
    payload = _base_json_payload(summary, core_profile=profile)
    return _write_report_bundle(
        out_dir,
        base_name,
        render_summary_markdown(summary, core_profile=profile),
        render_summary_html(summary, core_profile=profile),
        payload,
        generate_pdf=generate_pdf,
    )


def write_reports(
    summary: ScanSummary,
    out_dir: Path,
    generate_pdf: bool = True,
) -> dict[str, Optional[Path]]:
    """Write <App Name> (<Platform>).md/.json/.html and (when available) .pdf."""
    base_name = format_report_base_name(summary)
    payload = _base_json_payload(summary)
    payload["findings"] = [f.to_dict() for f in summary.sorted_findings()]
    return _write_report_bundle(
        out_dir,
        base_name,
        render_markdown(summary),
        render_html(summary),
        payload,
        generate_pdf=generate_pdf,
    )


def default_output_root(anchor_file: str | Path) -> Path:
    """Store scan artifacts outside project repositories."""
    root = Path.home() / ".venturo-flutter-security"
    root.mkdir(mode=0o700, exist_ok=True)
    return root


def default_output_dir(
    anchor_file: str | Path,
    summary: ScanSummary,
    category: str = "findings",
) -> Path:
    """Return categorized output folder: output/<category>/<App Name> (<Platform>)/."""
    return default_output_root(anchor_file) / category / format_report_base_name(summary)


def file_manager_label() -> str:
    """Return user-facing name of the current OS file manager."""
    sys_name = platform.system().lower()
    if sys_name == "darwin":
        return "Finder"
    if sys_name.startswith("win"):
        return "File Explorer"
    return "File Manager"


def reveal_path_in_file_manager(target_path: Path) -> bool:
    """Reveal a report file (or open its folder) in the OS file manager."""
    resolved = Path(target_path).expanduser().resolve()
    target_dir = resolved.parent if resolved.is_file() else resolved
    sys_name = platform.system().lower()

    try:
        if sys_name == "darwin":
            cmd = ["open", "-R", str(resolved)] if resolved.is_file() else ["open", str(resolved)]
            subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return True

        if sys_name.startswith("win"):
            if resolved.is_file():
                subprocess.Popen(
                    ["explorer", f"/select,{resolved}"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
            elif hasattr(os, "startfile"):
                os.startfile(str(target_dir))  # type: ignore[attr-defined]
            else:
                subprocess.Popen(
                    ["explorer", str(target_dir)],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
            return True

        opener = shutil.which("xdg-open") or shutil.which("gio")
        if opener:
            cmd = [opener, "open", str(target_dir)] if Path(opener).name == "gio" else [opener, str(target_dir)]
            subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return True

        wsl_explorer = shutil.which("explorer.exe")
        if wsl_explorer:
            subprocess.Popen(
                [wsl_explorer, "."],
                cwd=str(target_dir),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            return True
    except OSError:
        return False

    return False


def prompt_reveal_output(reports: dict, *, enabled: bool = True) -> bool:
    """Ask interactively whether to reveal the generated report in the OS file manager."""
    if not enabled or not sys.stdin.isatty():
        return False

    raw_target = reports.get("pdf") or reports.get("html") or reports.get("md") or reports.get("json")
    if not raw_target:
        return False
    target = Path(raw_target)
    label = file_manager_label()

    try:
        ans = input(f"\nBuka hasil di {label}? [y/N]: ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        print("")
        return False

    if ans in ("y", "ya", "yes"):
        opened = reveal_path_in_file_manager(target)
        if not opened:
            print(f"Info: tidak dapat membuka {label} otomatis. Lokasi file: {target.parent}")
        return opened
    return False
