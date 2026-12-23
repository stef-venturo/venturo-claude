"""Aturan: fakta (facts.py) -> temuan ber-kategori MASVS/MSTG + severity.

apply_rules memanggil aturan di rules_manifest.py dan rules_dart.py dalam urutan tetap: urutan itu
menjadi urutan temuan di laporan, dan temuan kembar diberi ID berakhiran -2, -3 menurut urutan ini."""
from __future__ import annotations

from typing import NamedTuple

import rules_dart as dart
import rules_dex as dex
import rules_manifest as manifest
from dex_strings import DEX_LOCATION, SRC_DEX
from findings import Findings
from rules_manifest import LEGACY_NSC_API, SRC_MANIFEST, cleartext_policy


class Good(NamedTuple):
    """Postur baik: temuan positif info tanpa penalti."""
    cat: str
    title: str
    location: str
    evidence: str
    benefit: str
    tags: list[str] | None = None


def _add_good(F: Findings, g: Good) -> None:
    F.add(SRC_MANIFEST, "info", "confirmed", g.cat, g.title, g.location, g.evidence,
          "Pertahankan; tidak perlu tindakan.", tags=g.tags or [], positive=True, why=g.benefit)


def rasp_view(facts: dict, re_facts: dict) -> dict:
    """Sinyal RASP gabungan: string Dart + lib native (.so terpisah, mis. libts.so Talsec,
    libtoolChecker.so RootBeer, luput dari string-mine libapp.so). Tidak mengubah re_facts:
    re_facts kosong harus tetap berarti 'kode Dart tidak terbaca'."""
    native = [l for l in (facts.get("security_libs") or []) if l["cls"] == "resilience"]
    return {"rasp": bool(re_facts.get("rasp") or native),
            "rasp_signals": sorted(set((re_facts.get("rasp_signals") or [])
                                       + [l["label"].lower() for l in native]))[:8],
            "raw_rasp": ((re_facts.get("raw_rasp") or [])
                         + [f"{l['so']} ({l['label']})" for l in native])[:10],
            "native": native}


def apply_rules(facts: dict, re_facts: dict, secrets: list[dict], F: Findings) -> None:
    """Semua aturan APK: manifest & sertifikat, resources, secret gitleaks, kode (Dart, atau Kotlin/Java
    dari DEX untuk APK native), lalu postur baik."""
    for manifest_rule in (manifest.cleartext_config_findings, manifest.debuggable_finding, manifest.backup_findings,
                          manifest.signing_findings, manifest.nsc_findings, manifest.deeplink_findings,
                          manifest.min_sdk_finding, manifest.exported_findings, manifest.provider_findings,
                          manifest.permission_findings):
        manifest_rule(facts, F)
    if re_facts.get("re_source") == SRC_DEX:   # APK Android native: kode dari DEX
        dex.dex_findings(facts, re_facts, secrets, F)
        _native_posture(facts, re_facts, F)
        return
    dart.firebase_db_finding(facts, re_facts, F)
    dart.google_key_finding(facts, F)
    dart.gitleaks_findings(secrets, F)
    _dart_findings(facts, re_facts, F)
    _posture_findings(facts, re_facts, F)


def _dart_findings(facts: dict, re_facts: dict, F: Findings) -> None:
    """Temuan dari snapshot Dart (libapp.so), berurutan."""
    dart.obfuscation_findings(re_facts, F)
    dart.crypto_findings(re_facts, F)
    dart.firebase_storage_finding(re_facts, F)
    dart.dart_google_key_finding(facts, re_facts, F)
    dart.embedded_secret_finding(re_facts, F)
    dart._backend_key_findings(re_facts.get("backend_keys") or [], dart.SRC_DART, F, legacy=re_facts.get("legacy_contents"))
    dart.cleartext_url_findings(re_facts, cleartext_policy(facts), F)
    dart.shared_pref_finding(re_facts, F)
    dart.endpoint_finding(re_facts, F)
    dart.sentry_findings(re_facts, F)
    dart.location_finding(re_facts, F)
    dart.webview_finding(facts, re_facts, F)


# ---------- postur baik (temuan positif, info, tanpa penalti) ----------

def _posture_findings(facts: dict, re_facts: dict, F: Findings) -> None:
    _good_cleartext(facts, F)
    _good_manifest(facts, F)
    _rasp_finding(facts, re_facts, F)
    _good_dart_crypto(re_facts, F)
    _pinning_unknown_finding(facts, re_facts, F)
    _good_storage(facts, re_facts, F)


def _native_posture(facts: dict, re_facts: dict, F: Findings) -> None:
    _good_cleartext(facts, F)
    _good_manifest(facts, F)
    _rasp_finding(facts, re_facts, F, code_loc=DEX_LOCATION)
    dex.dex_posture(re_facts, F)
    _pinning_unknown_finding(facts, re_facts, F, code="kode Kotlin/Java", code_loc="DEX")
    dex.good_secure_storage(re_facts, F)
    _good_sqlcipher(facts, F)


def _https_basis(facts: dict, nsc: dict) -> str:
    """Dasar kesimpulan "cleartext diblokir": atribut manifest, NSC, atau default targetSdk."""
    tsdk_g = facts.get("target_sdk") or 0
    min_sdk_g = facts.get("min_sdk") or 0
    return ('usesCleartextTraffic="false"' if facts.get("cleartext_attr") == "false"
            else f"NSC (menimpa manifest di Android 7+, minSdk={min_sdk_g})"
            if nsc.get("found") and min_sdk_g >= LEGACY_NSC_API
            else f"NSC untuk Android 7+, default targetSdk {tsdk_g} untuk Android 6 ke bawah "
                 f"(minSdk={min_sdk_g or '?'})" if nsc.get("found")
            else f"default pada targetSdk {tsdk_g} (>=28 memblokir cleartext)")


def _good_cleartext(facts: dict, F: Findings) -> None:
    nsc = facts.get("nsc") or {}
    if cleartext_policy(facts)["blocked"] and not nsc.get("cleartext_permitted"):
        basis = _https_basis(facts, nsc)
        _add_good(F, Good("MSTG-NETWORK-2", "Trafik dipaksa HTTPS (tak ada HTTP polos)", "AndroidManifest / NSC",
             "cleartext diblokir: " + basis + (" + NSC tak mengizinkan cleartext" if nsc.get("found") else ""),
             "HTTP polos tidak diizinkan → data transit terenkripsi, mempersempit peluang penyadapan/MITM.", ["network"]))


def _good_manifest(facts: dict, F: Findings) -> None:
    nsc = facts.get("nsc") or {}
    if not facts.get("debuggable"):
        _add_good(F, Good("MSTG-CODE-2", "Build rilis non-debuggable", "AndroidManifest", "android:debuggable tidak di-set true",
             "Debugger tidak bisa di-attach ke app rilis → memori proses & token tidak mudah dibaca.", ["code"]))
    if facts.get("sig_v2") or facts.get("sig_v3"):
        vers = ", ".join(v for v, ok in (("v2", facts.get("sig_v2")), ("v3", facts.get("sig_v3"))) if ok)
        _add_good(F, Good("MSTG-CODE-1", f"Ditandatangani skema modern ({vers})", "META-INF", f"signature {vers} hadir",
             "Signing v2/v3 melindungi integritas seluruh APK — tidak rawan penyisipan Janus seperti v1-only.", ["integrity"]))
    if facts.get("allow_backup_attr") == "false":
        _add_good(F, Good("MSTG-STORAGE-8", "Backup aplikasi dimatikan eksplisit", "AndroidManifest", 'android:allowBackup="false"',
             "Isi data app tidak bisa ditarik lewat adb backup biasa → mempersempit kebocoran di device tanpa root.", ["storage"]))
    if nsc.get("pinning"):
        _add_good(F, Good("MSTG-NETWORK-4", "Certificate pinning dikonfigurasi", "network_security_config.xml", "<pin-set> ditemukan",
             "Koneksi hanya dipercaya ke sertifikat yang dipin → MITM lebih sulit meski ada CA jahat terpasang.", ["network"]))


def _rasp_finding(facts: dict, re_facts: dict, F: Findings, code_loc: str = "libapp.so (Dart)") -> None:
    rv = rasp_view(facts, re_facts)
    nat_res = rv["native"]
    if rv["rasp"]:
        sigs = ", ".join(rv["rasp_signals"]) or "pola RASP"
        parts = ([code_loc] if re_facts.get("rasp") else []) \
            + ([", ".join(l["so"] for l in nat_res)] if nat_res else [])
        loc = " + ".join(parts)
        F.add(SRC_MANIFEST, "info", "confirmed", "MSTG-RESILIENCE-4",
              "Proteksi runtime (RASP/anti-tamper) terdeteksi", loc,
              f"sinyal: {sigs}", "Pertahankan; ini pertahanan yang baik.",
              tags=["resilience"], positive=True,
              why="RASP (mis. freeRASP/Talsec, RootBeer) mendeteksi root, debugger, emulator, dan alat "
                  "instrumentasi seperti frida saat app berjalan. Ini pertahanan yang baik. Catatan untuk "
                  "tim security: uji dinamis terhadap app ini perlu menangani RASP lebih dulu.",
              detail="\n".join(rv["raw_rasp"]) or None,
              highlight=["freerasp", "talsec", "frida", "RootBeer", "magisk"])


def _good_dart_crypto(re_facts: dict, F: Findings) -> None:
    if re_facts.get("aes_gcm") or re_facts.get("hmac"):
        algo = "AES-GCM" if re_facts.get("aes_gcm") else "HMAC (encrypt-then-MAC)"
        _add_good(F, Good("MSTG-CRYPTO-2", f"Enkripsi terotentikasi tersedia ({algo})", "libapp.so (Dart)",
             f"{algo} terdeteksi di object pool",
             "Mode terotentikasi menjamin keaslian data terenkripsi → perubahan ciphertext terdeteksi (beda dari CBC telanjang).", ["crypto"]))
    if re_facts.get("tls_pinning"):  # P2: pinning level-Dart (dulu kebaca "tak ada" krn cuma cek NSC)
        _add_good(F, Good("MSTG-NETWORK-4", "Certificate pinning di level kode Dart terdeteksi", "libapp.so (Dart)",
             "pola pinning (dio/http/plugin) ditemukan di object pool",
             "Pinning di kode Dart menyulitkan MITM meski CA jahat terpasang. Verifikasi benar diterapkan (bukan sekadar dependensi).",
             ["network"]))


def _pinning_unknown_finding(facts: dict, re_facts: dict, F: Findings, code: str = "Dart",
                             code_loc: str = "libapp.so") -> None:
    nsc = facts.get("nsc") or {}
    # Pinning TAK terdeteksi & app berkomunikasi ke jaringan → jangan DIAM; sampaikan sbg
    # "perlu konfirmasi dinamis" (absennya deteksi BUKAN bukti tak ada pinning).
    if not nsc.get("pinning") and not re_facts.get("tls_pinning") and (re_facts.get("hosts") or re_facts.get("endpoints")):
        re_note = " (deteksi dari string, pinning yang ditulis manual bisa terlewat)"
        trust_note = ("; ada setTrustedCertificatesBytes (bisa pinning, bisa sekadar menambah CA: "
                      "pastikan dinamis)") if re_facts.get("custom_trust") else ""
        F.add(SRC_MANIFEST, "info", "needs-dynamic", "MSTG-NETWORK-4",
              "Certificate pinning TIDAK terdeteksi secara statis — konfirmasi dinamis",
              f"manifest/NSC + {code_loc}", f"tak ada <pin-set> NSC maupun pola pinning {code}" + re_note + trust_note,
              "Bila data sensitif, terapkan certificate pinning; pastikan status sebenarnya dengan uji MITM dinamis.",
              cwe="CWE-295", tags=["network"],
              why="App berkomunikasi ke jaringan tapi tak ada tanda pinning statis. Absennya deteksi BUKAN bukti tak ada pinning (pinning yang ditulis manual bisa terlewat) → perlu konfirmasi dinamis.",
              impact="Tanpa pinning, proxy/CA jahat yang terpasang di perangkat bisa menyadap HTTPS (MITM). Perlu dipastikan saat runtime.")


def _good_storage(facts: dict, re_facts: dict, F: Findings) -> None:
    if re_facts.get("secure_storage"):
        _add_good(F, Good("MSTG-STORAGE-1", "Penyimpanan aman tersedia (flutter_secure_storage)", "libapp.so (Dart)",
             "FlutterSecureStorage terdeteksi (indikasi dependensi — verifikasi dipakai utk data sensitif)",
             "flutter_secure_storage memakai Keystore/Keychain. Keberadaan ≠ jaminan semua data sensitif disimpan di sana; verifikasi penerapan.", ["storage"]))
    _good_sqlcipher(facts, F)


def _good_sqlcipher(facts: dict, F: Findings) -> None:
    # gap#1: SQLCipher (DB terenkripsi) = .so native terpisah; postur baik bila ter-link.
    for l in (facts.get("security_libs") or []):
        if l["cls"] == "storage":
            _add_good(F, Good("MSTG-STORAGE-2", f"Database lokal terenkripsi tersedia ({l['label'].split(' (')[0]})",
                 f"lib/*/{l['so']}", f"{l['so']} ter-link",
                 "SQLCipher mengenkripsi DB SQLite di disk. Keberadaan lib ≠ jaminan dipakai utk data sensitif; verifikasi penerapan.",
                 ["storage", "crypto"]))
