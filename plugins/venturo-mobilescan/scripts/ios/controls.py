"""Translate iOS configuration and code evidence into report controls."""
from __future__ import annotations

from .common import ScanSummary


def _keychain_note(summary: ScanSummary) -> str:
    if summary.native_facts.get("keychain_api"):
        return "Referensi API Keychain terdeteksi. Verifikasi data dan atribut akses yang digunakan."
    if summary.code_facts.get("secure_storage"):
        return "Ada sinyal pustaka secure storage. Verifikasi penggunaan Keychain di source."
    return "Periksa penyimpanan kredensial di source."


def _pinning(summary: ScanSummary) -> tuple[str, str]:
    if summary.metadata.get("ats", {}).get("NSPinnedDomains"):
        return "present", "Pin ATS dikonfigurasi untuk setidaknya satu domain. Verifikasi cakupannya."
    if summary.code_facts.get("pinning_api"):
        return "present", "Referensi API pinning Dart terdeteksi. Verifikasi penerapannya saat runtime."
    if summary.code_facts.get("tls_pinning"):
        return "unknown", "Referensi pinning Dart ditemukan. Verifikasi konfigurasi dan perilaku saat runtime."
    return "unknown", "Pinning di kode tidak dapat dipastikan dari IPA."


def _obfuscation(summary: ScanSummary) -> tuple[str, str]:
    from rules_dart import READABLE_PKGS_NOT_OBF

    count = summary.code_facts.get("readable_dart_pkgs", 0)
    if count >= READABLE_PKGS_NOT_OBF:
        return "absent", f"{count} jalur paket Dart masih terbaca. Periksa opsi build."
    return "unknown", "Verifikasi opsi obfuscation pada build rilis."


def _rasp_note(summary: ScanSummary) -> str:
    if summary.code_facts.get("rasp_signals"):
        return "Sinyal Dart terdeteksi. Efektivitas perlu diuji."
    if summary.metadata.get("dart_strings_read") and summary.metadata.get("dart_macho_parsed"):
        return "Tidak ada sinyal RASP di kode Dart."
    return "Proteksi runtime belum diperiksa."


def ios_controls(summary: ScanSummary, level: str, ats: dict) -> list[dict]:
    meta = summary.metadata
    high = level == "high"
    debug = meta.get("debuggable") if meta.get("entitlements_read") else None
    pin_state, pin_note = _pinning(summary)
    controls = [
        {**ats, "relevant": True},
        {"id": "keychain", "label": "Keychain", "state": "unknown", "relevant": high,
         "note": _keychain_note(summary)},
        {"id": "jailbreak", "label": "Deteksi jailbreak", "state": "unknown", "relevant": high,
         "note": "Efektivitas tidak dinilai dari IPA."},
        {"id": "debugging", "label": "Debugging dinonaktifkan", "relevant": True,
         "state": "unknown" if debug is None else "absent" if debug else "present",
         "note": "get-task-allow dari signature." if debug is not None else "Entitlement tidak terbaca."},
        {"id": "pinning", "label": "Certificate pinning", "state": pin_state,
         "relevant": level in ("medium", "high"), "note": pin_note},
        {"id": "rasp", "label": "Proteksi runtime (RASP)", "relevant": high,
         "state": "unknown",
         "note": _rasp_note(summary)},
    ]
    if summary.is_flutter:
        state, note = _obfuscation(summary)
        controls.append({"id": "obfuscation", "label": "Obfuscation Dart", "state": state,
                         "relevant": high, "note": note})
    return controls
