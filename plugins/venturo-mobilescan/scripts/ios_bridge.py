#!/usr/bin/env python3
"""Petakan hasil scan IPA ke skema laporan dan skor bersama mobilescan."""
from __future__ import annotations

import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from cvss_map import rate
from firebase_guidance import MUST_CHECK_FIREBASE_DB, MUST_CHECK_FIREBASE_STORAGE
from findings import HIGH_FLOOR, SEV_PENALTY, Findings, compute_score  # noqa: E402
from ios._tools import StepProgress  # noqa: E402
from ios.ats import exception_for_host
from ios.common import (  # noqa: E402
    ATS_SCOPED_KEYS, FLUTTER_ENV_RULE, IOS_ENV_RULE, IOS_PLATFORM_LABEL, Finding, ScanSummary, ats_global_loads_ignored,
    load_patterns, redact_secret,
)
from ios.controls import ios_controls
from ios.ios_scanner import scan_ipa  # noqa: E402
from ios.network import report_endpoints
from ios.report_coverage import report_coverage  # noqa: E402


# Keyakinan: fakta pasti dari Info.plist/entitlements/berkas terkemas = confirmed; selain itu
# (pola string, simbol Mach-O, heuristik) = suspected → penalti skor ditimbang lebih ringan.
CONFIRMED_IOS_RULES = frozenset({
    "IOS-GET-TASK-ALLOW", "IOS-MINOS-OLD", "IOS-ATS-ARBITRARY-LOADS",
    "IOS-ATS-WEB-ARBITRARY-LOADS", "IOS-ATS-EXCEPTIONS", "IOS-FILE-SHARING-ENABLED",
    "IOS-URL-SCHEMES", IOS_ENV_RULE, FLUTTER_ENV_RULE, "IOS-NO-PIE",
})


# Secret di IPA = ikut ke app (sama seperti isi APK) -> severity dari CVSS v4.0 yang SAMA dengan
# Android, bukan angka tetap mesin iOS. Sentry DSN sengaja tak ada di sini: publik by design (info).
SECRET_CVSS = {"SEC-AWS-KEY": "EMBEDDED_SECRET", "SEC-PRIVATE-KEY": "EMBEDDED_SECRET",
               "SEC-FIREBASE-APIKEY": "GOOGLE_KEY", "SEC-GENERIC-SECRET": "GENERIC_SECRET"}
SECRET_WHY = {
    "EMBEDDED_SECRET": ("Severity critical (suspected): pola secret berketepatan tinggi (AWS/private key) ikut "
                        "terbundel di IPA (CVSS 9.3). Bukan high: siapa pun yang punya IPA bisa mengambilnya tanpa "
                        "syarat dan nilainya memberi akses penuh. Tetap suspected karena statik tak bisa memastikan "
                        "key masih aktif."),
    "GOOGLE_KEY": ("Severity medium (suspected): key Google/Firebase ada di IPA dan tak terbukti dibatasi. "
                   "Bukan high: key ini tidak membuka data dengan sendirinya, data tetap dijaga Rules. "
                   "Bukan low: tanpa batasan bundle ID/API bisa dipakai dari luar (kuota/biaya)."),
    "GENERIC_SECRET": ("Severity medium (suspected): pola mirip secret ada di file yang ikut IPA. Bukan high: "
                       "pola ini sering cocok dengan nilai publik, perlu dilihat manusia. Bukan low: kalau "
                       "ternyata rahasia sungguhan, siapa pun yang punya IPA bisa memakainya."),
}


def _secret_rating(rule_id: str) -> tuple[str, str] | None:
    """(severity, id CVSS) untuk temuan secret iOS; None = bukan secret, severity mesin iOS dipakai."""
    if rule_id.startswith("GITLEAKS:"):   # gitleaks: jenis dari RuleID, fungsi CVSS sama dgn scan source
        from source_scan import rate_secret
        r = rate_secret(rule_id.split(":", 1)[1], ships=True)
        return r["severity"], r["cvss"]["id"]
    cid = SECRET_CVSS.get(rule_id)
    return (rate(cid)["band"], cid) if cid else None


import re as _re
from dataclasses import replace as _replace

# Pengaman di batas keluar: cuplikan mesin iOS hanya menyamarkan secret milik temuannya sendiri,
# jadi secret LAIN di baris yang sama bisa tampil utuh (bug bawaan common.scan_text_with_rules).
# Semua teks temuan disaring ulang dengan SEMUA pola secret sebelum masuk laporan.
_SECRET_RX = [_re.compile(r["regex"], _re.M) for r in load_patterns().get("secret_patterns", [])]


def _scrub(text: str) -> str:
    """Samarkan setiap nilai yang cocok pola secret (nilai tidak pernah keluar utuh)."""
    for rx in _SECRET_RX:
        text = rx.sub(lambda m: m.group(0).replace(m.group(m.lastindex or 0), redact_secret(m.group(m.lastindex or 0))), text)
    return text


FIREBASE_CHECKS = {
    "FIREBASE-STORAGE-FOUND": MUST_CHECK_FIREBASE_STORAGE,
    "FIREBASE-RTDB-FOUND": MUST_CHECK_FIREBASE_DB,
}

IOS_CVSS = {
    "IOS-GET-TASK-ALLOW": "IOS_DEBUGGABLE",
    "IOS-FILE-SHARING-ENABLED": "IOS_FILE_SHARING",
    "IOS-ATS-ARBITRARY-LOADS": "CLEARTEXT",
    "IOS-ATS-WEB-ARBITRARY-LOADS": "CLEARTEXT",
    "IOS-NATIVE-SSL-BYPASS": "IOS_TLS_BYPASS",
    IOS_ENV_RULE: "IOS_PACKAGED_ENV",
    FLUTTER_ENV_RULE: "IOS_PACKAGED_ENV",
}
IOS_WHY = {
    "IOS_DEBUGGABLE": ("Severity medium: debugger dapat membaca dan mengubah memori aplikasi. "
                       "Bukan high karena butuh akses fisik dan izin debugging perangkat. "
                       "Bukan low karena akses debugger mencakup proses aplikasi."),
    "CLEARTEXT": ("Severity high: bila data sensitif lewat HTTP, pihak di jalur jaringan dapat membaca "
                  "atau mengubahnya. Bukan critical karena harus berada di jalur trafik. "
                  "Bukan medium karena dampak bisa mencakup data sesi dan integritas respons."),
    "IOS_FILE_SHARING": "Severity low: paparan terbatas pada dokumen yang dibagikan lewat perangkat.",
    "ACCESS_RULES": ("Severity medium: aturan akses Firebase harus ditinjau. "
                     "Bukan high karena IPA tidak membuktikan aturan akses terbuka. "
                     "Bukan low karena aturan terbuka bisa membocorkan atau mengubah data backend."),
    "IOS_TLS_BYPASS": ("Severity high: jika selector dipakai untuk menonaktifkan validasi, pihak di jalur jaringan "
                       "dapat membaca data sesi dan mengubah respons. Bukan critical karena perlu posisi di jalur "
                       "trafik. Bukan medium karena dampaknya mencakup kerahasiaan dan integritas sesi. "
                       "Tetap dugaan sampai pemakaian selector dikonfirmasi."),
    "IOS_PACKAGED_ENV": ("Severity medium: file konfigurasi ikut terdistribusi dan dapat dibaca dari paket. "
                         "Bukan high karena tidak ada bukti kredensial berhak akses luas. Bukan low karena "
                         "kredensial aktif di dalam file bisa memberi akses ke data atau layanan. "
                         "Yang terkonfirmasi adalah keberadaan file."),
}

IOS_LOW_WHY = {
    "IOS-MINOS-OLD": "Dukungan OS lama menambah risiko paparan pada perangkat yang belum menerima perbaikan keamanan.",
    "IOS-NATIVE-WEAK-CRYPTO": "Simbol kriptografi lama terlihat. Pemakaian untuk melindungi data sensitif belum terbukti.",
    "IOS-NATIVE-INSECURE-RANDOM": "Impor PRNG terlihat. Penggunaan untuk token atau kunci belum terbukti.",
    "IOS-NATIVE-KEYCHAIN-ACCESSIBLE": "Referensi atribut akses longgar terlihat. Konfigurasi item Keychain belum terbukti.",
    "IOS-NATIVE-UIWEBVIEW": "Komponen lama terdeteksi. Konten tak tepercaya atau bridge JavaScript belum terbukti.",
    "IOS-NATIVE-BANNED-API": "Impor API C berisiko terlihat. Alur dari input tak tepercaya belum terbukti.",
    "IOS-NO-PIE": "Flag PIE tidak aktif, sehingga hardening alamat memori berkurang.",
    "IOS-NO-STACK-CANARY": "Simbol stack canary tidak terlihat. Kondisi fungsi yang diproteksi masih perlu ditinjau.",
    "NET-CLEARTEXT-URL": "Konfigurasi ATS tidak menunjukkan izin HTTP yang berlaku untuk host ini. "
                         "Pemakaian aktual dan API jaringan yang dipakai masih perlu dikonfirmasi.",
}


def _host(url: str) -> str:
    try:
        return urlparse(url).hostname or ""
    except ValueError:
        return ""


def _safe_text(value: str) -> str:
    return _re.sub(r"https?://[^\s<>\"']+", lambda m: _host(m.group()) or "[URL]",
                   _scrub(value or ""))


def _ats_exception_domains(ats: dict) -> dict:
    domains = ats.get("NSExceptionDomains")
    if not isinstance(domains, dict):
        return {}
    return {host.lower(): cfg for host, cfg in domains.items() if isinstance(cfg, dict)}


def _allows_insecure_http(cfg: dict) -> bool:
    return (cfg.get("NSExceptionAllowsInsecureHTTPLoads") is True
            or cfg.get("NSTemporaryExceptionAllowsInsecureHTTPLoads") is True)


def _has_insecure_ats_domains(ats: dict) -> bool:
    return any(_allows_insecure_http(cfg) for cfg in _ats_exception_domains(ats).values())


def _cleartext_hosts(findings: list[Finding]) -> list[str]:
    ignored = ("apple.com", "goo.gl")
    hosts = {_host(f.evidence) for f in findings if f.rule_id == "NET-CLEARTEXT-URL"}
    return sorted(h for h in hosts if h and not any(h == d or h.endswith("." + d) for d in ignored))


def _global_http_allowed(ats: dict) -> bool:
    return ats.get("NSAllowsArbitraryLoads") is True and not ats_global_loads_ignored(ats)


def _ats_cleartext_rule(ats: dict, domains: dict, host: str) -> str | None:
    # Domain entries replace global ATS settings, including inherited entries for subdomains.
    exception = exception_for_host(domains, host)
    if exception is not None:
        return "IOS-ATS-EXCEPTIONS" if _allows_insecure_http(exception) else None
    if _global_http_allowed(ats):
        return "IOS-ATS-ARBITRARY-LOADS"
    if ats.get("NSAllowsArbitraryLoadsInWebContent") is True:
        return "IOS-ATS-WEB-ARBITRARY-LOADS"
    return None


def _reportable_findings(summary: ScanSummary):
    seen = set()
    firebase_ids = {*FIREBASE_CHECKS, "SEC-FIREBASE-APIKEY"}
    ats = summary.metadata.get("ats", {})
    domains = _ats_exception_domains(ats)
    rule_ids = {f.rule_id for f in summary.findings}
    allowed_hosts: dict[str, list[str]] = {}
    other_hosts = []
    for host in _cleartext_hosts(summary.findings):
        rule = _ats_cleartext_rule(ats, domains, host)
        if rule is not None and rule in rule_ids:
            allowed_hosts.setdefault(rule, []).append(host)
        else:
            other_hosts.append(host)
    for f in summary.findings:
        if f.rule_id in {"CRYPTO-WEAK-AES-CBC", "NET-CLEARTEXT-URL"}:
            continue
        if f.rule_id in firebase_ids:
            if f.rule_id in seen:
                continue
            seen.add(f.rule_id)
            matches = [entry for entry in summary.findings if entry.rule_id == f.rule_id]
            if len(matches) > 1:
                evidence = sorted({_safe_text(entry.evidence) for entry in matches})
                locations = sorted({_safe_text(entry.location) for entry in matches})
                f = _replace(f, evidence=", ".join(evidence), location=", ".join(locations), code_snippet="")
        hosts = allowed_hosts.get(f.rule_id)
        if hosts:
            f = _replace(f, evidence=f.evidence + ". Host HTTP dari paket: " + ", ".join(hosts),
                         description=f.description + " Referensi host berasal dari string paket. "
                         "Penggunaan jaringan belum terverifikasi.")
        yield f
    if other_hosts:
        yield Finding("NET-CLEARTEXT-URL", "Referensi HTTP dalam paket", "LOW", "MASVS-NETWORK",
                      "Paket IPA", "String HTTP terdeteksi. Penggunaan jaringan belum terverifikasi. "
                      "ATS hanya berlaku pada API jaringan yang menerapkannya.",
                      evidence=", ".join(other_hosts),
                      recommendation="Tinjau pemakaian host tersebut dan gunakan HTTPS.")


def _rated_finding(f: Finding, ats: dict) -> tuple[str, str | None, str]:
    cid = IOS_CVSS.get(f.rule_id)
    if f.rule_id == "IOS-ATS-ARBITRARY-LOADS" and ats_global_loads_ignored(ats):
        return "info", None, "Severity info: iOS 10 ke atas mengabaikan flag global saat ada kunci ATS yang lebih spesifik."
    if f.rule_id in FIREBASE_CHECKS:
        cid = "ACCESS_RULES"
    elif f.rule_id == "IOS-ATS-EXCEPTIONS" and _has_insecure_ats_domains(ats):
        cid = "CLEARTEXT"
    if cid:
        rating = rate(cid)
        return ("medium" if rating["conditional"] else rating["band"]), cid, IOS_WHY[cid]
    if f.rule_id in IOS_LOW_WHY:
        return "low", None, "Severity low: " + IOS_LOW_WHY[f.rule_id]
    # Indikasi tanpa bukti dampak tidak diberi skor CVSS.
    return "info", None, "Severity info: " + f.description


def _to_findings(summary: ScanSummary) -> Findings:
    F = Findings()
    ats = summary.metadata.get("ats", {})
    for f in _reportable_findings(summary):
        secret = _secret_rating(f.rule_id)
        if secret:
            sev, cid = secret
            why = SECRET_WHY.get(cid, f.description)
        else:
            sev, cid, why = _rated_finding(f, ats)
        confidence = "confirmed" if f.rule_id in CONFIRMED_IOS_RULES else "suspected"
        if f.rule_id in FIREBASE_CHECKS or f.rule_id == "NET-CLEARTEXT-URL":
            confidence = "needs-dynamic"
        F.add(
            source="ios-static", severity=sev, confidence=confidence, category=f.masvs,
            title=_safe_text(f.title), location=_safe_text(f.location),
            evidence=_safe_text(f.evidence), remediation=_safe_text(f.recommendation),
            impact=_safe_text(f.description), why=_safe_text(why),
            detail=_safe_text(f.code_snippet) or None, rule_id=f.rule_id, cvss=cid, content=f.secret_hash or None,
            cwe="CWE-798" if secret else None,
            **({"must_check": FIREBASE_CHECKS[f.rule_id]} if f.rule_id in FIREBASE_CHECKS else {}),
            **({"cvss_note": "CVSS tidak diterapkan pada catatan informasional."
                if sev == "info" else "Aturan low ini tidak memakai vektor CVSS."} if cid is None else {}),
        )
    return F


def _ats_control(meta: dict) -> dict:
    ats = meta.get("ats")
    ats_note = "Berlaku pada API yang menerapkan ATS."
    relaxed = False
    if ats is not None:
        active_keys = [key for key in ATS_SCOPED_KEYS if ats.get(key) is True]
        relaxed = _global_http_allowed(ats) or bool(active_keys) or _has_insecure_ats_domains(ats)
        if active_keys:
            ats_note += " Pengecualian aktif: " + ", ".join(active_keys) + "."
    unknown = ats is None or meta.get("ats_invalid")
    if unknown:
        ats_note = "Konfigurasi ATS tidak sepenuhnya terbaca."
    return {"id": "ats", "label": "App Transport Security",
            "state": "absent" if relaxed else "unknown" if unknown else "present",
            "note": ats_note}


def _code_context(summary: ScanSummary) -> dict:
    facts = summary.native_facts
    context = {"level": facts.get("level", "unknown"), "signals": facts.get("signals", [])}
    if not summary.code_facts:
        return context
    from mobilescan import _sensitivity
    # Only pass exact route segments to the shared prefix matcher (e.g. /auth, never /author).
    facts = summary.code_facts
    dart = _sensitivity({}, {**facts, "endpoints": facts.get("route_segments", facts.get("endpoints", []))})
    if not context["signals"]:
        return dart
    level = "high" if "high" in (context["level"], dart["level"]) else "medium"
    return {"level": level, "signals": dart["signals"] + context["signals"]}


def _target(summary: ScanSummary) -> dict:
    min_os = summary.metadata.get("MinimumOSVersion")
    return {
        "app_name": summary.app_name or summary.package_name or "IPA",
        "package": summary.package_name or None,
        "version_name": summary.version or None,
        "flutter": summary.is_flutter,
        "technologies": summary.technologies,
        "platform": "ios",
        "platform_label": IOS_PLATFORM_LABEL,
        "sdk_label": f"MinimumOSVersion {min_os}" if min_os else "iOS",
    }


def _add_verified_controls(F: Findings, controls: list[dict]) -> None:
    if any(c["id"] == "debugging" and c["state"] == "present" for c in controls):
        F.add("ios-static", "info", "confirmed", "MASVS-RESILIENCE", "Debugging via get-task-allow dinonaktifkan",
              "Signature", "Entitlements tidak memberikan get-task-allow.",
              "Pertahankan konfigurasi ini untuk rilis.", positive=True, rule_id="IOS-DEBUG-DISABLED",
              why="Aplikasi tidak memberikan izin ini untuk penyambungan debugger.")


def _report(summary: ScanSummary, *, use_gitleaks: bool = True) -> dict:
    """Laporan berbentuk sama dengan build() APK supaya render.render() memakainya apa adanya."""
    F = _to_findings(summary)
    context = _code_context(summary)
    controls = ios_controls(summary, context["level"], _ats_control(summary.metadata))
    coverage = report_coverage(summary, gitleaks=_gitleaks_status(summary, use_gitleaks=use_gitleaks))
    signals = summary.code_facts.get("rasp_signals", [])
    _add_verified_controls(F, controls)
    in_scope = summary.platform == "ios"  # Flutter hanya menentukan pemeriksaan khusus Dart.
    score = compute_score(F.items, in_scope)
    counts = {s: sum(1 for x in F.items if x["severity"] == s and not x.get("positive"))
              for s in SEV_PENALTY}
    return {
        "tool": "mobilescan", "schema": "0.1-ios",
        "target": _target(summary),
        "scan": {
            "static_tools": summary.tools_used,
            "timestamp": datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds"),
        },
        "summary": {"score": score, "in_scope": in_scope, "counts": counts,
                    "good": sum(bool(f.get("positive")) for f in F.items),
                    "rasp": bool(signals) if signals or coverage["dart"]["ran"] else None, "rasp_signals": signals},
        "endpoints": report_endpoints(summary.native_facts, summary.code_facts),
        "context": context,
        "controls": controls,
        "findings": F.items,
        "must_check": [{"id": f["id"], "title": f["title"], "steps": f["must_check"],
                        "cvss_if_open": f["cvss"]["score"]} for f in F.items if f.get("must_check")],
        "scan_meta": coverage,
    }


def _gitleaks_status(summary: ScanSummary, *, use_gitleaks: bool) -> dict:
    """Catat apakah Gitleaks dijalankan dan alasan jika dilewati."""
    if not use_gitleaks:
        return {"requested": False, "ran": False, "reason": "dinonaktifkan (--no-gitleaks)"}
    if "gitleaks" in summary.tools_used:
        import gitleaks_run
        return {"requested": True, "ran": True, "reason": None, "not_scanned": list(gitleaks_run.NOT_SCANNED_IPA)}
    if "gitleaks" in summary.tools_missing:
        return {"requested": True, "ran": False,
                "reason": summary.metadata.get("gitleaks_reason") or "gitleaks tak ditemukan atau gagal"}
    return {"requested": False, "ran": False, "reason": "tak ada aset teks di IPA untuk dipindai"}


def scan(ipa_path: Path | str, *, use_gitleaks: bool = True, progress: StepProgress | None = None) -> dict:
    """Scan satu IPA → laporan (dict) siap di-render / dijadikan JSON."""
    summary = scan_ipa(Path(ipa_path), progress=progress, use_gitleaks=use_gitleaks)
    return _report(summary, use_gitleaks=use_gitleaks)


def _selfcheck_ios_posture() -> None:
    import render

    s = ScanSummary(platform="ios", target_path="x.ipa", is_flutter=True)
    s.findings = [
        Finding("NET-CLEARTEXT-URL", "HTTP", "MEDIUM", "MASVS-NETWORK", "App", "",
                evidence=f"http://{host}/test-path")
        for host in ("api.contoh.id", "api.contoh.id", "ocsp.apple.com", "goo.gl")
    ]
    firebase = Finding("FIREBASE-STORAGE-FOUND", "Firebase", "MEDIUM", "MASVS-STORAGE",
                       "App", "Periksa aturan akses Firebase.")
    s.findings += [firebase, firebase]
    rep = _report(s)
    http, = [f for f in rep["findings"] if f["rule_id"] == "NET-CLEARTEXT-URL"]
    assert http["severity"] == "low" and http["confidence"] == "needs-dynamic"
    assert http["evidence"] == "api.contoh.id"
    assert http["detail"] is None and "test-path" not in str(rep)
    assert len(rep["must_check"]) == 1 and rep["must_check"][0]["cvss_if_open"] == 9.1
    page = render.render(rep)
    assert all(t in page for t in ("Ringkasan", "Wajib dicek", "Sensitivitas data", "Checklist"))
    assert all(t not in page for t in (" APK", "FLAG_SECURE", "DEX/Kotlin"))
    s.metadata["ats"] = {"NSAllowsArbitraryLoads": True}
    s.findings.append(Finding("IOS-ATS-ARBITRARY-LOADS", "ATS", "HIGH", "MASVS-NETWORK",
                              "Info.plist", "HTTP diizinkan.", evidence="ATS global"))
    rep = _report(s)
    assert not any(f["rule_id"] == "NET-CLEARTEXT-URL" for f in rep["findings"])
    ats = rep["findings"][-1]
    assert ats["severity"] == "high" and "api.contoh.id" in ats["evidence"]

    s.metadata["ats"]["NSExceptionDomains"] = {
        "contoh.id": {"NSIncludesSubdomains": True, "NSExceptionAllowsInsecureHTTPLoads": True},
        "api.contoh.id": {},
    }
    s.findings += [
        Finding("IOS-ATS-EXCEPTIONS", "Pengecualian ATS", "MEDIUM", "MASVS-NETWORK", "Info.plist", "",
                evidence="contoh.id"),
        Finding("NET-CLEARTEXT-URL", "HTTP", "MEDIUM", "MASVS-NETWORK", "App", "",
                evidence="http://staging.contoh.id/test-path"),
        Finding("NET-CLEARTEXT-URL", "HTTP", "MEDIUM", "MASVS-NETWORK", "App", "",
                evidence="http://api.lain.id/test-path"),
    ]
    by_rule = {f["rule_id"]: f for f in _report(s)["findings"]}
    assert by_rule["IOS-ATS-EXCEPTIONS"]["severity"] == "high"
    assert by_rule["IOS-ATS-EXCEPTIONS"]["evidence"].endswith("staging.contoh.id")
    assert by_rule["IOS-ATS-ARBITRARY-LOADS"]["evidence"].endswith("api.lain.id")
    assert by_rule["NET-CLEARTEXT-URL"]["evidence"] == "api.contoh.id"

    s.metadata["ats"] = {
        "NSAllowsArbitraryLoads": True,
        "NSAllowsArbitraryLoadsInWebContent": True,
    }
    s.findings = [f for f in s.findings if f.rule_id != "IOS-ATS-EXCEPTIONS"]
    s.findings.append(Finding("IOS-ATS-WEB-ARBITRARY-LOADS", "ATS WebView", "MEDIUM",
                              "MASVS-NETWORK", "Info.plist", "", evidence="ATS WebView"))
    by_rule = {f["rule_id"]: f for f in _report(s)["findings"]}
    assert by_rule["IOS-ATS-ARBITRARY-LOADS"]["severity"] == "info"
    assert by_rule["IOS-ATS-WEB-ARBITRARY-LOADS"]["severity"] == "high"
    assert "api.contoh.id" in by_rule["IOS-ATS-WEB-ARBITRARY-LOADS"]["evidence"]
    assert "NET-CLEARTEXT-URL" not in by_rule


def _ios_fixture() -> ScanSummary:
    s = ScanSummary(platform="ios", target_path="x.ipa", package_name="com.x.app",
                    app_name="Contoh App", version="1.2.0 (5)", is_flutter=True,
                    tools_used=["plistlib (built-in)", "macho-python (built-in)"],
                    metadata={"MinimumOSVersion": "12.0"}, code_facts={"hosts": ["api.contoh.id"]},
                    discovered_urls=["https://api.contoh.id/v1/login"])
    s.findings = [
        Finding("IOS-ATS-ARBITRARY-LOADS", "ATS dinonaktifkan", "HIGH", "MASVS-NETWORK",
                "Info.plist", "Koneksi HTTP ke semua domain diizinkan.",
                evidence="NSAllowsArbitraryLoads = true", recommendation="Set false, wajibkan HTTPS.",
                code_snippet="<key>NSAllowsArbitraryLoads</key>\n<true/>"),
        Finding("IOS-NATIVE-SSL-BYPASS", "Bypass validasi TLS di binary native", "HIGH",
                "MASVS-NETWORK", "App", "Selector pengabai sertifikat ditemukan.",
                evidence="setAllowsInvalidSSLCertificates", recommendation="Hapus bypass TLS."),
        Finding("IOS-MINOS-OLD", "MinimumOSVersion rendah", "LOW", "MASVS-PLATFORM",
                "Info.plist", "iOS lama tanpa patch keamanan.", evidence="MinimumOSVersion=12.0",
                recommendation="Naikkan ke iOS 13+."),
        Finding("IOS-URL-SCHEMES", "Custom URL scheme", "INFO", "MASVS-PLATFORM", "Info.plist",
                "Scheme bisa dibajak app lain.", evidence="myapp", recommendation="Pakai Universal Links."),
        Finding("FLUTTER-ENV-FILE", "File konfigurasi terbundel", "MEDIUM", "MASVS-STORAGE",
                "flutter_assets/.env", "File ikut terdistribusi."),
    ]
    return s


def _check_ios_ratings(rep: dict) -> None:
    sev = {x["rule_id"]: x["severity"] for x in rep["findings"]}
    assert sev == {"IOS-ATS-ARBITRARY-LOADS": "high", "IOS-NATIVE-SSL-BYPASS": "high",
                   "IOS-MINOS-OLD": "low", "IOS-URL-SCHEMES": "info", "FLUTTER-ENV-FILE": "medium"}, sev
    conf = {x["rule_id"]: x["confidence"] for x in rep["findings"]}
    assert conf["IOS-ATS-ARBITRARY-LOADS"] == "confirmed", "fakta Info.plist = confirmed"
    assert conf["IOS-NATIVE-SSL-BYPASS"] == "suspected", "temuan simbol Mach-O = suspected"
    assert all(x["source"] == "ios-static" for x in rep["findings"]), "sumber iOS harus jujur"
    assert rep["findings"][0]["cvss"]["id"] == "CLEARTEXT"
    assert rep["findings"][1]["cvss"]["score"] == rate("CLEARTEXT")["score"]
    assert rep["findings"][-1]["cvss"]["band"] == "medium" and conf["FLUTTER-ENV-FILE"] == "confirmed"


def _check_ios_secrets() -> None:
    import json

    def _sec(rid):
        sx = ScanSummary(platform="ios", target_path="s.ipa", is_flutter=True)
        sx.findings = [Finding(rid, "t", "HIGH", "MASVS-STORAGE", "App", "d", evidence="redacted")]
        x = _report(sx)["findings"][0]
        assert x.get("cwe") == (None if rid == "SEC-SENTRY-DSN" else "CWE-798")
        return x["severity"], (x.get("cvss") or {}).get("score")
    assert _sec("SEC-AWS-KEY") == ("critical", 9.3), _sec("SEC-AWS-KEY")
    assert _sec("SEC-FIREBASE-APIKEY")[0] == "medium" and _sec("SEC-GENERIC-SECRET")[0] == "medium"
    assert _sec("GITLEAKS:generic-api-key")[0] == "medium", "gitleaks generik = medium (CVSS), bukan HIGH"
    assert _sec("GITLEAKS:aws-access-token")[0] == "critical", "gitleaks prefiks kuat = critical"
    assert _sec("SEC-SENTRY-DSN") == ("info", None)
    # regresi bocor: dua secret di baris yang sama, cuplikan satu temuan tak boleh memuat secret lainnya
    from ios.common import scan_text_with_rules
    aws, gkey = "AKIA" + "Z7Q3LPKW4RHN2XVD", "AIza" + "S" * 35
    sl = ScanSummary(platform="ios", target_path="l.ipa", is_flutter=True)
    sl.findings.extend(scan_text_with_rules(f"{aws} {gkey}", "App", load_patterns(), set(), is_binary_strings=True))
    dumped = json.dumps(_report(sl))
    assert len(sl.findings) == 2 and aws not in dumped and gkey not in dumped, "NILAI SECRET iOS BOCOR"


def _check_ios_report(rep: dict) -> None:
    import json
    import render as rnd

    assert rep["summary"]["in_scope"] is True
    assert rep["summary"]["score"] is not None and rep["summary"]["score"] <= HIGH_FLOOR, rep["summary"]
    assert rep["summary"]["counts"] == {"critical": 0, "high": 2, "medium": 1, "low": 1, "info": 1}

    # render: satu format, meta jujur iOS, tanpa jejak Android
    page = rnd.render(rep)
    assert "<!doctype html>" in page and "Contoh App" in page
    assert "MinimumOSVersion 12.0" in page and "iOS (IPA)" in page, "meta iOS harus tampil"
    assert "SDK</span>" not in page or "min ?" not in page, "jangan tampilkan SDK min/target ala Android"
    assert "Kode Dart tidak terbaca" not in page and "Pindai APK build rilis" not in page, "catatan Android jangan muncul"
    assert "NSAllowsArbitraryLoads" in page and "Universal Links" in page
    assert "/v1/login" not in json.dumps(rep["endpoints"]), "jalur API jangan bocor (host saja)"
    assert rep["endpoints"]["hosts"] == ["api.contoh.id"], rep["endpoints"]
    # host dari URL ber-userinfo (DSN Sentry): potongan key tak boleh jadi host
    sd = ScanSummary(platform="ios", target_path="d.ipa", is_flutter=True,
                     discovered_urls=["https://abcd...1234@o1.ingest.sentry.io/42"])
    assert _report(sd)["endpoints"]["hosts"] == [], _report(sd)["endpoints"]
    # gitleaks tak jalan -> laporan WAJIB bilang (bukan diam = terbaca aman)
    sg = ScanSummary(platform="ios", target_path="g.ipa", is_flutter=True, tools_missing=["gitleaks"])
    rg = _report(sg)
    assert rg["scan_meta"]["gitleaks"]["ran"] is False and "gitleaks tak ditemukan atau gagal" in rnd.render(rg)
    assert _report(ScanSummary(platform="ios", target_path="o.ipa", tools_used=["gitleaks"]))[
        "scan_meta"]["gitleaks"]["ran"] is True


def _selfcheck() -> None:
    s = _ios_fixture()
    rep = _report(s)
    _check_ios_ratings(rep)
    _check_ios_secrets()
    _check_ios_report(rep)

    # Bukti iOS yang sama harus menghasilkan skor yang sama pada kedua jenis IPA.
    native = ScanSummary(platform="ios", target_path="n.ipa", findings=s.findings[:1])
    rep2 = _report(native)
    assert rep2["target"]["flutter"] is False and rep2["summary"]["in_scope"] is True
    assert rep2["summary"]["score"] == compute_score(rep["findings"][:1], True)
    _selfcheck_ios_posture()
    import render
    from ios_controls_selfcheck import check_ios_controls
    check_ios_controls(_report, render.render)
    print("ios_bridge selfcheck OK")


if __name__ == "__main__":
    import json
    if sys.argv[1:] == ["--selfcheck"]:
        _selfcheck()
    elif sys.argv[1:]:
        print(json.dumps(scan(sys.argv[1]), indent=1, ensure_ascii=False))
    else:
        print("pakai: ios_bridge.py <app.ipa> | --selfcheck", file=sys.stderr)
