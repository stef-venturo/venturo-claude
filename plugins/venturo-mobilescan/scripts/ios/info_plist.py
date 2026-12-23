"""Read bundle metadata and evaluate iOS configuration independently of the app framework."""
from __future__ import annotations

import plistlib
import re
from pathlib import Path
from xml.parsers.expat import ExpatError

from .ats import read_ats
from .common import Finding, ScanSummary, ats_global_loads_ignored, format_app_version, safe_scheme, safe_version

_MIN_IOS_MAJOR = 13
_MAX_DOMAIN_LINES = 6
_MAX_INSECURE_DOMAINS = 5
_MAX_EVIDENCE_ITEMS = 8


def _parse_version_tuple(raw_ver: object) -> tuple[int, ...]:
    """Parse iOS MinimumOSVersion string like '13.0' or '12.4.1' into an integer tuple."""
    return tuple(int(tok) for tok in re.findall(r"\d+", str(raw_ver or "")))


def read(path: Path) -> dict:
    if not path.is_file():
        raise ValueError("Info.plist tidak ditemukan dalam bundle aplikasi.")
    try:
        info = plistlib.loads(path.read_bytes())
    except (ValueError, ExpatError) as exc:
        raise ValueError("Info.plist tidak bisa dibaca sebagai property list.") from exc
    if not isinstance(info, dict):
        raise ValueError("Info.plist harus berisi dictionary.")
    return info


def analyze(info: dict, summary: ScanSummary) -> None:
    ver = safe_version(info.get("CFBundleShortVersionString", ""))
    build = safe_version(info.get("CFBundleVersion", ""))
    summary.package_name = info["CFBundleIdentifier"]
    summary.app_name = str(
        info.get("CFBundleDisplayName") or info.get("CFBundleName") or ""
    ).strip()
    summary.version = format_app_version(ver, build)
    min_os = safe_version(info.get("MinimumOSVersion")) or None
    summary.metadata["MinimumOSVersion"] = min_os
    summary.metadata["CFBundleExecutable"] = info.get("CFBundleExecutable")

    min_os_tuple = _parse_version_tuple(min_os)
    if min_os_tuple and min_os_tuple < (_MIN_IOS_MAJOR,):
        summary.findings.append(
            Finding(
                rule_id="IOS-MINOS-OLD",
                title=f"MinimumOSVersion Rendah ({min_os})",
                severity="LOW",
                masvs="MASVS-PLATFORM",
                location="Info.plist",
                description=f"Aplikasi mengizinkan instalasi pada iOS lama ({min_os}) yang tidak lagi menerima pembaruan keamanan Apple.",
                evidence=f"MinimumOSVersion={min_os}",
                recommendation="Pertimbangkan menaikkan MinimumOSVersion minimal ke iOS 13.0+ atau 14.0+ bila basis pengguna memungkinkan.",
                code_snippet=f"<key>MinimumOSVersion</key>\n<string>{min_os}</string>",
            )
        )

    _check_ats(read_ats(info, summary), summary)
    _check_file_sharing(info, summary)
    _check_url_schemes(info, summary)
    summary.metadata["privacy_usage_keys"] = sorted(
        k for k in info if isinstance(k, str) and k.startswith("NS") and k.endswith("UsageDescription")
    )


def _check_ats(ats: dict, summary: ScanSummary) -> None:
    if ats.get("NSAllowsArbitraryLoads") is True:
        ignored = ats_global_loads_ignored(ats)
        summary.findings.append(
            Finding(
                rule_id="IOS-ATS-ARBITRARY-LOADS",
                title=("Flag global ATS diabaikan pada iOS 10+"
                       if ignored else "ATS dilonggarkan secara global (NSAllowsArbitraryLoads=true)"),
                severity="INFO" if ignored else "HIGH",
                masvs="MASVS-NETWORK",
                location="Info.plist",
                description=(
                    "iOS 10 ke atas menggunakan konfigurasi ATS yang lebih spesifik. "
                    "Versi iOS yang lebih lama masih mengikuti flag global."
                    if ignored else "ATS mengizinkan HTTP untuk domain di luar NSExceptionDomains."
                ),
                evidence="NSAllowsArbitraryLoads = true",
                recommendation="Set NSAllowsArbitraryLoads = false dan gunakan HTTPS TLS 1.2+.",
                code_snippet="<key>NSAppTransportSecurity</key>\n<dict>\n  <key>NSAllowsArbitraryLoads</key>\n  <true/>\n</dict>",
            )
        )
    if ats.get("NSAllowsArbitraryLoadsInWebContent") is True:
        summary.findings.append(
            Finding(
                rule_id="IOS-ATS-WEB-ARBITRARY-LOADS",
                title="WebView Mengizinkan HTTP Tidak Terenkripsi (NSAllowsArbitraryLoadsInWebContent=true)",
                severity="MEDIUM",
                masvs="MASVS-NETWORK",
                location="Info.plist",
                description="Konten WebView diizinkan memuat URL HTTP biasa tanpa enkripsi TLS.",
                evidence="NSAllowsArbitraryLoadsInWebContent = true",
                recommendation="Set NSAllowsArbitraryLoadsInWebContent = false dan wajibkan HTTPS pada seluruh URL WebView.",
                code_snippet="<key>NSAppTransportSecurity</key>\n<dict>\n  <key>NSAllowsArbitraryLoadsInWebContent</key>\n  <true/>\n</dict>",
            )
        )

    exc_domains = ats.get("NSExceptionDomains")
    if isinstance(exc_domains, dict) and exc_domains:
        _check_exceptions(exc_domains, summary)


def _check_exceptions(exc_domains: dict, summary: ScanSummary) -> None:
    domains = list(exc_domains)
    summary.metadata["ATSExceptionDomains"] = domains
    insecure_domains = [
        dom
        for dom, cfg in exc_domains.items()
        if isinstance(cfg, dict)
        and (
            cfg.get("NSExceptionAllowsInsecureHTTPLoads") is True
            or cfg.get("NSTemporaryExceptionAllowsInsecureHTTPLoads") is True
        )
    ]
    sev = "MEDIUM" if insecure_domains else "LOW"
    domain_lines = "\n".join(
        f"  <key>{d}</key><dict>...</dict>" for d in domains[:_MAX_DOMAIN_LINES]
    )
    summary.findings.append(
        Finding(
            rule_id="IOS-ATS-EXCEPTIONS",
            title=f"Konfigurasi NSExceptionDomains Ditemukan ({len(exc_domains)} domain)",
            severity=sev,
            masvs="MASVS-NETWORK",
            location="Info.plist",
            description=(
                f"Domain berikut mengecualikan proteksi HTTP ATS: {', '.join(insecure_domains[:_MAX_INSECURE_DOMAINS])}."
                if insecure_domains
                else "Ada pengecualian kebijakan ATS untuk domain tertentu."
            ),
            evidence=", ".join(domains[:_MAX_EVIDENCE_ITEMS]),
            recommendation="Pastikan pengecualian ATS benar-benar diperlukan dan tidak mengizinkan HTTP plaintext.",
            code_snippet=f"<key>NSExceptionDomains</key>\n<dict>\n{domain_lines}\n</dict>",
        )
    )


def _check_file_sharing(info: dict, summary: ScanSummary) -> None:
    if info.get("UIFileSharingEnabled") is True or info.get("LSSupportsOpeningDocumentsInPlace") is True:
        enabled_keys = [
            k
            for k in ("UIFileSharingEnabled", "LSSupportsOpeningDocumentsInPlace")
            if info.get(k) is True
        ]
        xml_lines = "\n".join(f"<key>{k}</key>\n<true/>" for k in enabled_keys)
        summary.findings.append(
            Finding(
                rule_id="IOS-FILE-SHARING-ENABLED",
                title="Berbagi File Aplikasi Diaktifkan (UIFileSharingEnabled)",
                severity="MEDIUM",
                masvs="MASVS-STORAGE",
                location="Info.plist",
                description="Folder Documents aplikasi dapat diakses lewat Finder / iTunes / app Files jika menyimpan data pengguna.",
                evidence=", ".join(f"{k}=true" for k in enabled_keys),
                recommendation="Nonaktifkan UIFileSharingEnabled jika aplikasi tidak memang berfungsi sebagai pengelola file publik.",
                code_snippet=xml_lines,
            )
        )


def _url_schemes(info: dict) -> tuple[list[str], list[str]]:
    """Keep valid schemes and report malformed field names without their values."""
    types = info.get("CFBundleURLTypes", [])
    if not isinstance(types, list):
        return [], ["CFBundleURLTypes"]
    schemes = set()
    invalid = set()
    for item in types:
        if not isinstance(item, dict):
            invalid.add("CFBundleURLTypes")
            continue
        values = item.get("CFBundleURLSchemes", [])
        if not isinstance(values, list):
            invalid.add("CFBundleURLSchemes")
            continue
        for value in values:
            if isinstance(value, str):
                schemes.add(safe_scheme(value))
            else:
                invalid.add("CFBundleURLSchemes")
    return sorted(schemes), sorted(invalid)


def _check_url_schemes(info: dict, summary: ScanSummary) -> None:
    schemes, invalid = _url_schemes(info)
    summary.metadata["url_schemes"] = schemes
    if invalid:
        summary.metadata.setdefault("plist_warnings", []).extend(
            f"Entri {key} dengan format tidak valid dilewati." for key in invalid)
    if schemes:
        preview = schemes[:_MAX_EVIDENCE_ITEMS]
        scheme_lines = "\n".join(f"      <string>{s}</string>" for s in preview)
        summary.findings.append(
            Finding(
                rule_id="IOS-URL-SCHEMES",
                title=f"Terdeteksi {len(schemes)} Custom URL Schemes",
                severity="INFO",
                masvs="MASVS-PLATFORM",
                location="Info.plist",
                description="Custom URL scheme rentan dibajak aplikasi lain (URL scheme hijacking) jika tidak divalidasi.",
                evidence=", ".join(preview),
                recommendation="Gunakan Universal Links (Associated Domains) untuk alur sensitif seperti OAuth/reset password.",
                code_snippet=f"<key>CFBundleURLSchemes</key>\n<array>\n{scheme_lines}\n</array>",
            )
        )
