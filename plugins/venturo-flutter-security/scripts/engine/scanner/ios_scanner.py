"""Deterministic cross-platform static security scanner for iOS Flutter IPAs."""

from __future__ import annotations

import json
import plistlib
import re
import tempfile
import zipfile
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from .common import (
    Finding,
    ScanSummary,
    detect_pii_logging_signals,
    extract_ascii_strings,
    extract_urls,
    format_app_version,
    load_patterns,
    redact_env_preview,
    sanitize_discovered_urls,
    scan_firebase_endpoints,
    scan_text_with_rules,
)
from .macho_analyzer import MachOInfo, analyze_macho_binary, audit_macho_binary
from .progress import StepProgress
from .tool_runners import (
    classify_dart_path,
    find_executable,
    run_cmd,
    run_gitleaks,
    run_mobsf_scan,
)

_VENDOR_SDK_PREFIXES = (
    "firebase",
    "google",
    "sentry",
    "fblpromises",
    "promises",
    "gtmsessionfetcher",
    "nanopb",
    "talsecruntime",
    "appauth",
    "gtmappauth",
    "boringssl",
    "abseil",
    "grpc",
    "leveldb",
)


def _parse_version_tuple(raw_ver: object) -> Tuple[int, ...]:
    """Parse iOS MinimumOSVersion string like '13.0' or '12.4.1' into an integer tuple."""
    return tuple(int(tok) for tok in re.findall(r"\d+", str(raw_ver or "")))


def _plist_bytes_to_text(raw: bytes) -> str:
    """Convert binary or XML plist bytes into clean line-oriented XML/JSON text."""
    try:
        parsed = plistlib.loads(raw)
    except Exception:
        return raw.decode("utf-8", errors="ignore")
    try:
        return plistlib.dumps(parsed, fmt=plistlib.FMT_XML).decode("utf-8", errors="ignore")
    except Exception:
        return json.dumps(parsed, indent=2, ensure_ascii=False, default=str)


def _check_macho_otool_fallback(binary_path: Path, display_name: str, summary: ScanSummary) -> None:
    """Fallback Mach-O hardening check via macOS otool when built-in/LIEF parsing is unavailable."""
    otool_bin = find_executable("otool")
    if not otool_bin or not binary_path.exists():
        return
    summary.tools_used.append("otool")

    rc_h, out_h, _ = run_cmd([otool_bin, "-hv", str(binary_path)], timeout=30)
    if rc_h == 0 and "PIE" not in out_h:
        snippet_lines = [ln for ln in out_h.strip().splitlines() if ln.strip()][:6]
        summary.findings.append(
            Finding(
                rule_id="IOS-NO-PIE",
                title=f"Binary Tidak Dikompilasi dengan PIE ({display_name})",
                severity="MEDIUM",
                masvs="MASVS-RESILIENCE",
                location=display_name,
                description="Position Independent Executable (PIE) tidak aktif, melemahkan proteksi ASLR.",
                evidence=out_h.strip().splitlines()[-1][:120] if out_h.strip() else "PIE flag absent",
                recommendation="Aktifkan Generate Position-Dependent Code = NO di build settings Xcode.",
                code_snippet="\n".join(snippet_lines),
            )
        )

    rc_i, out_i, _ = run_cmd([otool_bin, "-Iv", str(binary_path)], timeout=30)
    if rc_i == 0 and "___stack_chk_fail" not in out_i and "___stack_chk_guard" not in out_i:
        summary.findings.append(
            Finding(
                rule_id="IOS-NO-STACK-CANARY",
                title=f"Stack Canary Tidak Terdeteksi ({display_name})",
                severity="LOW",
                masvs="MASVS-CODE",
                location=display_name,
                description="Simbol stack canary (___stack_chk_fail/guard) tidak terlihat pada binary.",
                evidence=f"otool -Iv {display_name} (tanpa ___stack_chk_fail/guard)",
                recommendation="Pastikan flag proteksi stack compiler (-fstack-protector-all) aktif pada kode native.",
                code_snippet=f"$ otool -Iv {display_name} | grep stack_chk\n(tidak ditemukan simbol ___stack_chk_fail atau ___stack_chk_guard)",
            )
        )


def _extract_entitlements_dict(
    app_dir: Path, main_macho: Optional[MachOInfo], summary: ScanSummary
) -> Optional[dict]:
    """Read entitlements cross-platform via LC_CODE_SIGNATURE, mobileprovision, or macOS codesign."""
    if main_macho and main_macho.entitlements:
        return main_macho.entitlements

    prov_path = app_dir / "embedded.mobileprovision"
    if prov_path.exists():
        raw_prov = prov_path.read_bytes()
        start = raw_prov.find(b"<?xml")
        if start == -1:
            start = raw_prov.find(b"<plist")
        end = raw_prov.find(b"</plist>")
        if start != -1 and end != -1:
            try:
                parsed = plistlib.loads(raw_prov[start : end + len(b"</plist>")])
                if isinstance(parsed, dict) and isinstance(parsed.get("Entitlements"), dict):
                    summary.tools_used.append("mobileprovision-parser (built-in)")
                    return parsed["Entitlements"]
            except Exception:
                pass

    codesign_bin = find_executable("codesign")
    if codesign_bin:
        for cmd in (
            [codesign_bin, "-d", "--entitlements", "-", "--xml", str(app_dir)],
            [codesign_bin, "-d", "--entitlements", ":-", str(app_dir)],
        ):
            rc, out, err = run_cmd(cmd, timeout=30)
            if rc != 0:
                continue
            combined = out if "<?xml" in out or "<plist" in out else err
            plist_idx = combined.find("<?xml")
            if plist_idx == -1:
                plist_idx = combined.find("<plist")
            if plist_idx != -1:
                try:
                    parsed = plistlib.loads(combined[plist_idx:].encode("utf-8", errors="ignore"))
                    if isinstance(parsed, dict):
                        summary.tools_used.append("codesign")
                        return parsed
                except Exception:
                    pass
    return None


def _check_entitlements(
    app_dir: Path, main_macho: Optional[MachOInfo], summary: ScanSummary
) -> None:
    entitlements = _extract_entitlements_dict(app_dir, main_macho, summary)
    if not entitlements:
        return

    if entitlements.get("get-task-allow") is True:
        summary.findings.append(
            Finding(
                rule_id="IOS-GET-TASK-ALLOW",
                title="Entitlement get-task-allow=true (Debuggable IPA)",
                severity="HIGH",
                masvs="MASVS-RESILIENCE",
                location="Entitlements",
                description="Entitlement get-task-allow aktif sehingga proses dapat di-attach debugger.",
                evidence="get-task-allow = true",
                recommendation="Gunakan provisioning profile distribution/release (get-task-allow=false) untuk rilis.",
                code_snippet="<key>get-task-allow</key>\n<true/>",
            )
        )

    assoc_domains = entitlements.get("com.apple.developer.associated-domains")
    if isinstance(assoc_domains, list) and assoc_domains:
        summary.metadata["has_associated_domains"] = True
        summary.metadata["associated_domains"] = [str(d) for d in assoc_domains[:15]]

    if "aps-environment" in entitlements:
        summary.metadata["aps_environment"] = str(entitlements.get("aps-environment"))
    if isinstance(entitlements.get("keychain-access-groups"), list):
        summary.metadata["keychain_access_groups"] = [
            str(g) for g in entitlements["keychain-access-groups"][:10]
        ]


def _analyze_info_plist(plist_bytes: bytes, summary: ScanSummary) -> str:
    info = plistlib.loads(plist_bytes)
    bundle_id = str(info.get("CFBundleIdentifier", ""))
    ver = str(info.get("CFBundleShortVersionString", ""))
    build = str(info.get("CFBundleVersion", ""))
    summary.package_name = bundle_id
    summary.app_name = str(
        info.get("CFBundleDisplayName") or info.get("CFBundleName") or ""
    ).strip()
    summary.version = format_app_version(ver, build)
    min_os = info.get("MinimumOSVersion")
    summary.metadata["MinimumOSVersion"] = min_os
    summary.metadata["CFBundleExecutable"] = info.get("CFBundleExecutable")

    min_os_tuple = _parse_version_tuple(min_os)
    if min_os_tuple and min_os_tuple < (13,):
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

    ats = info.get("NSAppTransportSecurity")
    if isinstance(ats, dict):
        if ats.get("NSAllowsArbitraryLoads") is True:
            summary.findings.append(
                Finding(
                    rule_id="IOS-ATS-ARBITRARY-LOADS",
                    title="App Transport Security Dinonaktifkan (NSAllowsArbitraryLoads=true)",
                    severity="HIGH",
                    masvs="MASVS-NETWORK",
                    location="Info.plist",
                    description="Aplikasi mengizinkan koneksi HTTP tidak terenkripsi ke seluruh domain.",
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
            summary.metadata["ATSExceptionDomains"] = list(exc_domains.keys())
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
                f"  <key>{d}</key><dict>...</dict>" for d in list(exc_domains.keys())[:6]
            )
            summary.findings.append(
                Finding(
                    rule_id="IOS-ATS-EXCEPTIONS",
                    title=f"Konfigurasi NSExceptionDomains Ditemukan ({len(exc_domains)} domain)",
                    severity=sev,
                    masvs="MASVS-NETWORK",
                    location="Info.plist",
                    description=(
                        f"Domain berikut mengecualikan proteksi HTTP ATS: {', '.join(insecure_domains[:5])}."
                        if insecure_domains
                        else "Ada pengecualian kebijakan ATS untuk domain tertentu."
                    ),
                    evidence=", ".join(list(exc_domains.keys())[:8]),
                    recommendation="Pastikan pengecualian ATS benar-benar diperlukan dan tidak mengizinkan HTTP plaintext.",
                    code_snippet=f"<key>NSExceptionDomains</key>\n<dict>\n{domain_lines}\n</dict>",
                )
            )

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

    url_schemes: List[str] = []
    for url_type in info.get("CFBundleURLTypes", []):
        if isinstance(url_type, dict):
            url_schemes.extend(url_type.get("CFBundleURLSchemes", []))
    summary.metadata["url_schemes"] = sorted(set(url_schemes))
    if url_schemes:
        scheme_lines = "\n".join(f"      <string>{s}</string>" for s in sorted(set(url_schemes))[:8])
        summary.findings.append(
            Finding(
                rule_id="IOS-URL-SCHEMES",
                title=f"Terdeteksi {len(set(url_schemes))} Custom URL Schemes",
                severity="INFO",
                masvs="MASVS-PLATFORM",
                location="Info.plist",
                description="Custom URL scheme rentan dibajak aplikasi lain (URL scheme hijacking) jika tidak divalidasi.",
                evidence=", ".join(sorted(set(url_schemes))[:8]),
                recommendation="Gunakan Universal Links (Associated Domains) untuk alur sensitif seperti OAuth/reset password.",
                code_snippet=f"<key>CFBundleURLSchemes</key>\n<array>\n{scheme_lines}\n</array>",
            )
        )

    usage_keys = [k for k in info.keys() if str(k).startswith("NS") and str(k).endswith("UsageDescription")]
    summary.metadata["privacy_usage_keys"] = sorted(usage_keys)
    return str(info.get("CFBundleExecutable", ""))


def _extract_ios_dart_summary(
    ascii_lines: List[str],
    embedded_frameworks: List[str],
    app_macho: Optional[MachOInfo],
) -> Dict[str, object]:
    """Distill API paths, UI routes, Dart metadata, and security capabilities from iOS Mach-O binaries."""
    api_paths: Set[str] = set()
    app_routes: Set[str] = set()
    for raw in ascii_lines:
        val = raw.strip()
        kind = classify_dart_path(val)
        if kind == "api":
            api_paths.add(val)
        elif kind == "route":
            app_routes.add(val)

    joined = "\n".join(ascii_lines)
    fw_joined = " ".join(embedded_frameworks).lower()
    capabilities: List[str] = []
    if (
        "http_certificate_pinning" in joined
        or "CERT_FINGERPRINT" in joined
        or "ssl_verify_result" in joined
        or "trustkit" in fw_joined
    ):
        capabilities.append("SSL Pinning")
    if "FlutterSecureStorage" in joined or "flutter_secure_storage" in fw_joined:
        capabilities.append("Secure Storage (FlutterSecureStorage / iOS Keychain)")
    if (
        "freerasp" in joined.lower()
        or "talsec" in joined.lower()
        or "talsec" in fw_joined
        or "flutter_jailbreak_detection" in joined.lower()
    ):
        capabilities.append("Anti-Tamper / RASP (freeRASP / Talsec)")
    if "Bearer " in joined:
        capabilities.append("Bearer Token Authentication")

    out: Dict[str, object] = {
        "api_paths": sorted(api_paths),
        "app_routes": sorted(app_routes),
        "security_capabilities": capabilities,
    }
    if app_macho:
        if app_macho.dart_note_owners:
            out["dart_note_owners"] = app_macho.dart_note_owners
        if app_macho.dart_snapshot_info:
            out["dart_snapshot"] = app_macho.dart_snapshot_info
            flags = app_macho.dart_snapshot_info.get("flags")
            if isinstance(flags, list) and "obfuscated" in flags:
                out["dart_obfuscated"] = True
    return out


def scan_ipa(
    ipa_path: Path,
    work_dir: Optional[Path] = None,
    mobsf_url: Optional[str] = None,
    mobsf_key: Optional[str] = None,
    progress: Optional[StepProgress] = None,
) -> ScanSummary:
    """Run deterministic cross-platform static scan on an iOS Flutter IPA."""
    prog = progress or StepProgress(enabled=False)
    rules = load_patterns()
    ignore_prefixes = tuple(rules.get("ignore_url_prefixes", []))
    summary = ScanSummary(platform="ios", target_path=str(ipa_path))
    seen_keys: Set[Tuple[str, str, str]] = set()

    with tempfile.TemporaryDirectory(prefix="flutter_scan_ipa_") as tmp:
        unpack_dir = Path(work_dir) if work_dir else Path(tmp)
        unpack_dir.mkdir(parents=True, exist_ok=True)

        with prog.step("Mengekstrak arsip IPA & cek App.framework") as st:
            with zipfile.ZipFile(ipa_path, "r") as zf:
                entries = zf.infolist()
                # Reject oversized archives before writing any extracted files.
                if len(entries) > 100_000 or sum(entry.file_size for entry in entries) > 4 * 1024**3:
                    raise ValueError("IPA melebihi batas 100.000 entri atau 4 GiB setelah ekstraksi.")
                zf.extractall(unpack_dir, entries)

            app_dirs = list((unpack_dir / "Payload").glob("*.app")) if (unpack_dir / "Payload").exists() else []
            if not app_dirs:
                summary.findings.append(
                    Finding(
                        rule_id="IOS-INVALID-IPA",
                        title="Struktur Payload/*.app Tidak Ditemukan",
                        severity="INFO",
                        masvs="MASVS-CODE",
                        location=ipa_path.name,
                        description="Arsip IPA tidak memiliki direktori Payload/*.app yang valid.",
                        recommendation="Pastikan file merupakan arsip IPA iOS yang valid.",
                    )
                )
                st.skip("Payload/*.app tidak ditemukan")
                return summary

            app_dir = app_dirs[0]
            app_framework_bin = app_dir / "Frameworks" / "App.framework" / "App"
            flutter_framework_bin = app_dir / "Frameworks" / "Flutter.framework" / "Flutter"
            summary.is_flutter = app_framework_bin.exists() or flutter_framework_bin.exists()
            summary.metadata["has_App_framework"] = app_framework_bin.exists()
            summary.metadata["has_Flutter_framework"] = flutter_framework_bin.exists()

            fw_dir = app_dir / "Frameworks"
            embedded_fw_dirs = (
                sorted(
                    p
                    for p in fw_dir.iterdir()
                    if p.is_dir() and p.suffix == ".framework" and p.name not in ("App.framework", "Flutter.framework")
                )
                if fw_dir.exists()
                else []
            )
            embedded_frameworks = [p.name for p in embedded_fw_dirs]
            if embedded_frameworks:
                summary.metadata["embedded_frameworks"] = embedded_frameworks
            st.done(app_dir.name)

        main_macho: Optional[MachOInfo] = None
        exec_name = ""

        with prog.step("Membaca Info.plist, entitlements & audit Mach-O (LIEF/built-in)") as st:
            info_plist = app_dir / "Info.plist"
            if info_plist.exists():
                summary.tools_used.append("plistlib (built-in)")
                exec_name = _analyze_info_plist(info_plist.read_bytes(), summary)

            main_exec_bin = app_dir / exec_name if exec_name else None
            if main_exec_bin and main_exec_bin.exists() and main_exec_bin.is_file():
                main_macho = audit_macho_binary(
                    main_exec_bin,
                    exec_name,
                    is_main_executable=True,
                    summary=summary,
                    seen_keys=seen_keys,
                )
                if main_macho is None:
                    _check_macho_otool_fallback(main_exec_bin, exec_name, summary)

            for fw_sub in embedded_fw_dirs:
                fw_bin = fw_sub / fw_sub.stem
                if fw_bin.exists() and fw_bin.is_file():
                    is_vendor_sdk = fw_sub.stem.lower().startswith(_VENDOR_SDK_PREFIXES)
                    audit_macho_binary(
                        fw_bin,
                        f"Frameworks/{fw_sub.name}/{fw_sub.stem}",
                        is_main_executable=False,
                        summary=summary,
                        seen_keys=seen_keys,
                        include_low_signal=not is_vendor_sdk,
                    )

            _check_entitlements(app_dir, main_macho, summary)
            st.done(summary.package_name or app_dir.name)

        all_urls: Set[str] = set()
        text_exts = {".json", ".env", ".yaml", ".yml", ".plist", ".txt", ".js", ".config", ".properties"}
        assets_stage_dir = unpack_dir / "extracted_assets"

        with prog.step("Memindai aset & biner Dart App.framework/App") as st:
            for fpath in app_dir.rglob("*"):
                if not fpath.is_file():
                    continue
                rel = str(fpath.relative_to(app_dir))
                base_lower = fpath.name.lower()
                if fpath.suffix.lower() in text_exts or ".env" in base_lower:
                    raw = fpath.read_bytes()
                    if fpath.suffix.lower() == ".plist" and raw.startswith(b"bplist"):
                        text = _plist_bytes_to_text(raw)
                    else:
                        text = raw.decode("utf-8", errors="ignore")

                    if text:
                        staged_file = assets_stage_dir / rel
                        staged_file.parent.mkdir(parents=True, exist_ok=True)
                        staged_file.write_text(text, encoding="utf-8", errors="ignore")

                        scan_text_with_rules(text, rel, rules, summary.findings, seen_keys)
                        scan_firebase_endpoints(text, rel, summary.findings, seen_keys)
                        all_urls.update(extract_urls(text.splitlines(), ignore_prefixes=ignore_prefixes))

                if base_lower.startswith(".env") or base_lower.endswith(".env"):
                    env_key = ("FLUTTER-ENV-FILE", rel, rel)
                    if env_key not in seen_keys:
                        seen_keys.add(env_key)
                        summary.findings.append(
                            Finding(
                                rule_id="FLUTTER-ENV-FILE",
                                title=f"Berkas Environment Terkemas di IPA ({rel})",
                                severity="MEDIUM",
                                masvs="MASVS-STORAGE",
                                location=rel,
                                description="File .env yang ikut dibundel dalam IPA dapat diekstrak dari aplikasi.",
                                evidence=rel,
                                recommendation="Jangan simpan kredensial privat di bundle aplikasi.",
                                code_snippet=redact_env_preview(fpath.read_bytes()),
                            )
                        )

            signal_re = re.compile(r"|".join(rules.get("flutter_signal_patterns", [])), re.I)
            combined_ascii: List[str] = []
            app_macho: Optional[MachOInfo] = None

            # Scan App.framework binary (Mach-O sections + ASCII Dart strings)
            if app_framework_bin.exists():
                summary.tools_used.append("macho-dart-string-scanner (built-in)")
                app_macho = analyze_macho_binary(app_framework_bin)
                ascii_lines = extract_ascii_strings(app_framework_bin.read_bytes(), min_len=7)
                if app_macho and app_macho.cstrings:
                    seen_str = set(ascii_lines)
                    for cs in app_macho.cstrings:
                        if len(cs) >= 7 and cs not in seen_str:
                            ascii_lines.append(cs)
                            seen_str.add(cs)
                combined_ascii.extend(ascii_lines)
                all_urls.update(extract_urls(ascii_lines, ignore_prefixes=ignore_prefixes))
                joined_ios_strings = "\n".join(ascii_lines)
                scan_text_with_rules(
                    joined_ios_strings,
                    "Frameworks/App.framework/App",
                    rules,
                    summary.findings,
                    seen_keys,
                    is_binary_strings=True,
                )
                scan_firebase_endpoints(
                    joined_ios_strings,
                    "Frameworks/App.framework/App",
                    summary.findings,
                    seen_keys,
                    is_binary_strings=True,
                )
                detect_pii_logging_signals(
                    ascii_lines,
                    "Frameworks/App.framework/App",
                    summary.findings,
                    seen_keys,
                )

            # Also inspect main executable Mach-O strings (native iOS plugins / delegates)
            if main_exec_bin and main_exec_bin.exists() and main_exec_bin.is_file():
                exec_ascii = extract_ascii_strings(main_exec_bin.read_bytes(), min_len=7)
                if main_macho and main_macho.cstrings:
                    seen_ex = set(exec_ascii)
                    for cs in main_macho.cstrings:
                        if len(cs) >= 7 and cs not in seen_ex:
                            exec_ascii.append(cs)
                            seen_ex.add(cs)
                combined_ascii.extend(exec_ascii)
                all_urls.update(extract_urls(exec_ascii, ignore_prefixes=ignore_prefixes))
                joined_exec_strings = "\n".join(exec_ascii)
                scan_text_with_rules(
                    joined_exec_strings,
                    exec_name,
                    rules,
                    summary.findings,
                    seen_keys,
                    is_binary_strings=True,
                )
                scan_firebase_endpoints(
                    joined_exec_strings,
                    exec_name,
                    summary.findings,
                    seen_keys,
                    is_binary_strings=True,
                )

            for line in combined_ascii:
                if signal_re.search(line):
                    trimmed = line.strip()[:120]
                    if trimmed not in summary.flutter_signals:
                        summary.flutter_signals.append(trimmed)
                        if len(summary.flutter_signals) >= 40:
                            break

            if combined_ascii or app_macho:
                summary.metadata["ios_dart_summary"] = _extract_ios_dart_summary(
                    combined_ascii, embedded_frameworks, app_macho
                )
            st.done(f"{len(all_urls)} URL")

        if assets_stage_dir.exists():
            with prog.step("Memindai kebocoran secret (Gitleaks)") as st:
                gl_ok, gl_findings, _ = run_gitleaks(assets_stage_dir)
                if gl_ok:
                    summary.tools_used.append("gitleaks")
                    summary.findings.extend(gl_findings)
                    st.done(f"{len(gl_findings)} temuan")
                else:
                    summary.tools_missing.append("gitleaks")
                    st.skip("belum terpasang")

        if mobsf_url and mobsf_key:
            with prog.step("Mengirim paket ke MobSF REST API") as st:
                m_ok, m_res, m_note = run_mobsf_scan(ipa_path, mobsf_url, mobsf_key)
                if m_ok:
                    summary.tools_used.append("mobsf-api")
                    summary.metadata["mobsf_security_score"] = (
                        m_res.get("appsec", {}).get("security_score")
                    )
                    st.done("selesai")
                else:
                    st.skip(m_note)

        summary.discovered_urls = sanitize_discovered_urls(all_urls)

    summary.tools_missing = sorted(set(summary.tools_missing))
    summary.tools_used = sorted(set(summary.tools_used))
    return summary
