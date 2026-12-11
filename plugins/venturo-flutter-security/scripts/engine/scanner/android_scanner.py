"""Deterministic static security scanner for Android Flutter APKs."""

from __future__ import annotations

import json
import re
import tempfile
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path, PurePosixPath
from typing import List, Optional

from .axml_decoder import (
    android_attr,
    decode_axml,
    extract_arsc_strings,
    resolve_arsc_resource_string,
)
from .common import (
    Finding,
    ScanSummary,
    detect_pii_logging_signals,
    extract_ascii_strings,
    extract_line_context,
    extract_urls,
    format_app_version,
    load_patterns,
    redact_env_preview,
    redact_secret,
    sanitize_discovered_urls,
    scan_firebase_endpoints,
    scan_text_with_rules,
)
from .progress import StepProgress
from .tool_runners import (
    run_apksigner,
    run_blutter,
    run_gitleaks,
    run_jadx,
    run_mobsf_scan,
    run_semgrep,
)

SEMGREP_RULES = Path(__file__).resolve().parent.parent / "rules" / "semgrep_android.yaml"

SENSITIVE_PERMS = {
    "android.permission.CAMERA": "Akses kamera (wajar jika fitur scan/foto ada; pastikan diminta saat runtime).",
    "android.permission.ACCESS_FINE_LOCATION": "Akses GPS presisi.",
    "android.permission.ACCESS_COARSE_LOCATION": "Akses lokasi perkiraan.",
    "android.permission.READ_EXTERNAL_STORAGE": "Baca penyimpanan eksternal (pertimbangkan scoped storage).",
    "android.permission.WRITE_EXTERNAL_STORAGE": "Tulis penyimpanan eksternal (usang sejak Android 10; rawan diakses app lain).",
    "android.permission.RECORD_AUDIO": "Rekam mikrofon.",
    "android.permission.READ_CONTACTS": "Akses kontak.",
}


def _detect_apk_signing_fallback(apk_path: Path, zf: zipfile.ZipFile) -> dict[str, bool]:
    """Pure-Python heuristic check for v1 (META-INF) and v2/v3 APK Signing Block."""
    names = zf.namelist()
    has_v1 = any(
        n.startswith("META-INF/") and n.upper().endswith((".RSA", ".DSA", ".EC"))
        for n in names
    )
    raw_tail = b""
    file_size = apk_path.stat().st_size
    with apk_path.open("rb") as fh:
        # APK Signing Block precedes the ZIP Central Directory near the tail of the APK.
        read_size = min(file_size, 2 * 1024 * 1024)
        fh.seek(max(0, file_size - read_size))
        raw_tail = fh.read()
    has_v2_plus = b"APK Sig Block 42" in raw_tail
    return {"v1": has_v1, "v2_or_v3_block": has_v2_plus}


def _xml_tag_snippet(elem: ET.Element, only_attrs: Optional[tuple[str, ...]] = None) -> str:
    """Format an AndroidManifest XML element cleanly as a one-tag code snippet."""
    attrs = []
    for k, v in elem.attrib.items():
        if only_attrs and not any(k.endswith(a) for a in only_attrs):
            continue
        attrs.append(f'{k}="{v}"')
    attr_str = " ".join(attrs[:5])
    return f"<{elem.tag} {attr_str} />" if attr_str else f"<{elem.tag} />"


def _analyze_manifest(root: ET.Element, summary: ScanSummary, arsc_bytes: bytes = b"") -> None:
    pkg = android_attr(root, "package") or root.attrib.get("package", "")
    ver_name = android_attr(root, "versionName") or ""
    ver_code = android_attr(root, "versionCode") or ""
    summary.package_name = pkg
    summary.version = format_app_version(ver_name, ver_code)

    uses_sdk = root.find("uses-sdk")
    min_sdk_int: Optional[int] = None
    if uses_sdk is not None:
        raw_min = android_attr(uses_sdk, "minSdkVersion")
        raw_target = android_attr(uses_sdk, "targetSdkVersion")
        summary.metadata["minSdkVersion"] = raw_min
        summary.metadata["targetSdkVersion"] = raw_target
        if raw_min and raw_min.isdigit():
            min_sdk_int = int(raw_min)
            if min_sdk_int < 26:
                summary.findings.append(
                    Finding(
                        rule_id="AND-MINSDK-OLD",
                        title=f"minSdkVersion Rendah ({min_sdk_int})",
                        severity="LOW",
                        masvs="MASVS-PLATFORM",
                        location="AndroidManifest.xml",
                        description=(
                            f"Aplikasi mengizinkan instalasi pada Android lama (API {min_sdk_int}) "
                            "yang tidak lagi menerima patch keamanan OS."
                        ),
                        evidence=f"minSdkVersion={min_sdk_int}",
                        recommendation="Pertimbangkan menaikkan minSdkVersion minimal ke API 26+ bila basis pengguna memungkinkan.",
                        code_snippet=_xml_tag_snippet(uses_sdk),
                    )
                )

    perms: List[str] = []
    for perm_elem in root.findall("uses-permission"):
        p_name = android_attr(perm_elem, "name") or ""
        if p_name:
            perms.append(p_name)
            if p_name == "android.permission.WRITE_EXTERNAL_STORAGE":
                summary.findings.append(
                    Finding(
                        rule_id="AND-PERM-EXT-STORAGE",
                        title="Izin WRITE_EXTERNAL_STORAGE Terdeteksi",
                        severity="MEDIUM",
                        masvs="MASVS-STORAGE",
                        location="AndroidManifest.xml",
                        description=SENSITIVE_PERMS[p_name],
                        evidence=p_name,
                        recommendation="Gunakan scoped storage / app-private storage atau hapus izin bila tidak dipakai.",
                        code_snippet=_xml_tag_snippet(perm_elem),
                    )
                )
    summary.metadata["permissions"] = perms
    summary.metadata["sensitive_permissions"] = [p for p in perms if p in SENSITIVE_PERMS]

    app_elem = root.find("application")
    if app_elem is None:
        return

    raw_label = (android_attr(app_elem, "label") or "").strip()
    if raw_label and not raw_label.startswith("@"):
        summary.app_name = raw_label
    elif raw_label.startswith("@") and arsc_bytes:
        resolved_label = resolve_arsc_resource_string(arsc_bytes, raw_label)
        if resolved_label:
            summary.app_name = resolved_label

    if android_attr(app_elem, "debuggable") == "true":
        summary.findings.append(
            Finding(
                rule_id="AND-DEBUGGABLE",
                title="Aplikasi Bersifat Debuggable (android:debuggable=true)",
                severity="HIGH",
                masvs="MASVS-RESILIENCE",
                location="AndroidManifest.xml",
                description="Build dengan debuggable=true memudahkan attacker attach debugger dan membaca memori proses.",
                evidence='android:debuggable="true"',
                recommendation="Pastikan android:debuggable=false pada seluruh build release/distribusi.",
                code_snippet=_xml_tag_snippet(app_elem, ("debuggable", "name")),
            )
        )

    if android_attr(app_elem, "allowBackup") == "true":
        summary.findings.append(
            Finding(
                rule_id="AND-ALLOW-BACKUP",
                title="Backup Aplikasi Diizinkan (android:allowBackup=true)",
                severity="MEDIUM",
                masvs="MASVS-STORAGE",
                location="AndroidManifest.xml",
                description="Data lokal aplikasi berpotensi diekstrak melalui adb backup atau cloud backup jika tidak dibatasi.",
                evidence='android:allowBackup="true"',
                recommendation="Set android:allowBackup=\"false\" atau konfigurasikan fullBackupContent / dataExtractionRules secara ketat.",
                code_snippet=_xml_tag_snippet(app_elem, ("allowBackup", "name")),
            )
        )

    if android_attr(app_elem, "usesCleartextTraffic") == "true":
        summary.findings.append(
            Finding(
                rule_id="AND-CLEARTEXT",
                title="Cleartext HTTP Traffic Diizinkan (usesCleartextTraffic=true)",
                severity="HIGH",
                masvs="MASVS-NETWORK",
                location="AndroidManifest.xml",
                description="Aplikasi mengizinkan komunikasi HTTP tanpa enkripsi TLS.",
                evidence='android:usesCleartextTraffic="true"',
                recommendation="Set usesCleartextTraffic=\"false\" dan gunakan Network Security Config yang mewajibkan HTTPS.",
                code_snippet=_xml_tag_snippet(app_elem, ("usesCleartextTraffic", "name")),
            )
        )

    exported_components: List[str] = []
    deep_links: List[str] = []
    for tag in ("activity", "activity-alias", "service", "receiver", "provider"):
        for comp in app_elem.findall(tag):
            comp_name = android_attr(comp, "name") or "(unnamed)"
            exported = android_attr(comp, "exported")
            has_intent_filter = comp.find("intent-filter") is not None
            is_launcher = False

            for ifilter in comp.findall("intent-filter"):
                actions = [android_attr(a, "name") or "" for a in ifilter.findall("action")]
                cats = [android_attr(c, "name") or "" for c in ifilter.findall("category")]
                if "android.intent.action.MAIN" in actions and "android.intent.category.LAUNCHER" in cats:
                    is_launcher = True
                for data_tag in ifilter.findall("data"):
                    scheme = android_attr(data_tag, "scheme") or ""
                    host = android_attr(data_tag, "host") or ""
                    path_p = android_attr(data_tag, "pathPrefix") or android_attr(data_tag, "path") or ""
                    if scheme:
                        deep_links.append(f"{scheme}://{host}{path_p}")

            if exported == "true" and not is_launcher:
                exported_components.append(f"{tag}:{comp_name}")
                if tag == "provider":
                    perm = android_attr(comp, "permission") or android_attr(comp, "readPermission")
                    if not perm:
                        summary.findings.append(
                            Finding(
                                rule_id="AND-EXPORTED-PROVIDER",
                                title=f"Exported ContentProvider Tanpa Permission ({comp_name})",
                                severity="HIGH",
                                masvs="MASVS-PLATFORM",
                                location="AndroidManifest.xml",
                                description="ContentProvider diekspos ke aplikasi lain tanpa deklarasi permission.",
                                evidence=f"{tag} {comp_name} exported=true",
                                recommendation="Set android:exported=\"false\" kecuali memang harus diakses antar-aplikasi dengan permission ketat.",
                                code_snippet=_xml_tag_snippet(comp, ("name", "exported", "authorities")),
                            )
                        )
            elif exported is None and has_intent_filter and not is_launcher and (min_sdk_int or 0) < 31:
                exported_components.append(f"{tag}:{comp_name} (implicit-intent-filter)")

    summary.metadata["exported_components"] = exported_components
    summary.metadata["deep_links"] = sorted(set(deep_links))
    if deep_links:
        summary.findings.append(
            Finding(
                rule_id="AND-DEEPLINKS-INFO",
                title=f"Terdeteksi {len(set(deep_links))} Konfigurasi Deep Link / App Link",
                severity="INFO",
                masvs="MASVS-PLATFORM",
                location="AndroidManifest.xml",
                description="Deep link merupakan permukaan serangan penting untuk parameter injection dan auth bypass.",
                evidence=", ".join(sorted(set(deep_links))[:8]),
                recommendation="Validasi seluruh parameter deep link dan gunakan Android App Links (autoVerify=true) untuk domain milik sendiri.",
            )
        )


def _analyze_network_security_configs(
    zf: zipfile.ZipFile,
    names: List[str],
    summary: ScanSummary,
    seen_keys: set[tuple[str, str, str]],
) -> None:
    """Decode binary/plain res/xml/*.xml network_security_config files for cleartext & user CA trust."""
    xml_entries = [n for n in names if n.startswith("res/xml/") and n.endswith(".xml")]
    for entry in xml_entries:
        try:
            root = decode_axml(zf.read(entry))
        except Exception:
            continue
        if root.tag != "network-security-config":
            continue

        for cfg_tag in ("base-config", "domain-config"):
            for cfg in root.findall(cfg_tag):
                if (cfg.attrib.get("cleartextTrafficPermitted") or "").lower() == "true":
                    key = ("AND-NSC-CLEARTEXT", entry, cfg_tag)
                    if key not in seen_keys:
                        seen_keys.add(key)
                        summary.findings.append(
                            Finding(
                                rule_id="AND-NSC-CLEARTEXT",
                                title=f"Network Security Config Mengizinkan HTTP ({entry})",
                                severity="MEDIUM",
                                masvs="MASVS-NETWORK",
                                location=entry,
                                description=f"Konfigurasi <{cfg_tag} cleartextTrafficPermitted=\"true\"> membuka koneksi HTTP tanpa TLS.",
                                evidence=f"{cfg_tag} cleartextTrafficPermitted=true",
                                recommendation="Set cleartextTrafficPermitted=\"false\" dan wajibkan HTTPS.",
                                code_snippet=_xml_tag_snippet(cfg),
                            )
                        )
                for cert in cfg.findall(".//certificates"):
                    if (cert.attrib.get("src") or "").lower() == "user":
                        key = ("AND-NSC-USER-CA", entry, cfg_tag)
                        if key not in seen_keys:
                            seen_keys.add(key)
                            summary.findings.append(
                                Finding(
                                    rule_id="AND-NSC-USER-CA",
                                    title=f"Aplikasi Mempercayai Sertifikat CA User ({entry})",
                                    severity="MEDIUM",
                                    masvs="MASVS-NETWORK",
                                    location=entry,
                                    description="Network Security Config mengizinkan sertifikat CA buatan user (<certificates src=\"user\"/>), sehingga trafik HTTPS lebih mudah disadap di jaringan.",
                                    evidence='certificates src="user"',
                                    recommendation="Hapus <certificates src=\"user\"/> pada build release dan hanya percaya CA sistem (src=\"system\").",
                                    code_snippet=f"<{cfg_tag}>\n  <trust-anchors>\n    {_xml_tag_snippet(cert)}\n  </trust-anchors>\n</{cfg_tag}>",
                                )
                            )


def _enrich_libapp_findings_from_blutter(findings: List[Finding], pp_lines: List[str]) -> None:
    """Attach Blutter Dart Object Pool context lines (masked) to libapp.so findings."""
    for f in findings:
        if "libapp.so" not in f.location or not f.evidence:
            continue
        if "..." in f.evidence:
            pref, suff = f.evidence.split("...", 1)
            match_fn = lambda ln: pref in ln and suff in ln
        else:
            ev = f.evidence
            match_fn = lambda ln: ev in ln
        for idx, line in enumerate(pp_lines, start=1):
            if match_fn(line):
                ctx = extract_line_context(pp_lines, idx, radius=1, show_line_numbers=True)
                # Mask any embedded Google API keys or Sentry DSN tokens inside snippet
                ctx = re.sub(r"AIza[0-9A-Za-z_-]{35}", lambda m: redact_secret(m.group(0)), ctx)
                ctx = re.sub(
                    r"(https?://)([a-f0-9]{16,})@",
                    lambda m: f"{m.group(1)}{redact_secret(m.group(2))}@",
                    ctx,
                )
                f.code_snippet = ctx
                if "pp.txt" not in f.location:
                    f.location = f"{f.location} (blutter pp.txt:{idx})"
                break


def scan_apk(
    apk_path: Path,
    work_dir: Optional[Path] = None,
    mobsf_url: Optional[str] = None,
    mobsf_key: Optional[str] = None,
    progress: Optional[StepProgress] = None,
) -> ScanSummary:
    """Run deterministic non-AI static scan on an Android APK."""
    prog = progress or StepProgress(enabled=False)
    rules = load_patterns()
    ignore_prefixes = tuple(rules.get("ignore_url_prefixes", []))
    summary = ScanSummary(platform="android", target_path=str(apk_path))
    seen_keys: set[tuple[str, str, str]] = set()

    with tempfile.TemporaryDirectory(prefix="flutter_scan_apk_") as tmp:
        unpack_dir = Path(work_dir) if work_dir else Path(tmp)
        unpack_dir.mkdir(parents=True, exist_ok=True)

        with zipfile.ZipFile(apk_path, "r") as zf:
            with prog.step("Membuka APK & mendekode AndroidManifest.xml") as st:
                names = zf.namelist()
                libapp_entries = [n for n in names if n.endswith("/libapp.so") or n == "libapp.so"]
                libflutter_entries = [n for n in names if n.endswith("/libflutter.so") or n == "libflutter.so"]
                summary.is_flutter = bool(libapp_entries or libflutter_entries)
                summary.metadata["architectures"] = sorted(
                    {Path(n).parent.name for n in libapp_entries if "/" in n}
                )
                summary.metadata["has_libapp"] = bool(libapp_entries)
                summary.metadata["has_libflutter"] = bool(libflutter_entries)

                if not summary.is_flutter:
                    summary.findings.append(
                        Finding(
                            rule_id="FLUTTER-NOT-DETECTED",
                            title="Biner Flutter (libapp.so / libflutter.so) Tidak Ditemukan",
                            severity="INFO",
                            masvs="MASVS-CODE",
                            location=apk_path.name,
                            description="APK ini kemungkinan bukan aplikasi Flutter atau dikemas dalam format non-standar.",
                            evidence="libapp.so=False, libflutter.so=False",
                            recommendation="Verifikasi isi direktori lib/ pada APK.",
                        )
                    )

                arsc_bytes = zf.read("resources.arsc") if "resources.arsc" in names else b""

                # 1. AndroidManifest.xml & res/xml network_security_config (Pure-Python AXML decoder)
                if "AndroidManifest.xml" in names:
                    summary.tools_used.append("axml-decoder (built-in)")
                    manifest_bytes = zf.read("AndroidManifest.xml")
                    try:
                        manifest_root = decode_axml(manifest_bytes)
                        _analyze_manifest(manifest_root, summary, arsc_bytes=arsc_bytes)
                    except Exception as exc:
                        summary.findings.append(
                            Finding(
                                rule_id="AND-MANIFEST-ERR",
                                title="Gagal Mendekode AndroidManifest.xml",
                                severity="INFO",
                                masvs="MASVS-PLATFORM",
                                location="AndroidManifest.xml",
                                description=f"Decoder AXML menemui kendala: {exc}",
                                recommendation="Periksa apakah APK dan manifest valid, lalu tinjau manifest secara manual.",
                            )
                        )
                _analyze_network_security_configs(zf, names, summary, seen_keys)
                st.done(summary.package_name or apk_path.name)

            # 2. Signing verification (apksigner + fallback)
            with prog.step("Memeriksa tanda tangan paket APK") as st:
                apksigner_ok, schemes, apksigner_note = run_apksigner(apk_path)
                if schemes:
                    summary.tools_used.append("apksigner")
                    summary.metadata["signing_schemes"] = schemes
                    if schemes.get("v1") and not (schemes.get("v2") or schemes.get("v3")):
                        summary.findings.append(
                            Finding(
                                rule_id="AND-JANUS-V1-ONLY",
                                title="APK Hanya Menggunakan Signature v1 (Risiko Janus)",
                                severity="MEDIUM",
                                masvs="MASVS-RESILIENCE",
                                location="META-INF/",
                                description="Signature v1 tanpa v2/v3 rentan terhadap injeksi kode (Janus) pada Android lama.",
                                evidence=json.dumps(schemes),
                                recommendation="Aktifkan APK Signature Scheme v2/v3 dan nonaktifkan v1 bila minSdk >= 24.",
                            )
                        )
                    elif schemes.get("v1") and (schemes.get("v2") or schemes.get("v3")):
                        summary.findings.append(
                            Finding(
                                rule_id="AND-V1-ENABLED",
                                title="Signature v1 Masih Aktif Bersama v2/v3",
                                severity="LOW",
                                masvs="MASVS-RESILIENCE",
                                location="META-INF/",
                                description="Meski v2/v3 aktif, mempertahankan v1 pada minSdk >= 24 masih membuka ruang parsing v1 pada perangkat lama.",
                                evidence=json.dumps(schemes),
                                recommendation="Nonaktifkan v1 signing jika minSdk >= 24.",
                            )
                        )
                    st.done("apksigner")
                else:
                    summary.tools_missing.append("apksigner")
                    fb = _detect_apk_signing_fallback(apk_path, zf)
                    summary.metadata["signing_schemes_heuristic"] = fb
                    if fb["v1"] and not fb["v2_or_v3_block"]:
                        summary.findings.append(
                            Finding(
                                rule_id="AND-JANUS-V1-ONLY",
                                title="APK Terindikasi Hanya Menggunakan Signature v1 (Risiko Janus)",
                                severity="MEDIUM",
                                masvs="MASVS-RESILIENCE",
                                location="META-INF/",
                                description="Ditemukan sertifikat v1 di META-INF tanpa APK Signing Block v2/v3.",
                                evidence=json.dumps(fb),
                                recommendation="Verifikasi dengan apksigner dan aktifkan signing v2/v3.",
                            )
                        )
                    elif fb["v1"]:
                        summary.findings.append(
                            Finding(
                                rule_id="AND-V1-ENABLED",
                                title="Signature v1 Terdeteksi Bersama v2/v3 Block",
                                severity="LOW",
                                masvs="MASVS-RESILIENCE",
                                location="META-INF/",
                                description="Skema signing v1 masih disertakan dalam META-INF.",
                                evidence=json.dumps(fb),
                                recommendation="Nonaktifkan v1 signing jika minSdk >= 24.",
                            )
                        )
                    st.done("mode bawaan")

            # 3. Extract assets/flutter_assets & resources/res config files for scanning
            assets_dir = unpack_dir / "extracted_assets"
            text_exts = {".json", ".env", ".yaml", ".yml", ".properties", ".xml", ".txt", ".js", ".config"}
            vendor_resource_prefixes = (
                "org/apache/",
                "com/google/",
                "androidx/",
                "kotlin/",
                "kotlinx/",
                "javax/",
                "okhttp3/",
                "org/bouncycastle/",
                "org/eclipse/",
                "META-INF/maven/",
            )
            all_urls: set[str] = set()

            with prog.step("Memindai aset Flutter & konfigurasi") as st:
                for entry in names:
                    if entry.startswith(vendor_resource_prefixes):
                        continue
                    is_flutter_asset = entry.startswith("assets/flutter_assets/")
                    is_config_candidate = (
                        entry.endswith(tuple(text_exts))
                        or ".env" in Path(entry).name.lower()
                        or "google-services" in Path(entry).name.lower()
                    )
                    if not (is_flutter_asset or is_config_candidate):
                        continue
                    # Avoid decoding huge binary assets inside res/drawable etc. or third-party license texts
                    if entry.startswith("res/") and not entry.endswith(".xml"):
                        continue
                    if entry.startswith("META-INF/") and (
                        Path(entry).name.upper().startswith(("LICENSE", "NOTICE", "DEPENDENCIES"))
                        or Path(entry).name.lower() == "verification.properties"
                    ):
                        continue

                    raw_bytes = zf.read(entry)
                    target_file = assets_dir / entry
                    target_file.parent.mkdir(parents=True, exist_ok=True)
                    target_file.write_bytes(raw_bytes)

                    # Flag sensitive config files explicitly
                    base_lower = Path(entry).name.lower()
                    if base_lower.startswith(".env") or base_lower.endswith(".env"):
                        summary.findings.append(
                            Finding(
                                rule_id="FLUTTER-ENV-FILE",
                                title=f"Berkas Environment Terkemas di APK ({entry})",
                                severity="MEDIUM",
                                masvs="MASVS-STORAGE",
                                location=entry,
                                description="File .env yang ikut dibundel di flutter_assets dapat dibaca siapa saja dari APK.",
                                evidence=entry,
                                recommendation="Jangan simpan secret/credential privat di file .env sisi klien.",
                                code_snippet=redact_env_preview(raw_bytes),
                            )
                        )

                    if raw_bytes.lstrip().startswith(b"<") or entry.endswith((".json", ".env", ".yaml", ".yml", ".properties", ".txt", ".js")):
                        text = raw_bytes.decode("utf-8", errors="ignore")
                        scan_text_with_rules(text, entry, rules, summary.findings, seen_keys)
                        all_urls.update(extract_urls(text.splitlines(), ignore_prefixes=ignore_prefixes))
                        scan_firebase_endpoints(text, entry, summary.findings, seen_keys)

                # Also scan compiled resources.arsc string pool (Firebase API keys / URLs)
                if "resources.arsc" in names:
                    arsc_strings = [s for s in extract_arsc_strings(zf.read("resources.arsc")) if len(s) >= 8]
                    if arsc_strings:
                        summary.tools_used.append("arsc-string-decoder (built-in)")
                        arsc_text = "\n".join(arsc_strings)
                        scan_text_with_rules(
                            arsc_text, "resources.arsc", rules, summary.findings, seen_keys, is_binary_strings=True
                        )
                        scan_firebase_endpoints(
                            arsc_text, "resources.arsc", summary.findings, seen_keys, is_binary_strings=True
                        )
                        all_urls.update(extract_urls(arsc_strings, ignore_prefixes=ignore_prefixes))

            # Optional Gitleaks on extracted assets
            if assets_dir.exists():
                with prog.step("Memindai kebocoran secret (Gitleaks)") as st:
                    gl_ok, gl_findings, _ = run_gitleaks(assets_dir)
                    if gl_ok:
                        summary.tools_used.append("gitleaks")
                        summary.findings.extend(gl_findings)
                        st.done(f"{len(gl_findings)} temuan")
                    else:
                        summary.tools_missing.append("gitleaks")
                        st.skip("belum terpasang")

            # 4. Extract libapp.so & libflutter.so -> Blutter (if installed) + built-in ELF strings scanner
            preferred_lib = next(
                (n for n in libapp_entries if "arm64-v8a" in n),
                libapp_entries[0] if libapp_entries else None,
            )
            if preferred_lib:
                lib_posix = PurePosixPath(preferred_lib)
                arch_dir = unpack_dir / "libs" / (lib_posix.parent.name or "default")
                arch_dir.mkdir(parents=True, exist_ok=True)
                lib_parent_posix = lib_posix.parent.as_posix()
                lib_prefix = "" if lib_parent_posix == "." else f"{lib_parent_posix}/"
                with prog.step("Mengekstrak string dari biner libapp.so") as st:
                    for lib_entry in names:
                        if lib_entry.endswith(".so") and (
                            (not lib_prefix and "/" not in lib_entry)
                            or (lib_prefix and lib_entry.startswith(lib_prefix))
                        ):
                            out_so = arch_dir / PurePosixPath(lib_entry).name
                            out_so.write_bytes(zf.read(lib_entry))

                    # Always run built-in ELF string extraction on libapp.so (fast, zero deps)
                    summary.tools_used.append("elf-dart-string-scanner (built-in)")
                    libapp_bytes = (arch_dir / "libapp.so").read_bytes()
                    ascii_lines = extract_ascii_strings(libapp_bytes, min_len=7)
                    all_urls.update(extract_urls(ascii_lines, ignore_prefixes=ignore_prefixes))

                    joined_dart_strings = "\n".join(ascii_lines)
                    scan_text_with_rules(
                        joined_dart_strings,
                        preferred_lib,
                        rules,
                        summary.findings,
                        seen_keys,
                        is_binary_strings=True,
                    )
                    scan_firebase_endpoints(
                        joined_dart_strings,
                        preferred_lib,
                        summary.findings,
                        seen_keys,
                        is_binary_strings=True,
                    )

                    # Collect Flutter-specific signals (MethodChannel, secure storage, etc.)
                    signal_re = re.compile(r"|".join(rules.get("flutter_signal_patterns", [])), re.I)
                    dart_signals: List[str] = []
                    for line in ascii_lines:
                        if signal_re.search(line):
                            trimmed = line.strip()[:120]
                            if trimmed not in dart_signals:
                                dart_signals.append(trimmed)
                                if len(dart_signals) >= 40:
                                    break
                    summary.flutter_signals.extend(dart_signals)

                # Optional Blutter for full Dart Object Pool recovery
                with prog.step(
                    "Menjalankan Blutter pada libapp.so (unduh/compile Dart VM jika versi baru)"
                ) as st:
                    blutter_ok, b_urls, b_signals, b_meta, b_note = run_blutter(
                        arch_dir, unpack_dir / "blutter_out", ignore_prefixes
                    )
                    if blutter_ok:
                        summary.tools_used.append("blutter")
                        pp_lines = b_meta.pop("pp_lines", [])
                        summary.metadata["blutter_summary"] = b_meta
                        all_urls.update(b_urls)
                        for sig in b_signals:
                            if sig not in summary.flutter_signals:
                                summary.flutter_signals.append(sig)
                        if pp_lines:
                            detect_pii_logging_signals(pp_lines, preferred_lib, summary.findings, seen_keys)
                            _enrich_libapp_findings_from_blutter(summary.findings, pp_lines)
                        st.done(f"{len(b_meta.get('api_paths', []))} API path")
                    else:
                        summary.tools_missing.append("blutter")
                        detect_pii_logging_signals(ascii_lines, preferred_lib, summary.findings, seen_keys)
                        st.skip(b_note)

            # 5. Optional JADX + Semgrep on Java/Kotlin wrapper/plugins
            jadx_dir = unpack_dir / "jadx_src"
            with prog.step("Mendekompile kode Java/Kotlin (JADX)") as st:
                jadx_ok, jadx_note = run_jadx(apk_path, jadx_dir)
                if not jadx_ok:
                    summary.tools_missing.append("jadx")
                    st.skip(jadx_note)
                else:
                    summary.tools_used.append("jadx")
                    st.done("selesai")

            if jadx_ok:
                with prog.step("Memindai kode Java/Kotlin (Semgrep)") as st:
                    sg_ok, sg_findings, sg_note = run_semgrep(jadx_dir, SEMGREP_RULES)
                    if sg_ok:
                        summary.tools_used.append("semgrep")
                        summary.findings.extend(sg_findings)
                        st.done(f"{len(sg_findings)} temuan")
                    else:
                        summary.tools_missing.append("semgrep")
                        st.skip(sg_note)

            # 6. Optional MobSF REST API
            if mobsf_url and mobsf_key:
                with prog.step("Mengirim paket ke MobSF REST API") as st:
                    m_ok, m_res, m_note = run_mobsf_scan(apk_path, mobsf_url, mobsf_key)
                    if m_ok:
                        summary.tools_used.append("mobsf-api")
                        summary.metadata["mobsf_security_score"] = (
                            m_res.get("appsec", {}).get("security_score")
                        )
                        st.done("selesai")
                    else:
                        st.skip(m_note)

            # Filter sensitive values out of URLs (query key= or embedded DSN tokens)
            summary.discovered_urls = sanitize_discovered_urls(all_urls)

    summary.tools_missing = sorted(set(summary.tools_missing))
    summary.tools_used = sorted(set(summary.tools_used))
    return summary
