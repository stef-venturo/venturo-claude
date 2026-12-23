"""Deterministic cross-platform static security scanner for iOS IPAs."""

from __future__ import annotations

import json
import plistlib
import shutil
import tempfile
import zipfile
from pathlib import Path
from typing import Optional, Set, Tuple

from . import analyzers, info_plist, technologies
from .common import (
    Finding,
    FLUTTER_ENV_RULE,
    IOS_ENV_RULE,
    ScanSummary,
    load_patterns,
    redact_env_preview,
    scan_firebase_endpoints,
    scan_text_with_rules,
)
from .macho_analyzer import MachOInfo, audit_macho_binary
from ._tools import (
    StepProgress,
    find_executable,
    run_cmd,
    run_gitleaks,
)

_OTOOL_HEADER_LINES = 6
_MAX_ARCHIVE_ENTRIES = 100_000
_MAX_ARCHIVE_BYTES = 4 * 1024**3
_TEXT_ASSET_EXTENSIONS = frozenset({".json", ".env", ".yaml", ".yml", ".plist", ".txt", ".js", ".config", ".properties"})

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
    # otool juga dapat keluar dengan status 0 untuk berkas yang bukan Mach-O.
    if rc_h != 0 or "Mach header" not in out_h.splitlines():
        return
    out_h = out_h.replace(str(binary_path), display_name)
    header_lines = out_h.strip().splitlines()
    if "PIE" not in out_h:
        snippet_lines = header_lines[:_OTOOL_HEADER_LINES]
        summary.findings.append(
            Finding(
                rule_id="IOS-NO-PIE",
                title=f"Binary Tidak Dikompilasi dengan PIE ({display_name})",
                severity="MEDIUM",
                masvs="MASVS-RESILIENCE",
                location=display_name,
                description="Position Independent Executable (PIE) tidak aktif, melemahkan proteksi ASLR.",
                evidence=header_lines[-1][:120],
                recommendation="Aktifkan Generate Position-Dependent Code = NO di build settings Xcode.",
                code_snippet="\n".join(snippet_lines),
            )
        )

    rc_i, out_i, _ = run_cmd([otool_bin, "-Iv", str(binary_path)], timeout=30)
    if rc_i == 0 and out_i.strip() and "___stack_chk_fail" not in out_i and "___stack_chk_guard" not in out_i:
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
    """Read entitlements cross-platform via LC_CODE_SIGNATURE or macOS codesign."""
    if main_macho and main_macho.entitlements is not None:
        summary.metadata["entitlements_source"] = main_macho.engine
        return main_macho.entitlements

    codesign_bin = find_executable("codesign")
    if not codesign_bin:
        return None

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
        if plist_idx == -1:
            continue
        try:
            parsed = plistlib.loads(combined[plist_idx:].encode("utf-8", errors="ignore"))
        except Exception:
            continue
        if isinstance(parsed, dict):
            summary.tools_used.append("codesign")
            summary.metadata["entitlements_source"] = "codesign"
            return parsed
    return None


def _check_entitlements(
    app_dir: Path, main_macho: Optional[MachOInfo], summary: ScanSummary
) -> None:
    entitlements = _extract_entitlements_dict(app_dir, main_macho, summary)
    summary.metadata["entitlements_read"] = entitlements is not None
    if entitlements is None:
        return
    debug = entitlements.get("get-task-allow", False)
    if isinstance(debug, bool):
        summary.metadata["debuggable"] = debug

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


class _IPAScan:
    """State shared by the ordered stages of a single IPA scan."""

    def __init__(self, summary: ScanSummary, rules: dict, use_gitleaks: bool) -> None:
        self.summary = summary
        self.rules = rules
        self.use_gitleaks = use_gitleaks
        self.seen_keys: Set[Tuple[str, str, str]] = set()

    def extract(self, ipa_path: Path, unpack_dir: Path) -> None:
        with zipfile.ZipFile(ipa_path, "r") as zf:
            entries = zf.infolist()
            # Reject oversized archives before writing any extracted files.
            if len(entries) > _MAX_ARCHIVE_ENTRIES or sum(entry.file_size for entry in entries) > _MAX_ARCHIVE_BYTES:
                raise ValueError("IPA melebihi batas 100.000 entri atau 4 GiB setelah ekstraksi.")
            zf.extractall(unpack_dir, entries)

        app_dirs = [path for path in (unpack_dir / "Payload").glob("*.app") if path.is_dir()]
        if not app_dirs:
            raise ValueError("Struktur Payload/*.app tidak ditemukan.")
        if len(app_dirs) > 1:
            raise ValueError("Target scan ambigu: ditemukan lebih dari satu bundle Payload/*.app.")
        self.app_dir = app_dirs[0]
        self.assets_stage_dir = unpack_dir / "extracted_assets"

    def inspect_frameworks(self) -> None:
        fw_dir = self.app_dir / "Frameworks"
        excluded = analyzers.handled_frameworks(self.summary.technologies)
        self.embedded_fw_dirs = (
            sorted(
                p
                for p in fw_dir.iterdir()
                if p.is_dir() and p.suffix == ".framework" and p.name not in excluded
            )
            if fw_dir.is_dir()
            else []
        )
        embedded_frameworks = [p.name for p in self.embedded_fw_dirs]
        if embedded_frameworks:
            self.summary.metadata["embedded_frameworks"] = embedded_frameworks

    def read_info(self) -> dict:
        info = info_plist.read(self.app_dir / "Info.plist")
        bundle_id = info.get("CFBundleIdentifier")
        if not isinstance(bundle_id, str) or not bundle_id.strip():
            raise ValueError("CFBundleIdentifier tidak valid di Info.plist.")
        self.exec_name = info.get("CFBundleExecutable")
        if not isinstance(self.exec_name, str) or not self.exec_name or Path(self.exec_name).name != self.exec_name:
            raise ValueError("CFBundleExecutable harus berisi nama file di bundle aplikasi.")
        self.main_exec_bin = self.app_dir / self.exec_name
        if not self.main_exec_bin.is_file():
            raise ValueError("File yang ditunjuk CFBundleExecutable tidak ditemukan dalam bundle aplikasi.")
        return info

    def audit_native(self) -> None:
        info = self.read_info()
        self.summary.tools_used.append("plistlib (built-in)")
        info_plist.analyze(info, self.summary)
        self.main_macho = audit_macho_binary(
            self.main_exec_bin,
            self.exec_name,
            is_main_executable=True,
            summary=self.summary,
            seen_keys=self.seen_keys,
        )
        if self.main_macho is None:
            _check_macho_otool_fallback(self.main_exec_bin, self.exec_name, self.summary)
        else:
            self.summary.metadata["main_macho_parser"] = self.main_macho.engine
        self.summary.technologies = technologies.detect(self.app_dir, self.main_macho)
        self.summary.is_flutter = "flutter" in self.summary.technologies
        self.inspect_frameworks()
        self.audit_frameworks()
        _check_entitlements(self.app_dir, self.main_macho, self.summary)

    def audit_frameworks(self) -> None:
        for fw_sub in self.embedded_fw_dirs:
            fw_bin = fw_sub / fw_sub.stem
            if fw_bin.exists() and fw_bin.is_file():
                is_vendor_sdk = fw_sub.stem.lower().startswith(_VENDOR_SDK_PREFIXES)
                audit_macho_binary(
                    fw_bin,
                    f"Frameworks/{fw_sub.name}/{fw_sub.stem}",
                    is_main_executable=False,
                    summary=self.summary,
                    seen_keys=self.seen_keys,
                    include_low_signal=not is_vendor_sdk,
                )

    def scan_asset(self, fpath: Path) -> None:
        rel = str(fpath.relative_to(self.app_dir))
        base_lower = fpath.name.lower()
        is_text = fpath.suffix.lower() in _TEXT_ASSET_EXTENSIONS or ".env" in base_lower
        if self.use_gitleaks and not is_text:
            # gitleaks memindai SEMUA file bundle (seperti scan APK), bukan hanya ekstensi teks:
            # secret di .xml/.pem/tanpa ekstensi tak boleh lolos dengan status "ran: true"
            staged_file = self.assets_stage_dir / rel
            staged_file.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(fpath, staged_file)
        if is_text:
            self.scan_text_asset(fpath, rel)
        if base_lower.startswith(".env") or base_lower.endswith(".env"):
            self.record_env(fpath, rel)

    def scan_text_asset(self, fpath: Path, rel: str) -> None:
        raw = fpath.read_bytes()
        if fpath.suffix.lower() == ".plist" and raw.startswith(b"bplist"):
            text = _plist_bytes_to_text(raw)
        else:
            text = raw.decode("utf-8", errors="ignore")

        if text:
            if self.use_gitleaks:
                staged_file = self.assets_stage_dir / rel
                staged_file.parent.mkdir(parents=True, exist_ok=True)
                staged_file.write_text(text, encoding="utf-8", errors="ignore")

            self.summary.findings.extend(scan_text_with_rules(text, rel, self.rules, self.seen_keys))
            scan_firebase_endpoints(text, rel, self.summary.findings, self.seen_keys)

    def record_env(self, fpath: Path, rel: str) -> None:
        rule_id = FLUTTER_ENV_RULE if self.summary.is_flutter else IOS_ENV_RULE
        env_key = (rule_id, rel, rel)
        if env_key not in self.seen_keys:
            self.seen_keys.add(env_key)
            self.summary.findings.append(
                Finding(
                    rule_id=rule_id,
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

    def scan_assets(self) -> None:
        for fpath in self.app_dir.rglob("*"):
            if fpath.is_file():
                self.scan_asset(fpath)

    def scan_code(self) -> None:
        analyzers.analyze(self.main_exec_bin, self.main_macho, self.summary, self.rules, self.seen_keys)

    def scan_secrets(self) -> None:
        gl_ok, gl_findings, reason = run_gitleaks(self.assets_stage_dir)
        if gl_ok:
            self.summary.tools_used.append("gitleaks")
            self.summary.findings.extend(gl_findings)
        else:
            self.summary.tools_missing.append("gitleaks")
            self.summary.metadata["gitleaks_reason"] = reason


def scan_ipa(
    ipa_path: Path,
    work_dir: Optional[Path] = None,
    progress: Optional[StepProgress] = None,
    *,
    use_gitleaks: bool = True,
) -> ScanSummary:
    """Run deterministic static scan on an iOS IPA (static only, no MobSF/dynamic)."""
    prog = progress or StepProgress()
    rules = load_patterns()
    summary = ScanSummary(platform="ios", target_path=str(ipa_path))
    scan = _IPAScan(summary, rules, use_gitleaks)
    with tempfile.TemporaryDirectory(prefix="mobilescan_ipa_") as tmp:
        unpack_dir = Path(work_dir) if work_dir else Path(tmp)
        unpack_dir.mkdir(parents=True, exist_ok=True)
        with prog.step("Ekstraksi IPA"):
            scan.extract(ipa_path, unpack_dir)
        with prog.step("Info.plist, Mach-O, dan entitlements"):
            scan.audit_native()
        stage = "Analisis aset dan string Dart" if summary.is_flutter else "Analisis aset dan string iOS"
        with prog.step(stage):
            scan.scan_assets()
            scan.scan_code()
        if use_gitleaks and scan.assets_stage_dir.exists():
            with prog.step("Gitleaks pada aset IPA"):
                scan.scan_secrets()
    summary.tools_missing = sorted(set(summary.tools_missing))
    summary.tools_used = sorted(set(summary.tools_used))
    return summary
