"""Wrappers for optional external open-source security tools."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from .common import Finding, extract_line_context, extract_urls, redact_secret


def find_executable(name: str, env_var: Optional[str] = None) -> Optional[str]:
    """Locate a scanner CLI binary using shared setup_tools lookup (env, PATH, user bins)."""
    from setup_tools import find_tool

    return find_tool(name, env_var=env_var)


def run_cmd(cmd: List[str], timeout: int = 300, env: Optional[Dict[str, str]] = None) -> Tuple[int, str, str]:
    proc = subprocess.run(
        cmd,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        check=False,
    )
    return proc.returncode, proc.stdout, proc.stderr


_PP_STRING_RE = re.compile(r'^\[pp\+0x[0-9a-fA-F]+\]\s+String:\s+"(.*)"$')
_CLEAN_PATH_RE = re.compile(r"^/[A-Za-z0-9._~/?=&%-]+$")
_API_PATH_RE = re.compile(
    r"^/(?:api|v\d+|auth|oauth|graphql|webhook|socket\.io|engine\.io|kiosk)(?:/|$|\?)",
    re.IGNORECASE,
)
_API_QUERY_RE = re.compile(r"^/[a-zA-Z0-9/_-]{2,80}\?[a-zA-Z_][a-zA-Z0-9_]*=")
_UI_ROUTE_RE = re.compile(r"^/[a-z][a-z0-9_-]{1,50}(?:/[a-z0-9_-]{1,50})*$")
_IGNORE_PATH_PREFIXES = (
    "/assets/",
    "/packages/",
    "/flutter_assets/",
    "/src/",
    "/lib/",
    "/data/",
    "/tmp/",
    "/etc/",
    "/proc/",
    "/dev/",
    "/system/",
    "/usr/",
    "/envelope/",
    "/export/",
)


def classify_dart_path(val: str) -> Optional[str]:
    """Classify a clean Dart/Mach-O string as 'api', 'route', or None (rejects binary noise)."""
    if not val.startswith("/") or len(val) < 3 or len(val) > 120:
        return None
    if ".." in val or "//" in val or not _CLEAN_PATH_RE.match(val):
        return None
    lower_val = val.lower()
    if lower_val.startswith(_IGNORE_PATH_PREFIXES) or lower_val.endswith(_IGNORE_PATH_EXTS):
        return None
    if _API_PATH_RE.match(val) or _API_QUERY_RE.match(val):
        return "api"
    if _UI_ROUTE_RE.match(val):
        return "route"
    return None
_IGNORE_PATH_EXTS = (
    ".dart",
    ".png",
    ".jpg",
    ".jpeg",
    ".svg",
    ".gif",
    ".webp",
    ".json",
    ".ttf",
    ".otf",
    ".so",
    ".xml",
    ".html",
    ".js",
    ".css",
    ".ico",
)


def parse_blutter_artifacts(
    out_dir: Path, ignore_prefixes: Tuple[str, ...]
) -> Tuple[List[str], List[str], dict]:
    """Extract URLs, API paths, UI routes, and concise security highlights from Blutter output."""
    pp_lines: List[str] = []
    other_lines: List[str] = []
    pp_file = out_dir / "pp.txt"
    objs_file = out_dir / "objs.txt"
    if pp_file.exists():
        pp_lines = pp_file.read_text(encoding="utf-8", errors="ignore").splitlines()
    if objs_file.exists():
        other_lines = objs_file.read_text(encoding="utf-8", errors="ignore").splitlines()

    asm_dir = out_dir / "asm"
    asm_files = list(asm_dir.rglob("*.dart")) if asm_dir.exists() else []
    asm_root_stems = [p.stem for p in asm_dir.glob("*.dart")] if asm_dir.exists() else []
    asm_subdirs = [p.name for p in asm_dir.iterdir() if p.is_dir()] if asm_dir.exists() else []
    non_flutter_pkgs = [d for d in asm_subdirs if d != "flutter" and not d.startswith(".")]
    short_obf_count = sum(1 for s in asm_root_stems if len(s) <= 4)
    dart_obfuscated = short_obf_count >= 10 and not non_flutter_pkgs

    asm_lines: List[str] = []
    for dart_file in asm_files:
        asm_lines.extend(dart_file.read_text(encoding="utf-8", errors="ignore").splitlines())

    all_lines = pp_lines + other_lines + asm_lines
    urls = extract_urls(all_lines, ignore_prefixes=ignore_prefixes)

    # Extract clean string literals from pp.txt
    string_literals: List[str] = []
    for line in pp_lines:
        m = _PP_STRING_RE.match(line.strip())
        if not m:
            continue
        val = (
            m.group(1)
            .replace(r"\?", "?")
            .replace(r"\"", '"')
            .replace(r"\'", "'")
            .replace(r"\\", "\\")
        )
        string_literals.append(val)

    api_paths: set[str] = set()
    app_routes: set[str] = set()
    for val in string_literals:
        kind = classify_dart_path(val)
        if kind == "api":
            api_paths.add(val)
        elif kind == "route":
            app_routes.add(val)

    # Summarize security capabilities & concise human-readable signals
    joined_pp = "\n".join(pp_lines + other_lines)
    capabilities: List[str] = []
    if "http_certificate_pinning" in joined_pp or "CERT_FINGERPRINT" in joined_pp or "ssl_verify_result" in joined_pp:
        detail = "http_certificate_pinning / CERT_FINGERPRINT" if "http_certificate_pinning" in joined_pp else "SSL Pinning"
        capabilities.append(f"SSL Pinning ({detail})")
    if "FlutterSecureStorage" in joined_pp:
        storage_notes = []
        if "encryptedSharedPreferences" in joined_pp:
            storage_notes.append("encryptedSharedPreferences")
        if "AES_GCM_NoPadding" in joined_pp:
            storage_notes.append("AES_GCM_NoPadding")
        suffix = f": {', '.join(storage_notes)}" if storage_notes else ""
        capabilities.append(f"Secure Storage (FlutterSecureStorage{suffix})")
    if "freerasp" in joined_pp.lower() or "talsec" in joined_pp.lower() or "flutter_jailbreak_detection" in joined_pp.lower():
        capabilities.append("Anti-Tamper / RASP (freeRASP / Talsec)")
    if '"Bearer "' in joined_pp:
        capabilities.append("Bearer Token Authentication")
    if '"/socket.io"' in joined_pp or '"/engine.io"' in joined_pp:
        capabilities.append("Realtime Socket.IO")

    signal_re = re.compile(
        r"(FlutterSecureStorage|encryptedSharedPreferences|AES_GCM|CERT_FINGERPRINT|http_certificate_pinning|SSL pinning|ssl_verify|Bearer |talsec|freerasp)",
        re.IGNORECASE,
    )
    signals: List[str] = []
    seen: set[str] = set()
    for val in string_literals:
        if "application/pkcs" in val.lower():
            continue
        if signal_re.search(val):
            cleaned = val.strip()[:120]
            if cleaned and cleaned not in seen:
                seen.add(cleaned)
                signals.append(cleaned)
                if len(signals) >= 25:
                    break

    blutter_meta = {
        "asm_file_count": len(asm_files),
        "app_packages": sorted(non_flutter_pkgs)[:30],
        "dart_obfuscated": dart_obfuscated,
        "frida_script_ready": (out_dir / "blutter_frida.js").exists(),
        "api_paths": sorted(api_paths),
        "app_routes": sorted(app_routes),
        "security_capabilities": capabilities,
        "pp_lines": pp_lines,
    }
    return urls, signals, blutter_meta


def _blutter_cache_dir(lib_dir: Path) -> Optional[Path]:
    libapp = lib_dir / "libapp.so"
    if not libapp.exists():
        return None
    h = hashlib.sha256()
    with libapp.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return Path.home() / ".cache" / "flutter-sec-scanner" / "blutter" / h.hexdigest()[:24]


def run_blutter(
    lib_dir: Path, out_dir: Path, ignore_prefixes: Tuple[str, ...]
) -> Tuple[bool, List[str], List[str], dict, str]:
    """Run Blutter on a directory containing libapp.so & libflutter.so (with SHA-256 cache).

    Returns: (executed, discovered_urls, dart_signals, blutter_meta, status_note)
    """
    blutter_bin = find_executable("blutter", "BLUTTER_PATH")
    if not blutter_bin:
        return False, [], [], {}, "blutter tidak terpasang (fallback ke ELF string extractor)"

    cache_dir = _blutter_cache_dir(lib_dir)
    if cache_dir and (cache_dir / "pp.txt").exists() and (cache_dir / "objs.txt").exists():
        if out_dir.resolve() != cache_dir.resolve():
            shutil.copytree(cache_dir, out_dir, dirs_exist_ok=True)
        urls, signals, blutter_meta = parse_blutter_artifacts(cache_dir, ignore_prefixes)
        return (
            True,
            urls,
            signals,
            blutter_meta,
            f"blutter cache ({len(urls)} URL, {len(blutter_meta['api_paths'])} API path, {len(signals)} sinyal Dart)",
        )

    out_dir.mkdir(parents=True, exist_ok=True)
    cmd = (
        ["python3", blutter_bin, str(lib_dir), str(out_dir)]
        if blutter_bin.endswith(".py")
        else [blutter_bin, str(lib_dir), str(out_dir)]
    )
    try:
        rc, _, err = run_cmd(cmd, timeout=600)
    except subprocess.TimeoutExpired:
        return False, [], [], {}, "blutter timeout (>600s)"

    if rc != 0:
        return False, [], [], {}, f"blutter gagal (exit {rc}): {err.strip()[:160]}"

    if cache_dir and (out_dir / "pp.txt").exists():
        try:
            cache_dir.parent.mkdir(parents=True, exist_ok=True)
            shutil.copytree(out_dir, cache_dir, dirs_exist_ok=True)
        except Exception:
            pass

    urls, signals, blutter_meta = parse_blutter_artifacts(out_dir, ignore_prefixes)
    return (
        True,
        urls,
        signals,
        blutter_meta,
        f"blutter selesai ({len(urls)} URL, {len(blutter_meta['api_paths'])} API path, {len(signals)} sinyal Dart)",
    )


def run_jadx(apk_path: Path, out_dir: Path) -> Tuple[bool, str]:
    jadx_bin = find_executable("jadx", "JADX_PATH")
    if not jadx_bin:
        return False, "jadx tidak terpasang"
    out_dir.mkdir(parents=True, exist_ok=True)
    try:
        rc, _, err = run_cmd(
            [jadx_bin, "--no-res", "--quiet", "-d", str(out_dir), str(apk_path)],
            timeout=600,
        )
    except subprocess.TimeoutExpired:
        return False, "jadx timeout (>600s)"
    sources_dir = out_dir / "sources"
    has_sources = sources_dir.exists() and any(sources_dir.rglob("*.java"))
    if rc != 0 and not has_sources:
        return False, f"jadx gagal (exit {rc}): {err.strip()[:140]}"
    if rc != 0:
        return True, f"jadx selesai dengan warning parsial (exit {rc})"
    return True, "jadx decompile selesai"


_SEMGREP_EXCLUDES = (
    "androidx",
    "kotlin",
    "kotlinx",
    "com/google/android/gms",
    "com/google/firebase",
    "io/flutter",
    "okhttp3",
)


def run_semgrep(target_dir: Path, rules_file: Path) -> Tuple[bool, List[Finding], str]:
    semgrep_bin = find_executable("semgrep")
    if not semgrep_bin:
        return False, [], "semgrep tidak terpasang"
    if not rules_file.exists():
        return False, [], f"rules semgrep tidak ditemukan: {rules_file}"

    cmd = [semgrep_bin, "--config", str(rules_file), "--json", "--quiet"]
    for ex in _SEMGREP_EXCLUDES:
        cmd.extend(["--exclude", ex])
    cmd.append(str(target_dir))

    try:
        rc, out, err = run_cmd(cmd, timeout=300)
    except subprocess.TimeoutExpired:
        return False, [], "semgrep timeout"

    if rc not in (0, 1):
        return False, [], f"semgrep gagal (exit {rc}): {err.strip()[:140]}"

    findings: List[Finding] = []
    try:
        payload = json.loads(out or "{}")
    except json.JSONDecodeError:
        return False, [], "output JSON semgrep tidak valid"

    sev_map = {"ERROR": "HIGH", "WARNING": "MEDIUM", "INFO": "INFO"}
    for item in payload.get("results", []):
        extra = item.get("extra", {})
        meta = extra.get("metadata", {})
        sev = sev_map.get(extra.get("severity", "WARNING").upper(), "MEDIUM")
        raw_path = Path(str(item.get("path", "")))
        path_str = str(raw_path)
        try:
            path_str = raw_path.resolve().relative_to(target_dir.resolve()).as_posix()
        except ValueError:
            path_str = raw_path.as_posix()
        rel_check = path_str.removeprefix("sources/")
        if any(rel_check.startswith(f"{ex}/") for ex in _SEMGREP_EXCLUDES):
            continue
        line_no = int(item.get("start", {}).get("line", 0) or 0)
        evidence_line = (extra.get("lines") or "").strip()
        code_snippet = ""
        if raw_path.exists() and line_no > 0:
            try:
                file_lines = raw_path.read_text(encoding="utf-8", errors="ignore").splitlines()
                code_snippet = extract_line_context(file_lines, line_no, radius=2)
                if (not evidence_line or evidence_line.lower() == "requires login") and 1 <= line_no <= len(file_lines):
                    evidence_line = file_lines[line_no - 1].strip()
            except OSError:
                pass
        findings.append(
            Finding(
                rule_id=f"SEMGREP:{item.get('check_id', 'custom')}",
                title=meta.get("title", item.get("check_id", "Semgrep finding")),
                severity=sev,
                masvs=meta.get("masvs", "MASVS-CODE / MASVS-CRYPTO"),
                location=f"{path_str}:{line_no}",
                description=extra.get("message", "Pola kode berisiko terdeteksi Semgrep."),
                evidence=evidence_line[:120],
                recommendation=meta.get(
                    "recommendation", "Tinjau kode native dan ganti dengan API aman."
                ),
                code_snippet=code_snippet,
            )
        )
    return True, findings, f"semgrep selesai ({len(findings)} temuan)"


def run_gitleaks(target_dir: Path) -> Tuple[bool, List[Finding], str]:
    gitleaks_bin = find_executable("gitleaks")
    if not gitleaks_bin:
        return False, [], "gitleaks tidak terpasang"

    report_json = target_dir / ".gitleaks-report.json"
    try:
        rc, _, err = run_cmd(
            [
                gitleaks_bin,
                "detect",
                "--source",
                str(target_dir),
                "--no-git",
                "--report-format",
                "json",
                "--report-path",
                str(report_json),
            ],
            timeout=180,
        )
    except subprocess.TimeoutExpired:
        return False, [], "gitleaks timeout"

    if rc not in (0, 1):
        return False, [], f"gitleaks gagal (exit {rc}): {err.strip()[:140]}"

    findings: List[Finding] = []
    if report_json.exists():
        try:
            items = json.loads(report_json.read_text(encoding="utf-8") or "[]")
            for item in items:
                file_path_str = str(item.get("File", ""))
                try:
                    rel_file = str(Path(file_path_str).resolve().relative_to(target_dir.resolve()))
                except ValueError:
                    rel_file = file_path_str
                if rel_file.startswith("META-INF/") and Path(rel_file).name.lower() == "verification.properties":
                    continue
                secret_val = str(item.get("Secret") or item.get("Match") or "")
                masked = redact_secret(secret_val)
                start_line = int(item.get("StartLine", 0) or 0)
                code_snippet = ""
                raw_gl_path = Path(file_path_str)
                if raw_gl_path.exists() and start_line > 0:
                    try:
                        gl_lines = raw_gl_path.read_text(encoding="utf-8", errors="ignore").splitlines()
                        code_snippet = extract_line_context(
                            gl_lines, start_line, radius=1, mask_pairs=[(secret_val, masked)]
                        )
                    except OSError:
                        pass
                findings.append(
                    Finding(
                        rule_id=f"GITLEAKS:{item.get('RuleID', 'secret')}",
                        title=f"Potensi Secret Terdeteksi ({item.get('RuleID', 'gitleaks')})",
                        severity="HIGH",
                        masvs="MASVS-STORAGE",
                        location=f"{rel_file}:{start_line}",
                        description=item.get("Description", "Secret terdeteksi oleh Gitleaks."),
                        evidence=masked,
                        recommendation="Hapus secret dari bundle aplikasi dan lakukan rotasi kredensial jika sensitif.",
                        code_snippet=code_snippet,
                    )
                )
        finally:
            report_json.unlink(missing_ok=True)
    return True, findings, f"gitleaks selesai ({len(findings)} temuan)"


def run_apksigner(apk_path: Path) -> Tuple[bool, dict, str]:
    apksigner_bin = find_executable("apksigner")
    if not apksigner_bin:
        return False, {}, "apksigner tidak terpasang"
    try:
        rc, out, err = run_cmd(
            [apksigner_bin, "verify", "--verbose", str(apk_path)], timeout=60
        )
    except subprocess.TimeoutExpired:
        return False, {}, "apksigner timeout"

    combined = f"{out}\n{err}"
    schemes = {}
    for ver in ("v1", "v2", "v3", "v4"):
        m = re.search(rf"Verified using {ver} scheme.*?: (true|false)", combined, re.I)
        if m:
            schemes[ver] = m.group(1).lower() == "true"
    return rc == 0, schemes, "apksigner verify selesai"


def run_mobsf_scan(file_path: Path, mobsf_url: str, api_key: str) -> Tuple[bool, dict, str]:
    """Upload and trigger a static scan against a local MobSF REST API."""
    base = mobsf_url.rstrip("/")
    boundary = f"----FlutterSecScan{uuid.uuid4().hex}"
    file_bytes = file_path.read_bytes()

    body = (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="file"; filename="{file_path.name}"\r\n'
        f"Content-Type: application/octet-stream\r\n\r\n"
    ).encode("utf-8") + file_bytes + f"\r\n--{boundary}--\r\n".encode("utf-8")

    headers = {
        "Authorization": api_key,
        "Content-Type": f"multipart/form-data; boundary={boundary}",
    }
    try:
        req = urllib.request.Request(f"{base}/api/v1/upload", data=body, headers=headers)
        with urllib.request.urlopen(req, timeout=120) as resp:
            upload_res = json.loads(resp.read().decode("utf-8"))

        file_hash = upload_res["hash"]
        scan_payload = f"scan_type={upload_res['scan_type']}&file_name={upload_res['file_name']}&hash={file_hash}".encode(
            "utf-8"
        )
        scan_req = urllib.request.Request(
            f"{base}/api/v1/scan",
            data=scan_payload,
            headers={
                "Authorization": api_key,
                "Content-Type": "application/x-www-form-urlencoded",
            },
        )
        with urllib.request.urlopen(scan_req, timeout=300) as resp:
            scan_res = json.loads(resp.read().decode("utf-8"))
        return True, scan_res, f"MobSF scan selesai (hash: {file_hash})"
    except (urllib.error.URLError, KeyError, json.JSONDecodeError, TimeoutError) as exc:
        return False, {}, f"MobSF API gagal: {exc}"
