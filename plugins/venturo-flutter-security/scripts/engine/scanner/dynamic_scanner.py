"""Deterministic Non-AI Dynamic & API Security Scanner (Staging / Authorized Only)."""

from __future__ import annotations

import base64
import json
import plistlib
import re
import shutil
import sqlite3
import ssl
import subprocess
import tempfile
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, Iterable, Iterator, List, Optional, Tuple
from urllib.parse import parse_qs, urlparse

from .axml_decoder import extract_apk_app_label
from .common import (
    FIREBASE_STORAGE_BUCKET_RE,
    JWT_RE,
    SENSITIVE_KEY_NAME_RE,
    Finding,
    ScanSummary,
    normalize_endpoint_path,
    redact_secret,
    redact_url_query_params,
    sanitize_discovered_urls,
    strip_url_query,
)
from .mitm_capture import host_in_scope, url_in_scope
from .progress import StepProgress
from .tool_runners import find_executable, run_cmd

_AUTH_INFRA_EXACT_SEGMENTS = frozenset({"health", "ping", "version", "refresh"})
_AUTH_INFRA_PREFIXES = ("login", "signin", "signup", "register", "logout", "forgot-password")

_ID_IN_URL_RE = re.compile(
    r"(?:/\d{1,12}(?:/|$|\?)|/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[?&][a-z_]*id=)",
    re.IGNORECASE,
)

_STACKTRACE_RE = re.compile(
    r"(Traceback \(most recent call last\)|SQLSTATE\[|NullPointerException|Fatal error:|at com\.\w+|SyntaxError:)",
    re.IGNORECASE,
)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        # Return the redirect response so callers can inspect its destination.
        return None


def _http_request(
    method: str,
    url: str,
    headers: Optional[Dict[str, str]] = None,
    body: Optional[bytes] = None,
    timeout: int = 12,
    verify_tls: bool = True,
) -> Tuple[int, Dict[str, str], str]:
    """Perform a single bounded HTTP request without AI."""
    req_headers = {"User-Agent": "FlutterSecScanner-NonAI/1.0"}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, data=body, headers=req_headers, method=method.upper())
    ctx = ssl.create_default_context() if verify_tls else ssl._create_unverified_context()
    opener = urllib.request.build_opener(
        _NoRedirect(), urllib.request.HTTPSHandler(context=ctx),
    )
    try:
        with opener.open(req, timeout=timeout) as resp:
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            text = resp.read(32768).decode("utf-8", errors="ignore")
            return int(resp.status), resp_headers, text
    except urllib.error.HTTPError as exc:
        resp_headers = {k.lower(): v for k, v in (exc.headers.items() if exc.headers else [])}
        text = ""
        try:
            text = exc.read(16384).decode("utf-8", errors="ignore")
        except Exception:
            pass
        finally:
            exc.close()
        return int(exc.code), resp_headers, text
    except Exception as exc:
        return 0, {}, str(exc)


def _is_auth_or_infra_endpoint(url: str) -> bool:
    """Return True only for standard auth-bootstrap/health protocol paths, not app-specific routes."""
    segments = [seg for seg in urlparse(url).path.lower().split("/") if seg]
    return any(
        seg in _AUTH_INFRA_EXACT_SEGMENTS or seg.startswith(_AUTH_INFRA_PREFIXES)
        for seg in segments
    )


def _normalize_route_signature(method: str, url: str) -> str:
    """Collapse dynamic UUID/numeric path IDs so public baseline routes match across item IDs."""
    return f"{method.upper()}:{normalize_endpoint_path(urlparse(url).path.lower())}"


def _decode_jwt_claims(auth_header: str) -> Optional[dict]:
    """Decode JWT payload claims without verifying signature (read-only metadata audit)."""
    raw = auth_header.strip()
    if raw.lower().startswith("bearer "):
        raw = raw[7:].strip()
    parts = raw.split(".")
    if len(parts) != 3 or not parts[1]:
        return None
    try:
        padded = parts[1] + ("=" * (-len(parts[1]) % 4))
        data = base64.urlsafe_b64decode(padded.encode("ascii"))
        claims = json.loads(data.decode("utf-8", errors="ignore"))
        return claims if isinstance(claims, dict) else None
    except Exception:
        return None


def iter_captured_traffic(jsonl_path: Path, allowed_domains: Iterable[str]) -> Iterator[dict]:
    try:
        capture = jsonl_path.open(encoding="utf-8", errors="ignore")
    except FileNotFoundError:
        return
    with capture:
        for line in capture:
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(rec, dict):
                continue
            url = rec.get("url")
            if not isinstance(url, str) or not url.startswith(("http://", "https://")):
                continue
            try:
                in_scope = url_in_scope(url, allowed_domains)
            except ValueError:
                continue
            if in_scope:
                yield rec


def load_captured_traffic(jsonl_path: Path, allowed_domains: Iterable[str]) -> List[dict]:
    return list(iter_captured_traffic(jsonl_path, allowed_domains))

def _iter_nested_kv(obj: Any, prefix: str = "") -> Iterable[Tuple[str, str]]:
    """Yield (key_path, string_value) pairs from nested plist/JSON structures."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            key_str = str(k)
            full_key = f"{prefix}.{key_str}" if prefix else key_str
            yield from _iter_nested_kv(v, full_key)
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            yield from _iter_nested_kv(item, f"{prefix}[{idx}]")
    elif isinstance(obj, bytes):
        decoded = obj.decode("utf-8", errors="ignore")
        if decoded:
            yield prefix, decoded
    elif isinstance(obj, str) and obj.strip():
        yield prefix, obj.strip()


def _record_storage_finding(
    rule_id: str,
    title: str,
    rel: str,
    secret_val: str,
    description: str,
    recommendation: str,
    summary: ScanSummary,
    seen_keys: set,
    *,
    location_suffix: str = "",
) -> None:
    masked = redact_secret(secret_val, 10, 6) if rule_id == "DYN-STORAGE-PLAINTEXT-JWT" else redact_secret(secret_val)
    loc = f"{rel} ({location_suffix})" if location_suffix else rel
    key = (rule_id, loc, masked)
    if key in seen_keys:
        return
    seen_keys.add(key)
    summary.findings.append(
        Finding(
            rule_id=rule_id,
            title=title,
            severity="HIGH",
            masvs="MASVS-STORAGE",
            location=loc,
            description=description,
            evidence=masked,
            recommendation=recommendation,
        )
    )


def _build_auth_headers(token_or_cookie: Optional[str]) -> dict[str, str]:
    """Build Authorization or Cookie headers cleanly from a token, Bearer string, or Cookie string."""
    val = (token_or_cookie or "").strip()
    if not val:
        return {}
    lower = val.lower()
    for header in ("x-access-token", "x-auth-token", "x-api-key"):
        if lower.startswith(header + ":"):
            return {header: val.split(":", 1)[1].strip()}
    if lower.startswith("cookie:"):
        return {"Cookie": val.split(":", 1)[1].strip()}
    if lower.startswith("bearer "):
        return {"Authorization": val}
    if "=" in val and ";" in val and not val.startswith("eyJ"):
        return {"Cookie": val}
    return {"Authorization": f"Bearer {val}"}


def _is_trivial_empty_payload(body: str) -> bool:
    """Return True if a JSON/text response carries no real resource payload (e.g. [], {}, {"data":[]})."""
    stripped = (body or "").strip()
    if len(stripped) <= 2:
        return True
    try:
        parsed = json.loads(stripped)
    except Exception:
        return False
    if parsed in (None, [], {}):
        return True
    if isinstance(parsed, dict):
        non_meta = {k: v for k, v in parsed.items() if k.lower() not in ("message", "status", "success", "code", "meta")}
        if non_meta and all(v in (None, [], {}, "") for v in non_meta.values()):
            return True
    return False


def _scan_sqlite_file(fpath: Path, rel: str, summary: ScanSummary, seen_keys: set) -> None:
    """Inspect unencrypted SQLite (.db/.sqlite) tables read-only for plaintext JWTs or sensitive keys."""
    try:
        conn = sqlite3.connect(f"file:{fpath}?mode=ro", uri=True, timeout=2.0)
    except Exception:
        return
    try:
        cur = conn.cursor()
        tables = [
            row[0]
            for row in cur.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
            ).fetchall()
            if row and isinstance(row[0], str)
        ]
        for tbl in tables[:30]:
            safe_tbl = tbl.replace('"', '""')
            try:
                rows = cur.execute(f'SELECT * FROM "{safe_tbl}" LIMIT 100').fetchall()
                cols = [d[0] for d in (cur.description or [])]
            except Exception:
                continue
            for row in rows:
                for idx, val in enumerate(row):
                    if val is None:
                        continue
                    s_val = str(val).strip()
                    if not s_val:
                        continue
                    col_name = cols[idx] if idx < len(cols) else f"col_{idx}"
                    loc_hint = f"{tbl}.{col_name}"
                    for jwt_match in JWT_RE.findall(s_val):
                        _record_storage_finding(
                            "DYN-STORAGE-PLAINTEXT-JWT",
                            "Token JWT Tersimpan Plaintext di SQLite Database",
                            rel,
                            jwt_match,
                            "Token JWT ditemukan tidak terenkripsi di database SQLite lokal perangkat.",
                            "Simpan token otorisasi di FlutterSecureStorage / Keychain, atau enkripsi database dengan SQLCipher.",
                            summary,
                            seen_keys,
                            location_suffix=loc_hint,
                        )
                    if len(s_val) >= 8 and SENSITIVE_KEY_NAME_RE.search(col_name) and not JWT_RE.search(s_val):
                        _record_storage_finding(
                            "DYN-STORAGE-PLAINTEXT-CRED",
                            "Kredensial / Token Tersimpan Plaintext di SQLite Database",
                            rel,
                            s_val,
                            "Nilai sensitif tersimpan terbaca langsung pada kolom database SQLite lokal.",
                            "Pindahkan kredensial ke FlutterSecureStorage atau aktifkan enkripsi SQLCipher.",
                            summary,
                            seen_keys,
                            location_suffix=loc_hint,
                        )
                    elif col_name.lower() in ("key", "name", "k") and SENSITIVE_KEY_NAME_RE.search(s_val):
                        # Handle common key-value schema rows: (key, value)
                        for v_idx, peer in enumerate(row):
                            if v_idx == idx or peer is None:
                                continue
                            p_val = str(peer).strip()
                            if len(p_val) >= 8 and not JWT_RE.search(p_val):
                                _record_storage_finding(
                                    "DYN-STORAGE-PLAINTEXT-CRED",
                                    "Kredensial / Token Tersimpan Plaintext di SQLite Database",
                                    rel,
                                    p_val,
                                    "Nilai sensitif pada pasangan key-value tersimpan plaintext di database SQLite lokal.",
                                    "Pindahkan kredensial ke FlutterSecureStorage atau aktifkan enkripsi SQLCipher.",
                                    summary,
                                    seen_keys,
                                    location_suffix=f"{tbl}.{s_val}",
                                )
                                break
    except Exception:
        return
    finally:
        conn.close()


def audit_runtime_logcat(
    logcat_text: str,
    summary: ScanSummary,
    seen_keys: set,
    *,
    source_label: str = "adb logcat",
) -> int:
    """Scan runtime device logs (Android logcat / iOS simctl log) for leaked JWTs or credentials."""
    if not logcat_text:
        return 0
    hits = 0
    kv_re = re.compile(
        r"\b([A-Za-z0-9_.-]*(?:token|jwt|secret|password|passwd|pin|bearer|api[_-]?key|authorization)[A-Za-z0-9_.-]*)\b\s*[:=]\s*(?:Bearer\s+)?([A-Za-z0-9._+/=-]{8,})",
        re.IGNORECASE,
    )
    for line in logcat_text.splitlines():
        if "[flutter-sec-frida]" in line:
            continue
        for jwt_match in JWT_RE.findall(line):
            masked = redact_secret(jwt_match, 10, 6)
            key = ("DYN-RUNTIME-LOGCAT-SECRET", f"{source_label} (runtime)", masked)
            if key not in seen_keys:
                seen_keys.add(key)
                hits += 1
                summary.findings.append(
                    Finding(
                        rule_id="DYN-RUNTIME-LOGCAT-SECRET",
                        title=f"Token JWT Tercetak di Log Sistem ({source_label})",
                        severity="HIGH",
                        masvs="MASVS-STORAGE",
                        location=f"{source_label} (runtime)",
                        description="Aplikasi atau SDK mencatat token JWT plaintext ke log sistem perangkat saat runtime.",
                        evidence=f"JWT {masked}",
                        recommendation="Hapus debug logging payload HTTP/token pada build release maupun staging (logger filter / strip debug prints).",
                    )
                )
        for m in kv_re.finditer(line):
            k_name, k_val = m.group(1), m.group(2)
            if JWT_RE.search(k_val):
                continue
            low_v = k_val.lower()
            # Ignore OS memory pointers (0x...), 8-hex Mach/CFNetwork handles, and Apple bundle IDs
            if (
                low_v.startswith("0x")
                or low_v.startswith(("com.apple.", "io.flutter."))
                or low_v == "completionhandler"
                or (len(k_val) <= 10 and re.fullmatch(r"[0-9a-fA-F]+", k_val))
            ):
                continue
            masked = redact_secret(k_val)
            key = ("DYN-RUNTIME-LOGCAT-SECRET", f"{source_label} ({k_name})", masked)
            if key not in seen_keys:
                seen_keys.add(key)
                hits += 1
                summary.findings.append(
                    Finding(
                        rule_id="DYN-RUNTIME-LOGCAT-SECRET",
                        title=f"Kredensial / Token Tercetak di Log ({k_name})",
                        severity="MEDIUM",
                        masvs="MASVS-STORAGE",
                        location=f"{source_label} ({k_name})",
                        description="Nilai sensitif terdeteksi dicetak ke log sistem saat runtime dan dapat dibaca dari perangkat/host.",
                        evidence=f"{k_name}={masked}",
                        recommendation="Nonaktifkan logging header Authorization, token, dan kredensial di logger aplikasi/HTTP interceptor.",
                    )
                )
        if hits >= 25:
            break
    return hits


audit_runtime_logs = audit_runtime_logcat


def audit_storage_directory(storage_dir: Path, summary: ScanSummary, seen_keys: set) -> None:
    """Scan pulled Android shared_prefs/databases or iOS plist/JSON files for plaintext tokens."""
    if not storage_dir.exists():
        return

    text_exts = {".xml", ".json", ".plist", ".txt", ".prefs", ".ini", ".cfg"}
    for fpath in storage_dir.rglob("*"):
        if not fpath.is_file():
            continue
        rel = str(fpath.relative_to(storage_dir))
        # Skip FlutterSecureStorage encrypted wrapper XMLs unless a raw eyJ JWT somehow leaked inside
        is_encrypted_prefs = "fluttersecure" in fpath.name.lower() or "encrypted" in fpath.name.lower()
        raw = fpath.read_bytes()

        # Handle SQLite databases (.db/.sqlite/.sqlite3 or magic header)
        if fpath.suffix.lower() in (".db", ".sqlite", ".sqlite3") or raw[:16].startswith(b"SQLite format 3"):
            _scan_sqlite_file(fpath, rel, summary, seen_keys)
            continue

        # Handle iOS binary/XML .plist cleanly via plistlib
        if fpath.suffix.lower() == ".plist":
            try:
                plist_obj = plistlib.loads(raw)
                for kv_key, kv_val in _iter_nested_kv(plist_obj):
                    for jwt_match in JWT_RE.findall(kv_val):
                        _record_storage_finding(
                            "DYN-STORAGE-PLAINTEXT-JWT",
                            "Token JWT Tersimpan Plaintext di Local Storage",
                            rel,
                            jwt_match,
                            "Token JWT ditemukan tidak terenkripsi di penyimpanan lokal perangkat (.plist).",
                            "Simpan token otorisasi hanya di FlutterSecureStorage / iOS Keychain dengan enkripsi aktif.",
                            summary,
                            seen_keys,
                            location_suffix=kv_key,
                        )
                    if (
                        not is_encrypted_prefs
                        and len(kv_val) >= 8
                        and SENSITIVE_KEY_NAME_RE.search(kv_key)
                        and not JWT_RE.search(kv_val)
                    ):
                        _record_storage_finding(
                            "DYN-STORAGE-PLAINTEXT-CRED",
                            "Kredensial / Token Tersimpan Plaintext di NSUserDefaults (.plist)",
                            rel,
                            kv_val,
                            "Nilai sensitif (token/password) tersimpan terbaca langsung di file NSUserDefaults .plist.",
                            "Pindahkan penyimpanan token/kredensial ke FlutterSecureStorage / iOS Keychain.",
                            summary,
                            seen_keys,
                            location_suffix=kv_key,
                        )
                continue
            except Exception:
                pass

        text = raw.decode("utf-8", errors="ignore") if fpath.suffix.lower() in text_exts or not is_encrypted_prefs else ""
        if not text:
            continue

        # 1. Plaintext JWT token detection
        for jwt_match in JWT_RE.findall(text):
            _record_storage_finding(
                "DYN-STORAGE-PLAINTEXT-JWT",
                "Token JWT Tersimpan Plaintext di Local Storage",
                rel,
                jwt_match,
                "Token JWT ditemukan tidak terenkripsi di penyimpanan lokal perangkat.",
                "Simpan token otorisasi hanya di FlutterSecureStorage / Keychain dengan enkripsi aktif.",
                summary,
                seen_keys,
            )

        if is_encrypted_prefs:
            continue

        # 2. Structured JSON key-value credential detection
        if fpath.suffix.lower() == ".json":
            try:
                json_obj = json.loads(text)
                for kv_key, kv_val in _iter_nested_kv(json_obj):
                    if len(kv_val) >= 8 and SENSITIVE_KEY_NAME_RE.search(kv_key):
                        _record_storage_finding(
                            "DYN-STORAGE-PLAINTEXT-CRED",
                            "Kredensial / Token Tersimpan Plaintext di Local Storage",
                            rel,
                            kv_val,
                            "Nilai sensitif (token/password) tersimpan terbaca langsung di file JSON lokal.",
                            "Pindahkan penyimpanan token/kredensial ke FlutterSecureStorage (AES-GCM / iOS Keychain).",
                            summary,
                            seen_keys,
                            location_suffix=kv_key,
                        )
            except Exception:
                pass

        # 3. Plaintext sensitive XML keys (SharedPreferences)
        for m in re.finditer(
            r'name="(?:access_?token|refresh_?token|auth_?token|password|pin|secret_?key)"[^>]*>([^<]{8,})<',
            text,
            re.IGNORECASE,
        ):
            _record_storage_finding(
                "DYN-STORAGE-PLAINTEXT-CRED",
                "Kredensial / Token Tersimpan Plaintext di SharedPreferences",
                rel,
                m.group(1).strip(),
                "Nilai sensitif (token/password) tersimpan terbaca langsung di file SharedPreferences XML.",
                "Pindahkan penyimpanan token/kredensial ke FlutterSecureStorage (AES-GCM / EncryptedSharedPreferences).",
                summary,
                seen_keys,
            )


def _pull_ios_sim_storage_via_simctl(
    bundle_id: str,
    out_dir: Path,
    sim_udid: str = "booted",
) -> Tuple[bool, str]:
    """Pull NSUserDefaults .plist and small readable files from an iOS Simulator app container."""
    xcrun_bin = find_executable("xcrun")
    if not xcrun_bin:
        return False, "xcrun tidak tersedia (khusus macOS)"
    rc, container_out, err = run_cmd(
        [xcrun_bin, "simctl", "get_app_container", sim_udid, bundle_id, "data"],
        timeout=15,
    )
    container = Path(container_out.strip()) if rc == 0 and container_out.strip() else None
    if not container or not container.is_dir():
        note = err.strip() or container_out.strip() or f"app {bundle_id} tidak ditemukan di simulator ({sim_udid})"
        return False, f"simctl get_app_container gagal: {note[:120]}"

    copied = 0
    allowed_suffixes = {".plist", ".json", ".xml", ".txt", ".prefs", ".ini", ".cfg", ".db", ".sqlite", ".sqlite3", ".hive"}
    target_subdirs = (
        container / "Library" / "Preferences",
        container / "Documents",
        container / "Library" / "Application Support",
    )
    out_dir.mkdir(parents=True, exist_ok=True)
    for sub in target_subdirs:
        if not sub.is_dir():
            continue
        for src in sub.rglob("*"):
            if not src.is_file():
                continue
            if src.suffix.lower() not in allowed_suffixes:
                continue
            if src.stat().st_size > 2 * 1024 * 1024:
                continue
            rel = src.relative_to(container)
            dest = out_dir / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dest)
            copied += 1

    if copied == 0:
        return False, f"tidak ada file .plist/storage terbaca di container iOS ({bundle_id})"
    return True, f"{copied} file storage iOS ditarik via simctl ({bundle_id})"


def _pull_android_storage_via_adb(package_name: str, out_dir: Path) -> Tuple[bool, str]:
    adb_bin = find_executable("adb")
    if not adb_bin:
        return False, "adb tidak terpasang"
    rc, devs, _ = run_cmd([adb_bin, "devices"], timeout=15)
    if rc != 0 or "\tdevice" not in devs:
        return False, "tidak ada device/emulator Android aktif"

    out_dir.mkdir(parents=True, exist_ok=True)
    # Pull shared_prefs/*.xml, SQLite databases, and Flutter Hive/JSON/text files cleanly
    binary_exts = {".db", ".sqlite", ".sqlite3"}
    targets = (
        ("shared_prefs", (".xml",)),
        ("databases", (".db", ".sqlite", ".sqlite3")),
        ("app_flutter", (".hive", ".json", ".txt", ".xml", ".db", ".sqlite", ".sqlite3")),
        ("files", (".json", ".txt", ".env", ".xml", ".db", ".sqlite", ".sqlite3")),
    )
    pulled_count = 0
    for cmd_prefix in (["shell", "run-as", package_name], ["shell", "su", "0"], ["shell"]):
        for subdir, allowed_exts in targets:
            rc_ls, out_ls, _ = run_cmd(
                [adb_bin, *cmd_prefix, "ls", f"/data/data/{package_name}/{subdir}"],
                timeout=15,
            )
            if rc_ls != 0 or not out_ls.strip():
                continue
            dest_sub = out_dir / subdir
            dest_sub.mkdir(parents=True, exist_ok=True)
            for fname in out_ls.splitlines():
                fname = fname.strip()
                if not fname or not any(fname.lower().endswith(ext) for ext in allowed_exts):
                    continue
                remote_path = f"/data/data/{package_name}/{subdir}/{fname}"
                if Path(fname).suffix.lower() in binary_exts:
                    try:
                        raw_res = subprocess.run(
                            [adb_bin, *cmd_prefix, "cat", remote_path],
                            capture_output=True,
                            timeout=15,
                        )
                        if raw_res.returncode == 0 and raw_res.stdout:
                            (dest_sub / fname).write_bytes(raw_res.stdout)
                            pulled_count += 1
                    except Exception:
                        continue
                else:
                    rc_cat, content, _ = run_cmd(
                        [adb_bin, *cmd_prefix, "cat", remote_path],
                        timeout=15,
                    )
                    if rc_cat == 0 and content:
                        (dest_sub / fname).write_text(content, encoding="utf-8", errors="ignore")
                        pulled_count += 1
        if pulled_count > 0:
            return True, f"{pulled_count} file storage ditarik via adb ({package_name})"
    return False, "tidak punya akses root / run-as ke /data/data (gunakan emulator non-PlayStore atau build debuggable)"


def run_nuclei_scoped(
    urls: List[str],
    templates_path: Path,
    allowed_domains: Iterable[str],
) -> Tuple[bool, List[Finding], str]:
    nuclei_bin = find_executable("nuclei")
    if not nuclei_bin:
        return False, [], "nuclei tidak terpasang"
    raw_scoped = [u for u in urls if url_in_scope(u, allowed_domains)]
    expanded = set(raw_scoped)
    for u in raw_scoped:
        parsed = urlparse(u)
        if parsed.scheme and parsed.netloc:
            # Include normalized root origin so root-level templates like {{BaseURL}}/.json match
            expanded.add(f"{parsed.scheme}://{parsed.netloc}")
    scoped_urls = sorted(expanded)
    if not scoped_urls or not templates_path.exists():
        return False, [], "tidak ada URL dalam scope atau template nuclei"

    findings: List[Finding] = []
    with tempfile.TemporaryDirectory(prefix="flutter_nuclei_") as tmp:
        urls_file = Path(tmp) / "targets.txt"
        out_json = Path(tmp) / "nuclei.jsonl"
        urls_file.write_text("\n".join(scoped_urls) + "\n", encoding="utf-8")
        try:
            rc, _, err = run_cmd(
                [
                    nuclei_bin,
                    "-l",
                    str(urls_file),
                    "-t",
                    str(templates_path),
                    "-jsonl",
                    "-o",
                    str(out_json),
                    "-silent",
                    "-duc",
                ],
                timeout=300,
            )
        except subprocess.TimeoutExpired:
            return False, [], "nuclei timeout"
        if rc not in (0, 1):
            return False, [], f"nuclei gagal (exit {rc}): {err.strip()[:120]}"
        if out_json.exists():
            for line in out_json.read_text(encoding="utf-8", errors="ignore").splitlines():
                if not line.strip():
                    continue
                try:
                    item = json.loads(line)
                except json.JSONDecodeError:
                    continue
                info = item.get("info", {})
                sev = str(info.get("severity", "medium")).upper()
                if sev == "CRITICAL":
                    sev = "HIGH"
                if sev not in ("HIGH", "MEDIUM", "LOW", "INFO"):
                    sev = "MEDIUM"
                findings.append(
                    Finding(
                        rule_id=f"NUCLEI:{item.get('template-id', 'custom')}",
                        title=info.get("name", "Temuan Nuclei"),
                        severity=sev,
                        masvs="MASVS-NETWORK / MASVS-AUTH",
                        location=item.get("matched-at", ""),
                        description=info.get("description", "Kerentanan terdeteksi oleh template Nuclei."),
                        evidence=item.get("matcher-name", ""),
                        recommendation="Perbaiki konfigurasi/otorisasi endpoint pada server staging terkait.",
                    )
                )
    return True, findings, f"nuclei selesai ({len(findings)} temuan)"


def run_dynamic_scan(
    allowed_domains: List[str],
    package_name: str = "",
    app_name: str = "",
    platform: str = "android",
    captured_jsonl: Optional[Path] = None,
    static_report_json: Optional[Path] = None,
    storage_dir: Optional[Path] = None,
    pull_adb_storage: bool = False,
    pull_ios_sim_storage: bool = False,
    sim_udid: str = "booted",
    token_a: Optional[str] = None,
    token_b: Optional[str] = None,
    allow_write_replay: bool = False,
    verify_tls: bool = True,
    nuclei_template: Optional[Path] = None,
    logcat_path: Optional[Path] = None,
    ssl_pinning_observed: Optional[bool] = None,
    progress: Optional[StepProgress] = None,
) -> ScanSummary:
    """Run deterministic non-AI dynamic & API checks strictly restricted to allowed_domains."""
    if not allowed_domains:
        raise ValueError("allowed_domains wajib diisi sebagai pengaman scope pengujian dynamic.")

    prog = progress or StepProgress(enabled=False)
    summary = ScanSummary(
        platform=f"dynamic-{platform}",
        target_path=str(captured_jsonl or static_report_json or package_name or "staging-api"),
        package_name=package_name,
        app_name=app_name.strip(),
        is_flutter=True,
    )
    summary.metadata["allowed_domains"] = allowed_domains
    summary.metadata["allow_write_replay"] = allow_write_replay
    dyn_stats: dict = {
        "captured_requests": 0,
        "captured_auth_requests": 0,
        "auth_replay_requests": 0,
        "no_auth_replay_requests": 0,
        "idor_replay_requests": 0,
        "write_routes_not_replayed": 0,
        "has_token_a": bool(token_a),
        "has_token_b": bool(token_b),
        "storage_audit": "tidak dijalankan",
        "logcat_audit": "tidak dijalankan",
        "ssl_validation": (
            "override verifikasi TLS teramati melalui Frida"
            if ssl_pinning_observed is True
            else ("HTTPS terdekripsi tanpa override Frida" if ssl_pinning_observed is False else "belum diukur")
        ),
    }
    seen_keys: set[tuple[str, str, str]] = set()
    all_urls: set[str] = set()

    # 1. Load static report URLs & Blutter API paths if provided
    static_base_urls: List[str] = []
    static_api_paths: List[str] = []
    firebase_storage_buckets: set[str] = set()
    if static_report_json and static_report_json.exists():
        with prog.step("Memuat target URL & API path dari static report.json") as st:
            s_data = json.loads(static_report_json.read_text(encoding="utf-8"))
            if not summary.app_name:
                summary.app_name = str(s_data.get("app_name", "")).strip()
            if not summary.app_name:
                static_target = Path(str(s_data.get("target_path", ""))).expanduser()
                if static_target.is_file() and static_target.suffix.lower() == ".apk":
                    summary.app_name = extract_apk_app_label(static_target)
            if not summary.package_name:
                summary.package_name = str(s_data.get("package_name", ""))
            summary.version = str(s_data.get("version", ""))
            for u in s_data.get("discovered_urls", []):
                if url_in_scope(u, allowed_domains):
                    static_base_urls.append(u)
                    all_urls.add(u)
            for sf in s_data.get("findings", []):
                for text_val in (str(sf.get("evidence", "")), str(sf.get("code_snippet", ""))):
                    for bm in FIREBASE_STORAGE_BUCKET_RE.finditer(text_val):
                        bucket_host = bm.group(1).lower()
                        if host_in_scope(bucket_host, allowed_domains):
                            firebase_storage_buckets.add(bucket_host)
            s_meta = s_data.get("metadata", {})
            blutter_meta = s_meta.get("blutter_summary") or s_meta.get("ios_dart_summary") or {}
            static_api_paths = list(blutter_meta.get("api_paths", []))
            summary.tools_used.append("static-seed-loader")
            st.done(f"{len(static_base_urls)} URL, {len(static_api_paths)} API path")

    if not summary.app_name and summary.package_name:
        summary.app_name = summary.package_name

    # 2. Load captured proxy traffic (mitmdump JSONL)
    captured: List[dict] = []
    if captured_jsonl:
        with prog.step("Memuat & menyaring rekaman trafik proxy (mitmdump)") as st:
            captured = load_captured_traffic(captured_jsonl, allowed_domains)
            summary.tools_used.append("mitm-traffic-analyzer")
            dyn_stats["captured_requests"] = len(captured)
            dyn_stats["captured_auth_requests"] = sum(rec.get("has_auth") is True for rec in captured)
            for rec in captured:
                all_urls.add(str(rec.get("url", "")))
            st.done(f"{len(captured)} request dalam scope")

    # 3. Passive checks on captured traffic (HTTP cleartext, CORS, stack traces)
    if captured:
        with prog.step("Menganalisis header keamanan, CORS & kebocoran error pada trafik") as st:
            for rec in captured:
                url = str(rec.get("url", ""))
                resp_h = rec.get("resp_headers", {}) or {}
                resp_body = str(rec.get("resp_body_preview", ""))

                if url.startswith("http://"):
                    sev = "HIGH" if rec.get("has_auth") else "MEDIUM"
                    key = ("DYN-CLEARTEXT-TRAFFIC", rec.get("path", "/"), url)
                    if key not in seen_keys:
                        seen_keys.add(key)
                        summary.findings.append(
                            Finding(
                                rule_id="DYN-CLEARTEXT-TRAFFIC",
                                title="Trafik API Berjalan di HTTP Tanpa Enkripsi TLS",
                                severity=sev,
                                masvs="MASVS-NETWORK",
                                location=f"{rec.get('method', 'GET')} {rec.get('path', '/')}",
                                description="Request API tercatat dikirim melalui HTTP biasa sehingga rawan disadap (MitM).",
                                evidence=redact_url_query_params(url),
                                recommendation="Paksa seluruh endpoint staging & production memakai HTTPS TLS 1.2+.",
                            )
                        )

                acao = str(resp_h.get("access-control-allow-origin", "")).strip()
                acac = str(resp_h.get("access-control-allow-credentials", "")).strip().lower()
                if acao == "*" and acac == "true":
                    key = ("DYN-CORS-WILDCARD-CREDS", rec.get("path", "/"), acao)
                    if key not in seen_keys:
                        seen_keys.add(key)
                        summary.findings.append(
                            Finding(
                                rule_id="DYN-CORS-WILDCARD-CREDS",
                                title="Konfigurasi CORS Berbahaya (Wildcard + Credentials)",
                                severity="MEDIUM",
                                masvs="MASVS-NETWORK",
                                location=f"{rec.get('method', 'GET')} {rec.get('path', '/')}",
                                description="Server mengembalikan Access-Control-Allow-Origin: * bersama Allow-Credentials: true.",
                                evidence=f"ACAO={acao}, ACAC={acac}",
                                recommendation="Batasi Allow-Origin hanya ke domain tepercaya.",
                            )
                        )

                if _STACKTRACE_RE.search(resp_body):
                    key = ("DYN-VERBOSE-ERROR", rec.get("path", "/"), str(rec.get("status_code")))
                    if key not in seen_keys:
                        seen_keys.add(key)
                        summary.findings.append(
                            Finding(
                                rule_id="DYN-VERBOSE-ERROR",
                                title="Server Membocorkan Stack Trace / Detail Error Internal",
                                severity="LOW",
                                masvs="MASVS-CODE",
                                location=f"{rec.get('method', 'GET')} {rec.get('path', '/')}",
                                description="Respons error server menampilkan stack trace atau pesan query internal.",
                                evidence=resp_body[:100].replace("\n", " "),
                                recommendation="Nonaktifkan debug error detail pada respons API dan kembalikan pesan generik.",
                            )
                        )

                parsed_url = urlparse(url)
                query_params = parse_qs(parsed_url.query, keep_blank_values=False)
                for q_key, q_vals in query_params.items():
                    if SENSITIVE_KEY_NAME_RE.search(q_key) and any(v.strip() for v in q_vals):
                        first_val = next(v.strip() for v in q_vals if v.strip())
                        key = ("DYN-SENSITIVE-QUERY-PARAM", parsed_url.path or "/", q_key.lower())
                        if key not in seen_keys:
                            seen_keys.add(key)
                            summary.findings.append(
                                Finding(
                                    rule_id="DYN-SENSITIVE-QUERY-PARAM",
                                    title=f"Token / Kredensial Dikirim Lewat URL Query ({q_key})",
                                    severity="MEDIUM",
                                    masvs="MASVS-NETWORK",
                                    location=f"{rec.get('method', 'GET')} {parsed_url.path or '/'}",
                                    description="Parameter sensitif di URL query berisiko terekam di server access log, browser history, dan proxy log.",
                                    evidence=f"{q_key}={redact_secret(first_val)}",
                                    recommendation="Kirim token atau kredensial melalui header Authorization / request body POST, bukan URL query.",
                                )
                            )

                powered_by = str(resp_h.get("x-powered-by", "")).strip()
                if powered_by and any(ch.isdigit() for ch in powered_by):
                    key = ("DYN-SERVER-TECH-DISCLOSURE", rec.get("host", ""), powered_by)
                    if key not in seen_keys:
                        seen_keys.add(key)
                        summary.findings.append(
                            Finding(
                                rule_id="DYN-SERVER-TECH-DISCLOSURE",
                                title=f"Header Respons Membocorkan Versi Runtime Server ({powered_by})",
                                severity="LOW",
                                masvs="MASVS-NETWORK",
                                location=f"{rec.get('host', parsed_url.netloc)} ({rec.get('path', '/')})",
                                description="Header HTTP X-Powered-By menampilkan teknologi dan versi exact backend di setiap respons API, memudahkan pemetaan exploit spesifik versi.",
                                evidence=f"X-Powered-By: {powered_by}",
                                recommendation="Nonaktifkan expose_php / hapus header X-Powered-By pada konfigurasi web server atau reverse proxy.",
                            )
                        )

                auth_hdr = str(rec.get("authorization", "")).strip()
                if auth_hdr:
                    claims = _decode_jwt_claims(auth_hdr)
                    if claims and isinstance(claims.get("iat"), (int, float)) and isinstance(claims.get("exp"), (int, float)):
                        ttl_seconds = float(claims["exp"]) - float(claims["iat"])
                        if ttl_seconds > 7 * 86400:
                            ttl_days = int(round(ttl_seconds / 86400))
                            iss_val = str(claims.get("iss") or "-")
                            key = ("DYN-LONG-LIVED-JWT", iss_val, str(ttl_days))
                            if key not in seen_keys:
                                seen_keys.add(key)
                                summary.findings.append(
                                    Finding(
                                        rule_id="DYN-LONG-LIVED-JWT",
                                        title=f"Access Token JWT Berumur Terlalu Panjang ({ttl_days} Hari)",
                                        severity="LOW",
                                        masvs="MASVS-AUTH",
                                        location=f"{rec.get('method', 'GET')} {rec.get('path', '/')}",
                                        description=f"Masa berlaku access token JWT mencapai {ttl_days} hari (lebih dari batas ideal akses jangka pendek). Jika token bocor, attacker memiliki jendela akses yang sangat lama.",
                                        evidence=f"JWT ttl={ttl_days} hari (iss={iss_val})",
                                        recommendation="Persingkat masa berlaku access token (misal 15 menit - 2 jam) dan gunakan mekanisme refresh token rotation.",
                                    )
                                )

                host_val = str(rec.get("host") or parsed_url.hostname or "").strip().lower()
                if url.startswith("https://") and host_val and len(resp_h) >= 3:
                    missing_hdrs = [
                        h_name
                        for h_key, h_name in (
                            ("strict-transport-security", "Strict-Transport-Security"),
                            ("x-content-type-options", "X-Content-Type-Options"),
                        )
                        if not str(resp_h.get(h_key, "")).strip()
                    ]
                    if len(missing_hdrs) == 2:
                        key = ("DYN-MISSING-SECURITY-HEADERS", host_val, ",".join(missing_hdrs))
                        if key not in seen_keys:
                            seen_keys.add(key)
                            summary.findings.append(
                                Finding(
                                    rule_id="DYN-MISSING-SECURITY-HEADERS",
                                    title=f"Header Hardening HTTP Tidak Lengkap pada Host API ({host_val})",
                                    severity="INFO",
                                    masvs="MASVS-NETWORK",
                                    location=host_val,
                                    description="Respons HTTPS dari server API tidak menyertakan header pengamanan standar seperti HSTS dan X-Content-Type-Options: nosniff.",
                                    evidence=f"Missing: {', '.join(missing_hdrs)}",
                                    recommendation="Tambahkan header Strict-Transport-Security dan X-Content-Type-Options: nosniff di reverse proxy / gateway API.",
                                )
                            )

            if ssl_pinning_observed is False and any(str(rec.get("url", "")).startswith("https://") for rec in captured):
                sev_pin = "LOW" if platform == "ios" else "MEDIUM"
                loc_pin = summary.package_name or ("Flutter.framework" if platform == "ios" else "libflutter.so")
                key = ("DYN-NO-SSL-PINNING", loc_pin, "no-native-fail")
                if key not in seen_keys:
                    seen_keys.add(key)
                    summary.findings.append(
                        Finding(
                            rule_id="DYN-NO-SSL-PINNING",
                            title="Aplikasi Menerima Sertifikat MITM Tanpa SSL Pinning / Validasi Ketat",
                            severity=sev_pin,
                            masvs="MASVS-NETWORK",
                            location=loc_pin,
                            description="Trafik HTTPS ke domain scope berhasil didekripsi proxy tanpa Frida memaksa override verifikasi sertifikat TLS.",
                            evidence=f"0 native TLS verify failure terdeteksi saat sesi MITM ({platform})",
                            recommendation="Terapkan SSL/Certificate Pinning guna mencegah intersepsi MITM di jaringan maupun perangkat dengan custom CA.",
                        )
                    )
            st.done("selesai")

    # 4. Active deterministic API checks (Broken Auth + IDOR replay + Firebase RTDB)
    with prog.step("Menguji otorisasi API (Broken Auth / IDOR replay & Firebase RTDB)") as st:
        tested_urls: set[str] = set()
        replay_count = 0

        # Build replay candidate list from captured traffic (or static base URL + API paths if token_a provided)
        candidates: List[dict] = list(captured)
        dyn_stats["write_routes_not_replayed"] = len({
            (str(rec.get("method", "GET")).upper(), strip_url_query(str(rec.get("url", ""))))
            for rec in captured
            if str(rec.get("method", "GET")).upper() not in ("GET", "HEAD")
            and rec.get("has_auth")
            and url_in_scope(str(rec.get("url", "")), allowed_domains)
            and not _is_auth_or_infra_endpoint(str(rec.get("url", "")))
        }) if not allow_write_replay else 0
        if not candidates and token_a and static_base_urls and static_api_paths:
            for base in static_base_urls:
                if "firebase" in base or "sentry" in base:
                    continue
                for ap in static_api_paths[:20]:
                    full = base.rstrip("/") + "/" + ap.lstrip("/")
                    if url_in_scope(full, allowed_domains):
                        candidates.append(
                            {
                                "method": "GET",
                                "url": full,
                                "path": ap,
                                "has_auth": True,
                                "authorization": f"Bearer {token_a}",
                                "status_code": 200,
                            }
                        )

        unauth_ok_routes = {
            _normalize_route_signature(str(rec.get("method", "GET")), str(rec.get("url", "")))
            for rec in captured
            if not rec.get("has_auth") and int(rec.get("status_code", 0) or 0) == 200
        }
        logout_tokens: dict[str, str] = {}
        for rec in captured:
            if (
                str(rec.get("method", "")).upper() == "POST"
                and "/logout" in str(rec.get("path", "")).lower()
                and int(rec.get("status_code", 0) or 0) == 200
                and str(rec.get("authorization", "")).strip()
            ):
                logout_tokens[str(rec.get("authorization", "")).strip()] = str(rec.get("url", ""))
        private_get_for_logout: Optional[Tuple[str, str, str]] = None

        for rec in candidates:
            method = str(rec.get("method", "GET")).upper()
            url = str(rec.get("url", ""))
            if not url or not url_in_scope(url, allowed_domains):
                continue
            if method not in ("GET", "HEAD") and not allow_write_replay:
                continue
            if not rec.get("has_auth") or _is_auth_or_infra_endpoint(url):
                continue
            if _normalize_route_signature(method, url) in unauth_ok_routes:
                continue
            dedup_key = f"{method}:{strip_url_query(url)}"
            if dedup_key in tested_urls:
                continue
            tested_urls.add(dedup_key)

            raw_cap_auth = str(rec.get("authorization", "")).strip()
            if (
                private_get_for_logout is None
                and method == "GET"
                and int(rec.get("status_code", 0) or 0) == 200
                and raw_cap_auth in logout_tokens
            ):
                private_get_for_logout = (url, str(rec.get("path", url)), raw_cap_auth)

            # Confirm baseline authenticated status if token_a override provided, else use captured status
            orig_status = int(rec.get("status_code", 0) or 0)
            if token_a:
                orig_status, _, _ = _http_request(
                    method, url, headers=_build_auth_headers(token_a), verify_tls=verify_tls
                )
            if orig_status != 200:
                continue

            # Check A: Unauthenticated replay (Broken Auth)
            replay_count += 1
            dyn_stats["no_auth_replay_requests"] += 1
            noauth_status, _, noauth_body = _http_request(method, url, headers={}, verify_tls=verify_tls)
            if noauth_status == 200 and not _is_trivial_empty_payload(noauth_body):
                key = ("DYN-BROKEN-AUTH", rec.get("path", url), str(noauth_status))
                if key not in seen_keys:
                    seen_keys.add(key)
                    summary.findings.append(
                        Finding(
                            rule_id="DYN-BROKEN-AUTH",
                            title="Endpoint API Dapat Diakses Tanpa Token Autentikasi (Broken Auth)",
                            severity="HIGH",
                            masvs="MASVS-AUTH",
                            location=f"{method} {rec.get('path', url)}",
                            description="Endpoint yang seharusnya membutuhkan sesi login tetap mengembalikan data (HTTP 200) saat dipanggil tanpa header Authorization/Cookie.",
                            evidence=f"No-Auth HTTP {noauth_status} ({len(noauth_body)} bytes)",
                            recommendation="Wajibkan validasi token/sesi di middleware backend untuk endpoint ini.",
                        )
                    )
                continue

            # Check B: Cross-user replay (IDOR / BOLA) using token_b (supports Bearer & Cookie)
            if token_b:
                headers_b = _build_auth_headers(token_b)
                replay_count += 1
                dyn_stats["idor_replay_requests"] += 1
                b_status, _, b_body = _http_request(
                    method, url, headers=headers_b, verify_tls=verify_tls
                )
                req_body_preview = str(rec.get("req_body_preview", ""))
                has_id_param = bool(_ID_IN_URL_RE.search(url) or _ID_IN_URL_RE.search(req_body_preview))
                if b_status == 200 and has_id_param and not _is_trivial_empty_payload(b_body):
                    key = ("DYN-IDOR-CANDIDATE", rec.get("path", url), str(b_status))
                    if key not in seen_keys:
                        seen_keys.add(key)
                        summary.findings.append(
                            Finding(
                                rule_id="DYN-IDOR-CANDIDATE",
                                title="Potensi IDOR — Token Akun Lain Dapat Mengakses Resource Ber-ID",
                                severity="HIGH",
                                masvs="MASVS-AUTH",
                                location=f"{method} {rec.get('path', url)}",
                                description="Request berparameter ID milik Akun A tetap mengembalikan data HTTP 200 saat diputar ulang memakai kredensial Akun B.",
                                evidence=f"User-B HTTP {b_status} ({len(b_body)} bytes)",
                                recommendation="Terapkan pengecekan kepemilikan resource (ownership check) per user di backend.",
                            )
                        )

        # Check C: Safe Firebase RTDB /.json read test (within allowed_domains only!)
        for u in list(all_urls):
            if ("firebaseio.com" in u or "firebasedatabase.app" in u) and url_in_scope(u, allowed_domains):
                fb_test_url = u.rstrip("/") + "/.json"
                replay_count += 1
                fb_status, _, fb_body = _http_request("GET", fb_test_url, verify_tls=verify_tls)
                if fb_status == 200 and "permission denied" not in fb_body.lower() and fb_body.strip().startswith("{"):
                    key = ("DYN-FIREBASE-PUBLIC", u, "200")
                    if key not in seen_keys:
                        seen_keys.add(key)
                        summary.findings.append(
                            Finding(
                                rule_id="DYN-FIREBASE-PUBLIC",
                                title="Firebase Realtime Database Terbuka untuk Publik (/.json)",
                                severity="HIGH",
                                masvs="MASVS-AUTH / MASVS-STORAGE",
                                location=u,
                                description="Endpoint /.json Firebase merespons HTTP 200 tanpa autentikasi sehingga isi database dapat dibaca publik.",
                                evidence=f"GET /.json -> HTTP 200 ({len(fb_body)} bytes)",
                                recommendation="Kunci Security Rules Firebase (.read / .write hanya untuk auth != null & pemilik data).",
                            )
                        )

        # Check C2: Safe Firebase Storage public object listing test (only if bucket host is in allowed_domains)
        for u in list(all_urls):
            for bm in FIREBASE_STORAGE_BUCKET_RE.finditer(u):
                bhost = bm.group(1).lower()
                if host_in_scope(bhost, allowed_domains):
                    firebase_storage_buckets.add(bhost)
        for bucket_host in sorted(firebase_storage_buckets):
            fs_test_url = f"https://firebasestorage.googleapis.com/v0/b/{bucket_host}/o?maxResults=5"
            replay_count += 1
            fs_status, _, fs_body = _http_request("GET", fs_test_url, verify_tls=verify_tls)
            if (
                fs_status == 200
                and "permission denied" not in fs_body.lower()
                and ('"items"' in fs_body or '"prefixes"' in fs_body)
            ):
                key = ("DYN-FIREBASE-STORAGE-PUBLIC", bucket_host, "200")
                if key not in seen_keys:
                    seen_keys.add(key)
                    summary.findings.append(
                        Finding(
                            rule_id="DYN-FIREBASE-STORAGE-PUBLIC",
                            title=f"Bucket Firebase Storage Terbuka untuk Publik ({bucket_host})",
                            severity="HIGH",
                            masvs="MASVS-STORAGE / MASVS-AUTH",
                            location=bucket_host,
                            description="API daftar objek Firebase Storage (/v0/b/<bucket>/o) merespons HTTP 200 tanpa autentikasi sehingga isi file bucket dapat didaftarkan/diakses publik.",
                            evidence=f"GET /v0/b/{bucket_host}/o?maxResults=5 -> HTTP 200 ({len(fs_body)} bytes)",
                            recommendation="Kunci Firebase Storage Security Rules (allow read, write: if request.auth != null) agar bucket tidak terbuka untuk publik.",
                        )
                    )

        # Check D: Post-logout server-side token revocation verification (1 safe GET replay)
        if private_get_for_logout is not None:
            rev_url, rev_path, rev_auth = private_get_for_logout
            replay_count += 1
            rev_status, _, rev_body = _http_request(
                "GET", rev_url, headers={"Authorization": rev_auth}, verify_tls=verify_tls
            )
            if rev_status == 200 and len(rev_body.strip()) > 2:
                key = ("DYN-SESSION-NOT-REVOKED", rev_path, "200")
                if key not in seen_keys:
                    seen_keys.add(key)
                    summary.findings.append(
                        Finding(
                            rule_id="DYN-SESSION-NOT-REVOKED",
                            title="Token Sesi Masih Aktif Setelah Endpoint Logout Dipanggil",
                            severity="HIGH",
                            masvs="MASVS-AUTH",
                            location=f"GET {rev_path}",
                            description="Token Bearer yang sebelumnya dipakai pada sesi logout (HTTP 200) ternyata masih mengembalikan HTTP 200 saat dipakai mengakses endpoint privat.",
                            evidence=f"Post-logout GET {rev_path} -> HTTP {rev_status} ({len(rev_body)} bytes)",
                            recommendation="Cabut/blacklist token JWT atau invalidasi sesi di backend saat user melakukan logout.",
                        )
                    )
            elif rev_status in (401, 403):
                dyn_stats["logout_revocation"] = f"terverifikasi (HTTP {rev_status} pasca-logout)"

        # Check E: Safe CORS Origin reflection test on authenticated endpoints (max 3 distinct scoped hosts)
        cors_probed_hosts: set[str] = set()
        for rec in captured:
            if len(cors_probed_hosts) >= 3:
                break
            c_url = str(rec.get("url", ""))
            c_method = str(rec.get("method", "GET")).upper()
            c_host = (urlparse(c_url).netloc or "").lower()
            if not rec.get("has_auth") or c_method != "GET" or not c_url or not c_host or c_host in cors_probed_hosts:
                continue
            if not url_in_scope(c_url, allowed_domains):
                continue
            cors_probed_hosts.add(c_host)
            probe_origin = "https://evil.example"
            replay_count += 1
            _, c_hdrs, _ = _http_request(
                "GET", c_url, headers={"Origin": probe_origin}, verify_tls=verify_tls
            )
            c_hdrs_l = {str(k).lower(): str(v).strip() for k, v in (c_hdrs or {}).items()}
            acao_r = c_hdrs_l.get("access-control-allow-origin", "")
            acac_r = c_hdrs_l.get("access-control-allow-credentials", "").lower()
            if acao_r == probe_origin:
                sev_c = "HIGH" if acac_r == "true" else "MEDIUM"
                key = ("DYN-CORS-ORIGIN-REFLECTION", c_host, acao_r)
                if key not in seen_keys:
                    seen_keys.add(key)
                    summary.findings.append(
                        Finding(
                            rule_id="DYN-CORS-ORIGIN-REFLECTION",
                            title=f"Server Merefleksikan Header Origin Sembarang pada CORS ({c_host})",
                            severity=sev_c,
                            masvs="MASVS-NETWORK",
                            location=f"GET {rec.get('path', c_url)}",
                            description="API memantulkan nilai header Origin eksternal (https://evil.example) di Access-Control-Allow-Origin tanpa whitelist ketat.",
                            evidence=f"ACAO={acao_r}, ACAC={acac_r or 'false'}",
                            recommendation="Validasi header Origin terhadap whitelist domain resmi dan hindari refleksi Origin dinamis.",
                        )
                    )

        dyn_stats["auth_replay_requests"] = replay_count
        summary.tools_used.append("api-auth-idor-replay (built-in)")
        st.done(f"{replay_count} request diuji")

    # 5. Optional Nuclei template scan on scoped URLs
    if nuclei_template:
        with prog.step("Menjalankan template Nuclei pada URL dalam scope") as st:
            n_ok, n_findings, n_note = run_nuclei_scoped(
                list(all_urls), nuclei_template, allowed_domains
            )
            if n_ok:
                summary.tools_used.append("nuclei")
                summary.findings.extend(n_findings)
                st.done(f"{len(n_findings)} temuan")
            else:
                if "tidak terpasang" in n_note:
                    summary.tools_missing.append("nuclei")
                st.skip(n_note)

    # 6. Local storage runtime audit (provided folder, ADB pull, or iOS Simulator container pull)
    if storage_dir or ((pull_adb_storage or pull_ios_sim_storage) and summary.package_name):
        with prog.step("Mengaudit penyimpanan lokal perangkat (SharedPreferences / Plist / JWT)") as st:
            if storage_dir:
                audit_storage_directory(storage_dir, summary, seen_keys)
                summary.tools_used.append("local-storage-auditor (built-in)")
                dyn_stats["storage_audit"] = f"folder lokal ({storage_dir.name})"
                st.done("folder lokal")
            elif pull_ios_sim_storage and summary.package_name:
                with tempfile.TemporaryDirectory(prefix="flutter_sim_storage_") as tmp_s:
                    pulled_ok, pull_note = _pull_ios_sim_storage_via_simctl(
                        summary.package_name, Path(tmp_s), sim_udid=sim_udid
                    )
                    if pulled_ok:
                        summary.tools_used.append("simctl-storage-auditor")
                        audit_storage_directory(Path(tmp_s), summary, seen_keys)
                        dyn_stats["storage_audit"] = pull_note
                        st.done(pull_note)
                    else:
                        if "tidak tersedia" in pull_note:
                            summary.tools_missing.append("xcrun")
                        dyn_stats["storage_audit"] = f"dilewati ({pull_note})"
                        st.skip(pull_note)
            elif pull_adb_storage and summary.package_name:
                with tempfile.TemporaryDirectory(prefix="flutter_adb_storage_") as tmp_s:
                    pulled_ok, pull_note = _pull_android_storage_via_adb(
                        summary.package_name, Path(tmp_s)
                    )
                    if pulled_ok:
                        summary.tools_used.append("adb-storage-auditor")
                        audit_storage_directory(Path(tmp_s), summary, seen_keys)
                        dyn_stats["storage_audit"] = pull_note
                        st.done(pull_note)
                    else:
                        if "tidak terpasang" in pull_note:
                            summary.tools_missing.append("adb")
                        dyn_stats["storage_audit"] = f"dilewati ({pull_note})"
                        st.skip(pull_note)

    # 7. Runtime Logcat / iOS Simulator unified log secret/JWT scan
    if logcat_path and logcat_path.is_file():
        src_lbl = "simctl log" if platform == "ios" else "adb logcat"
        with prog.step(f"Memindai log runtime ({src_lbl}) terhadap kebocoran token") as st:
            try:
                logcat_txt = logcat_path.read_text(encoding="utf-8", errors="ignore")
                lc_hits = audit_runtime_logcat(logcat_txt, summary, seen_keys, source_label=src_lbl)
                summary.tools_used.append(f"{src_lbl.replace(' ', '-')}-auditor (built-in)")
                dyn_stats["logcat_audit"] = f"selesai ({lc_hits} temuan)"
                st.done(f"{lc_hits} temuan")
            except OSError:
                dyn_stats["logcat_audit"] = "gagal dibaca"
                st.skip("file log tidak terbaca")

    summary.discovered_urls = sanitize_discovered_urls(all_urls)
    summary.metadata["dynamic_stats"] = dyn_stats
    summary.tools_missing = sorted(set(summary.tools_missing))
    summary.tools_used = sorted(set(summary.tools_used))
    return summary
