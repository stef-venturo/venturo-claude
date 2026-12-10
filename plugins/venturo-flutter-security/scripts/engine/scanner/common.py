"""Shared models, redaction utilities, and binary/text pattern scanners."""

from __future__ import annotations

import json
import math
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Dict, Iterable, List, Sequence
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

RULES_PATH = Path(__file__).resolve().parent.parent / "rules" / "patterns.json"

SEVERITY_ORDER = {
    "HIGH": 0,
    "MEDIUM": 1,
    "LOW": 2,
    "INFO": 3,
}


@dataclass
class Finding:
    """Single security or informational finding emitted by a scanner module."""

    rule_id: str
    title: str
    severity: str  # HIGH | MEDIUM | LOW | INFO
    masvs: str
    location: str
    description: str
    evidence: str = ""
    recommendation: str = ""
    code_snippet: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class ScanSummary:
    """Aggregated scan result across all modules."""

    platform: str
    target_path: str
    package_name: str = ""
    app_name: str = ""
    version: str = ""
    is_flutter: bool = False
    tools_used: List[str] = field(default_factory=list)
    tools_missing: List[str] = field(default_factory=list)
    metadata: dict = field(default_factory=dict)
    discovered_urls: List[str] = field(default_factory=list)
    flutter_signals: List[str] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)

    def sorted_findings(self) -> List[Finding]:
        return sorted(
            self.findings,
            key=lambda f: (SEVERITY_ORDER.get(f.severity, 99), f.rule_id, f.location),
        )

    def counts_by_severity(self) -> dict[str, int]:
        counts = {"HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
        for f in self.findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        return counts


def load_patterns(rules_path: Path = RULES_PATH) -> dict:
    with rules_path.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def format_app_version(version_name: str, version_code: str) -> str:
    """Format version string without stripping closing parenthesis."""
    name = version_name.strip()
    code = version_code.strip()
    if name and code:
        return f"{name} ({code})"
    return name or code


def redact_secret(value: str, keep_prefix: int = 6, keep_suffix: int = 4) -> str:
    """Mask sensitive tokens before writing evidence into reports."""
    cleaned = value.strip()
    if len(cleaned) <= keep_prefix + keep_suffix + 2:
        if len(cleaned) <= 4:
            return "****"
        return cleaned[:2] + "*" * (len(cleaned) - 4) + cleaned[-2:]
    return f"{cleaned[:keep_prefix]}...{cleaned[-keep_suffix:]}"


def redact_env_preview(raw_bytes: bytes, max_lines: int = 6) -> str:
    """Render a masked preview of .env file contents without leaking raw secret values."""
    lines = raw_bytes.decode("utf-8", errors="ignore").splitlines()
    out: List[str] = []
    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if "=" in stripped:
            k, v = stripped.split("=", 1)
            v_clean = v.strip().strip("\"'")
            masked_v = redact_secret(v_clean) if len(v_clean) > 4 else "****"
            out.append(f"> {idx} | {k.strip()}={masked_v}")
        else:
            out.append(f"> {idx} | {stripped[:80]}")
        if len(out) >= max_lines:
            break
    return "\n".join(out)


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    freq: dict[str, int] = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in freq.values())


def extract_ascii_strings(data: bytes, min_len: int = 6) -> List[str]:
    """Extract printable ASCII strings from a binary buffer without external tools."""
    pattern = re.compile(rb"[\x20-\x7e]{" + str(min_len).encode("ascii") + rb",}")
    return [m.group(0).decode("ascii", errors="ignore") for m in pattern.finditer(data)]


def extract_urls(strings: Iterable[str], ignore_prefixes: Sequence[str] = ()) -> List[str]:
    """Extract unique HTTP/HTTPS/WS URLs excluding noisy schema boilerplate."""
    url_re = re.compile(r"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]+")
    seen: set[str] = set()
    results: List[str] = []
    for line in strings:
        for match in url_re.findall(line):
            url = match.rstrip(".,;:\"')]>")
            if any(url.startswith(prefix) for prefix in ignore_prefixes):
                continue
            if url not in seen:
                seen.add(url)
                results.append(url)
    return sorted(results)


_URL_USERINFO_RE = re.compile(r"^(https?://)([^/@\s]+)@(.+)$")
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\b")
SENSITIVE_KEY_NAME_RE = re.compile(
    r"(?:^|[_.-])(?:auth|authorization|cookie|set-cookie|access_?token|refresh_?token|id_?token|"
    r"auth_?token|token|password|passwd|passcode|pin|otp|secret(?:_?key)?|api_?key|"
    r"private_?key|jwt|session|fcm_token)$|^key$",
    re.IGNORECASE,
)
UUID_SEGMENT_RE = re.compile(
    r"/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?=/|$)",
    re.IGNORECASE,
)
NUMERIC_SEGMENT_RE = re.compile(r"/\d{1,12}(?=/|$)")


def normalize_endpoint_path(path: str) -> str:
    """Replace UUID and numeric path IDs with generic placeholders ({uuid}, {id})."""
    norm = UUID_SEGMENT_RE.sub("/{uuid}", path or "")
    return NUMERIC_SEGMENT_RE.sub("/{id}", norm)


def strip_url_query(url: str) -> str:
    """Return endpoint URL without query parameters or fragment."""
    parsed = urlparse(url)
    if not parsed.scheme or not parsed.netloc:
        return url.split("?", 1)[0].split("#", 1)[0]
    return f"{parsed.scheme}://{parsed.netloc}{parsed.path}"


def group_discovered_endpoints(urls: Iterable[str]) -> List[dict]:
    """Group URLs into unique endpoints, collapsing query params and repeated path IDs."""
    groups: Dict[str, dict] = {}
    for raw_url in urls:
        cleaned = str(raw_url or "").strip()
        if not cleaned:
            continue
        parsed = urlparse(cleaned)
        if not parsed.scheme or not parsed.netloc:
            concrete_base = strip_url_query(cleaned)
            key = concrete_base
        else:
            path = parsed.path or ""
            concrete_base = f"{parsed.scheme}://{parsed.netloc}{path}"
            key = f"{parsed.scheme}://{parsed.netloc}{normalize_endpoint_path(path)}"

        bucket = groups.setdefault(
            key,
            {
                "template_url": key,
                "concrete_bases": set(),
                "raw_urls": set(),
            },
        )
        bucket["concrete_bases"].add(concrete_base)
        bucket["raw_urls"].add(cleaned)

    grouped_list: List[dict] = []
    for bucket in groups.values():
        bases = sorted(bucket["concrete_bases"])
        raw_list = sorted(bucket["raw_urls"])
        display_url = bases[0] if len(bases) == 1 else bucket["template_url"]
        grouped_list.append(
            {
                "display_url": display_url,
                "label": display_url,
                "variant_count": len(raw_list),
                "id_variant_count": len(bases),
                "raw_urls": raw_list,
            }
        )

    grouped_list.sort(key=lambda item: item["display_url"])
    return grouped_list


def redact_url_query_params(url: str) -> str:
    """Mask values of sensitive query parameters while leaving paths and host intact."""
    parsed = urlparse(url)
    if not parsed.query:
        return url
    pairs = parse_qsl(parsed.query, keep_blank_values=True)
    changed = False
    masked_pairs = []
    for key, val in pairs:
        if SENSITIVE_KEY_NAME_RE.search(key.strip()) and val.strip():
            masked_pairs.append((key, redact_secret(val.strip())))
            changed = True
        else:
            masked_pairs.append((key, val))
    if not changed:
        return url
    return urlunparse(parsed._replace(query=urlencode(masked_pairs)))


def sanitize_discovered_urls(urls: Iterable[str]) -> List[str]:
    """Mask sensitive query parameters and embedded userinfo tokens (e.g. Sentry DSN) in URLs."""
    sanitized: set[str] = set()
    for url in urls:
        cleaned = redact_url_query_params(str(url))
        m = _URL_USERINFO_RE.match(cleaned)
        if m:
            cleaned = f"{m.group(1)}{redact_secret(m.group(2))}@{m.group(3)}"
        sanitized.add(cleaned)
    return sorted(sanitized)


def extract_line_context(
    lines: Sequence[str],
    target_line_1based: int,
    radius: int = 2,
    mask_pairs: Sequence[tuple[str, str]] = (),
    show_line_numbers: bool = True,
    max_line_len: int = 140,
) -> str:
    """Format a small, redacted code snippet centered around target_line_1based."""
    if not lines or target_line_1based < 1 or target_line_1based > len(lines):
        return ""
    start = max(1, target_line_1based - radius)
    end = min(len(lines), target_line_1based + radius)
    formatted: List[str] = []
    width = len(str(end))
    for ln in range(start, end + 1):
        text_line = lines[ln - 1].rstrip("\r\n")
        for raw, masked in mask_pairs:
            if raw and raw in text_line:
                text_line = text_line.replace(raw, masked)
        if len(text_line) > max_line_len:
            text_line = text_line[: max_line_len - 3] + "..."
        if show_line_numbers:
            marker = ">" if ln == target_line_1based else " "
            formatted.append(f"{marker} {ln:>{width}} | {text_line}")
        else:
            formatted.append(text_line)
    return "\n".join(formatted)


def scan_text_with_rules(
    text: str,
    location: str,
    rules: dict,
    findings: List[Finding],
    seen_keys: set[tuple[str, str, str]],
    is_binary_strings: bool = False,
) -> None:
    """Apply declarative secret & weak-pattern rules from rules/patterns.json."""
    text_lines = text.splitlines()

    for rule in rules.get("secret_patterns", []):
        regex = re.compile(rule["regex"], re.MULTILINE)
        for match in regex.finditer(text):
            raw = match.group(1) if match.lastindex else match.group(0)
            line_no = text.count("\n", 0, match.start()) + 1
            cur_line = text_lines[line_no - 1] if 1 <= line_no <= len(text_lines) else ""
            if rule["id"] == "SEC-PRIVATE-KEY" and ("<match " in cur_line or "regex" in cur_line.lower()):
                continue
            masked = redact_secret(raw)
            key = (rule["id"], location, masked)
            if key in seen_keys:
                continue
            seen_keys.add(key)
            snippet = extract_line_context(
                text_lines,
                line_no,
                radius=0 if is_binary_strings else 1,
                mask_pairs=[(raw, masked)],
                show_line_numbers=not is_binary_strings,
            )
            loc_str = location if is_binary_strings else f"{location}:{line_no}"
            findings.append(
                Finding(
                    rule_id=rule["id"],
                    title=rule["title"],
                    severity=rule["severity"],
                    masvs=rule["masvs"],
                    location=loc_str,
                    description=rule["description"],
                    evidence=masked,
                    recommendation=rule["recommendation"],
                    code_snippet=snippet,
                )
            )

    ignore_prefixes = tuple(rules.get("ignore_url_prefixes", []))
    _cleartext_noise_markers = (
        "xmlns",
        "namespaceuri=",
        "schemalocation",
        "<!doctype",
        "<!--",
        "for license information",
        "@license",
        "<tika:link>",
    )
    has_license_banner = "for license information" in (text_lines[0].lower() if text_lines else "")
    for rule in rules.get("insecure_patterns", []):
        regex = re.compile(rule["regex"], re.IGNORECASE | re.MULTILINE)
        for match in regex.finditer(text):
            snippet_ev = match.group(0).strip()[:120]
            line_no = text.count("\n", 0, match.start()) + 1
            cur_line_low = (
                text_lines[line_no - 1].lower() if 1 <= line_no <= len(text_lines) else ""
            )
            if rule["id"] == "NET-CLEARTEXT-URL" and (
                any(snippet_ev.startswith(prefix) for prefix in ignore_prefixes)
                or any(marker in cur_line_low for marker in _cleartext_noise_markers)
                or (location.endswith(".min.js") and has_license_banner)
            ):
                continue
            key = (rule["id"], location, snippet_ev)
            if key in seen_keys:
                continue
            seen_keys.add(key)
            code_ctx = extract_line_context(
                text_lines,
                line_no,
                radius=0 if is_binary_strings else 1,
                show_line_numbers=not is_binary_strings,
            )
            loc_str = location if is_binary_strings else f"{location}:{line_no}"
            findings.append(
                Finding(
                    rule_id=rule["id"],
                    title=rule["title"],
                    severity=rule["severity"],
                    masvs=rule["masvs"],
                    location=loc_str,
                    description=rule["description"],
                    evidence=snippet_ev,
                    recommendation=rule["recommendation"],
                    code_snippet=code_ctx,
                )
            )


FIREBASE_RTDB_RE = re.compile(
    r"https://[A-Za-z0-9.-]+(?:firebaseio\.com|\.firebasedatabase\.app)[^\s\"'<>]*"
)
FIREBASE_STORAGE_BUCKET_RE = re.compile(
    r"\b([a-z0-9][a-z0-9-]{2,}\.(?:firebasestorage\.app|appspot\.com))\b",
    re.IGNORECASE,
)


def _append_firebase_pattern_findings(
    pattern: re.Pattern[str],
    text: str,
    location: str,
    findings: List[Finding],
    seen_keys: set[tuple[str, str, str]],
    *,
    rule_id: str,
    title: str,
    severity: str,
    masvs: str,
    description: str,
    recommendation: str,
    is_binary_strings: bool = False,
) -> None:
    text_lines = text.splitlines()
    for match in pattern.finditer(text):
        cleaned = match.group(0).rstrip(".,;:\"')]>").lower()
        if "example." in cleaned or "schema." in cleaned:
            continue
        key = (rule_id, location, cleaned)
        if key in seen_keys:
            continue
        seen_keys.add(key)
        line_no = text.count("\n", 0, match.start()) + 1
        code_ctx = extract_line_context(
            text_lines,
            line_no,
            radius=0 if is_binary_strings else 1,
            show_line_numbers=not is_binary_strings,
        )
        loc_str = location if is_binary_strings else f"{location}:{line_no}"
        findings.append(
            Finding(
                rule_id=rule_id,
                title=title,
                severity=severity,
                masvs=masvs,
                location=loc_str,
                description=description,
                evidence=cleaned,
                recommendation=recommendation,
                code_snippet=code_ctx,
            )
        )


def scan_firebase_rtdb_urls(
    text: str,
    location: str,
    findings: List[Finding],
    seen_keys: set[tuple[str, str, str]],
    is_binary_strings: bool = False,
) -> None:
    """Detect legacy (.firebaseio.com) and regional (.firebasedatabase.app) Firebase RTDB URLs."""
    _append_firebase_pattern_findings(
        FIREBASE_RTDB_RE,
        text,
        location,
        findings,
        seen_keys,
        rule_id="FIREBASE-RTDB-FOUND",
        title="Firebase Realtime Database URL Terdeteksi",
        severity="MEDIUM",
        masvs="MASVS-AUTH / MASVS-NETWORK",
        description="Pastikan Security Rules Firebase Realtime DB tidak terbuka (.read/.write: true).",
        recommendation="Verifikasi Security Rules di Firebase Console atau uji endpoint <url>/.json pada tahap staging berizin.",
        is_binary_strings=is_binary_strings,
    )


def scan_firebase_storage_buckets(
    text: str,
    location: str,
    findings: List[Finding],
    seen_keys: set[tuple[str, str, str]],
    is_binary_strings: bool = False,
) -> None:
    """Detect embedded Firebase Storage bucket hosts (*.firebasestorage.app / *.appspot.com)."""
    _append_firebase_pattern_findings(
        FIREBASE_STORAGE_BUCKET_RE,
        text,
        location,
        findings,
        seen_keys,
        rule_id="FIREBASE-STORAGE-FOUND",
        title="Bucket Firebase Storage Terdeteksi (Verifikasi Dinamis Diperlukan)",
        severity="MEDIUM",
        masvs="MASVS-STORAGE / MASVS-AUTH",
        description="Nama bucket Firebase Storage ditemukan di aplikasi. Jika Storage Rules longgar, file bisa dibaca atau ditimpa publik tanpa login.",
        recommendation="Pastikan Firebase Storage Rules tidak memakai allow read, write: if true dan uji akses bucket saat dynamic scan.",
        is_binary_strings=is_binary_strings,
    )


def scan_firebase_endpoints(
    text: str,
    location: str,
    findings: List[Finding],
    seen_keys: set[tuple[str, str, str]],
    is_binary_strings: bool = False,
) -> None:
    """Detect both Firebase RTDB URLs and Firebase Storage buckets in static text/strings."""
    scan_firebase_rtdb_urls(text, location, findings, seen_keys, is_binary_strings=is_binary_strings)
    scan_firebase_storage_buckets(text, location, findings, seen_keys, is_binary_strings=is_binary_strings)


def detect_pii_logging_signals(
    lines: Sequence[str],
    location: str,
    findings: List[Finding],
    seen_keys: set[tuple[str, str, str]],
) -> None:
    """Detect Crashlytics/Sentry user identifier calls that may send PII without scrubbing."""
    joined_lower = "\n".join(lines).lower()
    has_telemetry = "sentry" in joined_lower or "crashlytics" in joined_lower
    if not has_telemetry:
        return

    patterns = (
        ("setUserIdentifier", "Crashlytics setUserIdentifier"),
        ("Sentry.setUser", "Sentry.setUser"),
        ('"setUser"', "Sentry setUser"),
    )
    for idx, line in enumerate(lines, start=1):
        for needle, label in patterns:
            if needle in line:
                key = ("SEC-PII-LOGGING", location, label)
                if key in seen_keys:
                    return
                seen_keys.add(key)
                ctx = extract_line_context(lines, idx, radius=1, show_line_numbers=True)
                findings.append(
                    Finding(
                        rule_id="SEC-PII-LOGGING",
                        title="Kemungkinan Pengiriman Data Pengguna ke Layanan Crash (Sentry / Crashlytics)",
                        severity="LOW",
                        masvs="MASVS-STORAGE",
                        location=location,
                        description="Ditemukan pemanggilan setUser / setUserIdentifier yang dapat mengirim identitas pengguna ke log crash bila tidak disaring.",
                        evidence=label,
                        recommendation="Gunakan ID anonim (bukan email/nama/no HP) dan pastikan PII scrubbing / beforeSend aktif.",
                        code_snippet=ctx,
                    )
                )
                return
