"""Shared models, redaction utilities, and binary/text pattern scanners."""

from __future__ import annotations

import json
import math
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Dict, Iterable, List, Sequence
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

RULES_PATH = Path(__file__).resolve().parent / "patterns.json"

IOS_PLATFORM_LABEL = "iOS (IPA)"

# ID lama tetap dipakai pada IPA Flutter untuk kompatibilitas konsumen JSON.
IOS_ENV_RULE = "IOS-ENV-FILE"
FLUTTER_ENV_RULE = "FLUTTER-ENV-FILE"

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
    secret_hash: str = ""   # hash bergaram nilai secret (gitleaks_run), hanya untuk ID temuan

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
    code_facts: dict = field(default_factory=dict)
    technologies: dict[str, dict] = field(default_factory=dict)
    native_facts: dict = field(default_factory=dict)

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


ATS_SCOPED_KEYS = (
    "NSAllowsArbitraryLoadsInWebContent",
    "NSAllowsArbitraryLoadsForMedia",
    "NSAllowsLocalNetworking",
)


def ats_global_loads_ignored(ats: dict) -> bool:
    """On iOS 10+, the presence of a scoped key overrides the global flag."""
    return any(key in ats for key in ATS_SCOPED_KEYS)


def load_patterns(rules_path: Path = RULES_PATH) -> dict:
    with rules_path.open("r", encoding="utf-8") as fh:
        return json.load(fh)


# ---------- teks dari file yang dipindai: hanya bentuk yang dikenal boleh masuk laporan ----------

HIDDEN = "(tidak ditampilkan)"


# istilah teknis berangka yang bukan rahasia (PKCS7Padding, SHA256, X509, Base64, UTF8, HS256, OAuth2, v2...)
KNOWN_TERMS = re.compile(r"(?i)pkcs\d+|sha\d+|aes\d*|x509|base64|utf\d+|[hre]s\d{3}|oauth\d|md5|http2|ipv[46]"
                         r"|tls\d*|api\d+|v\d+(?=[_-]|$)|\d+x\d+|android\d*|ios\d*")


# awalan key/token yang pasti (isi sisanya bisa huruf semua, mis. AWS: AKIA + 16 huruf kapital)
KNOWN_SECRET_PREFIX = re.compile(r"(?<![A-Za-z0-9])(?:AKIA|ASIA)[A-Z0-9]{16}|gh[pousr]_[A-Za-z0-9]{20,}|sk_(?:live|test)_\w{10,}"
                                 r"|AIza[\w-]{30,}|xox[baprs]-[\w-]{10,}|sb_(?:secret|publishable)_[\w-]{10,}|eyJ[\w-]{10,}")


AWS_KEY_RX = re.compile(r"(?<![A-Za-z0-9])(?:AKIA|ASIA)[A-Z0-9]{16}")   # 16 huruf A-Z / 2-7: bisa tanpa angka


def looks_random(text: str) -> bool:
    """Ada deretan 12+ karakter huruf+angka bercampur (bentuk key/token), walau dipisah `_`/`-`.
    Istilah teknis yang dikenal (KNOWN_TERMS) dibuang dulu supaya nama algoritma tak dianggap key."""
    if KNOWN_SECRET_PREFIX.search(text):   # bentuk key yang dikenal: selalu dianggap key, apa pun isinya
        return True

    def mixed(seg: str) -> bool:
        return bool(re.search(r"\d", seg) and re.search(r"[A-Za-z]", seg))
    for w in re.findall(r"[A-Za-z0-9_-]{12,}", text):
        segs = [KNOWN_TERMS.sub("", x) for x in re.split(r"[_-]", w)]
        if any(len(x) >= 12 and mixed(x) for x in segs) or sum(mixed(x) for x in segs) >= 2:
            return True
    return False


# kolom yang TIDAK berasal dari file yang dipindai, jadi tak disaring: ID/hash buatan tool atau gitleaks,
# dan teks tetap tulisan tool (saran, alasan, dampak) yang memuat nama algoritma seperti
# RSA_ECB_OAEPwithSHA_256andMGF1Padding
KEEP_RAW = frozenset({"id", "mid", "origin_id", "Commit", "commits", "vector", "previous", "time", "SecretHash",
                      "remediation", "recommendation", "why", "impact", "must_check", "cvss_note", "basis"})


# Token berbentuk acak yang tetap boleh tampil karena memang data publik:
GHSA_RX = re.compile(r"(?i)GHSA(-[a-z0-9]{4}){3}")   # ID advisory (juga di URL osv.dev)
# nama algoritma JCA: aman bila SELURUHNYA tersusun dari istilah kripto ini (RSA_ECB_OAEPwithSHA_256andMGF1Padding)
JCA_WORDS = re.compile(r"(?i)rsa|ecb|oaep|with|sha|and|mgf\d|padding|pbkdf2|hmac|aes|gcm|cbc|pkcs\d|no|des|pbe|\d+|[_-]")
# label host / nama file: diikuti `.domain` atau `.ext` lalu batas (bukan segmen JWT `xxx.eyJ...`)
# hanya TLD / ekstensi dari daftar tetap: `token.toString()`, `x.length;`, `key.Then` tetap disaring
_TLD = r"com|net|org|io|id|dev|app|co|cloud|me|ai|xyz|info|biz|pro|us|uk|sg|my|jp|cn|in|de|fr|br|au|ru|edu|gov"
_EXT = r"json|xml|plist|dart|kt|java|swift|m|h|gradle|kts|yaml|yml|properties|txt|env|js|html|so|dex|arsc|png|jpg"
HOST_OR_FILE_NEXT = re.compile(rf"\.(?:(?:[A-Za-z0-9-]+\.)*(?:{_TLD})(?=$|[/:\s\"')<>,;])|(?:{_EXT})(?=$|[:\s\"')<>,;]))")


def _public_token(text: str, m) -> bool:
    tok = m.group(0)
    return bool(GHSA_RX.fullmatch(tok) or not JCA_WORDS.sub("", tok) or HOST_OR_FILE_NEXT.match(text, m.end()))


def _shown(text: str, m) -> bool:
    """True = token `m` (deretan 12+ karakter di `text`) boleh tampil apa adanya di laporan."""
    tok = m.group(0)
    # awalan key dikenal = bentuk key: disamarkan juga sebagai nama file/host. AWS (format tetap) selalu; awalan
    # lain hanya bila berisi angka (`eyJsonParser.dart`, `sk_test_runner_helper.dart` = nama biasa).
    if AWS_KEY_RX.search(tok) or any(re.search(r"\d", k.group(0)) for k in KNOWN_SECRET_PREFIX.finditer(tok)):
        return False
    return not looks_random(tok) or _public_token(text, m)


def mask_random(text: str) -> str:
    """Jaring pengaman terakhir: deretan berbentuk key/token (huruf+angka bercampur, 12+) disembunyikan,
    kecuali bentuk publik yang dikenal: ID GHSA, nama algoritma, label host, dan nama file. Awalan key yang
    dikenal selalu disembunyikan, termasuk di path dan nama file (`assets/AKIA....json`)."""
    return re.sub(r"[A-Za-z0-9_-]{12,}", lambda m: m.group(0) if _shown(text, m) else "(disembunyikan)", text)


INTERNAL_KEYS = frozenset({"SecretHash", "legacy_id"})   # dipakai di dalam program, tak ditulis ke JSON


def public(x, key: str | None = None, drop_internal: bool = False):
    """Salinan laporan yang aman ditulis/dibaca: semua teks lewat mask_random (kecuali KEEP_RAW).
    drop_internal=True juga membuang INTERNAL_KEYS (untuk JSON; HTML masih butuh hash untuk ID;
    legacy_id hanya untuk memetakan riwayat)."""
    if isinstance(x, dict):
        return {k: public(v, k, drop_internal) for k, v in x.items() if not (drop_internal and k in INTERNAL_KEYS)}
    if isinstance(x, list):
        return [public(v, key, drop_internal) for v in x]
    return mask_random(x) if isinstance(x, str) and key not in KEEP_RAW else x


def safe_scheme(value) -> str:
    """Custom URL scheme: tampil hanya bila berbentuk nama biasa. Scheme seperti `twitterkit-<consumer key>`
    / `fb<app id>` membawa kredensial/ID, jadi bentuk acak atau segmen panjang disembunyikan."""
    s = str(value or "")
    ok = (re.fullmatch(r"[A-Za-z][A-Za-z0-9.+-]{0,30}", s) and not looks_random(s)
          and all(len(seg) <= 15 for seg in re.split(r"[.+-]", s)) and not re.search(r"\d{4,}", s))
    return s if ok else "(scheme disembunyikan)"


def safe_version(value) -> str:
    """Nomor versi (`1.2.3`, `2.0.11+13`, `1.0.0-rc1`); bentuk lain tidak ditampilkan."""
    v = str(value or "")
    return v if not v or (re.fullmatch(r"[0-9][\w.+-]{0,29}", v) and not looks_random(v)) else HIDDEN


def format_app_version(version_name: str, version_code: str) -> str:
    """Format version string without stripping closing parenthesis."""
    name = version_name.strip()
    code = version_code.strip()
    if name and code:
        return f"{name} ({code})"
    return name or code


def redact_secret(value: str, keep_prefix: int = 0, keep_suffix: int = 0) -> str:
    """Ganti nilai sensitif dengan panjangnya saja: TIDAK ada karakter asli yang keluar (juga awal/akhir).
    keep_prefix/keep_suffix diabaikan; dipertahankan supaya pemanggil lama tetap jalan."""
    return f"(disembunyikan, {len(value.strip())} karakter)"


def redact_env_preview(raw_bytes: bytes, max_lines: int = 6) -> str:
    """Ringkasan .env TANPA isi: hanya jumlah baris berisi. Nama kunci pun tak ditampilkan (bisa saja
    berupa secret, dan baris tanpa `=` bisa isi private key)."""
    lines = raw_bytes.decode("utf-8", errors="ignore").splitlines()
    n = sum(1 for ln in lines if ln.strip() and not ln.strip().startswith("#"))
    return f"{n} baris berisi (isi disembunyikan)"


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


HTTP_URL_RE = re.compile(
    r"https?://(?:[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]|\{[A-Za-z0-9_.-]+\})+",
    re.I | re.ASCII,
)


def extract_urls(strings: Iterable[str], ignore_prefixes: Sequence[str] = ()) -> List[str]:
    """Extract unique HTTP(S) URLs regardless of scheme capitalization."""
    # A comma may be part of a path, or separate two URLs in a binary string.
    separator = re.compile(r",(?=https?://)", re.I | re.ASCII)
    seen: set[str] = set()
    results: List[str] = []
    for line in strings:
        for match in HTTP_URL_RE.findall(separator.sub(" ", line) if "," in line else line):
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
    """Dulu: potongan kode di sekitar temuan. Sekarang selalu kosong: baris sekitar (dan baris temuan
    sendiri) bisa memuat secret lain yang tak tertangkap pola. Lokasi file:baris tetap ada di temuan."""
    return ""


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
