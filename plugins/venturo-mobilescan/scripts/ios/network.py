"""iOS URL validation and route evidence shared by native code, Dart and HTTP checks."""
from __future__ import annotations

import re
from collections.abc import Iterator
from ipaddress import ip_address
from urllib.parse import urlsplit

from facts import MAX_HOSTS, _is_placeholder_host

_SDK_DOMAINS = (
    "swift.org", "github.com", "example.com", "example.org", "example.net", "w3.org",
    "ietf.org", "apache.org", "google.com", "googleapis.com", "gstatic.com", "sentry.io",
    "facebook.com", "facebook.net", "mixpanel.com", "app-measurement.com",
    "google-analytics.com", "googletagmanager.com", "crashlytics.com",
    "pub.dev", "pub.dartlang.org", "android.com", "jsdelivr.net", "unpkg.com",
    "flutter.dev", "dart.dev", "reactnative.dev", "cocoapods.org", "localhost",
    "llvm.org", "tensorflow.org", "apple.com", "goo.gl", "mozilla.org", "json.org",
    "socket.io", "cloudflare.com", "jquery.com", "kotlinlang.org", "jetbrains.com",
    "gradle.org", "openssl.org", "zlib.net", "rfc-editor.org", "w3schools.com", "ibm.com",
)
_MAX_DOMAIN_LENGTH = 253
_DOMAIN = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})", re.I | re.ASCII)
_PLACEHOLDER = re.compile(r"\{[a-z0-9_.-]+\}")
# Consume the entire URL, including templates, before looking for standalone Dart routes.
_URL = re.compile(r"""https?://(?:[^\s"'<>|^`\\\x00{}]+|\{[^{}\r\n]*\})+""", re.I | re.ASCII)
_SEPARATOR = re.compile(r",(?=https?://)", re.I | re.ASCII)
_RELATIVE = re.compile(r"""(?:^|[\s"'(,])(/(?!/)[^\s"'<>|^`\\\x00]+)""")
_AUTH_WORDS = (r"login|loginuser|auth(?:enticate)?|authentication|authorize|oauth2?|"
               r"signin|token|session|register|password|account")
_AUTH = re.compile(
    rf"/(?i:{_AUTH_WORDS})(?:[A-Z][A-Za-z0-9]*|[-_][a-zA-Z0-9_-]+|\.(?i:php|aspx?|jsp))?(?=/|$)"
)
_API = re.compile(r"/(?:api|v[0-9]+|users?)(?=/|$)", re.I)
_STATIC_ASSET = re.compile(r"\.(?:png|jpe?g|gif|svg|webp|ico|css|js)/?$", re.I)
_HTTP_HOST_FORMAT = re.compile(r"(?i:http://[a-z0-9._-]*[a-z0-9])%[s@]", re.ASCII)


def valid_domain(host: str) -> bool:
    return len(host) <= _MAX_DOMAIN_LENGTH and bool(_DOMAIN.fullmatch(host))


def valid_http_host(host: str) -> bool:
    # Keep service names seen in shipped bundles, such as api_dev.toko.id.
    return valid_domain(host.replace("_", "a"))


def _normalize_host(host: str) -> str:
    if ":" in host or host[-1:].isdigit():
        address = ip_address(host)
        target = getattr(address, "ipv4_mapped", None) or address
        if "%" in host or target.is_loopback or target.is_unspecified:
            return ""
        return str(address)
    if not valid_http_host(_PLACEHOLDER.sub("x", host)) or _is_placeholder_host(host):
        return ""
    if "}" in host and not valid_http_host(host.rpartition("}")[2].partition(".")[2]):
        return ""
    return host


def _parse(url: str) -> tuple[str, str] | None:
    try:
        parsed = urlsplit(url)
        authority = parsed.netloc.rpartition("@")[2]
        if parsed.port == 0 or authority.endswith(":"):
            return None
        host = (parsed.hostname or "").removesuffix(".")
        if authority.startswith("[") and (":" not in host or not re.fullmatch(r"\[[^\]]+\](?::\d+)?", authority)):
            return None
        host = _normalize_host(host)
    except ValueError:
        return None
    return (host, parsed.path) if host else None


def _urls(line: str) -> Iterator[str]:
    for match in _URL.finditer(_SEPARATOR.sub(" ", line) if "," in line else line):
        url = match.group().rstrip(".,;')>")
        if url.endswith("]") and url.count("]") > url.count("["):
            url = url[:-1]
        yield url


def cleartext_hosts(line: str, ignored: tuple[str, ...]) -> Iterator[str]:
    # A literal HTTP callback can also occur inside an HTTPS query parameter.
    for url in _urls(re.sub(r"(?=http://)", " ", line, flags=re.I)):
        if not url.lower().startswith("http://"):
            continue
        # A format string can append a dynamic path to a literal HTTP host.
        if _HTTP_HOST_FORMAT.fullmatch(url):
            url = url[:-2]
        parsed = _parse(url)
        if not parsed:
            continue
        host, path = parsed
        if "{" in host:
            continue
        base = f"http://{host}"
        candidate = base + path.lower()
        if not any(prefix == base or (prefix.startswith(base + "/") and candidate.startswith(prefix))
                   for prefix in ignored):
            yield host


def _backend_paths(line: str, hosts: set[str]) -> Iterator[str]:
    for url in _urls(line):
        parsed = _parse(url)
        if not parsed:
            continue
        host, path = parsed
        if any(host == d or host.endswith("." + d) for d in _SDK_DOMAINS):
            continue
        if "{" not in host:
            hosts.add(host)
        yield path


def _relative_paths(line: str) -> Iterator[str]:
    for token in _RELATIVE.findall(_URL.sub(" ", line)):
        yield token.partition("?")[0].partition("#")[0].rstrip(".,;)")


def network_facts(lines: list[str], *, relative: bool = False) -> dict:
    hosts = set()
    paths = set()
    segments = set()
    for line in lines:
        if "/" not in line:
            continue
        candidates = list(_backend_paths(line, hosts)) if "://" in line else []
        if relative:
            candidates.extend(_relative_paths(line))
        for path in candidates:
            if _STATIC_ASSET.search(path):
                continue
            signal = _AUTH.search(path) or _API.search(path)
            if signal:
                paths.add(path)
                segments.add(signal.group())
    return {"hosts": sorted(hosts)[:MAX_HOSTS], "endpoints": sorted(paths),
            "endpoint_count": len(paths), "route_segments": sorted(segments)}


def has_auth(facts: dict) -> bool:
    return any(_AUTH.fullmatch(segment) for segment in facts["route_segments"])


def report_endpoints(native: dict, dart: dict) -> dict:
    """Deduplicate across binaries. Only counts and validated hosts leave the scanner."""
    hosts = dict.fromkeys(dart.get("hosts", []) + native.get("hosts", []))
    native_paths, dart_paths = native.get("endpoints", []), dart.get("endpoints", [])
    if native_paths and dart_paths:
        source = "native dan Dart"
    elif dart_paths or (dart and not native_paths):
        source = "Dart"
    else:
        source = "native"
    return {"hosts": list(hosts)[:MAX_HOSTS], "path_count": len(set(native_paths).union(dart_paths)),
            "path_source": source}
