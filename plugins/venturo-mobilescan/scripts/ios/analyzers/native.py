"""Summarize evidence from the main iOS executable, including mixed applications."""
from __future__ import annotations

import re
from collections.abc import Iterator
from itertools import chain
from urllib.parse import urlsplit

from facts import MAX_HOSTS, _is_placeholder_host

from ..common import extract_urls
from ..macho_analyzer import MachOInfo

_TOOL_DOMAINS = ("llvm.org", "tensorflow.org", "apple.com", "goo.gl")
_SDK_DOMAINS = ("swift.org", "github.com", "example.com", "example.org", "example.net", "w3.org",
                "ietf.org", "apache.org", "google.com", "googleapis.com", "gstatic.com", "sentry.io",
                "facebook.com", "facebook.net", "mixpanel.com", "app-measurement.com",
                "google-analytics.com", "googletagmanager.com", "crashlytics.com",
                "pub.dev", "pub.dartlang.org", "android.com", "jsdelivr.net", "unpkg.com",
                "flutter.dev", "dart.dev", "reactnative.dev", "cocoapods.org", "localhost")
_KEYCHAIN = {"SecItemAdd", "SecItemUpdate", "SecItemCopyMatching", "SecItemDelete"}
_PAYMENT = "OBJC_CLASS_$_PKPaymentRequest"
_RELEVANT_SYMBOLS = _KEYCHAIN | {_PAYMENT}
_AUTH = re.compile(r"/(?:login|auth|oauth2?|signin|token)(?:/|$)", re.I)
_DOMAIN = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}")
_HOST_PLACEHOLDER = re.compile(r"\{[a-z0-9_.-]+\}")
_PERSONAL_DATA = {"NSContactsUsageDescription", "NSHealthShareUsageDescription", "NSHealthUpdateUsageDescription"}


def is_tool_domain(host: str) -> bool:
    return any(host == d or host.endswith("." + d) for d in _TOOL_DOMAINS)


def _candidate(host: str) -> bool:
    if _is_placeholder_host(host):
        return False
    if "{" in host:
        # Validate all labels and require a concrete domain after the last template label.
        if not _DOMAIN.fullmatch(_HOST_PLACEHOLDER.sub("x", host)):
            return False
        host = host.rpartition("}")[2].partition(".")[2]
    return (bool(_DOMAIN.fullmatch(host)) and not is_tool_domain(host)
            and not any(host == d or host.endswith("." + d) for d in _SDK_DOMAINS))


def backend_urls(strings: list[str]) -> Iterator[tuple[str, str]]:
    """Filter by host before using the URL path as evidence of authentication."""
    for url in extract_urls(strings):
        try:
            parsed = urlsplit(url)
            # urlsplit only validates the port when it is accessed.
            if parsed.port == 0 or parsed.netloc.endswith(":"):
                continue
            host = (parsed.hostname or "").rstrip(".")
        except ValueError:
            continue
        if _candidate(host):
            yield host, parsed.path


def _network(strings: list[str]) -> tuple[list[str], bool]:
    """Retain only host names and a boolean, never URL paths, credentials or parameters."""
    hosts = set()
    auth = False
    for host, path in backend_urls(strings):
        if "{" not in host:
            hosts.add(host)
        if _AUTH.search(path):
            auth = True
    return sorted(hosts)[:MAX_HOSTS], auth


def collect(strings: list[str], macho: MachOInfo, metadata: dict) -> dict:
    hosts, auth = _network(strings)
    symbols = _RELEVANT_SYMBOLS.intersection(s.lstrip("_") for s in chain(macho.imported_symbols, macho.all_symbols))
    usage = set(metadata.get("privacy_usage_keys", ()))
    signals = []
    if auth:
        signals.append("Indikasi autentikasi dari URL dalam biner")
    if usage & _PERSONAL_DATA:
        signals.append("Deklarasi akses kontak atau data kesehatan")
    if any(k.startswith("NSLocation") for k in usage):
        signals.append("Deklarasi akses lokasi")
    payment = _PAYMENT in symbols or "PKPaymentRequest" in macho.objc_classes
    if payment:
        signals.append("Referensi permintaan pembayaran Apple Pay")
    return {"hosts": hosts, "keychain_api": bool(symbols & _KEYCHAIN), "signals": signals,
            "level": "high" if auth or payment else "medium" if signals else "unknown"}
