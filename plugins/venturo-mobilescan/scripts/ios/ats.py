"""Validate the ATS fields consumed by the IPA checks without echoing plist values."""
from __future__ import annotations

import re
from base64 import b64decode
from binascii import Error
from ipaddress import ip_address, ip_network

from .common import ATS_SCOPED_KEYS, ScanSummary
from .network import valid_domain, valid_http_host

_SHA256_BYTES = 32
_SHA256_BASE64_LENGTH = 44
_EXCEPTION_FLAGS = ("NSIncludesSubdomains", "NSExceptionAllowsInsecureHTTPLoads",
                    "NSTemporaryExceptionAllowsInsecureHTTPLoads", "NSExceptionRequiresForwardSecrecy",
                    "NSRequiresCertificateTransparency")
_LOCAL_HOST = re.compile(r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?", re.I | re.ASCII)
_PIN_KEYS = ("NSPinnedCAIdentities", "NSPinnedLeafIdentities")


def _valid_pin(pin: object) -> bool:
    value = pin.get("SPKI-SHA256-BASE64") if isinstance(pin, dict) else None
    if not isinstance(value, str) or len(value) != _SHA256_BASE64_LENGTH:
        return False
    try:
        return len(b64decode(value, validate=True)) == _SHA256_BYTES
    except (Error, ValueError):
        return False


def _valid_pins(config: dict) -> bool:
    groups = [config[key] for key in _PIN_KEYS if key in config]
    return bool(groups) and all(isinstance(group, list) and group and all(map(_valid_pin, group))
                                for group in groups)


def _valid_flags(config: dict, invalid: set[str], key: str) -> dict:
    clean = dict(config)
    for flag in _EXCEPTION_FLAGS:
        if flag in clean and not isinstance(clean[flag], bool):
            invalid.add(key)
            del clean[flag]
    if "NSExceptionMinimumTLSVersion" in clean and not isinstance(clean["NSExceptionMinimumTLSVersion"], str):
        invalid.add(key)
        del clean["NSExceptionMinimumTLSVersion"]
    return clean


def _domain_key(host: str, key: str) -> str:
    validator = valid_http_host if key == "NSExceptionDomains" else valid_domain
    if validator(host.removesuffix(".")):
        return host.lower()
    if key == "NSExceptionDomains" and _LOCAL_HOST.fullmatch(host):
        return host.lower()
    if key != "NSExceptionDomains" or "%" in host:
        return ""
    try:
        return str(ip_network(host)) if "/" in host else str(ip_address(host))
    except ValueError:
        return ""


def exception_for_host(domains: dict, host: str) -> dict | None:
    """Prefer an exact exception, then the most specific matching subnet or DNS suffix."""
    if host in domains:
        return domains[host]
    try:
        address = ip_address(host)
    except ValueError:
        parents = (d for d, cfg in domains.items()
                   if cfg.get("NSIncludesSubdomains") is True and host.endswith("." + d))
        return domains.get(max(parents, key=len, default=None))
    networks = (ip_network(d) for d in domains if "/" in d)
    match = max((net for net in networks if address in net), key=lambda net: net.prefixlen, default=None)
    return domains.get(str(match)) if match else None


def _domains(key: str, domains: object, invalid: set[str]) -> dict:
    if not isinstance(domains, dict):
        invalid.add(key)
        return {}
    valid = {}
    for host, config in domains.items():
        host = _domain_key(host, key)
        if not host or not isinstance(config, dict):
            invalid.add(key)
            continue
        if key == "NSPinnedDomains" and not _valid_pins(config):
            invalid.add(key)
            continue
        valid[host] = _valid_flags(config, invalid, key)
    return valid


def read_ats(info: dict, summary: ScanSummary) -> dict:
    raw = info.get("NSAppTransportSecurity", {})
    invalid = set()
    if not isinstance(raw, dict):
        invalid.add("NSAppTransportSecurity")
        raw = {}
    ats = dict(raw)
    for key in ("NSAllowsArbitraryLoads", *ATS_SCOPED_KEYS):
        if key in ats and not isinstance(ats[key], bool):
            invalid.add(key)
            del ats[key]
    for key in ("NSPinnedDomains", "NSExceptionDomains"):
        if key in ats:
            ats[key] = _domains(key, ats[key], invalid)
    if invalid:
        summary.metadata["ats_invalid"] = True
        summary.metadata.setdefault("plist_warnings", []).extend(
            f"Entri {key} dengan format tidak valid dilewati." for key in sorted(invalid))
    summary.metadata["ats"] = ats
    return ats
