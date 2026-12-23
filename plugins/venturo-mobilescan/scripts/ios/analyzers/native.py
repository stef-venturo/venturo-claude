"""Summarize evidence from the main iOS executable, including mixed applications."""
from __future__ import annotations

from itertools import chain

from ..macho_analyzer import MachOInfo
from ..network import has_auth, network_facts

_KEYCHAIN = {"SecItemAdd", "SecItemUpdate", "SecItemCopyMatching", "SecItemDelete"}
_PAYMENT = "OBJC_CLASS_$_PKPaymentRequest"
_RELEVANT_SYMBOLS = _KEYCHAIN | {_PAYMENT}
_PERSONAL_DATA = {"NSContactsUsageDescription", "NSHealthShareUsageDescription", "NSHealthUpdateUsageDescription"}


def collect(strings: list[str], macho: MachOInfo, metadata: dict) -> dict:
    network = network_facts(strings)
    auth = has_auth(network)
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
    return {**network, "keychain_api": bool(symbols & _KEYCHAIN), "signals": signals,
            "level": "high" if auth or payment else "medium" if signals else "unknown"}
