"""Flutter-specific Dart strings and signals for iOS packages."""
from __future__ import annotations

import re
from itertools import chain
from pathlib import Path

from ..binary_text import binary_strings, scan_binary_text
from ..common import HTTP_URL_RE, ScanSummary, detect_pii_logging_signals
from ..macho_analyzer import analyze_macho_binary
from ..technologies import APP_BINARY
from .native import backend_urls

FRAMEWORKS = frozenset({"Flutter.framework", "App.framework"})
_MAX_SIGNAL_LENGTH = 120
_MAX_FLUTTER_SIGNALS = 40


def _dart_facts(text: str, lines: list[str]) -> dict:
    from facts import MAX_HOSTS, _HOST_BLOCK, _facts_from_text, _network_facts

    # Keep all non-network signals, including bucket names inside Firebase URLs.
    facts = _facts_from_text(text)
    hosts = set()
    paths = []
    for host, path in backend_urls(lines):
        if any(blocked in host for blocked in _HOST_BLOCK):
            continue
        if "{" not in host:
            hosts.add(host)
        paths.append(path)
    # Keep standalone Dart paths and add back only paths from accepted hosts.
    relative_text = HTTP_URL_RE.sub(" ", text)
    network = _network_facts("\n".join([relative_text, *paths]))
    facts.update(hosts=sorted(hosts)[:MAX_HOSTS], endpoints=network["endpoints"],
                 endpoint_count=network["endpoint_count"])
    return facts


def scan_dart(app_dir: Path, summary: ScanSummary, rules: dict, seen_keys: set) -> list[str]:
    app = app_dir / APP_BINARY
    summary.metadata["has_App_framework"] = app.is_file()
    if not summary.metadata["has_App_framework"]:
        return []
    raw = app.read_bytes()
    macho = analyze_macho_binary(app, raw_bytes=raw)
    summary.metadata["dart_macho_parsed"] = macho is not None
    if macho and macho.crypt_id:
        summary.metadata["dart_encrypted"] = True
        summary.metadata.setdefault("encrypted_binaries", []).append(APP_BINARY)
        return []

    summary.tools_used.append("macho-dart-string-scanner (built-in)")
    lines = binary_strings(raw, macho)
    del raw
    summary.metadata["dart_strings_read"] = bool(lines)
    text = "\n".join(lines)
    summary.code_facts = _dart_facts(text, lines)
    scan_binary_text(text, APP_BINARY, rules, summary, seen_keys)
    detect_pii_logging_signals(lines, APP_BINARY, summary.findings, seen_keys)
    return lines


def analyze(app_dir: Path, summary: ScanSummary, rules: dict, seen_keys: set, native: list[str]) -> None:
    dart = scan_dart(app_dir, summary, rules, seen_keys)
    signal_re = re.compile(r"|".join(rules.get("flutter_signal_patterns", [])), re.I)
    for line in chain(dart, native):
        if signal_re.search(line):
            trimmed = line.strip()[:_MAX_SIGNAL_LENGTH]
            if trimmed not in summary.flutter_signals:
                summary.flutter_signals.append(trimmed)
                if len(summary.flutter_signals) >= _MAX_FLUTTER_SIGNALS:
                    break
