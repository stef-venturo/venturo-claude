"""Regression cases for the iOS report and offline SwiftPM adapter."""
from __future__ import annotations

import json
from base64 import b64encode
from hashlib import sha256
from pathlib import Path
from subprocess import CompletedProcess
from tempfile import TemporaryDirectory
from unittest.mock import patch

from ios.common import ScanSummary


def check_ios_controls(report, render) -> None:
    summary = ScanSummary(platform="ios", target_path="fixture.ipa")
    limited = report(summary)
    assert limited["summary"]["rasp"] is None and limited["summary"]["good"] == 0
    assert all(c["state"] == "unknown" for c in limited["controls"])
    assert not any(c["id"] == "obfuscation" for c in limited["controls"])

    summary.metadata.update(entitlements_read=True, debuggable=False, ats={})
    native = report(summary)
    assert native["summary"]["good"] == 1 and native["summary"]["score"] == limited["summary"]["score"]
    assert native["summary"]["counts"] == limited["summary"]["counts"]
    assert 'data-sev="good"' in render(native)
    assert not any(c["relevant"] for c in native["controls"] if c["id"] in ("pinning", "keychain"))

    _check_dart_controls(summary, report, render)
    _check_ats(report, render)
    _check_ip_exceptions(report)
    _check_swift_dependencies()


def _check_dart_controls(summary, report, render) -> None:
    from ios.analyzers.flutter import _dart_facts
    from rules_dart import READABLE_PKGS_NOT_OBF

    summary.is_flutter = True
    summary.metadata.update(has_App_framework=True, dart_macho_parsed=True, dart_strings_read=True)
    lines = ["/auth/login", "enableCertificatePinning", "freeRASP", "flutter_secure_storage"]
    lines.extend(f"package:fixture/file{i}.dart" for i in range(READABLE_PKGS_NOT_OBF))
    summary.code_facts = _dart_facts("\n".join(lines), lines)
    result = report(summary)
    controls = {c["id"]: c for c in result["controls"]}
    assert all(controls[key]["relevant"] for key in ("pinning", "keychain", "rasp", "obfuscation"))
    assert controls["pinning"]["state"] == "present" and controls["keychain"]["state"] == "unknown"
    assert controls["obfuscation"]["state"] == "absent"
    assert result["summary"]["rasp"] is True and "tahan terhadap root" not in render(result)
    summary.code_facts = _dart_facts("setTrustedCertificatesBytes", [])
    result = report(summary)
    assert result["summary"]["rasp"] is False
    assert next(c for c in result["controls"] if c["id"] == "pinning")["state"] == "unknown"


def _check_ats(report, render) -> None:
    from ios.info_plist import analyze

    valid = b64encode(sha256(b"fixture").digest()).decode()
    for value, expected in [(None, "unknown"), ("!" * len(valid), "unknown"), (valid, "present")]:
        pin = {"SPKI-SHA256-BASE64": value}
        ats = {"NSPinnedDomains": {"fixture.test": {"NSPinnedCAIdentities": [pin]}}}
        summary = ScanSummary(platform="ios", target_path="fixture.ipa")
        analyze({"CFBundleIdentifier": "app.fixture", "NSAppTransportSecurity": ats}, summary)
        assert next(c for c in report(summary)["controls"] if c["id"] == "pinning")["state"] == expected

    for ats in ("invalid-value", {"NSAllowsArbitraryLoads": "true"}, {"NSExceptionDomains": []},
                {"NSExceptionDomains": {"api.fixture.dev": {"NSIncludesSubdomains": "true"}}},
                {"NSExceptionDomains": {"api.fixture.dev": {"NSExceptionMinimumTLSVersion": True}}},
                {"NSPinnedDomains": {"bad domain": {"NSPinnedCAIdentities": [pin]}}}):
        summary = ScanSummary(platform="ios", target_path="fixture.ipa")
        analyze({"CFBundleIdentifier": "app.fixture", "NSAppTransportSecurity": ats,
                 "CFBundleURLTypes": "invalid-value"}, summary)
        result = report(summary)
        warnings = result["scan_meta"]["plist_warnings"]
        assert result["controls"][0]["state"] == "unknown" and len(warnings) == 2
        assert all(warning in render(result) for warning in warnings)
        assert "invalid-value" not in json.dumps(result) + render(result)


def _check_ip_exceptions(report) -> None:
    from ios.common import load_patterns, scan_text_with_rules
    from ios.info_plist import analyze

    allowed = {"NSExceptionAllowsInsecureHTTPLoads": True}
    domains = {"192.0.2.0/24": allowed, "192.0.2.128/25": {}, "192.0.2.201": allowed,
               "2001:0db8:0:0::1": allowed}
    summary = ScanSummary(platform="ios", target_path="fixture.ipa")
    analyze({"CFBundleIdentifier": "app.fixture",
             "NSAppTransportSecurity": {"NSExceptionDomains": domains}}, summary)
    urls = "http://192.0.2.1 http://192.0.2.200 http://192.0.2.201 http://[2001:db8::1]"
    summary.findings.extend(scan_text_with_rules(urls, "App", load_patterns(), set()))
    result = report(summary)
    assert "plist_warnings" not in result["scan_meta"]
    findings = {f["rule_id"]: f for f in result["findings"]}
    assert findings["NET-CLEARTEXT-URL"]["evidence"] == "192.0.2.200"
    exception = findings["IOS-ATS-EXCEPTIONS"]
    assert exception["severity"] == "high" and exception["evidence"].endswith("192.0.2.1, 192.0.2.201, 2001:db8::1")


def _check_swift_dependencies() -> None:
    from ios.swift_dependencies import scan

    with TemporaryDirectory() as tmp, patch("ios.swift_dependencies.subprocess.run") as run:
        lock = Path(tmp) / "Package.resolved"
        assert not scan(lock)["ran"] and not run.called
        lock.touch()
        package = {"package": {"name": "fixture", "version": "1.0.0", "ecosystem": "SwiftURL"}}
        DB_UNAVAILABLE = 127
        for code in (0, 1, DB_UNAVAILABLE):
            package["vulnerabilities"] = [{"id": "TEST-1"}] if code == 1 else []
            data = json.dumps({"results": [{"packages": [package]}]})
            run.return_value = CompletedProcess([], code, stdout=data)
            result = scan(lock)
            assert "--offline" in run.call_args.args[0]
            assert result["ran"] == (code != DB_UNAVAILABLE)
            if result["ran"]:
                assert bool(result["matches"]) == (code == 1)
