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

_OSV_NATIVE_LOCKFILE_FORMATS = (2, 3)
_OSV_DATABASE_UNAVAILABLE = 127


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
    _check_ats_service_name(report)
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


def _check_ats_service_name(report) -> None:
    from ios.common import load_patterns, scan_text_with_rules
    from ios.info_plist import analyze

    summary = ScanSummary(platform="ios", target_path="fixture.ipa")
    host = "api_dev.toko.id"
    names = (host, "localhost", "devserver", "toko.xn--p1ai")
    ats = {"NSExceptionDomains": dict.fromkeys(names, {"NSExceptionAllowsInsecureHTTPLoads": True})}
    analyze({"CFBundleIdentifier": "app.fixture", "NSAppTransportSecurity": ats}, summary)
    summary.findings.extend(scan_text_with_rules(f"http://{host}", "App", load_patterns(), set()))
    result = report(summary)
    exception, = [item for item in result["findings"] if item["rule_id"] == "IOS-ATS-EXCEPTIONS"]
    assert exception["severity"] == "high" and exception["evidence"].endswith(host)
    assert not result["scan_meta"].get("plist_warnings")
    assert all(name in exception["evidence"] for name in names)


def _check_swift_dependencies() -> None:
    from ios.swift_dependencies import scan

    with TemporaryDirectory() as tmp, patch("ios.swift_dependencies.subprocess.run") as run:
        lock = Path(tmp) / "Package.resolved"
        assert not scan(lock)["ran"] and not run.called
        lock.write_text("{invalid", encoding="utf-8")
        assert "JSON SwiftPM" in scan(lock)["reason"] and not run.called
        release = {"package": "Fixture", "repositoryURL": "https://github.com/example/fixture",
                   "state": {"version": "1.0.0"}}
        package = {"package": {"name": "fixture", "version": "1.0.0", "ecosystem": "SwiftURL"}}
        _check_swift_current_formats(lock, release, package, run)
        _check_swift_incomplete(lock, release, run)

        legacy = json.dumps({"version": 1, "object": {"pins": [release]}})
        lock.write_text(legacy, encoding="utf-8")

        def check_normalized(command, **_):
            converted = Path(command[-1])
            assert converted != lock and converted.name == lock.name
            assert json.loads(converted.read_text(encoding="utf-8")) == {
                "version": 2, "pins": [{"identity": "fixture", "kind": "remoteSourceControl",
                                        "location": release["repositoryURL"], "state": release["state"]}],
            }
            return CompletedProcess([], 1, stdout=json.dumps({"results": [{"packages": [
                {**package, "vulnerabilities": [{"id": "TEST-1"}]},
            ]}]}))

        run.side_effect = check_normalized
        result = scan(lock)
        assert result["complete"] and result["matches"][0]["advisories"] == ["TEST-1"]
        assert lock.read_text(encoding="utf-8") == legacy
        assert not Path(run.call_args.args[0][-1]).exists()


def _check_swift_current_formats(lock, release, package, run) -> None:
    from ios.swift_dependencies import scan

    pin = {"identity": "fixture", "kind": "remoteSourceControl",
           "location": release["repositoryURL"], "state": release["state"]}
    for version in _OSV_NATIVE_LOCKFILE_FORMATS:
        original = json.dumps({"version": version, "pins": [pin]})
        lock.write_text(original, encoding="utf-8")
        for code in (0, 1, _OSV_DATABASE_UNAVAILABLE):
            advisory = [{"id": "TEST-1"}] if code == 1 else []
            data = json.dumps({"results": [{"packages": [{**package, "vulnerabilities": advisory}]}]})
            missing_db = code == _OSV_DATABASE_UNAVAILABLE
            stderr = b"could not load db for SwiftURL ecosystem: /private/cache" if missing_db else b""
            run.return_value = CompletedProcess([], code, stdout=data, stderr=stderr)
            result = scan(lock)
            command = run.call_args.args[0]
            assert "--offline" in command and Path(command[-1]) == lock.resolve()
            assert lock.read_text(encoding="utf-8") == original
            assert result["ran"] == (not missing_db)
            if result["ran"]:
                assert result["complete"] and result["packages"] == 1
                assert bool(result["matches"]) == bool(advisory)
            else:
                assert "Database SwiftURL offline" in result["reason"] and "/private/cache" not in result["reason"]


def _check_swift_incomplete(lock, release, run) -> None:
    from ios.swift_dependencies import main

    branch = {"package": "Branch", "repositoryURL": "https://github.com/example/branch",
              "state": {"branch": "main", "revision": "abcdef"}}
    revision = {**branch, "state": {"revision": "abcdef"}}
    results = {"results": [{"packages": [
        {"package": {"name": "release", "version": "1.0.0", "ecosystem": "SwiftURL"},
         "vulnerabilities": [{"id": "TEST-1"}]},
        {"package": {"name": "branch", "version": "", "ecosystem": "SwiftURL"}},
    ]}]}
    run.return_value = CompletedProcess([], 1, stdout=json.dumps(results))
    for pins, expected_matches in (([branch, revision], []), ([branch, release], ["TEST-1"])):
        lock.write_text(json.dumps({"version": 1, "object": {"pins": pins}}))
        with patch("sys.argv", ["swift_dependencies", str(lock)]), patch("builtins.print") as display:
            assert main() == 2
        result = json.loads(display.call_args.args[0])
        assert not result["complete"] and result["unchecked_pins"] >= 1
        assert result.get("packages", 0) == int(bool(expected_matches))
        assert [item for match in result.get("matches", []) for item in match["advisories"]] == expected_matches
