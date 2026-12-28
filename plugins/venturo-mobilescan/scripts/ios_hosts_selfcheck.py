"""IPA CLI regression coverage for template hosts and IP literals."""
from collections.abc import Callable
from pathlib import Path

ScanFixture = Callable[[Path, str, bool], tuple[str, dict, str]]


def check_ios_hosts(ipa: Path, scan: ScanFixture) -> None:
    _check_template_hosts(ipa, scan)
    _check_ip_hosts(ipa, scan)
    _check_routes(ipa, scan)
    _check_cleartext(ipa, scan)
    _check_dart_evidence(ipa, scan)
    _check_route_boundaries(ipa, scan)


def _check_template_hosts(ipa: Path, scan: ScanFixture) -> None:
    for flutter in (False, True):
        for host, auth in (
            ("{tenant}.app.id", True),
            ("api-{env}.app.id", True),
            ("{env}-api.app.id", True),
            ("api.{env}.app.id", True),
            ("{tenant}.mixpanel.com", False),
            ("api-{env}.mixpanel.com", False),
            ("{tenant}.{domain}", False),
        ):
            url = f"https://{host}/auth/login"
            out, report, html = scan(ipa, url, flutter)
            assert report["endpoints"]["hosts"] == []
            assert (report["context"]["level"] == "high") == auth, report["context"]
            assert ("pinning &amp; secure storage DIHARAPKAN" in html) == auth
            assert host not in out + html and "/auth/login" not in out + html


def _check_ip_hosts(ipa: Path, scan: ScanFixture) -> None:
    for flutter in (False, True):
        for url, expected, auth in (
            ("https://192.0.2.1/status", ["192.0.2.1"], False),
            ("https://fixture-user@192.0.2.1:8443/auth/login?view=fixture-query", ["192.0.2.1"], True),
            ("https://192.0.2.999/auth/login", [], False),
            ("https://192.0.2.1:", [], False),
            ("https://192.0.2.1:0/status", [], False),
            ("https://192.0.2.1:65536/status", [], False),
            ("https://192.0.2.1:65535/status", ["192.0.2.1"], False),
            ("https://127.0.0.1/status", [], False),
            ("https://[2001:db8::a]", ["2001:db8::a"], False),
            ("(https://[2001:db8::a])", ["2001:db8::a"], False),
            ("https://[2001:db8::a]:8443/status", ["2001:db8::a"], False),
            ("https://fixture-user@[2001:db8::a]:8443/auth/login?view=fixture-query", ["2001:db8::a"], True),
            ("https://[2001:db8::a]:", [], False),
            ("https://[2001:db8::a]:bad/auth/login", [], False),
            ("https://[2001:db8::a/status", [], False),
            ("https://[2001:db8::a]junk:8443/status", [], False),
            ("https://[v1.foo]/status", [], False),
            ("https://[::1]", [], False),
            ("https://192.0.2.1/status\0https://api-{env}.mixpanel.com/auth/login", ["192.0.2.1"], False),
            ("https://[2001:db8::a]/status\0https://api.{env}.app.id/auth/login", ["2001:db8::a"], True),
        ):
            out, report, html = scan(ipa, url, flutter)
            assert report["endpoints"] == {"hosts": expected, "path_count": int(auth),
                                           "path_source": "Dart" if flutter else "native"}, (url, report["endpoints"])
            assert (report["context"]["level"] == "high") == auth, (url, report["context"])
            host_spans = "".join(f'<span class="ep-host">{host}</span>' for host in expected)
            assert (f"<p>Host: {host_spans}</p>" in html) == bool(expected)
            assert all(part not in out + html for part in ("fixture-user", ":8443", "/auth/login", "fixture-query"))


def _check_routes(ipa: Path, scan: ScanFixture) -> None:
    auth_paths = ("/signin", "/token", "/authenticate", "/authorize", "/authentication", "/loginuser",
                  "/loginUser", "/login_with_otp",
                  "/auth-token", "/api/login.php", "/oauth/callback.html")
    assets = ("/assets/login/banner.png", "/assets/authorize/icon.SVG", "/api/auth/login.js")
    for flutter in (False, True):
        for path in (*auth_paths, "/author", "/authors", "/api/author", "/login-banner.png"):
            out, report, page = scan(ipa, "https://github-login.fixture.dev" + path, flutter)
            assert report["endpoints"]["hosts"] == ["github-login.fixture.dev"]
            assert (report["context"]["level"] == "high") == (path in auth_paths), path
            assert "github-login.fixture.dev" + path not in out + page
        urls = "\0".join("https://github-login.fixture.dev" + path for path in assets)
        if flutter:
            urls = "\0".join((urls, *assets))
        _, report, _ = scan(ipa, urls, flutter)
        assert report["context"]["level"] != "high" and report["endpoints"]["path_count"] == 0
        urls = "https://m.facebook.com/{tenant:id}/auth/login\0https://api.mixpanel.com/{id:123}/signin"
        _, report, _ = scan(ipa, urls, flutter)
        assert report["context"]["level"] != "high" and report["endpoints"]["path_count"] == 0
        urls = "https://[2001:db8::a]/auth/login\0https://[2001:0db8:0:0:0:0:0:a]/auth/login"
        _, report, _ = scan(ipa, urls, flutter)
        assert report["endpoints"]["hosts"] == ["2001:db8::a"] and report["endpoints"]["path_count"] == 1


def _check_cleartext(ipa: Path, scan: ScanFixture) -> None:
    valid = ("http://192.0.2.1/login,http://[2001:db8::1]:8080/auth/login\0http://10.0.2.2/login"
             "\0http://api.fixture.dev%s\0http://192.168.1.5%s\0http://api-objc.fixture.dev%@")
    invalid = "\0".join(f"http://{host}/login" for host in (
        "0.0.0.0", "[::]", "[::1]", "127.0.0.1", "api.fixture.dev:bad", "api.fixture.dev:0",
        "api.fixture.dev:99999", "[2001:db8::a]:", "192.0.2.999",
        "api%s.fixture.dev", "api.fixture.dev%2f"))
    invalid += "\0http://api.fixture.dev.%s\0http://api.fixture.dev.%@\0http://127.0.0.1%s"
    for flutter in (False, True):
        out, report, page = scan(ipa, valid, flutter)
        finding, = [f for f in report["findings"] if f["rule_id"] == "NET-CLEARTEXT-URL"]
        assert finding["evidence"] == "10.0.2.2, 192.0.2.1, 192.168.1.5, 2001:db8::1, api-objc.fixture.dev, api.fixture.dev"
        assert finding["severity"] == "low"
        assert "/auth/login" not in out + page and ":8080" not in out + page
        _, report, _ = scan(ipa, invalid, flutter)
        assert not report["endpoints"]["hosts"] and report["context"]["level"] != "high"
        assert not any(f["rule_id"] == "NET-CLEARTEXT-URL" for f in report["findings"])


def _check_dart_evidence(ipa: Path, scan: ScanFixture) -> None:
    from facts import MAX_ENDPOINTS

    for path in ("/authorize", "/authentication", "/loginuser"):
        out, report, page = scan(ipa, path, True)
        assert report["context"]["level"] == "high", path
        assert report["endpoints"] == {"hosts": [], "path_count": 1, "path_source": "Dart"}
        assert path not in out + page

    routes = [f"/api/v1/fixture{i}" for i in range(MAX_ENDPOINTS + 1)] + ["/auth/login"]
    out, report, page = scan(ipa, "\0".join(routes), True)
    assert report["context"]["level"] == "high" and report["endpoints"]["path_count"] == len(routes)
    assert all(path not in out + page for path in routes)
    for text in ("CertificatePinningError", "setTrustedCertificatesBytes"):
        _, report, _ = scan(ipa, text, True)
        assert next(c for c in report["controls"] if c["id"] == "pinning")["state"] == "unknown"
    _, report, page = scan(ipa, "", True)
    assert not report["scan_meta"]["dart"]["ran"] and report["summary"]["rasp"] is None
    assert "Tidak ada sinyal RASP" not in page


def _check_route_boundaries(ipa: Path, scan: ScanFixture) -> None:
    lines = ["https://m.facebook.com/{tenant: id}/auth/login", "/api/query?return=/auth/login",
             "/auth+callback", "/api/users/1/", "https://app.fixture.dev/api/users/1/"]
    _, report, _ = scan(ipa, "\0".join(lines), True)
    assert report["context"]["level"] != "high" and report["endpoints"]["path_count"] == 2
    _, report, _ = scan(ipa, "http://www.w3.org.fixture.dev/login", False)
    assert any(f["rule_id"] == "NET-CLEARTEXT-URL" for f in report["findings"])

    callback = "https://id.fixture.dev/authorize?redirect_uri=http://app.fixture.dev/callback"
    out, report, page = scan(ipa, callback, True)
    assert report["endpoints"]["hosts"] == ["id.fixture.dev"]
    assert any(f["rule_id"] == "NET-CLEARTEXT-URL" and f["evidence"] == "app.fixture.dev"
               for f in report["findings"])
    assert "redirect_uri" not in out + page and "/callback" not in out + page

    base = "http://api.fixture.dev"
    for suffix in (r"\n", r'\"}', '`', "|", "^"):
        url = base + suffix
        _, report, _ = scan(ipa, url, True)
        assert any(f["rule_id"] == "NET-CLEARTEXT-URL" and f["evidence"] == "api.fixture.dev"
                   for f in report["findings"])
