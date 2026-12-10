"""mitmdump addon & traffic capture serializer for scoped non-AI dynamic testing.

Run via mitmproxy:
    MITM_SCOPE_DOMAINS="staging-api.example.id" \
    MITM_CAPTURE_OUT="./output/dynamic/captured_traffic.jsonl" \
    mitmdump -p 8080 -s scanner/mitm_capture.py
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, List, Optional
from urllib.parse import urlparse


def normalize_domain_entry(raw: str) -> str:
    """Extract lowercase hostname without URL scheme, path, query, or port."""
    text = (raw or "").strip()
    if not text:
        return ""
    if "://" in text or "/" in text or "?" in text:
        host = urlparse(text if "://" in text else f"//{text}").hostname or ""
    else:
        host = text.rsplit(":", 1)[0] if text.count(":") == 1 else text
    return host.strip().strip(".").lower()


def parse_scope_domains(raw: str) -> List[str]:
    return [dom for dom in (normalize_domain_entry(d) for d in raw.split(",")) if dom]


def host_in_scope(host: str, allowed_domains: Iterable[str]) -> bool:
    """Return True iff host matches or is a subdomain of an allowed scope entry."""
    clean_host = normalize_domain_entry(host)
    if not clean_host:
        return False
    for domain in allowed_domains:
        clean_dom = normalize_domain_entry(domain)
        if not clean_dom:
            continue
        if clean_host == clean_dom or clean_host.endswith(f".{clean_dom}"):
            return True
    return False


def url_in_scope(url: str, allowed_domains: Iterable[str]) -> bool:
    parsed = urlparse(url)
    return host_in_scope(parsed.hostname or "", allowed_domains)


def should_bypass_tls_mitm(
    sni: Optional[str],
    server_host: Optional[str],
    allowed_domains: Iterable[str],
) -> bool:
    """Return True when a TLS handshake should pass through untouched (no MITM).

    Android Emulator `-http-proxy` forwards connections as `CONNECT <ip>:<port>` instead
    of `CONNECT <hostname>:<port>`, so mitmproxy's `--allow-hosts` misses target hosts
    behind IP addresses. Inspecting TLS ClientHello SNI inside the addon keeps
    out-of-scope services (Google Sign-In, Play Services, NetworkMonitor, CDNs)
    on their original certificates while still intercepting scoped domains.
    """
    domains = [d.strip().lower() for d in allowed_domains if d and d.strip()]
    if not domains:
        return False
    clean_sni = (sni or "").strip()
    if clean_sni:
        return not host_in_scope(clean_sni, domains)
    clean_srv = (server_host or "").strip()
    if clean_srv:
        return not host_in_scope(clean_srv, domains)
    return True


def serialize_flow_record(
    method: str,
    url: str,
    req_headers: dict,
    req_body: str,
    status_code: int,
    resp_headers: dict,
    resp_body: str,
) -> dict:
    """Normalize an HTTP transaction into JSON-serializable capture format."""
    parsed = urlparse(url)
    lower_req_h = {str(k).lower(): str(v) for k, v in req_headers.items()}
    lower_resp_h = {str(k).lower(): str(v) for k, v in resp_headers.items()}

    auth_header = lower_req_h.get("authorization", "")
    cookie_header = lower_req_h.get("cookie", "")

    return {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "method": method.upper(),
        "url": url,
        "host": parsed.hostname or "",
        "path": parsed.path or "/",
        "query": parsed.query or "",
        "has_auth": bool(auth_header or cookie_header),
        "authorization": auth_header,
        "cookie": cookie_header,
        "content_type": lower_req_h.get("content-type", ""),
        "req_body_preview": req_body[:500] if req_body else "",
        "status_code": status_code,
        "resp_headers": lower_resp_h,
        "resp_body_preview": resp_body[:1000] if resp_body else "",
    }


class MitmCaptureAddon:
    """mitmproxy addon that records ONLY traffic inside MITM_SCOPE_DOMAINS."""

    def __init__(
        self,
        allowed_domains: Optional[List[str]] = None,
        out_file: Optional[Path] = None,
    ) -> None:
        env_domains = os.environ.get("MITM_SCOPE_DOMAINS", "")
        env_out = os.environ.get("MITM_CAPTURE_OUT", "captured_traffic.jsonl")
        self.allowed_domains = allowed_domains if allowed_domains is not None else parse_scope_domains(env_domains)
        self.out_file = out_file if out_file is not None else Path(env_out)

    def tls_clienthello(self, data) -> None:  # pragma: no cover - requires mitmproxy runtime
        if not self.allowed_domains:
            return
        sni = getattr(getattr(data, "client_hello", None), "sni", None) or getattr(
            getattr(getattr(data, "context", None), "client", None), "sni", None
        )
        srv_addr = getattr(getattr(getattr(data, "context", None), "server", None), "address", None)
        srv_host = str(srv_addr[0]) if isinstance(srv_addr, (tuple, list)) and srv_addr else ""
        if should_bypass_tls_mitm(sni, srv_host, self.allowed_domains):
            data.ignore_connection = True

    def response(self, flow) -> None:  # pragma: no cover - requires mitmproxy runtime
        req = flow.request
        resp = flow.response
        if not req or not resp:
            return
        if not host_in_scope(req.pretty_host, self.allowed_domains):
            return

        req_text = ""
        resp_text = ""
        try:
            req_text = req.get_text(strict=False) or ""
        except Exception:
            pass
        try:
            resp_text = resp.get_text(strict=False) or ""
        except Exception:
            pass

        record = serialize_flow_record(
            method=req.method,
            url=req.pretty_url,
            req_headers=dict(req.headers),
            req_body=req_text,
            status_code=int(resp.status_code),
            resp_headers=dict(resp.headers),
            resp_body=resp_text,
        )
        self.out_file.parent.mkdir(parents=True, exist_ok=True)
        with self.out_file.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")


# Expose addon list only when executed by mitmdump
if os.environ.get("MITM_SCOPE_DOMAINS") is not None or "mitmproxy" in __import__("sys").modules:
    addons = [MitmCaptureAddon()]
