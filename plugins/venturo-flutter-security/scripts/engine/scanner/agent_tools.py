"""Sanitized Stage-2 Tool-Use layer for AI Pentest Reasoning (No. 2 & 3, Non-Code-Writing).

Every read/replay operation stays strictly inside configured `allowed_domains`,
redacts JWTs/API keys/cookies before returning output to the LLM, and injects
real credentials locally via `auth_slot` (`none` / `token_a` / `token_b` / `captured`).
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from .common import (
    FIREBASE_STORAGE_BUCKET_RE,
    JWT_RE,
    SENSITIVE_KEY_NAME_RE,
    redact_secret,
    sanitize_discovered_urls,
)
from .dynamic_scanner import _ID_IN_URL_RE, _http_request, load_captured_traffic
from .mitm_capture import host_in_scope, url_in_scope
from .tool_runners import find_executable, run_cmd

_INLINE_BEARER_RE = re.compile(r"(Bearer\s+)([A-Za-z0-9._-]{12,})", re.IGNORECASE)
_GOOGLE_APIKEY_RE = re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")
_SAFE_URI_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://[^\s\"'`;|&$<>\\]+$")

_SAFE_RESP_HEADERS = frozenset(
    {
        "content-type",
        "cache-control",
        "access-control-allow-origin",
        "access-control-allow-credentials",
        "x-powered-by",
        "server",
        "strict-transport-security",
        "content-security-policy",
        "x-ratelimit-limit",
        "x-ratelimit-remaining",
        "location",
    }
)


def redact_text_for_ai(text: str) -> str:
    """Mask JWTs, Bearer secrets, and Google API keys before returning text to an LLM."""
    if not text:
        return ""
    masked = JWT_RE.sub(lambda m: redact_secret(m.group(0)), text)
    masked = _INLINE_BEARER_RE.sub(
        lambda m: f"{m.group(1)}{redact_secret(m.group(2))}",
        masked,
    )
    masked = _GOOGLE_APIKEY_RE.sub(lambda m: redact_secret(m.group(0)), masked)
    return masked


def redact_json_for_ai(obj: Any, *, key_hint: str = "") -> Any:
    """Recursively mask sensitive fields while keeping schema, types, and path IDs visible."""
    if isinstance(obj, dict):
        return {
            str(k): (
                "<REDACTED>"
                if SENSITIVE_KEY_NAME_RE.search(str(k).strip()) and str(v).strip()
                else redact_json_for_ai(v, key_hint=str(k))
            )
            for k, v in obj.items()
        }
    if isinstance(obj, list):
        return [redact_json_for_ai(item, key_hint=key_hint) for item in obj[:15]]
    if isinstance(obj, str):
        if key_hint and SENSITIVE_KEY_NAME_RE.search(key_hint.strip()) and obj.strip():
            return "<REDACTED>"
        return redact_text_for_ai(obj)
    return obj


def _try_parse_json(raw: str) -> Optional[Any]:
    txt = (raw or "").strip()
    if not txt or txt[0] not in ("{", "["):
        return None
    try:
        return json.loads(txt)
    except json.JSONDecodeError:
        return None


def _extract_json_keys(parsed: Any) -> List[str]:
    if isinstance(parsed, dict):
        return sorted(str(k) for k in parsed.keys())
    if isinstance(parsed, list) and parsed and isinstance(parsed[0], dict):
        return sorted(f"[]{k}" for k in parsed[0].keys())
    return []


class ScopedAgentToolbox:
    """Deterministic tool-calling surface for Stage-2 AI security reasoning (Zero raw secret leakage)."""

    def __init__(
        self,
        *,
        allowed_domains: List[str],
        package_name: str = "",
        platform: str = "android",
        static_report_json: Optional[Path] = None,
        captured_jsonl: Optional[Path] = None,
        token_a: Optional[str] = None,
        token_b: Optional[str] = None,
        allow_write_replay: bool = False,
        verify_tls: bool = True,
        http_requester: Optional[
            Callable[[str, str, Optional[Dict[str, str]], Optional[bytes], int, bool], Tuple[int, Dict[str, str], str]]
        ] = None,
    ) -> None:
        if not allowed_domains:
            raise ValueError("allowed_domains wajib diisi sebagai pengaman scope Stage-2 Agent.")
        self.allowed_domains = [d.strip() for d in allowed_domains if d.strip()]
        self.package_name = package_name
        self.platform = platform
        self.static_report_json = static_report_json
        self.captured_jsonl = captured_jsonl
        self.token_a = (token_a or "").strip()
        self.token_b = (token_b or "").strip()
        self.allow_write_replay = allow_write_replay
        self.verify_tls = verify_tls
        self._http = http_requester or _http_request

    def _load_static_data(self) -> dict:
        if self.static_report_json and self.static_report_json.exists():
            try:
                return json.loads(self.static_report_json.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                return {}
        return {}

    def _load_scoped_traffic(self) -> List[dict]:
        if self.captured_jsonl and self.captured_jsonl.exists():
            return load_captured_traffic(self.captured_jsonl, self.allowed_domains)
        return []

    def _resolve_auth_header(self, auth_slot: str) -> Tuple[Optional[str], Optional[str]]:
        slot = (auth_slot or "none").strip().lower()
        if slot == "none":
            return None, None
        raw = ""
        if slot == "token_a":
            raw = self.token_a
        elif slot == "token_b":
            raw = self.token_b
        elif slot == "captured":
            for rec in self._load_scoped_traffic():
                cand = str(rec.get("authorization", "")).strip()
                if cand:
                    raw = cand
                    break
        else:
            return None, f"auth_slot tidak dikenal: {auth_slot} (gunakan none|token_a|token_b|captured)"
        if not raw:
            return None, f"Kredensial lokal untuk auth_slot='{slot}' belum tersedia di environment/config."
        header_val = raw if raw.lower().startswith("bearer ") else f"Bearer {raw}"
        return header_val, None

    def get_static_attack_surface(self) -> dict:
        """Return sanitized static findings needing runtime checks, deeplinks, components, and API paths."""
        s_data = self._load_static_data()
        if not s_data:
            return {
                "available": False,
                "package_name": self.package_name,
                "allowed_domains": self.allowed_domains,
                "note": "static_report_json tidak tersedia atau kosong.",
            }

        meta = s_data.get("metadata") or {}
        blutter = meta.get("blutter_summary") or meta.get("ios_dart_summary") or {}
        findings_out = []
        for f in s_data.get("findings") or []:
            rid = str(f.get("rule_id") or "")
            sev = str(f.get("severity") or "")
            # Focus Stage 2 on actionable / needs-dynamic attack surface items (skip noise)
            if sev in ("HIGH", "MEDIUM") or any(
                k in rid for k in ("FIREBASE", "WEBVIEW", "DEEPLINK", "EXPORTED", "PINNING", "NSC")
            ):
                findings_out.append(
                    {
                        "rule_id": rid,
                        "severity": sev,
                        "title": str(f.get("title") or ""),
                        "location": str(f.get("location") or ""),
                        "masvs": str(f.get("masvs") or ""),
                        "evidence": redact_text_for_ai(str(f.get("evidence") or ""))[:300],
                    }
                )

        scoped_urls = sanitize_discovered_urls(
            u for u in (s_data.get("discovered_urls") or []) if url_in_scope(u, self.allowed_domains)
        )
        return {
            "available": True,
            "package_name": str(s_data.get("package_name") or self.package_name),
            "version": str(s_data.get("version") or ""),
            "allowed_domains": self.allowed_domains,
            "deeplinks": list(meta.get("deep_links") or []),
            "exported_components": list(meta.get("exported_components") or [])[:25],
            "needs_dynamic_findings": findings_out[:30],
            "scoped_discovered_urls": scoped_urls[:40],
            "blutter_api_paths": list(blutter.get("api_paths") or [])[:40],
            "blutter_app_routes": list(blutter.get("app_routes") or [])[:40],
        }

    def list_captured_endpoints(self, include_public: bool = True) -> dict:
        """List deduplicated captured endpoints and JSON schemas with ALL tokens redacted."""
        records = self._load_scoped_traffic()
        grouped: Dict[Tuple[str, str, str], dict] = {}
        for rec in records:
            has_auth = bool(rec.get("has_auth"))
            if not include_public and not has_auth:
                continue
            method = str(rec.get("method") or "GET").upper()
            path = str(rec.get("path") or "/")
            url = str(rec.get("url") or "")
            host = (urlparse(url).netloc or "").lower()
            key = (host, method, path)
            entry = grouped.setdefault(
                key,
                {
                    "host": host,
                    "method": method,
                    "path": path,
                    "sample_url": url.split("?")[0],
                    "has_auth": False,
                    "has_id_in_path": bool(_ID_IN_URL_RE.search(url)),
                    "statuses": set(),
                    "query_keys": set(),
                    "req_json_keys": set(),
                    "resp_json_keys": set(),
                    "count": 0,
                },
            )
            entry["count"] += 1
            if has_auth:
                entry["has_auth"] = True
            if rec.get("status_code"):
                entry["statuses"].add(int(rec["status_code"]))
            for qk, _ in parse_qsl(urlparse(url).query, keep_blank_values=True):
                entry["query_keys"].add(qk)
            req_parsed = _try_parse_json(str(rec.get("req_body_preview") or ""))
            resp_parsed = _try_parse_json(str(rec.get("resp_body_preview") or ""))
            entry["req_json_keys"].update(_extract_json_keys(req_parsed))
            entry["resp_json_keys"].update(_extract_json_keys(resp_parsed))

        items = []
        for _, v in sorted(grouped.items()):
            items.append(
                {
                    "host": v["host"],
                    "method": v["method"],
                    "path": v["path"],
                    "sample_url": v["sample_url"],
                    "has_auth": v["has_auth"],
                    "has_id_in_path": v["has_id_in_path"],
                    "statuses": sorted(v["statuses"]),
                    "query_keys": sorted(v["query_keys"]),
                    "req_json_keys": sorted(v["req_json_keys"]),
                    "resp_json_keys": sorted(v["resp_json_keys"]),
                    "hit_count": v["count"],
                }
            )
        return {
            "total_captured_in_scope": len(records),
            "unique_endpoints": len(items),
            "auth_slots_configured": {
                "token_a": bool(self.token_a),
                "token_b": bool(self.token_b),
                "captured": any(bool(r.get("authorization")) for r in records),
            },
            "endpoints": items,
        }

    def list_endpoints(self, include_public: bool = True) -> dict:
        """Combine scoped static URLs and observed HTTP endpoints with provenance."""
        captured = self.list_captured_endpoints(include_public=include_public)
        items = []
        observed = {}
        for row in captured["endpoints"]:
            item = {**row, "sources": ["runtime"], "evidence": "observed"}
            items.append(item)
            observed.setdefault((row["host"], row["path"]), []).append(item)

        static = self._load_static_data()
        urls = sanitize_discovered_urls(
            u for u in static.get("discovered_urls", [])
            if url_in_scope(u, self.allowed_domains)
        )
        seen = set()
        for url in sorted(urls):
            parsed = urlparse(url)
            key = (parsed.netloc.lower(), parsed.path or "/")
            if key in seen:
                continue
            seen.add(key)
            matches = observed.get(key, [])
            if matches:
                for item in matches:
                    item["sources"].append("static")
            else:
                items.append({
                    "host": key[0], "path": key[1], "method": None,
                    "has_auth": None, "statuses": [], "hit_count": 0,
                    "sources": ["static"], "evidence": "candidate",
                })
        meta = static.get("metadata") or {}
        dart = meta.get("blutter_summary") or meta.get("ios_dart_summary") or {}
        return {
            "endpoints": sorted(items, key=lambda item: (item["host"], item["path"], item["method"] or "")),
            "unique_endpoints": len(items),
            "total_captured_in_scope": captured["total_captured_in_scope"],
            "unresolved_api_paths": sorted(set(dart.get("api_paths") or [])),
            "app_routes": sorted(set(dart.get("app_routes") or [])),
            "note": "Static paths require host attribution. Static-only methods and authentication are unknown.",
        }

    def inspect_endpoint_sample(self, method: str, path: str) -> dict:
        """Return a sanitized sample request/response for one captured (method, path)."""
        target_m = (method or "GET").upper().strip()
        target_p = (path or "/").strip()
        for rec in self._load_scoped_traffic():
            if str(rec.get("method", "")).upper() == target_m and str(rec.get("path", "")) == target_p:
                url = str(rec.get("url") or "")
                parsed = urlparse(url)
                clean_query = [
                    (k, "<REDACTED>" if SENSITIVE_KEY_NAME_RE.search(k) else v)
                    for k, v in parse_qsl(parsed.query, keep_blank_values=True)
                ]
                req_raw = str(rec.get("req_body_preview") or "")
                resp_raw = str(rec.get("resp_body_preview") or "")
                req_json = _try_parse_json(req_raw)
                resp_json = _try_parse_json(resp_raw)
                return {
                    "found": True,
                    "method": target_m,
                    "url": urlunparse(parsed._replace(query=urlencode(clean_query))),
                    "has_auth": bool(rec.get("has_auth")),
                    "status_code": int(rec.get("status_code") or 0),
                    "req_body": redact_json_for_ai(req_json) if req_json is not None else redact_text_for_ai(req_raw),
                    "resp_headers": {
                        k: v
                        for k, v in (rec.get("resp_headers") or {}).items()
                        if str(k).lower() in _SAFE_RESP_HEADERS
                    },
                    "resp_body": (
                        redact_json_for_ai(resp_json) if resp_json is not None else redact_text_for_ai(resp_raw)
                    ),
                }
        return {"found": False, "error": f"Tidak ada rekaman trafik untuk {target_m} {target_p}"}

    def http_repeater(
        self,
        *,
        method: str,
        url: str,
        auth_slot: str = "none",
        query_params: Optional[Dict[str, str]] = None,
        json_body: Optional[Any] = None,
        headers: Optional[Dict[str, str]] = None,
    ) -> dict:
        """Scoped HTTP Repeater (Fokus No. 3): injects local auth_slot token without exposing it to AI."""
        clean_method = (method or "GET").upper().strip()
        if clean_method not in ("GET", "HEAD") and not self.allow_write_replay:
            return {
                "ok": False,
                "error": (
                    f"Method {clean_method} diblokir karena allow_write_replay=False. "
                    "Hanya GET/HEAD yang diizinkan di mode aman ini."
                ),
            }

        target_url = (url or "").strip()
        if not target_url or not url_in_scope(target_url, self.allowed_domains):
            return {
                "ok": False,
                "error": f"Diblokir scope guard: URL '{target_url}' berada di luar allowed_domains {self.allowed_domains}.",
            }

        if query_params:
            parsed = urlparse(target_url)
            merged_q = dict(parse_qsl(parsed.query, keep_blank_values=True))
            merged_q.update({str(k): str(v) for k, v in query_params.items()})
            target_url = urlunparse(parsed._replace(query=urlencode(merged_q)))
            if not url_in_scope(target_url, self.allowed_domains):
                return {"ok": False, "error": "URL setelah query merge keluar dari allowed_domains."}

        req_headers: Dict[str, str] = {}
        if headers:
            for k, v in headers.items():
                if str(k).lower() in ("authorization", "cookie"):
                    continue
                req_headers[str(k)] = str(v)

        auth_val, auth_err = self._resolve_auth_header(auth_slot)
        if auth_err:
            return {"ok": False, "error": auth_err}
        if auth_val:
            req_headers["Authorization"] = auth_val

        body_bytes: Optional[bytes] = None
        if json_body is not None:
            req_headers.setdefault("Content-Type", "application/json")
            body_bytes = json.dumps(json_body).encode("utf-8")

        status, resp_h, resp_body = self._http(
            clean_method,
            target_url,
            req_headers,
            body_bytes,
            12,
            self.verify_tls,
        )
        parsed_resp = _try_parse_json(resp_body)
        sanitized_body = (
            redact_json_for_ai(parsed_resp)
            if parsed_resp is not None
            else redact_text_for_ai(resp_body[:4000])
        )
        return {
            "ok": status > 0,
            "method": clean_method,
            "url_tested": redact_text_for_ai(target_url),
            "auth_slot_used": auth_slot,
            "status_code": status,
            "resp_headers": {
                k: v for k, v in resp_h.items() if k.lower() in _SAFE_RESP_HEADERS
            },
            "body": sanitized_body,
        }

    def probe_firebase_bucket(self, bucket_or_url: str, kind: str = "auto") -> dict:
        """Probe Firebase RTDB (/.json) or Firebase Storage (/v0/b/<bucket>/o) within allowed_domains."""
        raw = (bucket_or_url or "").strip()
        if not raw:
            return {"ok": False, "error": "Parameter bucket_or_url wajib diisi."}

        parsed = urlparse(raw if "://" in raw else f"https://{raw}")
        host = (parsed.hostname or "").lower()
        if not host or not host_in_scope(host, self.allowed_domains):
            return {
                "ok": False,
                "error": f"Diblokir scope guard: host '{host}' di luar allowed_domains {self.allowed_domains}.",
            }

        is_rtdb = kind == "rtdb" or (kind == "auto" and ("firebaseio.com" in host or "firebasedatabase.app" in host))
        if is_rtdb:
            base = f"https://{host}{parsed.path}".rstrip("/")
            status, _, body = self._http("GET", f"{base}/.json", {}, None, 12, self.verify_tls)
            is_open = status == 200 and "permission denied" not in body.lower() and body.strip().startswith("{")
            return {
                "ok": True,
                "kind": "rtdb",
                "target": f"{base}/.json",
                "status_code": status,
                "publicly_readable": is_open,
                "body_preview": redact_text_for_ai(body[:1000]),
            }

        bm = FIREBASE_STORAGE_BUCKET_RE.search(host)
        bucket = bm.group(1).lower() if bm else host
        test_url = f"https://firebasestorage.googleapis.com/v0/b/{bucket}/o?maxResults=5"
        status, _, body = self._http("GET", test_url, {}, None, 12, self.verify_tls)
        is_open = status == 200 and ('"items"' in body or '"prefixes"' in body)
        return {
            "ok": True,
            "kind": "storage",
            "bucket": bucket,
            "status_code": status,
            "publicly_listable": is_open,
            "body_preview": redact_text_for_ai(body[:1000]),
        }

    def test_deeplink_adb(self, uri: str) -> dict:
        """Safely invoke a validated URI intent via ADB on the target Android package (Fokus No. 2)."""
        clean_uri = (uri or "").strip()
        if not _SAFE_URI_RE.match(clean_uri):
            return {"ok": False, "error": "URI deeplink tidak valid atau mengandung karakter terlarang."}
        scheme = urlparse(clean_uri).scheme.lower()
        s_data = self._load_static_data()
        allowed_schemes = {"http", "https"}
        for dl in (s_data.get("metadata") or {}).get("deep_links") or []:
            dl_scheme = str(dl).split("://")[0].strip().lower()
            if dl_scheme:
                allowed_schemes.add(dl_scheme)
        if scheme not in allowed_schemes:
            return {
                "ok": False,
                "error": f"Skema '{scheme}' tidak ada dalam daftar skema manifest yang diizinkan ({sorted(allowed_schemes)}).",
            }

        adb_bin = find_executable("adb")
        if not adb_bin:
            return {"ok": False, "error": "adb tidak ditemukan di environment lokal."}

        cmd = [adb_bin, "shell", "am", "start", "-W", "-a", "android.intent.action.VIEW", "-d", clean_uri]
        if self.package_name:
            cmd.append(self.package_name)
        rc, out, err = run_cmd(cmd, timeout=15)
        return {
            "ok": rc == 0,
            "uri": clean_uri,
            "package": self.package_name,
            "exit_code": rc,
            "stdout": out.strip()[:1000],
            "stderr": err.strip()[:500],
        }

    def dump_sanitized_context(self) -> dict:
        """Produce a complete Stage-1 -> Stage-2 sanitized JSON brief (zero raw tokens)."""
        return {
            "target": {
                "package_name": self.package_name,
                "platform": self.platform,
                "allowed_domains": self.allowed_domains,
                "allow_write_replay": self.allow_write_replay,
            },
            "static_attack_surface": self.get_static_attack_surface(),
            "captured_endpoints": self.list_captured_endpoints(include_public=True),
        }
