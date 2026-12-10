#!/usr/bin/env python3
"""Local stdio MCP Server for Stage-2 AI Tool-Use Pentest Reasoning (No. 2 & No. 3).

Exposes strictly scoped, zero-secret-leakage tools (`get_static_attack_surface`,
`list_captured_endpoints`, `inspect_endpoint_sample`, `http_repeater`,
`probe_firebase_bucket`, `test_deeplink_adb`) so an AI agent never writes exploit
code and never receives raw local tokens/keys.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any, Callable, Dict, List

from scanner.agent_tools import ScopedAgentToolbox
from setup_tools import configure_utf8_stdio

MCP_PROTOCOL_VERSION = "2024-11-05"

TOOL_SCHEMAS: List[dict] = [
    {
        "name": "get_static_attack_surface",
        "description": (
            "Ambil ringkasan permukaan serangan dari hasil static scan (report.json): "
            "temuan needs-dynamic/HIGH/MEDIUM, deeplink, exported components, dan Blutter API paths."
        ),
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "list_endpoints",
        "description": "Inventaris URL statis dalam scope dan endpoint runtime beserta sumber bukti. Kandidat path tanpa host dan route UI ditampilkan terpisah.",
        "inputSchema": {
            "type": "object",
            "properties": {"include_public": {"type": "boolean", "default": True}},
        },
    },
    {
        "name": "list_captured_endpoints",
        "description": (
            "Daftar endpoint API unik dalam allowed_domains yang terekam oleh mitmdump, "
            "lengkap dengan status code, query keys, dan field JSON (seluruh token otomatis disamarkan)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "include_public": {
                    "type": "boolean",
                    "description": "Sertakan endpoint tanpa has_auth (default: true).",
                }
            },
        },
    },
    {
        "name": "inspect_endpoint_sample",
        "description": (
            "Lihat contoh struktur request & response (sudah ter-redaksi) untuk satu pasangan method + path."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "method": {"type": "string", "description": "HTTP method, mis. GET atau POST."},
                "path": {"type": "string", "description": "Path endpoint, mis. /public/v1/me."},
            },
            "required": ["method", "path"],
        },
    },
    {
        "name": "http_repeater",
        "description": (
            "Kirim HTTP request ke target staging di dalam allowed_domains untuk menguji hipotesis IDOR, "
            "Broken Auth, atau parameter tampering. Token asli disuntikkan secara lokal lewat auth_slot."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "method": {"type": "string", "description": "Default GET."},
                "url": {"type": "string", "description": "URL penuh di dalam allowed_domains."},
                "auth_slot": {
                    "type": "string",
                    "enum": ["none", "token_a", "token_b", "captured"],
                    "description": "Slot kredensial lokal yang dipakai saat replay.",
                },
                "query_params": {"type": "object", "description": "Parameter query tambahan/ubah."},
                "json_body": {"description": "Body JSON opsional (butuh allow_write_replay=true untuk non-GET)."},
                "headers": {"type": "object", "description": "Header tambahan non-Authorization/Cookie."},
            },
            "required": ["url"],
        },
    },
    {
        "name": "probe_firebase_bucket",
        "description": (
            "Uji apakah Firebase RTDB (/.json) atau Storage bucket (/v0/b/<bucket>/o) dalam allowed_domains terbuka publik."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "bucket_or_url": {"type": "string", "description": "Host bucket atau URL Firebase."},
                "kind": {"type": "string", "enum": ["auto", "rtdb", "storage"]},
            },
            "required": ["bucket_or_url"],
        },
    },
    {
        "name": "test_deeplink_adb",
        "description": (
            "Panggil URI deeplink (http/https atau skema kustom di manifest) ke aplikasi target lewat ADB."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "uri": {"type": "string", "description": "URI deeplink valid untuk diuji di emulator."},
            },
            "required": ["uri"],
        },
    },
]


def _dispatch_tool(toolbox: ScopedAgentToolbox, name: str, args: Dict[str, Any]) -> dict:
    handlers: Dict[str, Callable[[Dict[str, Any]], dict]] = {
        "get_static_attack_surface": lambda _a: toolbox.get_static_attack_surface(),
        "list_endpoints": lambda a: toolbox.list_endpoints(
            include_public=bool(a.get("include_public", True))
        ),
        "list_captured_endpoints": lambda a: toolbox.list_captured_endpoints(
            include_public=bool(a.get("include_public", True))
        ),
        "inspect_endpoint_sample": lambda a: toolbox.inspect_endpoint_sample(
            method=str(a.get("method") or "GET"),
            path=str(a.get("path") or "/"),
        ),
        "http_repeater": lambda a: toolbox.http_repeater(
            method=str(a.get("method") or "GET"),
            url=str(a.get("url") or ""),
            auth_slot=str(a.get("auth_slot") or "none"),
            query_params=a.get("query_params") if isinstance(a.get("query_params"), dict) else None,
            json_body=a.get("json_body"),
            headers=a.get("headers") if isinstance(a.get("headers"), dict) else None,
        ),
        "probe_firebase_bucket": lambda a: toolbox.probe_firebase_bucket(
            bucket_or_url=str(a.get("bucket_or_url") or ""),
            kind=str(a.get("kind") or "auto"),
        ),
        "test_deeplink_adb": lambda a: toolbox.test_deeplink_adb(uri=str(a.get("uri") or "")),
    }
    fn = handlers.get(name)
    if not fn:
        raise KeyError(f"Tool tidak dikenal: {name}")
    return fn(args)


def handle_mcp_request(toolbox: ScopedAgentToolbox, req: dict) -> dict | None:
    """Process one JSON-RPC 2.0 MCP message and return response dict (None for notifications)."""
    method = req.get("method")
    req_id = req.get("id")
    params = req.get("params") or {}

    if method == "notifications/initialized" or req_id is None:
        return None
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "flutter-sec-mcp", "version": "1.0.0"},
            },
        }
    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOL_SCHEMAS}}
    if method == "tools/call":
        tool_name = str(params.get("name") or "")
        arguments = params.get("arguments") or {}
        if not isinstance(arguments, dict):
            arguments = {}
        try:
            payload = _dispatch_tool(toolbox, tool_name, arguments)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [
                        {"type": "text", "text": json.dumps(payload, indent=2, ensure_ascii=False)}
                    ],
                    "isError": False,
                },
            }
        except KeyError as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": str(exc)},
            }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": f"Error tool {tool_name}: {exc}"}],
                    "isError": True,
                },
            }

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method tidak didukung: {method}"},
    }


def main() -> int:
    configure_utf8_stdio()
    parser = argparse.ArgumentParser(
        description="Local stdio MCP Server untuk Stage-2 AI Pentest (Tool-Use Only, Ter-redaksi)."
    )
    parser.add_argument("-c", "--config", help="Path ke file JSON konfigurasi scope dynamic.")
    parser.add_argument("--allow-domain", action="append", default=[], help="Domain staging yang diizinkan.")
    parser.add_argument("--package", default="", help="Package / Bundle ID aplikasi staging.")
    parser.add_argument("--platform", default="android", choices=["android", "ios"])
    parser.add_argument("--traffic", help="Path ke captured_traffic.jsonl hasil mitmdump.")
    parser.add_argument("--static-report", help="Path ke report.json hasil static scan.")
    parser.add_argument("--allow-write-replay", action="store_true", help="Izinkan POST/PUT/DELETE di Repeater.")
    parser.add_argument("--insecure", action="store_true", help="Lewati verifikasi TLS (staging self-signed).")
    parser.add_argument(
        "--dump-context",
        nargs="?",
        const="-",
        default=None,
        help="Ekspor JSON Stage-2 ter-redaksi (stdout atau path file) tanpa menjalankan loop MCP stdio.",
    )
    args = parser.parse_args()

    cfg: dict = {}
    if args.config:
        cfg_path = Path(args.config).expanduser().resolve()
        if not cfg_path.exists():
            print(f"Error: file config tidak ditemukan: {cfg_path}", file=sys.stderr)
            return 1
        cfg = json.loads(cfg_path.read_text(encoding="utf-8"))

    allowed_domains = list(cfg.get("allowed_domains", [])) + list(args.allow_domain or [])
    if not allowed_domains:
        print(
            "Error: wajib mengisi --allow-domain atau allowed_domains di --config.",
            file=sys.stderr,
        )
        return 2

    traffic_raw = args.traffic or cfg.get("captured_traffic_jsonl")
    static_raw = args.static_report or cfg.get("static_report_json")
    toolbox = ScopedAgentToolbox(
        allowed_domains=allowed_domains,
        package_name=args.package or str(cfg.get("package_name", "")),
        platform=args.platform or str(cfg.get("platform", "android")),
        static_report_json=Path(static_raw).expanduser().resolve() if static_raw else None,
        captured_jsonl=Path(traffic_raw).expanduser().resolve() if traffic_raw else None,
        token_a=os.environ.get("SCAN_TOKEN_A") or str(cfg.get("token_a", "")),
        token_b=os.environ.get("SCAN_TOKEN_B") or str(cfg.get("token_b", "")),
        allow_write_replay=bool(args.allow_write_replay or cfg.get("allow_write_replay", False)),
        verify_tls=not args.insecure,
    )

    if args.dump_context is not None:
        ctx_text = json.dumps(toolbox.dump_sanitized_context(), indent=2, ensure_ascii=False)
        if args.dump_context == "-":
            print(ctx_text)
        else:
            dest = Path(args.dump_context).expanduser().resolve()
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(ctx_text + "\n", encoding="utf-8")
            print(f"Konteks Stage-2 ter-redaksi disimpan ke: {dest}")
        return 0

    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError:
            err_resp = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": "Parse error"},
            }
            sys.stdout.write(json.dumps(err_resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()
            continue

        resp = handle_mcp_request(toolbox, req)
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
