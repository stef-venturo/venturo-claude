"""Capture Flutter debug HTTP traffic through the local Dart VM Service."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import subprocess
import time
import urllib.parse
import urllib.request

from .mitm_capture import serialize_flow_record, url_in_scope


def discover_service(package_name: str, timeout: float = 30) -> str:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            result = subprocess.run(
                ["dns-sd", "-L", package_name, "_dartVmService._tcp", "local."],
                capture_output=True, timeout=min(2, max(.1, deadline - time.monotonic())),
            )
            output = result.stdout
        except subprocess.TimeoutExpired as exc:
            output = exc.stdout or b""
        text = output.decode("utf-8", errors="replace")
        port = re.search(r"can be reached at \S+:(\d+)", text)
        auth = re.search(r"(?:^|\s)authCode=([^\s]*)", text)
        if port and auth:
            code = urllib.parse.quote(auth[1].rstrip("/"), safe="=")
            return f"http://127.0.0.1:{port[1]}/" + (code + "/" if code else "")
        time.sleep(.2)
    raise RuntimeError("Dart VM Service belum tersedia. Gunakan build Flutter debug dan izinkan Local Network.")


def flatten_headers(headers: dict) -> dict:
    return {
        key: ", ".join(str(part) for part in value) if isinstance(value, list) else str(value)
        for key, value in headers.items()
    }


class IOSCapture:
    def __init__(self, service_url: str, domains: list[str], destination: Path):
        self.url = service_url
        self.domains = domains
        self.destination = destination
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        self.enabled = []
        self.seen = set()
        self.start_time = int(time.time() * 1_000_000)

    def rpc(self, method: str, **params) -> dict:
        query = urllib.parse.urlencode({
            key: str(value).lower() if isinstance(value, bool) else value
            for key, value in params.items()
        })
        with self.opener.open(self.url + method + "?" + query, timeout=5) as response:
            payload = json.load(response)
        if payload.get("error"):
            raise RuntimeError(f"Dart VM Service menolak {method}.")
        return payload["result"]

    def prepare(self):
        vm = self.rpc("getVM")
        for isolate in vm.get("isolates", []):
            isolate_id = isolate["id"]
            info = self.rpc("getIsolate", isolateId=isolate_id)
            if "ext.dart.io.getHttpProfile" not in info.get("extensionRPCs", []):
                continue
            state = self.rpc("ext.dart.io.httpEnableTimelineLogging", isolateId=isolate_id)
            previous = state.get("enabled", state.get("enable"))
            if previous is not True:
                self.rpc("ext.dart.io.httpEnableTimelineLogging", isolateId=isolate_id, enabled=True)
            self.enabled.append((isolate_id, previous is True))
        if not self.enabled:
            raise RuntimeError("Build aplikasi ini belum menyediakan HTTP profiler Flutter.")
        self.start_time = int(time.time() * 1_000_000)

    def poll(self):
        for isolate_id, _ in self.enabled:
            profile = self.rpc(
                "ext.dart.io.getHttpProfile", isolateId=isolate_id,
                updatedSince=self.start_time,
            )
            for request in profile.get("requests", []):
                key = (isolate_id, request["id"])
                response = request.get("response") or {}
                if (key in self.seen or not response.get("endTime")
                        or not url_in_scope(request.get("uri", ""), self.domains)
                        or request.get("startTime", 0) < self.start_time):
                    continue
                detail = self.rpc("ext.dart.io.getHttpProfileRequest", isolateId=isolate_id, id=request["id"])
                record = serialize_flow_record(
                    method=detail["method"], url=detail["uri"],
                    req_headers=flatten_headers((detail.get("request") or {}).get("headers") or {}),
                    req_body=bytes(detail.get("requestBody") or []).decode("utf-8", errors="replace"),
                    status_code=int(response["statusCode"]),
                    resp_headers=flatten_headers(response.get("headers") or {}),
                    resp_body=bytes(detail.get("responseBody") or []).decode("utf-8", errors="replace"),
                )
                record["capture_source"] = "dart-vm-service"
                request_headers = flatten_headers((detail.get("request") or {}).get("headers") or {})
                custom_auth = any(
                    key.lower() in ("x-access-token", "x-auth-token", "x-api-key") and value
                    for key, value in request_headers.items()
                )
                record["has_auth"] = record["has_auth"] or custom_auth
                record["req_headers"] = request_headers
                self.destination.parent.mkdir(parents=True, exist_ok=True)
                fd = os.open(self.destination, os.O_CREAT | os.O_APPEND | os.O_WRONLY, 0o600)
                with os.fdopen(fd, "a", encoding="utf-8") as output:
                    output.write(json.dumps(record, ensure_ascii=False) + "\n")
                self.seen.add(key)

    def close(self):
        failed = False
        for isolate_id, was_enabled in self.enabled:
            if not was_enabled:
                try:
                    self.rpc("ext.dart.io.httpEnableTimelineLogging", isolateId=isolate_id, enabled=False)
                except Exception:
                    failed = True
        self.enabled.clear()
        return not failed
