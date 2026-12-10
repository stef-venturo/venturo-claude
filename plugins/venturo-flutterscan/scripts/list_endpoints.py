#!/usr/bin/env python3
"""list_endpoints.py — peta endpoint STATIS (dari APK) untuk laporan.

Path kandidat berasal dari RE Blutter / string libapp.so. Method & auth tidak terlihat
dari analisis statis, jadi ditandai '?' / 'unknown'. Dedup per template jalur: segmen
angka/hash/uuid disamakan (/users/123 == /users/456 == /users/{id}). Sumber
library/dokumentasi (*.dart, *.html, ...) disaring. Deterministik, stdlib saja.

  python3 list_endpoints.py --selfcheck
"""
from __future__ import annotations

import re
import sys

# segmen "variabel" → disamakan jadi {id} supaya /users/123 == /users/{id}
_NUM = re.compile(r"^\d+$")
_HEX = re.compile(r"^[0-9a-fA-F]{8,}$")                       # hash/token-ish
_UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-", re.I)  # awal uuid
# endpoint statis yang jelas BUKAN API backend (sumber library / dokumentasi)
_NOISE_EXT = re.compile(r"\.(dart|html?|js|css|png|jpe?g|svg|md|txt)$", re.I)
MAX_EXAMPLES = 3


def normalize_path(path: str) -> str:
    """Path → template: segmen angka/hash/uuid jadi {id}; buang query & fragment; paksa leading '/'."""
    path = (path or "").split("?")[0].split("#")[0]
    segs = ["{id}" if (_NUM.match(s) or _HEX.match(s) or _UUID.match(s)) else s
            for s in path.split("/") if s]
    return "/" + "/".join(segs) if segs else "/"


def map_for_report(static_paths: list[str] | None, hosts: list[str] | None = None) -> dict:
    """Peta endpoint untuk laporan (doc['endpoints']['map']): satu baris per template jalur."""
    examples: dict[str, set[str]] = {}
    for raw in static_paths or []:
        if not _NOISE_EXT.search(raw):
            examples.setdefault(normalize_path(raw), set()).add(raw)
    endpoints = [{"method": "?", "path": p, "source": "static", "auth": "unknown",
                  "examples": sorted(ex)[:MAX_EXAMPLES]}
                 for p, ex in sorted(examples.items())]
    return {"endpoints": endpoints, "static_hosts": sorted(hosts or []),
            "counts": {"total": len(endpoints), "static_only": len(endpoints)}}


def _selfcheck() -> None:
    assert normalize_path("/users/123") == "/users/{id}"
    assert normalize_path("/users/123/orders/456") == "/users/{id}/orders/{id}"
    assert normalize_path("/api/v1/login?x=1#f") == "/api/v1/login"
    assert normalize_path("/a/9f8e7d6c5b4a3210/x") == "/a/{id}/x"       # hex panjang
    assert normalize_path("api/v1/login") == "/api/v1/login"            # leading slash dipaksa
    assert normalize_path("/") == "/"
    m = map_for_report(["/users/1", "/users/2", "/only/static", "lib/main.dart"], ["b.x", "a.x"])
    assert [e["path"] for e in m["endpoints"]] == ["/only/static", "/users/{id}"], m  # dedup + buang *.dart
    assert m["endpoints"][1]["examples"] == ["/users/1", "/users/2"]
    assert m["counts"] == {"total": 2, "static_only": 2} and m["static_hosts"] == ["a.x", "b.x"]
    assert map_for_report(None)["endpoints"] == []
    print("list_endpoints selfcheck OK")


if __name__ == "__main__":
    if "--selfcheck" in sys.argv:
        _selfcheck()
    else:
        print(__doc__)
