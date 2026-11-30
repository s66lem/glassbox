"""
Optional mitmproxy/mitmdump addon that emits Glassbox CaptureRecord JSONL.

Usage:
  mitmdump -q -s scripts/mitmproxy_addon.py \
    --set glassbox_out=data/captures/app/1.0.0/records.jsonl \
    --set glassbox_scenario=idle
"""

from __future__ import annotations

import base64
import datetime
import json
import time
import uuid
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from mitmproxy import ctx, http


class GlassboxAddon:
    def __init__(self) -> None:
        self._start_ms = int(time.time() * 1000)

    def load(self, loader: Any) -> None:
        loader.add_option(
            name="glassbox_out",
            typespec=str,
            default="records.jsonl",
            help="Path to output CaptureRecord JSONL file.",
        )
        loader.add_option(
            name="glassbox_scenario",
            typespec=str,
            default="default",
            help="Scenario label attached to emitted records.",
        )

    def response(self, flow: http.HTTPFlow) -> None:
        req = flow.request
        resp = flow.response
        parts = urlsplit(req.pretty_url)
        now_ms = int(time.time() * 1000)
        raw_body = req.raw_content or b""
        duration_ms = 0
        if req.timestamp_start and resp and resp.timestamp_end:
            duration_ms = max(0, int((resp.timestamp_end - req.timestamp_start) * 1000))

        record = {
            "id": str(uuid.uuid4()),
            "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "elapsedMs": max(0, now_ms - self._start_ms),
            "scenario": ctx.options.glassbox_scenario,
            "protocol": "https" if req.scheme == "https" else "http",
            "method": req.method.upper(),
            "url": req.pretty_url,
            "host": (parts.hostname or req.host or "").lower(),
            "port": parts.port or (443 if req.scheme == "https" else 80),
            "path": parts.path or "/",
            "query": parts.query or "",
            "requestHeaders": {k.lower(): v for k, v in req.headers.items()},
            "requestBodyBase64": base64.b64encode(raw_body[: 2 * 1024 * 1024]).decode("ascii"),
            "requestBodyBytes": len(raw_body),
            "responseStatus": resp.status_code if resp else None,
            "responseHeaders": {k.lower(): v for k, v in resp.headers.items()} if resp else {},
            "responseBodyBytes": len(resp.raw_content or b"") if resp else 0,
            "durationMs": duration_ms,
            "process": {"source": "mitmproxy"},
        }

        out_path = Path(ctx.options.glassbox_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        with out_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record) + "\n")


addons = [GlassboxAddon()]
