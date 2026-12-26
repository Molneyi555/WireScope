"""Generate a realistic but entirely invented, offline report."""
from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Tuple

from .analyzer import analyze_cdp_events
from .artifacts import atomic_write_text
from .report import generate_html_report


DEMO_SNAPSHOT_VERSION = 1


def demo_events() -> List[Dict[str, Any]]:
    """Eight invented browser requests; no capture file, socket or OS sensor."""
    host = "https://shop.example.test"
    # path, type, MIME, start ms, duration ms, transfer bytes, status, cached
    specs = [
        (host + "/", "Document", "text/html", 0, 115, 18_400, 200, False),
        (host + "/styles.css", "Stylesheet", "text/css", 120, 75, 12_500, 200, False),
        (host + "/app.js", "Script", "application/javascript", 125, 530, 465_000, 200, False),
        ("https://cdn.example.net/hero.webp", "Image", "image/webp", 145, 1480, 1_800_000, 200, False),
        (host + "/api/products?token=demo-only-secret", "Fetch", "application/json", 670, 240, 24_000, 200, False),
        (host + "/api/products?token=demo-only-secret", "Fetch", "application/json", 960, 220, 24_000, 200, False),
        (host + "/icons.svg", "Image", "image/svg+xml", 1160, 14, 0, 200, True),
        ("https://cdn.example.net/extra.js", "Script", "application/javascript", 182, 420, 540, 503, False),
    ]
    events: List[Dict[str, Any]] = [{"type": "session_start", "source": "synthetic-demo",
                                     "description": "Invented illustration; not a measurement.",
                                     "synthetic": True, "snapshot_version": DEMO_SNAPSHOT_VERSION}]
    timed = []
    for index, (url, kind, mime, offset, duration, size, status, cached) in enumerate(specs):
        rid = str(index + 1)
        start = 10 + offset / 1000
        end = start + duration / 1000
        response = {"status": status, "protocol": "h2", "mimeType": mime,
                    "fromDiskCache": cached, "remoteIPAddress": "192.0.2.10",
                    "securityDetails": {"protocol": "TLS 1.3"},
                    "timing": {"receiveHeadersEnd": round(duration * .7, 2)}}
        lifecycle: List[Tuple[float, str, Dict[str, Any]]] = [
            (start, "Network.requestWillBeSent", {
                "timestamp": start, "wallTime": 1767225600 + offset / 1000,
                "documentURL": host + "/", "type": kind,
                "request": {"url": url, "method": "GET", "headers": {"X-Demo": "invented"}}}),
            (start + duration * .7 / 1000, "Network.responseReceived", {"response": response}),
            (end, "Network.dataReceived", {"dataLength": max(0, size - 200)}),
            (end, "Network.loadingFinished", {"timestamp": end, "encodedDataLength": size}),
        ]
        for when, method, params in lifecycle:
            timed.append((when, {"type": "cdp_event", "method": method,
                                  "params": {"requestId": rid, **params}}))
    events.extend(event for _, event in sorted(timed, key=lambda pair: pair[0]))
    return events


def write_demo(output: str, *, output_format: str = "html") -> Path:
    """Write one new synthetic HTML or JSONL artifact without local observations."""
    if output_format not in ("html", "jsonl"):
        raise ValueError("Demo format must be html or jsonl.")
    destination = Path(output)
    if os.path.lexists(destination):
        raise FileExistsError("Demo destination already exists; choose a different --output.")
    # Keep temporary generation in the destination directory. A hard-link
    # publishes the complete private file atomically and never overwrites.
    with tempfile.TemporaryDirectory(prefix=".wirescope-demo-", dir=destination.parent) as td:
        staged = Path(td) / f"demo.{output_format}"
        events = demo_events()
        if output_format == "jsonl":
            atomic_write_text(staged, "".join(json.dumps(event, sort_keys=True, ensure_ascii=False) + "\n" for event in events))
        else:
            report = analyze_cdp_events(events)
            report["source_type"] = "synthetic-demo"
            report["source_metadata"] = dict(events[0])
            generate_html_report(report, str(staged), title="WireScope · Synthetic demo (not real traffic)", share_safe=True)
        os.link(staged, destination)
    return destination
