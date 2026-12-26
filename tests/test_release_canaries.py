"""One fictional request through three import paths to the actual HTML output."""

import json
import tempfile
import unittest
from html.parser import HTMLParser
from pathlib import Path

from wirescope.analyzer import analyze_recording
from wirescope.report import generate_html_report


class Assets(HTMLParser):
    def __init__(self):
        super().__init__()
        self.external = []

    def handle_starttag(self, tag, attrs):
        if tag in {"script", "link", "img", "iframe", "source"}:
            values = dict(attrs)
            where = values.get("src") or values.get("href") or ""
            if where.startswith(("http://", "https://", "//")):
                self.external.append(tag)


class ShareSafeCanaryTests(unittest.TestCase):
    def test_synthetic_har_cdp_proxy_do_not_publish_identifiers_or_external_assets(self):
        token, email, leaf = "TEST_ONLY_QUERY_1842", "qa@example.test", "synthetic-account-842"
        url = f"https://page.example.test/{leaf}?token={token}&mail={email}"
        for kind in ("har", "cdp", "proxy"):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                dst = root / "report.html"
                if kind == "har":
                    src = root / "sample.har"
                    data = {
                        "log": {"entries": [{"request": {"method": "GET", "url": url}, "response": {"status": 200}}]}
                    }
                elif kind == "cdp":
                    src = root / "sample.jsonl"
                    data = {
                        "type": "cdp_event",
                        "method": "Network.requestWillBeSent",
                        "params": {"requestId": "fixture", "timestamp": 1.0, "request": {"method": "GET", "url": url}},
                    }
                else:
                    src = root / "sample.jsonl"
                    data = {
                        "type": "proxy_request",
                        "mode": "http",
                        "method": "GET",
                        "target": url,
                        "ok": True,
                        "response": {"status": 200},
                        "headers": {"Authorization": token},
                    }
                src.write_text(json.dumps(data))
                report = analyze_recording(str(src), show_sensitive=True)
                self.assertEqual(len(report["requests"]), 1)
                self.assertIn(leaf, report["requests"][0]["url"])
                generate_html_report(report, str(dst), share_safe=True)
                page = dst.read_text()
                for marker in (token, email, leaf):
                    self.assertNotIn(marker, page)
                assets = Assets()
                assets.feed(page)
                self.assertEqual(assets.external, [])
