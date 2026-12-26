"""Verify the bundled demo stays deterministic and matches the actual analyzer."""

import json
import re
import tempfile
import runpy
import unittest
from pathlib import Path
from unittest.mock import patch

from wirescope.demo import write_demo

GENERATOR = Path(__file__).resolve().parents[1] / "scripts" / "native_demo_fixture.py"


class NativeDemoFixtureTest(unittest.TestCase):
    def test_native_demo_matches_analyzer_projection(self):
        module = runpy.run_path(str(GENERATOR))
        # Prohibit network, child processes and the normal home lookup.
        with patch("socket.socket.connect", side_effect=AssertionError("no network")), \
             patch("socket.getaddrinfo", side_effect=AssertionError("no DNS")), \
             patch("subprocess.Popen", side_effect=AssertionError("no subprocess")), \
             patch("pathlib.Path.home", side_effect=AssertionError("no home configuration")):
            data = module["native_demo_bytes"]()
            self.assertEqual(data, module["native_demo_bytes"]())
            with tempfile.TemporaryDirectory() as directory:
                report_path = write_demo(str(Path(directory) / "demo.html"))
                html = report_path.read_text(encoding="utf-8")
        match = re.search(r'<script id="wirescope-data" type="application/json">(.*?)</script>', html, re.S)
        self.assertIsNotNone(match)
        engine_report = json.loads(match.group(1))
        self.assertEqual(data, module["FIXTURE"].read_bytes())
        fixture = json.loads(data)
        self.assertEqual(fixture["source"], "synthetic-demo")
        self.assertEqual(fixture["schema_version"], 1)
        self.assertEqual(fixture["summary"], {k: engine_report["summary"][k] for k in fixture["summary"]})
        self.assertEqual(fixture["summary"], {
            "requests": 8, "domains": 2, "transfer_bytes": 2344440,
            "page_span_ms": 1625.0, "http_errors": 1, "cached": 1, "duplicate_requests": 1,
        })
        self.assertEqual({row["domain"] for row in fixture["requests"]},
                         {"shop.example.test", "cdn.example.net"})
        self.assertEqual(fixture["privacy_example"]["share_safe_ip"], "[REDACTED]")
        self.assertEqual(fixture["privacy_example"]["share_safe_path"], "[REDACTED]")
        self.assertNotIn(b"demo-only-secret", data)


if __name__ == "__main__":
    unittest.main()
