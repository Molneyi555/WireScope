"""Public offline demo must never collect local network information."""
import contextlib
import io
import json
import re
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from wirescope.cli import main
from wirescope.guide import build_guide


class DemoTests(unittest.TestCase):
    def run_demo(self, path):
        with patch("wirescope.cli.load_config", side_effect=AssertionError("no personal config")), \
             patch("wirescope.cli.MacOSAdapter", side_effect=AssertionError("no sensors")), \
             patch("socket.socket.connect", side_effect=AssertionError("no network")), \
             patch("socket.getaddrinfo", side_effect=AssertionError("no DNS")), \
             contextlib.redirect_stdout(io.StringIO()):
            main(["--language", "en", "demo", "--output", str(path)])

    def test_synthetic_offline_report_has_expected_content(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td)/"demo.html"
            self.run_demo(out)
            html = out.read_text()
            self.assertIn("Synthetic demo", html)
            self.assertNotIn("demo-only-secret", html)
            self.assertNotIn("<script src=", html)
            self.assertEqual(stat.S_IMODE(out.stat().st_mode), 0o600)
            payload = json.loads(re.search(r'<script id="wirescope-data" type="application/json">(.*?)</script>', html, re.S).group(1))
            self.assertEqual(payload["source_type"], "synthetic-demo")
            self.assertEqual(payload["summary"]["requests"], 8)
            self.assertEqual(payload["summary"]["http_errors"], 1)
            self.assertGreaterEqual(payload["summary"]["slow_requests"], 1)
            self.assertGreaterEqual(payload["summary"]["duplicate_requests"], 1)
            self.assertTrue(payload["sharing_safety"]["share_safe"])
            self.assertTrue(any(x["offset_ms"] > 0 for x in payload["requests"]))

    def test_existing_file_is_not_overwritten(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "demo.html"
            out.write_text("keep")
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as exc:
                self.run_demo(out)
            self.assertEqual(exc.exception.code, 2)
            self.assertEqual(out.read_text(),"keep")

    def test_guide_lists_demo(self):
        tasks=build_guide("demo")["tasks"]
        self.assertTrue(any(t["id"]=="offline-demo" and t["safety"]=="offline" for t in tasks))

if __name__ == "__main__":
    unittest.main()
