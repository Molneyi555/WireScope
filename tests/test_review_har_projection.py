"""Only synthetic local HAR fixtures: review engine's closed projection."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
HAS_HELPERS = (ROOT / "script/review_har.py").exists()
if HAS_HELPERS:
    from script.review_engine import allowed
    from script.review_har import MAX_INPUT_BYTES, MAX_DISPLAY_REQUESTS, review_har


CANARY = "invented-private-marker"


def entry(index: int, duration: float = 100, **response_edits):
    return {
        "startedDateTime": f"2026-01-01T00:00:{index // 100:02d}.{index % 100:02d}Z",
        "time": duration,
        "request": {
            "url": f"https://{CANARY}.example.test/resource/{CANARY}/{index}?token={CANARY}",
            "headers": [{"name": "Authorization", "value": CANARY}],
            "cookies": [{"name": "session", "value": CANARY}],
            "postData": {"text": CANARY},
        },
        "response": {"status": 200, "bodySize": 70, "headersSize": 30,
                     "content": {"mimeType": "text/html", "text": CANARY}, **response_edits},
        "timings": {"wait": 25},
        "serverIPAddress": "192.0.2.77",
        "comment": CANARY,
    }


def write_har(path: Path, entries: list):
    path.write_text(json.dumps({"log": {"pages": [{"title": CANARY, "pageTimings": {"onLoad": 300}}],
                                       "entries": entries}}), encoding="utf-8")


@unittest.skipUnless(HAS_HELPERS, "review packaging helpers are source-checkout only")
class ReviewHARProjectionTests(unittest.TestCase):
    def test_exact_oracle_read_only_minimized_and_no_config(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory).resolve() / f"{CANARY}.har"
            first, second = entry(0), entry(10, 500, status=404, bodySize=120)
            second["request"]["url"] = first["request"]["url"]
            second["_fromCache"] = "disk"
            second["response"]["content"]["mimeType"] = CANARY
            write_har(path, [first, second])
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            with patch("socket.socket", side_effect=AssertionError("network")), \
                 patch("socket.getaddrinfo", side_effect=AssertionError("DNS")), \
                 patch("subprocess.Popen", side_effect=AssertionError("process")), \
                 patch("pathlib.Path.home", side_effect=AssertionError("personal config")):
                report = review_har(str(path))
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), digest)
            self.assertEqual(report["status"], "complete")
            self.assertEqual(report["summary"], {
                "requests": 2, "domains": 1, "transfer_bytes": 250, "page_span_ms": 600.0,
                "navigation_onload_ms": 300.0, "http_errors": 1, "cached": 1, "duplicate_requests": 1,
            })
            self.assertEqual(report["requests"][0], {
                "id": "Request 1", "domain": "Host 1", "resource_type": "Document",
                "offset_ms": 0.0, "duration_ms": 100.0, "waiting_ms": 25.0, "status": 200,
                "transfer_bytes": 100, "from_cache": None, "failed": False,
            })
            self.assertEqual(report["slowest_request"]["resource_type"], "Other")
            self.assertEqual(report["slowest_request"]["id"], "Request 2")
            encoded = json.dumps(report)
            for value in (CANARY, "192.0.2.77", str(path), "Authorization", "postData"):
                self.assertNotIn(value, encoded)
            self.assertTrue(any(finding["code"] == "request-errors" for finding in report["findings"]))

    def test_unknowns_are_null_not_observed_zeros(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory).resolve() / "unknown.har"
            row = entry(0, -1, bodySize=-1, headersSize=10, status=0)
            row["timings"] = {"wait": -1}
            row["startedDateTime"] = "invalid"
            write_har(path, [row])
            report = review_har(str(path))
            self.assertEqual(report["status"], "incomplete")
            self.assertIsNone(report["summary"]["transfer_bytes"])
            self.assertIsNone(report["summary"]["page_span_ms"])
            self.assertEqual(report["summary"]["http_errors"], 0)
            for key in ("offset_ms", "duration_ms", "waiting_ms", "status", "transfer_bytes", "from_cache"):
                self.assertIsNone(report["requests"][0][key])
            self.assertTrue(report["requests"][0]["failed"])
            self.assertIsNone(report["slowest_request"])

    def test_truncation_retains_all_row_totals_and_slowest(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory).resolve() / "many.har"
            rows = [entry(index, 100 if index < MAX_DISPLAY_REQUESTS else 9000)
                    for index in range(MAX_DISPLAY_REQUESTS + 2)]
            write_har(path, rows)
            report = review_har(str(path))
            self.assertEqual(report["summary"]["requests"], 202)
            self.assertEqual(report["summary"]["transfer_bytes"], 20200)
            self.assertEqual(report["total_requests"], 202)
            self.assertEqual(len(report["requests"]), 200)
            self.assertEqual(report["slowest_request"]["id"], "Request 201")
            self.assertEqual(report["slowest_request"]["duration_ms"], 9000.0)
            self.assertTrue(report["truncated"])

    def test_reject_links_fifo_directory_size_and_non_absolute(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            target = root / "valid.har"
            write_har(target, [entry(0)])
            linked = root / "link.har"
            linked.symlink_to(target)
            real_parent = root / "parent"
            real_parent.mkdir()
            write_har(real_parent / "valid.har", [entry(0)])
            parent_link = root / "parent-link"
            parent_link.symlink_to(real_parent, target_is_directory=True)
            regular_dir = root / "folder.har"
            regular_dir.mkdir()
            fifo = root / "fifo.har"
            os.mkfifo(fifo)
            large = root / "too-big.har"
            with large.open("wb") as stream:
                stream.truncate(MAX_INPUT_BYTES + 1)
            for path in (str(linked), str(parent_link / "valid.har"), str(regular_dir), str(fifo),
                         str(large), "relative.har", str(root / "other.json"), str(root / "../valid.har")):
                with self.subTest(path=Path(path).name):
                    with self.assertRaises((ValueError, OSError)):
                        review_har(path)

    def test_reject_malformed_duplicate_entries_or_review_limit(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory).resolve() / "fixture.har"
            for raw in ('{"log":{"entries":[],"entries":[]}}', '{"log":{"entries":[{broken]}}',
                        '{"log":{"entries":[{}]}}', '{"log":{"entries":[],"number":NaN}}'):
                path.write_text(raw, encoding="utf-8")
                with self.assertRaises(ValueError):
                    review_har(str(path))
            write_har(path, [entry(0), entry(1)])
            with patch("script.review_har.MAX_INPUT_REQUESTS", 1):
                with self.assertRaisesRegex(ValueError, "entry limit"):
                    review_har(str(path))

    def test_review_har_command_is_closed_to_exact_absolute_path(self):
        self.assertTrue(allowed(["review-har", "/fiction/selected.HAR"]))
        for args in (["review-har"], ["review-har", "relative.har"],
                     ["review-har", "/fiction/selected.jsonl"],
                     ["review-har", "/fiction/selected.har", "--show-sensitive"],
                     ["--language", "ru", "review-har", "/fiction/selected.har"]):
            self.assertFalse(allowed(args))


if __name__ == "__main__":
    unittest.main()
