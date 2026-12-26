"""Aggregate comparison contracts: invented records and independent expected numbers."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from wirescope.sdk import SDKError, compare_har_files


def row(t, ms, status, body, headers, **extra):
    return {"startedDateTime": f"2026-01-02T00:00:0{t}Z", "time": ms,
            "request": {"method": "GET", "url": "https://CANARY.invalid/a?token=CANARY"},
            "response": {"status": status, "bodySize": body, "headersSize": headers,
                         "headers": [{"name": "Authorization", "value": "CANARY"}],
                         "content": {"text": "CANARY"}, **extra}}


class HARPairTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.a, self.b = (self.root / f"CANARY-{s}.har" for s in ("a", "b"))

    def write(self, path, rows, loads=(32,)):
        pages = [{"title": "CANARY", "id": "CANARY", "pageTimings": {"onLoad": n}} for n in loads]
        path.write_text(json.dumps({"log": {"entries": rows, "pages": pages}}), encoding="utf-8")

    def compare(self, **kw):
        return compare_har_files(self.a, self.b, **kw)

    def test_numeric_golden_order_and_no_private_material(self):
        self.write(self.a, [row(3, 5, 404, 10, 5), row(2, 0, 200, 30, 2)])
        self.write(self.b, [row(0, 0, 204, 0, 0)], (0,))
        original = {p: p.read_bytes() for p in (self.a, self.b)}
        with patch("socket.socket", side_effect=AssertionError), patch("subprocess.Popen", side_effect=AssertionError), \
                patch("sqlite3.connect", side_effect=AssertionError), \
                patch("tempfile.TemporaryDirectory", side_effect=AssertionError), \
                patch("wirescope.config.load_config", side_effect=AssertionError):
            result = self.compare(same_workload=True)
        for key, expected in {
            "requests": (2, 1, -1), "http_errors": (1, 0, -1), "request_span_ms": (1005, 0, -1005),
            "navigation_onload_ms": (32, 0, -32), "response_body_bytes": (40, 0, -40),
            "response_transfer_bytes": (47, 0, -47)
        }.items():
            data = result["metrics"][key]
            self.assertEqual((data["before"], data["after"], data["delta"]), expected)
            self.assertEqual(data["state"], "measured")
        self.assertNotIn("CANARY", json.dumps(result, allow_nan=False))
        self.assertEqual({p: p.read_bytes() for p in self.root.iterdir()}, original)

    def test_default_requires_explicit_same_workload(self):
        self.write(self.a, [row(0, 1, 200, 1, 1)])
        self.write(self.b, [row(1, 2, 500, 2, 2)])
        result = self.compare()
        self.assertTrue(all(x["delta"] is None for x in result["metrics"].values()))
        self.assertEqual(result["metrics"]["requests"]["state"], "unconfirmed-workload")
        self.assertEqual(result["metrics"]["http_errors"]["after"], 1)

    def test_incomplete_is_not_zero_or_a_delta(self):
        self.write(self.a, [row(1, None, 0, 13, None)], (1, 2))
        self.write(self.b, [row(0, 0, 200, 0, 0)])
        data = self.compare(same_workload=True)["metrics"]
        for key in ["request_span_ms", "navigation_onload_ms", "http_errors", "response_transfer_bytes"]:
            self.assertEqual(data[key]["state"], "unavailable")
            self.assertIsNone(data[key]["before"])
            self.assertIsNone(data[key]["delta"])
        self.assertEqual(data["response_body_bytes"]["delta"], -13)

    def test_different_or_mixed_transfer_definitions_never_compared(self):
        a = row(0, 2, 200, 10, 10, _transferSize=30)
        b = row(0, 2, 200, 10, 10)
        for left, right in [([a], [b]), ([a, b], [a, b])]:
            self.write(self.a, left)
            self.write(self.b, right)
            x = self.compare(same_workload=True)["metrics"]["response_transfer_bytes"]
            self.assertIsNotNone(x["before"])
            self.assertIsNotNone(x["after"])
            self.assertEqual(x["state"], "incompatible-basis")
            self.assertIsNone(x["delta"])

    def test_empty_files_and_exact_large_integer_delta(self):
        self.write(self.a, [])
        self.write(self.b, [])
        data = self.compare(same_workload=True)["metrics"]
        self.assertEqual(data["requests"]["delta"], 0)
        self.assertIsNone(data["response_transfer_bytes"]["delta"])
        self.assertIsNone(data["request_span_ms"]["delta"])
        for path, value in [(self.a, 2**53), (self.b, 2**53+1)]:
            self.write(path, [row(0, 10, 200, value, 0)])
        self.assertEqual(self.compare(same_workload=True)["metrics"]["response_transfer_bytes"]["delta"], 1)

    def test_second_input_failure_no_partial_result_and_bounds(self):
        self.write(self.a, [])
        self.write(self.b, [row(0, 1, 200, 1, 1)] * 2)
        for kwargs, code in [({"same_workload": 1}, "invalid-input"), ({"max_requests": True}, "invalid-limit"),
                             ({"max_requests": 1}, "request-limit"),
                             ({"max_source_bytes": self.a.stat().st_size}, "source-limit")]:
            with self.assertRaises(SDKError) as raised:
                self.compare(**kwargs)
            self.assertEqual(raised.exception.code, code)
        self.b.write_text("CANARY BAD JSON")
        with self.assertRaises(SDKError) as raised:
            self.compare()
        self.assertEqual(raised.exception.code, "invalid-input")
        self.assertNotIn("CANARY", str(raised.exception))
