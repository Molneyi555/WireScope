"""Synthetic HAR response-size and cache evidence regressions."""
import json
import tempfile
import unittest
from pathlib import Path

from wirescope.analyzer import analyze_recording, export_har
from wirescope.har import load_har
from wirescope.report import generate_html_report, request_row, transfer_summary_text


def row(n, response=None, **extra):
    return {"startedDateTime": f"2026-01-02T00:00:0{n}Z", "time": 10,
            "request": {"method": "GET", "url": f"https://example.invalid/{n}?token=private-mark"},
            "response": {"status": 200, **(response or {})}, **extra}


class HARResponseEvidenceTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def write(self, rows):
        path = self.root / "example.har"
        path.write_text(json.dumps({"log": {"entries": rows}}), encoding="utf-8")
        return str(path)

    def test_complete_zero_and_partial_are_distinct(self):
        path = self.write([
            row(0, {"bodySize": 100, "headersSize": 23, "content": {"size": 200}}),
            row(1, {"bodySize": 0, "headersSize": 0, "content": {"size": 0}}),
            row(2, {"bodySize": -1, "headersSize": 7, "content": {"size": 500}}),
            row(3, {"bodySize": 4, "headersSize": None}),
            row(4, {"content": {"size": 88}}),
        ])
        raw = load_har(path)
        analysis = analyze_recording(path)
        ev = raw["summary"]["har_timing"]["response_evidence"]
        self.assertEqual(analysis["summary"]["har_timing"]["response_evidence"], ev)
        self.assertEqual(ev["request_count"], 5)
        self.assertEqual(ev["transfer_bytes"], {"reported": 2, "unavailable": 3, "partial": 2,
                                               "observed_sum": 134, "complete_total": None})
        self.assertEqual(ev["body_bytes"], {"reported": 3, "unavailable": 2, "observed_sum": 104, "complete_total": None})
        self.assertEqual(ev["headers_bytes"], {"reported": 3, "unavailable": 2, "observed_sum": 30, "complete_total": None})
        self.assertEqual(ev["decoded_content_bytes"]["observed_sum"], 788)
        self.assertEqual(analysis["summary"]["transfer_bytes"], 134)  # legacy subtotal
        rows = analysis["requests"]
        self.assertEqual([r["har_reported_transfer_bytes"] for r in rows], [123, 0, None, None, None])
        self.assertEqual([r["har_reported_body_bytes"] for r in rows], [100, 0, None, 4, None])

    def test_chromium_explicit_transfer_and_cache_markers(self):
        path = self.write([
            row(0, {"bodySize": 400, "headersSize": 50, "_transferSize": 0}, _fromCache="memory"),
            row(1, {"bodySize": -1, "headersSize": -1, "_transferSize": 300}, _fromCache="disk"),
            row(2, {"bodySize": 1, "headersSize": 2, "_transferSize": -1},
                cache={"beforeRequest": {"hitCount": 17, "eTag": "private-mark"}}),
            row(3, {"status": 304, "bodySize": 0, "headersSize": 5}, _fromCache="unrecognized-private-mark"),
        ])
        report = analyze_recording(path)
        ev = report["summary"]["har_timing"]["response_evidence"]
        self.assertEqual(ev["transfer_bytes"]["complete_total"], 308)
        self.assertEqual(ev["transfer_basis_counts"], {"chromium-transfer-size": 2, "har-components": 2})
        self.assertEqual(ev["cache"], {"reported_hits": 2, "unknown": 2, "metadata_present": 1,
                                       "hit_percent": None})
        self.assertEqual([r["from_cache"] for r in report["requests"]], [True, True, False, False])
        self.assertEqual(report["summary"]["cached"], 2)
        self.assertNotIn("private-mark", json.dumps(ev))

    def test_all_declared_cache_hits_or_unknown(self):
        ev = load_har(self.write([row(0, _fromCache="memory"), row(1, _fromCache="disk")]))
        self.assertEqual(ev["summary"]["har_timing"]["response_evidence"]["cache"]["hit_percent"], 100.0)
        ev = load_har(self.write([row(0, cache={}), row(1, cache={"comment": "unverified"})]))
        evidence = ev["summary"]["har_timing"]["response_evidence"]
        self.assertIsNone(evidence["cache"]["hit_percent"])
        self.assertEqual(evidence["cache"]["reported_hits"], 0)

    def test_extensions_require_actual_integer_not_truthy_objects(self):
        for value in (True, "9", 0.1, [], {}, -9, 2**80):
            with self.subTest(value=value):
                report = analyze_recording(self.write([row(0, {"bodySize": 2, "headersSize": 3,
                                                                  "_transferSize": value,
                                                                  "content":{"size":value}},
                                                          _fromCache=value)]))
                evidence = report["summary"]["har_timing"]["response_evidence"]
                self.assertEqual(evidence["transfer_bytes"]["complete_total"], 5)
                self.assertIsNone(evidence["decoded_content_bytes"]["observed_sum"])
                self.assertFalse(report["requests"][0]["from_cache"])

    def test_missing_data_honest_in_html_and_summary(self):
        report = analyze_recording(self.write([row(0, {"bodySize": 3}), row(1)]))
        self.assertIn("observed subtotal", transfer_summary_text(report["summary"]))
        first, second = report["requests"]
        self.assertIn("partial", request_row(first, 0))
        self.assertIn('data-size=""', request_row(second, 1))
        output = self.root / "report.html"
        generate_html_report(report, str(output), share_safe=True)
        visible = output.read_text().split('<script id="wirescope-data"')[0]
        self.assertIn("HAR response-size and cache evidence", visible)
        self.assertIn("Cache hit rate unavailable", visible)
        self.assertNotIn("private-mark", visible)

    def test_export_preserves_size_meaning(self):
        path = self.write([row(0, {"bodySize": 100, "headersSize": 20, "content": {"size": 200}}),
                           row(1, {"bodySize": -1, "headersSize": 7}),
                           row(2, {"_transferSize": 0, "bodySize": 500}, _fromCache="disk")])
        original = analyze_recording(path)
        destination = self.root / "output.har"
        export_har(original, str(destination))
        output = json.loads(destination.read_text())
        self.assertEqual([(r["response"]["bodySize"], r["response"]["headersSize"])
                          for r in output["log"]["entries"]], [(100,20),(-1,7),(500,-1)])
        self.assertEqual(output["log"]["entries"][-1]["response"]["_transferSize"], 0)
        reopened = analyze_recording(str(destination))
        self.assertEqual(reopened["summary"]["har_timing"]["response_evidence"],
                         original["summary"]["har_timing"]["response_evidence"])

    def test_empty_archive_remains_unknown(self):
        ev = load_har(self.write([]))["summary"]["har_timing"]["response_evidence"]
        self.assertEqual(ev["request_count"], 0)
        self.assertIsNone(ev["transfer_bytes"]["complete_total"])
        self.assertIsNone(ev["transfer_bytes"]["observed_sum"])
