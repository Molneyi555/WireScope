"""Synthetic HARs only: stage evidence is not a network-health verdict."""
import json
import tempfile
import unittest
from pathlib import Path

from wirescope.analyzer import analyze_recording
from wirescope.har import load_har
from wirescope.report import generate_html_report


def row(timings, status=200, protocol="h2"):
    return {"request": {"url": "https://not-on-network.invalid/private"},
            "response": {"status": status, "httpVersion": protocol}, "timings": timings}


class HARStageEvidenceTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)

    def write(self, rows):
        path = self.folder / "stages.har"
        path.write_text(json.dumps({"log": {"entries": rows}}), encoding="utf-8")
        return str(path)

    def evidence(self, path):
        return load_har(path)["summary"]["har_timing"]["stage_evidence"]

    def test_numeric_zero_unknowns_and_nested_tls(self):
        path = self.write([row({"dns": 0, "connect": 40, "ssl": 15, "send": 1, "wait": 28.5, "receive": 0}),
                           row({"dns": -1, "connect": 0, "ssl": 0, "send": True, "wait": "10"}),
                           row({})])
        ev = self.evidence(path)
        self.assertEqual(ev["request_count"], 3)
        stages = ev["timings"]
        for key, expected in {
            "dns": (1, 2, 0), "connect": (2, 1, 40), "connect_excluding_tls": (2, 1, 25),
            "tls": (2, 1, 15), "http_send": (1, 2, 1), "http_wait": (1, 2, 28.5),
            "http_receive": (1, 2, 0),
        }.items():
            with self.subTest(key=key):
                self.assertEqual(stages[key], dict(zip(("reported", "unavailable", "max_ms"), expected)))
        self.assertEqual(analyze_recording(path)["summary"]["har_timing"]["stage_evidence"], ev)

    def test_non_tcp_protocol_inconsistent_parts_and_missing_ssl(self):
        rows = [row({"connect": 30, "ssl": 10}, protocol=p) for p in ("h3", "quic", "", "Unknown/1")]
        rows += [row({"connect": 10, "ssl": 19}), row({"connect": 11, "ssl": -1}, protocol="HTTP/1.1"),
                 row({"ssl": 3}), row({"connect": 5, "ssl": 2}, protocol="HTTP/2.0")]
        ev = self.evidence(self.write(rows))
        self.assertEqual(ev["timings"]["connect_excluding_tls"], {"reported": 1, "unavailable": 7, "max_ms": 3})
        self.assertEqual(ev["timings"]["tls"]["reported"], 7)
        self.assertEqual(ev["timings"]["connect"]["reported"], 7)

    def test_http_status_is_not_inferred_from_timings(self):
        rows = [row({"wait": 5}, st) for st in (0, 101, 200, 307, 404, 502, 999)]
        ev = self.evidence(self.write(rows))
        self.assertEqual(ev["http_status"], {"1xx": 1, "2xx": 1, "3xx": 1, "4xx": 1, "5xx": 1, "unavailable": 2})
        self.assertEqual(ev["timings"]["tls"]["reported"], 0)
        self.assertNotIn("not-on-network", json.dumps(ev))
        self.assertNotIn("score", json.dumps(ev))

    def test_empty_archive_no_observed_peak(self):
        ev = self.evidence(self.write([]))
        self.assertEqual(ev["request_count"], 0)
        self.assertTrue(all(v == {"reported": 0, "unavailable": 0, "max_ms": None} for v in ev["timings"].values()))
        self.assertEqual(sum(ev["http_status"].values()), 0)

    def test_visible_html_including_legacy_reports(self):
        report = analyze_recording(self.write([row({"dns": 0})]))
        output = self.folder / "stages.html"
        generate_html_report(report, str(output), share_safe=True)
        visible = output.read_text().split('<script id="wirescope-data"')[0]
        self.assertIn("HAR network-stage evidence", visible)
        self.assertIn("not proof that a stage succeeded", visible)
        self.assertIn("HTTP response", visible)
        del report["summary"]["har_timing"]["stage_evidence"]
        generate_html_report(report, str(output))
        self.assertNotIn("HAR network-stage evidence", output.read_text())
