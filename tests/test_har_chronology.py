"""Offline HAR chronology regressions; no observed user traffic."""
import argparse
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path

from wirescope import cli
from wirescope.analyzer import analyze_recording, compare_recordings, export_har
from wirescope.budget import evaluate_budgets
from wirescope.har import load_har
from wirescope.report import generate_comparison_html, render_waterfall, request_row


def entry(host, clock, duration):
    row = {
        "request": {"method": "GET", "url": "https://" + host + "/asset"},
        "response": {"status": 200, "content": {"mimeType": "text/plain"}},
    }
    if clock is not None:
        row["startedDateTime"] = clock
    if duration is not None:
        row["time"] = duration
    return row


class HARChronologyTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def write(self, name, *rows):
        path = self.root / (name + ".har")
        path.write_text(json.dumps({"log": {"entries": rows}}), encoding="utf-8")
        return str(path)

    def test_timezone_equivalent_offsets_gaps_and_overlap(self):
        path = self.write("staggered",
                          entry("cdn.example.net", "2026-01-02T10:00:02.000+02:00", 600),
                          entry("shop.example.org", "2026-01-02T08:00:00Z", 35),
                          entry("shop.example.org", "2026-01-02T03:00:02.1250000-05:00", 5))
        report = analyze_recording(path)
        rows = report["requests"]
        self.assertEqual([x["offset_ms"] for x in rows], [0, 2000, 2125])
        self.assertEqual(report["summary"]["page_span_ms"], 2600)
        self.assertEqual([x["third_party"] for x in rows], [False, True, False])
        self.assertEqual(load_har(path)["requests"][0]["duration_ms"], 600)
        self.assertFalse(evaluate_budgets(report, {"max_page_span_ms": 1000})["passed"])

    def test_equal_instant_respects_file_order_not_duration(self):
        path = self.write("ties",
                          entry("alpha.example.org", "2026-01-02T08:00:00Z", 5),
                          entry("beta.example.net", "2026-01-02T09:00:00+01:00", 500))
        rows = analyze_recording(path)["requests"]
        self.assertEqual([row["domain"] for row in rows], ["alpha.example.org", "beta.example.net"])
        self.assertEqual([row["offset_ms"] for row in rows], [0, 0])

    def test_unplaced_rows_stay_in_table_not_waterfall(self):
        path = self.write("mixed", entry("known.test", "2026-01-02T08:00:00.1Z", 20),
                          entry("missing.test", None, 2000),
                          entry("naive.test", "2026-01-02T08:00:02", 2000),
                          entry("invalid.test", "not-a-clock", 2000))
        report = analyze_recording(path)
        self.assertEqual([x["offset_ms"] for x in report["requests"]], [0, None, None, None])
        summary = report["summary"]
        self.assertIsNone(summary["page_span_ms"])
        self.assertEqual(summary["timed_requests"], 1)
        self.assertEqual(summary["observed_span_ms"], 20)
        performance = report["assessments"]["performance"]
        self.assertNotEqual(performance["confidence"], "high")
        self.assertIn("span", " ".join(performance["limitations"]))
        rendered = render_waterfall(report["requests"])
        self.assertIn("known.test", rendered)
        self.assertNotIn("naive.test", rendered)
        self.assertIn("3 requests omitted", rendered)
        with self.assertRaisesRegex(ValueError, "page_span_ms"):
            evaluate_budgets(report, {"max_page_span_ms": 5000})
        self.assertTrue(evaluate_budgets(report, {"max_requests": 4})["passed"])

    def test_missing_duration_and_negative_sentinel_are_not_zero(self):
        stamp = "2026-01-02T08:00:00Z"
        report = analyze_recording(self.write("duration", entry("miss.test", stamp, None),
                                             entry("negative.test", stamp, -1), entry("zero.test", stamp, 0)))
        self.assertEqual([x["duration_ms"] for x in report["requests"]], [None, None, 0])
        self.assertEqual(report["summary"]["timed_requests"], 1)
        self.assertIsNone(report["summary"]["page_span_ms"])
        self.assertIn("2 requests omitted", render_waterfall(report["requests"]))

    def test_comparison_does_not_invent_zero_and_cli_explains_it(self):
        bad = self.write("bad", entry("site.test", None, 10))
        good = self.write("good", entry("site.test", "2026-01-02T08:00:00Z", 10))
        row = compare_recordings(bad, good)["deltas"]["page_span_ms"]
        self.assertEqual((row["before"], row["after"], row["delta"], row["percent"]), (None, 10, None, None))
        with redirect_stdout(StringIO()) as out:
            cli.print_analysis(analyze_recording(bad))
            cli.command_compare(argparse.Namespace(before=bad, after=good, json=False, share_safe=False, output=None))
        self.assertIn("unavailable", out.getvalue())
        html = self.root / "compare.html"
        generate_comparison_html(compare_recordings(bad, good), str(html))
        self.assertIn("unavailable", html.read_text())

    def test_start_column_has_numeric_sort_data_not_display_units(self):
        path = self.write("sort", entry("fast.test", "2026-01-02T08:00:00.01Z", 20),
                          entry("slow.test", "2026-01-02T08:00:01.51Z", 20), entry("lost.test", None, 10))
        rows = analyze_recording(path)["requests"]
        self.assertIn('data-offset_ms="1500.0"', request_row(rows[1], 1))
        self.assertIn('data-offset_ms=""', request_row(rows[2], 2))

    def test_empty_har_has_no_span_but_zero_length_request_does(self):
        empty = analyze_recording(self.write("empty"))
        self.assertIsNone(empty["summary"]["page_span_ms"])
        zero = analyze_recording(self.write("zero", entry("site.test", "2026-01-02T08:00:00Z", 0)))
        self.assertEqual(zero["summary"]["page_span_ms"], 0)

    def test_unrepresentable_duration_not_a_measurement(self):
        path = self.write("outside", entry("huge.test", "2026-01-02T08:00:00Z", 10 ** 400))
        report = analyze_recording(path)
        self.assertIsNone(report["summary"]["page_span_ms"])
        self.assertIsNone(report["requests"][0]["duration_ms"])

    def test_roundtrip_does_not_invent_timestamp(self):
        path = self.write("incomplete", entry("site.test", None, 10))
        destination = self.root / "export.har"
        with self.assertRaisesRegex(ValueError, "timing"):
            export_har(analyze_recording(path), str(destination))
        self.assertFalse(destination.exists())
