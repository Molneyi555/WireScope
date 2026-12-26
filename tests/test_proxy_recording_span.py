"""Offline cross-format oracles; timestamps/durations are invented."""
import json
import tempfile
import unittest
from pathlib import Path

from wirescope.analyzer import analyze_recording, compare_recordings
from wirescope.budget import evaluate_budgets


def proxy(start, duration=None):
    row = {"type": "proxy_request", "target": "https://example.invalid/", "ok": True,
           "timestamp": start, "response": {"status": 200}}
    if duration is not None:
        row["duration_ms"] = duration
    return row


class RecordingSpanTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def jsonl(self, name, rows):
        path = self.root / name
        path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
        return str(path)

    def test_equivalent_har_proxy_cdp_intervals_match_not_longest(self):
        # Intervals [0, 100] and [10_000, 10_020], not 100 or 120.
        early, late = "2026-01-01T22:00:00Z", "2026-01-02T00:00:10+02:00"
        p = self.jsonl("trace.jsonl", [proxy(late, 20), proxy(early, 100)])
        h = self.root / "trace.har"
        h.write_text(json.dumps({"log": {"entries": [
            {"startedDateTime": stamp, "time": d, "request": {"url": "https://example.invalid/"},
             "response": {"status": 200}} for stamp, d in [(late, 20), (early, 100)]]}}), encoding="utf-8")
        c = self.jsonl("cdp.jsonl", [{"type": "cdp_event", "method": "Network." + method,
                    "params": {"requestId": rid, "timestamp": stamp,
                    "request": {"url": "https://example.invalid/"}}}
                   for rid, method, stamp in (("x", "requestWillBeSent", 1), ("x", "loadingFinished", 1.1),
                                             ("y", "requestWillBeSent", 11), ("y", "loadingFinished", 11.02))])
        for path in (p, str(h), c):
            report = analyze_recording(path)
            self.assertEqual(report["summary"]["page_span_ms"], 10020)
            self.assertFalse(evaluate_budgets(report, {"max_page_span_ms": 1000})["passed"])
            self.assertTrue(evaluate_budgets(report, {"max_page_span_ms": 10020})["passed"])
        self.assertEqual([r["offset_ms"] for r in analyze_recording(p)["requests"]], [10000, 0])
        self.assertEqual(compare_recordings(p, str(h))["deltas"]["page_span_ms"]["delta"], 0)

    def test_partial_clock_never_becomes_zero_or_complete_span(self):
        t = "2026-01-01T00:00:00Z"
        for stamp, duration in [(None, 5), ("2026-01-01T00:00:00", 5), (t, None), (t, False),
                                (t, -1), (t, "17"), (t, float("nan")), (t, float("inf"))]:
            with self.subTest(stamp=stamp, duration=duration):
                path = self.jsonl("partial.jsonl", [proxy(t, 40), proxy(stamp, duration)])
                res = analyze_recording(path)
                self.assertIsNone(res["summary"]["page_span_ms"])
                self.assertEqual(res["summary"]["timed_requests"], 1)
                self.assertEqual(res["summary"]["observed_span_ms"], 40)
                self.assertIsNone(res["requests"][1]["offset_ms" if stamp != t else "duration_ms"])
                with self.assertRaisesRegex(ValueError, "not available"):
                    evaluate_budgets(res, {"max_page_span_ms": 999999})
                json.dumps(res["summary"], allow_nan=False)

    def test_overlapping_offsets_and_measured_zero(self):
        t = "2026-01-01T00:00:00.250Z"
        zero = self.jsonl("zero.jsonl", [proxy(t, 0)])
        self.assertEqual(analyze_recording(zero)["summary"]["page_span_ms"], 0)
        overlap = self.jsonl("overlap.jsonl", [proxy(t, 800), proxy("2026-01-01T00:00:00.550Z", 50)])
        self.assertEqual(analyze_recording(overlap)["summary"]["page_span_ms"], 800)

    def test_malformed_record_keeps_partial_span_for_diagnostics_only(self):
        p = self.jsonl("bad.jsonl", [proxy("2026-01-01T00:00:00Z", 10)])
        with open(p, "a", encoding="utf-8") as f:
            f.write("{\n")
        report = analyze_recording(p)
        self.assertIsNone(report["summary"]["page_span_ms"])
        self.assertEqual(report["summary"]["observed_span_ms"], 10)
        self.assertTrue(report["parse_errors"])
