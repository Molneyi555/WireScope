"""Offline invented HAR-to-HAR route comparison regressions."""
import json
import tempfile
import unittest
from pathlib import Path

from wirescope.analyzer import compare_recordings
from wirescope.report import generate_comparison_html, prepare_share_safe_comparison


def row(route, ms, *, wait=None, dns=5, ssl=15, status=200, redirect=False,
        method="GET", clock="2026-01-02T00:00:00Z"):
    result = {
        "startedDateTime": clock, "time": ms,
        "request": {"method": method, "url": "https://example.invalid/" + route},
        "response": {"status": status, "headersSize": 10, "bodySize": 20,
                     "httpVersion": "h2"},
        "timings": {"dns": dns, "ssl": ssl, "connect": 20, "send": 1, "wait": wait, "receive": 4},
    }
    if redirect:
        result["response"]["redirectURL"] = "/data"
    return result


class HARRequestComparisonTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def inputs(self, before, after):
        for name, rows in (("before", before), ("after", after)):
            (self.root / (name + ".har")).write_text(json.dumps({"log": {"entries": rows}}), encoding="utf-8")
        return [str(self.root / (name + ".har")) for name in ("before", "after")]

    def compare(self, before, after):
        return compare_recordings(*self.inputs(before, after))["request_comparison"]

    def test_302_plus_data_wait_increase_not_dns_or_tls(self):
        before = [row("landing", 25, wait=5, status=302, redirect=True),
                  row("data", 130, wait=100, clock="2026-01-02T00:00:01Z")]
        after = [row("data", 380, wait=350, clock="2026-01-02T00:00:01Z"),
                 row("landing", 25, wait=5, status=302, redirect=True)]
        result = self.compare(before, after)
        self.assertEqual(result["matched_pairs"], 2)
        self.assertEqual(result["only_before"], 0)
        self.assertEqual(result["only_after"], 0)
        data, redirect = result["pairs"]
        self.assertEqual((data["before_source_index"], data["after_source_index"]), (2,1))
        self.assertEqual(data["duration_ms"], {"before": 130.0, "after": 380.0, "delta": 250.0})
        self.assertEqual(data["phase_ms"]["http_wait"]["delta"], 250.0)
        self.assertEqual(data["phase_ms"]["dns"]["delta"], 0.0)
        self.assertEqual(data["phase_ms"]["tls"]["delta"], 0.0)
        self.assertEqual(data["largest_observed_increase"], ["http_wait"])
        self.assertEqual((redirect["before_status"], redirect["after_status"]), (302,302))
        self.assertTrue(redirect["before_redirect"])
        self.assertTrue(redirect["after_redirect"])
        self.assertEqual(redirect["largest_observed_increase"], [])

    def test_incomplete_measurements_are_null_not_zero_or_causal(self):
        report = self.compare([row("data", None, wait=-1, dns=None)],
                              [row("data", 30, wait=0, dns=0, ssl=None)])
        pair = report["pairs"][0]
        self.assertEqual(pair["duration_ms"], {"before": None, "after": 30.0, "delta": None})
        self.assertEqual(pair["phase_ms"]["http_wait"], {"before": None, "after": 0.0, "delta": None})
        self.assertIsNone(pair["phase_ms"]["tls"]["delta"])
        self.assertEqual(pair["largest_observed_increase"], [])

    def test_ambiguous_duplicates_and_exact_method_query_matching(self):
        report = self.compare([
            row("same", 1), row("same", 2),
            row("data?token=old-secret", 11), row("data", 4, method="POST"),
            row("only-before", 3), row("known", 8),
        ], [
            row("same", 6), row("data?token=new-secret", 8), row("data", 7, method="GET"),
            row("only-after", 8), row("known", 9),
        ])
        self.assertEqual(report["matched_pairs"], 1)
        self.assertEqual(report["ambiguous_before"], 2)
        self.assertEqual(report["ambiguous_after"], 1)
        self.assertEqual(report["only_before"], 3)
        self.assertEqual(report["only_after"], 3)
        self.assertEqual(report["pairs"][0]["before_source_index"], 6)
        payload = json.dumps(report)
        self.assertNotIn("old-secret", payload)
        self.assertNotIn("new-secret", payload)

    def test_pre_redacted_and_missing_method_do_not_match(self):
        rows = [row("data?token=%255BREDACTED%255D", 10), row("[REDACTED PATH]", 10),
                row("normal", 10), row("no-method", 10)]
        del rows[-1]["request"]["method"]
        result = self.compare(rows, rows)
        self.assertEqual(result["matched_pairs"], 1)
        self.assertEqual(result["unmatchable_before"], 3)
        self.assertEqual(result["unmatchable_after"], 3)

    def test_exact_sensitive_url_matched_privately_no_secret_in_outputs(self):
        url = "data/secret-private-route?token=SECRET_RAW_TOKEN"
        paths = self.inputs([row(url, 20, wait=10)], [row(url, 30, wait=20)])
        result = compare_recordings(*paths)
        self.assertEqual(result["request_comparison"]["matched_pairs"], 1)
        for share_safe in (False, True):
            path = self.root / ("safe.html" if share_safe else "private.html")
            generate_comparison_html(result, str(path), share_safe=share_safe)
            content = path.read_text()
            self.assertIn("Matched HAR requests", content)
            self.assertIn("HTTP wait", content)
            self.assertIn("not proof", content)
            self.assertNotIn("SECRET_RAW_TOKEN", content)
            self.assertNotIn("secret-private-route", content)
        self.assertNotIn("SECRET_RAW_TOKEN", json.dumps(prepare_share_safe_comparison(result)))
        self.assertNotIn("secret-private-route", json.dumps(result))

    def test_evidence_limit_preserves_totals_and_prioritizes_regressions(self):
        before = [row("r" + str(i), 50, wait=20) for i in range(110)]
        after = [row("r" + str(i), 50 + i, wait=20+i) for i in range(110)]
        result = self.compare(before, after)
        self.assertEqual(result["matched_pairs"], 110)
        self.assertEqual(result["omitted_pairs"], 10)
        self.assertEqual(len(result["pairs"]), 100)
        self.assertEqual(result["pairs"][0]["before_source_index"], 110)
