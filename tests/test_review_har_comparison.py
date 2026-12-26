"""Only invented local HAR pairs, including ambiguous identity and unknown timing."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
HAS_HELPERS = (ROOT / "script/review_compare.py").exists()
if HAS_HELPERS:
    from script.review_compare import PHASES, review_compare
    from script.review_engine import allowed

CANARY = "invented-comparison-private-marker"


def row(route: str, duration: float = 100, wait: float = 70, method: str = "GET",
        status: int = 200, **extra) -> dict:
    item = {
        "startedDateTime": "2026-01-01T00:00:00Z",
        "time": duration,
        "request": {"method": method, "url": f"https://{CANARY}.example.test/{route}",
                    "headers": [{"name": "Authorization", "value": CANARY}]},
        "response": {"status": status, "bodySize": 70, "headersSize": 30,
                     "content": {"mimeType": "text/html", "text": CANARY}},
        "timings": {"wait": wait, "dns": 5, "connect": 20, "ssl": 15, "send": 1, "receive": 4},
        "serverIPAddress": "192.0.2.77",
        **extra,
    }
    return item


@unittest.skipUnless(HAS_HELPERS, "review packaging helpers are source-checkout only")
class ReviewHARComparisonTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.before = self.root / f"{CANARY}-base.har"
        self.after = self.root / f"{CANARY}-candidate.har"

    def write(self, a, b, nav_a=200, nav_b=500):
        for path, rows, nav in ((self.before, a, nav_a), (self.after, b, nav_b)):
            path.write_text(json.dumps({"log": {"pages": [{"title": CANARY, "pageTimings": {"onLoad": nav}}],
                                                 "entries": rows}}), encoding="utf-8")

    def compare(self):
        return review_compare(str(self.before), str(self.after))

    def test_exact_private_identity_redirect_and_measured_wait_golden(self):
        route = f"data/{CANARY}?token={CANARY}"
        a_redirect, b_redirect = row("landing", 25, 5, status=302), row("landing", 25, 5, status=302)
        for redirect in (a_redirect, b_redirect):
            redirect["response"]["redirectURL"] = f"/{CANARY}"
        self.write([a_redirect, row(route, 130, 100)], [row(route, 380, 350), b_redirect])
        original = [hashlib.sha256(path.read_bytes()).hexdigest() for path in (self.before, self.after)]
        with patch("socket.socket", side_effect=AssertionError("network")), \
             patch("socket.getaddrinfo", side_effect=AssertionError("DNS")), \
             patch("subprocess.Popen", side_effect=AssertionError("child process")), \
             patch("pathlib.Path.home", side_effect=AssertionError("personal config")):
            result = self.compare()
        self.assertEqual(original, [hashlib.sha256(path.read_bytes()).hexdigest() for path in (self.before, self.after)])
        self.assertEqual(result["status"], "complete")
        self.assertEqual(result["matched_pairs"], 2)
        pair, redirect = result["pairs"]
        self.assertEqual((pair["before_source_index"], pair["after_source_index"]), (2,1))
        self.assertEqual(pair["duration_ms"], {"before": 130.0, "after": 380.0, "delta": 250.0})
        self.assertEqual(pair["phase_ms"]["http_wait"], {"before": 100.0, "after": 350.0, "delta": 250.0})
        self.assertEqual(pair["phase_ms"]["dns"]["delta"], 0.0)
        self.assertEqual(pair["phase_ms"]["tls"]["delta"], 0.0)
        self.assertEqual(pair["largest_observed_increase"], ["http_wait"])
        self.assertEqual(set(pair["phase_ms"]), set(PHASES))
        self.assertTrue(redirect["before_redirect"])
        self.assertTrue(redirect["after_redirect"])
        self.assertEqual(redirect["before_status"], 302)
        self.assertEqual(result["summary"]["navigation_onload_ms"], {"before": 200.0, "after": 500.0, "delta": 300.0})
        self.assertEqual(result["summary"]["page_span_ms"], {"before": 130.0, "after": 380.0, "delta": 250.0})
        self.assertEqual(result["summary"]["transfer_bytes"], {"before": 200, "after": 200, "delta": 0})
        raw = json.dumps(result)
        for marker in (CANARY, str(self.before), str(self.after), "192.0.2.77", "Authorization", "https://"):
            self.assertNotIn(marker, raw)

    def test_duplicates_unmatched_and_unmatchable_are_never_paired(self):
        a = [row("equal"), row("equal", 111), row("private?token=before"), row("method", method="POST"),
             row("known"), row("placeholder?token=%5BREDACTED%5D"), row("missing-method")]
        del a[-1]["request"]["method"]
        b = [row("equal"), row("private?token=after"), row("method"), row("known"),
             row("placeholder?token=%5BREDACTED%5D")]
        self.write(a, b)
        result = self.compare()
        self.assertEqual(result["status"], "incomplete")
        self.assertEqual(result["matched_pairs"], 1)
        self.assertEqual(result["ambiguous_before"], 2)
        self.assertEqual(result["ambiguous_after"], 1)
        self.assertEqual(result["only_before"], 2)
        self.assertEqual(result["only_after"], 2)
        self.assertEqual(result["unmatchable_before"], 2)
        self.assertEqual(result["unmatchable_after"], 1)
        self.assertEqual(result["pairs"][0]["before_source_index"], 5)
        for side in ("before", "after"):
            count = result["matched_pairs"] + sum(result[f"{name}_{side}"]
                                                   for name in ("ambiguous", "only", "unmatchable"))
            self.assertEqual(count, result[f"{side}_requests"])

    def test_incomplete_measurements_are_null_and_not_zero(self):
        a = row("unknown", None, None)
        a["response"]["bodySize"] = -1
        a["timings"]["dns"] = -1
        a["timings"]["ssl"] = 1e16
        b = row("unknown", 30, 0)
        self.write([a], [b], nav_a=None, nav_b=15)
        result = self.compare()
        self.assertEqual(result["status"], "incomplete")
        pair = result["pairs"][0]
        self.assertEqual(pair["duration_ms"], {"before": None, "after": 30.0, "delta": None})
        self.assertEqual(pair["phase_ms"]["http_wait"], {"before": None, "after": 0.0, "delta": None})
        self.assertEqual(pair["phase_ms"]["dns"], {"before": None, "after": 5.0, "delta": None})
        self.assertEqual(pair["phase_ms"]["tls"], {"before": None, "after": 15.0, "delta": None})
        self.assertEqual(pair["largest_observed_increase"], [])
        self.assertEqual(result["summary"]["transfer_bytes"], {"before": None, "after": 100, "delta": None})
        self.assertEqual(result["summary"]["navigation_onload_ms"], {"before": None, "after": 15.0, "delta": None})

    def test_bounded_details_cover_all_counts_and_prioritize_regressions(self):
        self.write([row(f"r-{i}") for i in range(110)],
                   [row(f"r-{i}", duration=100+i, wait=70+i) for i in range(110)])
        result = self.compare()
        self.assertEqual(result["matched_pairs"], 110)
        self.assertEqual(result["pair_limit"], 100)
        self.assertEqual(result["omitted_pairs"], 10)
        self.assertEqual(len(result["pairs"]), 100)
        self.assertEqual(result["pairs"][0]["before_source_index"], 110)
        self.assertEqual(result["status"], "complete")

    def test_strict_both_files_before_any_matching(self):
        self.write([row("good")], [row("good")])
        link = self.root / "linked.har"
        link.symlink_to(self.after)
        with patch("wirescope.analyzer._compare_har_requests") as matcher:
            with self.assertRaises((OSError, ValueError)):
                review_compare(str(self.before), str(link))
            self.after.write_text('{"log":{"entries":[{}]}}', encoding="utf-8")
            with self.assertRaises(ValueError):
                self.compare()
            self.write([row("good")], [row("good"), row("extra")])
            with patch("script.review_har.MAX_INPUT_REQUESTS", 1):
                with self.assertRaisesRegex(ValueError, "entry limit"):
                    self.compare()
            matcher.assert_not_called()

    def test_command_is_exact(self):
        self.assertTrue(allowed(["review-compare", "/base.HAR", "/after.har"]))
        for args in (["review-compare"], ["review-compare", "/base.har"],
                     ["review-compare", "relative.har", "/after.har"],
                     ["review-compare", "/base.har", "/after.jsonl"],
                     ["review-compare", "/base.har", "/after.har", "--show-sensitive"],
                     ["--language", "ru", "review-compare", "/base.har", "/after.har"]):
            self.assertFalse(allowed(args))


if __name__ == "__main__":
    unittest.main()
