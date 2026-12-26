"""One-file SDK status coverage, using only invented local HARs."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from wirescope.sdk import compare_har_files, review_har


class ErrorCoverageTests(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.path = Path(td.name) / "CANARY.har"

    def review(self, statuses, limit=0):
        rows = [{"request": {"url": "https://canary.invalid/"},
                 "response": {} if s == "missing" else {"status": s}} for s in statuses]
        self.path.write_text(json.dumps({"log": {"entries": rows}}))
        before = self.path.read_bytes()
        with patch("socket.socket", side_effect=AssertionError), patch("subprocess.Popen", side_effect=AssertionError), \
                patch("sqlite3.connect", side_effect=AssertionError), patch("wirescope.config.load_config", side_effect=AssertionError):
            r = review_har(self.path, budgets={k: limit for k in ("max_failed", "max_http_errors", "max_errors")})
        self.assertEqual(self.path.read_bytes(), before)
        self.assertNotIn("canary", json.dumps(r, allow_nan=False).lower())
        return r, {c["metric"]: c for c in r["budget"]["checks"]}

    def test_missing_null_and_non_http_codes_are_not_errors_or_passes(self):
        for s in ("missing", None, 99, 600, 999):
            r, c = self.review([s])
            self.assertEqual(r["budget"]["state"], "unknown", s)
            for key in ("errors", "http_errors", "failed"):
                self.assertIsNone(r["metrics"][key])
                self.assertEqual(c[key]["state"], "unknown")
                self.assertIsNone(c[key]["actual"])
            self.assertEqual(r["counts"]["http_errors"], 0)
            self.assertEqual(r["counts"]["failed"], 0)

    def test_partial_known_violation_is_not_an_exact_total(self):
        for limit, state in ((0, "fail"), (1, "unknown"), (2, "unknown")):
            r, c = self.review([503, "missing"], limit)
            for key in ("errors", "http_errors"):
                self.assertIsNone(r["metrics"][key])
                self.assertEqual(c[key]["state"], state)
                self.assertIsNone(c[key]["actual"])
                self.assertIsNone(c[key]["overage"])
                self.assertEqual(c[key]["observed_lower_bound"], 1)
            self.assertEqual(c["failed"]["state"], "unknown")
            self.assertEqual(r["counts"]["http_errors"], 1)
            self.assertIsNone(compare_har_files(self.path,self.path)["metrics"]["http_errors"]["before"])

    def test_explicit_zero_distinct_from_absent(self):
        r, c = self.review([0, "0", "missing", 404], 1)
        self.assertEqual(r["counts"]["failed"], 2)
        self.assertEqual(r["coverage"]["http_status"], {"reported":1, "explicit_zero":2, "unusable":1})
        self.assertIsNone(r["metrics"]["failed"])
        self.assertEqual((c["failed"]["state"],c["failed"]["observed_lower_bound"]), ("fail",2))
        self.assertEqual((c["errors"]["state"], c["errors"]["observed_lower_bound"]), ("fail",3))
        r,c = self.review([0])
        self.assertEqual((r["metrics"]["failed"], c["failed"]["state"]), (1,"fail"))
        self.assertIsNone(r["metrics"]["http_errors"])

    def test_valid_codes_and_empty_keep_exact_values(self):
        for values, expected in (([],0), ([100,204,302,399],0), ([400,499,500,599],4)):
            r,c = self.review(values, expected)
            self.assertEqual(r["budget"]["state"], "pass")
            for key in ("http_errors", "errors"):
                self.assertEqual(r["metrics"][key], expected)
                self.assertEqual(c[key]["actual"], expected)
            self.assertEqual(r["metrics"]["failed"], 0)
