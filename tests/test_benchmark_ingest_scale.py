"""Small deterministic smoke test for the bounded large-file ingest benchmark."""
import tempfile
import unittest
from pathlib import Path

from benchmarks.benchmark_ingest_scale import run, write_fixture


class IngestScaleBenchmarkTests(unittest.TestCase):
    def test_fixture_is_deterministic_and_contains_no_real_endpoints(self):
        with tempfile.TemporaryDirectory() as directory:
            first = Path(directory) / "first.jsonl"
            second = Path(directory) / "second.jsonl"
            self.assertEqual(write_fixture(first, 200), write_fixture(second, 200))
            self.assertEqual(first.read_bytes(), second.read_bytes())
            self.assertIn(b"192.0.2.1", first.read_bytes())
            self.assertIn(b".example.invalid", first.read_bytes())
            self.assertEqual(len(first.read_bytes().splitlines()), 203)

    def test_child_receipts_are_reproducible_and_budgeted(self):
        result = run(count=250, repeats=2, profile_count=100)
        self.assertEqual(result["events"], 250)
        self.assertEqual(result["repeats"], 2)
        self.assertEqual(len(result["samples"]), 2)
        self.assertEqual(len(result["fixture_sha256"]), 64)
        self.assertEqual(result["semantic"]["counts"]["events"], 250)
        self.assertEqual(result["semantic"]["integrity_check"], "ok")
        self.assertGreater(result["semantic"]["counts"]["entities"], 0)
        self.assertGreater(result["semantic"]["counts"]["relations"], 0)
        self.assertEqual([error["line"] for error in result["semantic"]["errors"]], [1, 253])
        self.assertGreater(result["p50_ms"], 0)
        self.assertGreater(result["peak_rss_bytes_max"], 0)
        self.assertTrue(result["profile"]["hot_paths"])
        self.assertEqual(result["profile"]["events"], 100)

    def test_hard_input_limits_reject_unbounded_requests(self):
        for count, repeats, profile_count in ((99, 1, None), (100001, 1, None),
                                               (100, 6, None), (100, 1, 10001)):
            with self.assertRaises(ValueError):
                run(count, repeats, profile_count)
