"""Golden numeric boundaries and retained-cohort consistency (synthetic only)."""
from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from wirescope.baseline import (
    BASELINE_METRIC_NAMES, BaselineError, _set_stats, build_baseline,
    compare_baseline, load_baseline, validate_baseline,
)
from wirescope.budget import (
    MAX_BUDGET_POLICY_BYTES, evaluate_budgets, load_budget_policy,
    normalize_budget_policy, parse_byte_size,
)
from wirescope.cli import main
from wirescope.session import CorrelationEngine, SessionStore


def invented_session(path: Path, duration: float, ttfb: object = 5) -> str:
    # Fix session duration independently of machine load; measured request durations are fixture inputs.
    with patch("wirescope.session.utc_now", return_value="2026-01-01T00:00:00.000+00:00"), SessionStore(str(path)) as store:
        session_id = store.start_session(config={"capabilities": {"fixture": True}})
        CorrelationEngine(store, session_id).observe_normalized_request(
            {"id": path.stem, "url": "https://example.test/fixture", "domain": "example.test",
             "method": "GET", "duration_ms": duration, "transfer_bytes": 100,
             "status": 200, "failed": False, "timing": {"ttfb_ms": ttfb}},
            source="fixture",
        )
        store.finish_session(session_id)
    return str(path)


class CohortGoldenTests(unittest.TestCase):
    def test_outlier_percentile_and_unknown_coverage(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            # Hand oracle: median=10, MAD=0, linear p90=10+0.6*(100-10)=64.
            samples = [invented_session(root / f"sample-{i}.wsdb", value)
                       for i, value in enumerate((10, 10, 10, 10, 100))]
            baseline = build_baseline(samples)
            self.assertEqual(baseline["metrics"]["request_duration_p90_ms"], {
                "minimum": 10, "maximum": 100, "median": 10, "mad": 0, "p90": 64,
                "sample_count": 5, "missing_count": 0,
            })
            self.assertEqual(baseline, build_baseline(list(reversed(samples))))
            for value, expected in ((64, "stable"), (64.001, "regression")):
                candidate = invented_session(root / f"candidate-{value}.wsdb", value)
                result = compare_baseline(baseline, candidate)
                check = next(item for item in result["metrics"] if item["metric"] == "request_duration_p90_ms")
                self.assertEqual((check["status"], check["variability_upper"], check["relative_upper"]),
                                 (expected, 64, 11))
                # A known regression is a failure even if another metric is missing.
                if expected == "regression":
                    self.assertFalse(result["passed"])
            samples[-1] = invented_session(root / "missing-ttfb.wsdb", 100, ttfb=None)
            partial = build_baseline(samples)
            self.assertEqual(partial["metrics"]["ttfb_p90_ms"]["missing_count"], 1)
            comparison = compare_baseline(partial, samples[0])
            self.assertEqual(comparison["state"], "unknown")
            self.assertFalse(comparison["passed"])

    def test_cohort_summary_cannot_disagree_with_retained_samples(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            sessions = [invented_session(root / f"sample-{i}.wsdb", 100)
                        for i in range(3)]
            baseline = build_baseline(sessions)
            candidate = invented_session(root / "candidate.wsdb", 200)
            result = compare_baseline(baseline, candidate)
            self.assertEqual(result["state"], "regression")

            corrupted = json.loads(json.dumps(baseline))
            for aggregate in (corrupted, corrupted["cohorts"]["default"]["baseline"]):
                # A shape-valid fabricated upper bound used to hide a regression.
                aggregate["metrics"]["request_duration_p90_ms"].update(
                    median=1000, p90=1000, maximum=1000)
            path = root / "tampered.wsbaseline"
            path.write_text(json.dumps(corrupted), encoding="utf-8")
            with self.assertRaisesRegex(BaselineError, "aggregates disagree"):
                load_baseline(str(path))
            with self.assertRaisesRegex(BaselineError, "aggregates disagree"):
                compare_baseline(corrupted, candidate)

            corrupted = json.loads(json.dumps(baseline))
            for aggregate in (corrupted, corrupted["cohorts"]["default"]["baseline"]):
                stats = aggregate["sets"]["domains"]
                stats.update(observed=["invented.test"], stable=["invented.test"], frequency={"invented.test": 3})
            with self.assertRaisesRegex(BaselineError, "aggregates disagree"):
                validate_baseline(corrupted)

            corrupted = json.loads(json.dumps(baseline))
            corrupted["cohorts"]["default"]["sample_snapshots"][0]["metrics"]["transfer_bytes"] = True
            with self.assertRaisesRegex(BaselineError, "finite non-negative"):
                validate_baseline(corrupted)

            corrupted = json.loads(json.dumps(baseline))
            corrupted["cohorts"]["default"]["sample_snapshots"][0]["sets"]["domains"] = "not-a-list"
            with self.assertRaisesRegex(BaselineError, "string arrays"):
                validate_baseline(corrupted)

            corrupted = json.loads(json.dumps(baseline))
            corrupted["cohorts"]["default"]["sample_snapshots"][1] = corrupted["cohorts"]["default"]["sample_snapshots"][0]
            with self.assertRaisesRegex(BaselineError, "snapshots do not match"):
                validate_baseline(corrupted)
            self.assertEqual(set(baseline["metrics"]), BASELINE_METRIC_NAMES)

    def test_frequency_oracle_duplicate_values_count_once_per_sample(self):
        snapshots = [{"sets": {"domains": names}}
                     for names in (["x", "x", "y"], ["x", "z"], ["x", "y", "w"])]
        expected = {"observed": ["w", "x", "y", "z"], "stable": ["x"],
                    "frequency": {"w": 1, "x": 3, "y": 2, "z": 1}}
        self.assertEqual(_set_stats(snapshots, "domains"), expected)
        self.assertEqual(_set_stats(list(reversed(snapshots)), "domains"), expected)
        with patch("wirescope.baseline.MAX_SET_VALUES", 3):
            with self.assertRaisesRegex(BaselineError, "aggregate limit"):
                _set_stats(snapshots, "domains")


class BudgetGoldenTests(unittest.TestCase):
    def test_exact_decimal_byte_limits_and_boundaries(self):
        for text, expected in (
            ("9007199254740993 B", 9007199254740993),  # beyond binary float's exact-integer range
            ("9007199254740.993 KB", 9007199254740993),
            ("0.999 B", 0), ("2.5 MB", 2500000), ("2.5 MiB", 2621440),
            ("0.003 KiB", 3), ("0.99 KB", 990),
        ):
            with self.subTest(text=text):
                self.assertEqual(parse_byte_size(text), expected)
                self.assertTrue(evaluate_budgets({"summary": {"transfer_bytes": expected}}, {
                    "max_transfer_bytes": text})["passed"])
                self.assertFalse(evaluate_budgets({"summary": {"transfer_bytes": expected+1}}, {
                    "max_transfer_bytes": text})["passed"])
        for bad in (float("nan"), float("inf"), True, -0.5, "1iB", "9" * 10000):
            with self.assertRaises(ValueError):
                parse_byte_size(bad)

    def test_invalid_limits_and_measurements_never_pass(self):
        for value in (float("inf"), float("nan"), True, -1, 10**400):
            with self.assertRaises(ValueError):
                normalize_budget_policy({"max_requests": value})
        for actual in (None, float("inf"), -1, float("nan"), True, 0.1, 10**400):
            with self.assertRaisesRegex(ValueError, "not available"):
                evaluate_budgets({"summary": {"requests": actual}}, {"max_requests": 1})
        for actual in (101, -1, None):
            with self.assertRaisesRegex(ValueError, "not available"):
                evaluate_budgets({"scores": {"overall": actual}}, {"min_overall_score": 0})
        with self.assertRaisesRegex(ValueError, "partially decoded"):
            evaluate_budgets({"summary": {"requests": 0}, "parse_errors": ["invalid fixture record"]},
                             {"max_requests": 1})
        # Policy key insertion order must not affect the machine-readable checks.
        report = {"summary": {"requests": 2, "failed": 1, "http_errors": 1}}
        limits = {"max_requests": 3, "max_failed": 0, "max_errors": 2}
        self.assertEqual(evaluate_budgets(report, limits),
                         evaluate_budgets(report, dict(reversed(list(limits.items())))))

    def test_cdp_complete_transfer_evidence_takes_precedence_over_subtotal(self):
        partial = {"source_type": "cdp", "summary": {
            "requests": 2, "transfer_bytes": 60,
            "cdp_request_evidence": {"transfer_bytes": {
                "reported": 1, "unavailable": 1, "observed_sum": 60, "complete_total": None,
            }},
        }}
        with self.assertRaisesRegex(ValueError, "not available"):
            evaluate_budgets(partial, {"max_transfer_bytes": 1000})
        self.assertTrue(evaluate_budgets(partial, {"max_requests": 2})["passed"])
        evidence = partial["summary"]["cdp_request_evidence"]["transfer_bytes"]
        evidence.update(reported=2, unavailable=0, observed_sum=150, complete_total=150)
        self.assertFalse(evaluate_budgets(partial, {"max_transfer_bytes": 100})["passed"])
        self.assertTrue(evaluate_budgets(partial, {"max_transfer_bytes": 150})["passed"])
        evidence["reported"] = 1  # inconsistent coverage does not pass
        with self.assertRaisesRegex(ValueError, "not available"):
            evaluate_budgets(partial, {"max_transfer_bytes": 1000})
        del partial["summary"]["cdp_request_evidence"]  # existing report contract
        self.assertTrue(evaluate_budgets(partial, {"max_transfer_bytes": 60})["passed"])

    def test_bad_policy_rejected_before_it_can_be_used(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "policy.json"
            for raw in ('{"max_requests":1,"max_requests":100}',
                        '{"budgets":{"max_requests":2,"max_requests":3}}',
                        '{"max_requests":Infinity}', '{"max_requests":1e3000}',
                        ' ' * (MAX_BUDGET_POLICY_BYTES + 1)):
                path.write_text(raw, encoding="utf-8")
                with self.assertRaises(ValueError):
                    load_budget_policy(str(path))

            # JSON decimal numbers representing bytes must preserve their
            # exact floor, even beyond IEEE binary64's integer resolution.
            path.write_text('{"max_transfer_bytes":9007199254740995.0}', encoding="utf-8")
            policy = load_budget_policy(str(path))
            self.assertEqual(policy["max_transfer_bytes"], 9007199254740995)
            self.assertFalse(evaluate_budgets({"summary": {"transfer_bytes": 9007199254740996}},
                                              policy)["passed"])
            for raw in ('{"max_requests":-1e-500}', '{"min_overall_score":100.000000000000001}'):
                path.write_text(raw, encoding="utf-8")
                with self.assertRaises(ValueError):
                    load_budget_policy(str(path))

            # Real CLI with invented partial JSONL: a missing record is not a
            # successful zero-request budget.
            source = Path(directory) / "partial.jsonl"
            source.write_text('{"type":"session_start"}\n{broken\n', encoding="utf-8")
            with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
                with self.assertRaises(SystemExit) as exc:
                    main(["budget", str(source), "--max-requests", "100"])
            self.assertEqual(exc.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
