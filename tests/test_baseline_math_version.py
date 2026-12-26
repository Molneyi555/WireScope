"""Offline baseline arithmetic: immutable legacy archives and decimal goldens."""
import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path

from test_baseline import make_session
from wirescope.baseline import (
    BaselineError, build_baseline, compare_baseline, load_baseline, session_snapshot,
    update_baseline, validate_baseline,
)
from wirescope.session import CorrelationEngine, SessionStore

DURATION = "request_duration_p90_ms"
TTFB = "ttfb_p90_ms"
VERSION = "baseline_math_version"


def two_requests(path, pair=(0.1, 0.4)):
    with SessionStore(str(path)) as store:
        sid = store.start_session(config={"capabilities": {}})
        engine = CorrelationEngine(store, sid)
        for i, duration in enumerate(pair):
            engine.observe_normalized_request(
                {"id": str(i), "url": "https://example.invalid/a", "method": "GET",
                 "domain": "example.invalid", "duration_ms": duration, "transfer_bytes": 1,
                 "timing": {"ttfb_ms": duration}, "status": 200, "failed": False},
                source="synthetic",
            )
        store.finish_session(sid)


class BaselineMathVersionTests(unittest.TestCase):
    def group(self, root, values):
        paths = []
        for i, value in enumerate(values):
            path = root / ("%s.wsdb" % i)
            make_session(path, duration_ms=value, transfer_bytes=2)
            paths.append(str(path))
        return build_baseline(paths)

    def test_exact_p90_changes_decision_at_equality_but_not_above(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            first = root / "equal.wsdb"
            two_requests(first)
            b = build_baseline([str(first)], allow_single=True, absolute_budgets={DURATION: 0.37})
            self.assertEqual(b[VERSION], 1)
            snap = session_snapshot(str(first))
            self.assertEqual([snap["metrics"][m] for m in (DURATION, TTFB)], [0.37, 0.37])
            self.assertEqual(compare_baseline(b, str(first))["metrics"][0]["status"], "stable")
            above = root / "above.wsdb"
            two_requests(above, (0.1, 0.400001))
            self.assertEqual(session_snapshot(str(above))["metrics"][DURATION], 0.3700009)
            self.assertEqual(compare_baseline(b, str(above))["metrics"][0]["status"], "regression")

    def test_even_sample_rank_and_mad_use_unrounded_median(self):
        with tempfile.TemporaryDirectory() as work:
            b = self.group(Path(work), [0, 0.000001, 0.000002, 0.000005])
            # In microseconds: median 1.5, p90 4.1, deviations .5,.5,1.5,3.5.
            self.assertEqual(b["metrics"][DURATION], {
                "minimum": 0, "maximum": 0.000005, "median": 0.000002,
                "p90": 0.000004, "mad": 0.000001, "sample_count": 4, "missing_count": 0,
            })

    def test_v2_unmarked_archive_validates_without_mutation_and_updates_in_legacy_mode(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            b = self.group(root, [1.0000005] * 3)
            self.assertEqual(b["metrics"][DURATION]["median"], 1.0)
            cohort = b["cohorts"]["default"]
            # Before decimal v1, round(float('1.0000005'), 6) was 1.000001.
            for aggregate in (b, cohort["baseline"]):
                aggregate.pop(VERSION, None)
                for key in ("minimum", "maximum", "p90", "median"):
                    aggregate["metrics"][DURATION][key] = 1.000001
            for snap in cohort["sample_snapshots"]:
                snap.pop(VERSION)
            archive = root / "legacy.json"
            content = json.dumps(b).encode()
            archive.write_bytes(content)
            self.assertEqual(load_baseline(str(archive)), b)
            extra = root / "extra.wsdb"
            make_session(extra, duration_ms=1.0000005, transfer_bytes=2)
            updated = update_baseline(b, {"default": [str(extra)]})
            self.assertNotIn(VERSION, updated)
            self.assertTrue(all(VERSION not in s for s in updated["cohorts"]["default"]["sample_snapshots"]))
            self.assertEqual(updated["metrics"][DURATION]["median"], 1.000001)
            self.assertEqual(archive.read_bytes(), content)
            self.assertEqual(json.dumps(b).encode(), content)
            # Even a plausible replacement must not pass historical revalidation.
            broken = copy.deepcopy(b)
            for summary in [broken, broken["cohorts"]["default"]["baseline"]]:
                summary["metrics"][DURATION]["minimum"] = 1.0
            with self.assertRaisesRegex(BaselineError, "aggregates disagree"):
                validate_baseline(broken)

    def test_unmarked_aggregate_comparison_uses_original_extractor(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "equal.wsdb"
            two_requests(path)
            b = build_baseline([str(path)], allow_single=True, absolute_budgets={DURATION: 0.37})
            # Standalone v1 archive stores no samples; its old extractor must be used.
            legacy = copy.deepcopy(b["cohorts"]["default"]["baseline"])
            legacy.pop(VERSION)
            row = compare_baseline(legacy, str(path))["metrics"][0]
            self.assertEqual((row["actual"], row["status"]), (0.3700000000000001, "regression"))

    def test_unknown_versions_and_mixed_samples_do_not_validate(self):
        with tempfile.TemporaryDirectory() as work:
            b = self.group(Path(work), [1, 2, 3])
            for version in (0, 2, True, 1.0, None):
                broken = copy.deepcopy(b)
                broken["cohorts"]["default"]["sample_snapshots"][0][VERSION] = version
                with self.subTest(version=version), self.assertRaisesRegex(BaselineError, "math version"):
                    validate_baseline(broken)
            broken = copy.deepcopy(b)
            broken["cohorts"]["default"]["sample_snapshots"][0].pop(VERSION)
            with self.assertRaisesRegex(BaselineError, "same baseline math version"):
                validate_baseline(broken)

    def test_large_finite_even_median_is_not_infinite(self):
        with tempfile.TemporaryDirectory() as work:
            b = self.group(Path(work), [sys.float_info.max] * 4)
            self.assertEqual(b["metrics"][DURATION]["median"], sys.float_info.max)
            self.assertEqual(b["metrics"][DURATION]["mad"], 0)
