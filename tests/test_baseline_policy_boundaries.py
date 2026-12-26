"""Offline golden policy cases: expected values derived independently, not via policy code."""
import tempfile
import unittest
from pathlib import Path

from test_baseline import make_session
from wirescope.baseline import BaselineError, build_baseline, compare_baseline


class BaselinePolicyBoundaryTests(unittest.TestCase):
    def baseline(self, root, values):
        paths = []
        for index, value in enumerate(values):
            path = root / ('reference-%s.wsdb' % index)
            make_session(path, duration_ms=value, transfer_bytes=100)
            paths.append(str(path))
        return build_baseline(paths)

    def compare(self, root, baseline, value, **policy):
        path = root / ('current-%s.wsdb' % value)
        make_session(path, duration_ms=value, transfer_bytes=100)
        result = compare_baseline(baseline, str(path), **policy)
        return next(m for m in result['metrics'] if m['metric'] == 'request_duration_p90_ms')

    def test_strict_relative_limit_on_both_sides(self):
        # 100 + 15% of 100 = 115; equality is not a regression.
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            baseline = self.baseline(root, [100, 100, 100])
            for actual, expected in [(114.999999, 'stable'), (115, 'stable'), (115.000001, 'regression')]:
                with self.subTest(actual=actual):
                    row = self.compare(root, baseline, actual, relative_threshold=0.15)
                    self.assertEqual(row['relative_upper'], 115)
                    self.assertEqual(row['status'], expected)

    def test_strict_mad_limit_on_both_sides(self):
        # Median .2, MAD .1, interpolated p90 .28; max(.28, .2 + 1.4*.1) = .34.
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            baseline = self.baseline(root, [0.1, 0.2, 0.3])
            for actual, expected in [(0.339999, 'stable'), (0.34, 'stable'), (0.340001, 'regression')]:
                with self.subTest(actual=actual):
                    row = self.compare(root, baseline, actual, relative_threshold=0, mad_multiplier=1.4)
                    self.assertEqual(row['variability_upper'], 0.34)
                    self.assertEqual(row['status'], expected)

    def test_report_does_not_hide_precision_of_relative_limit(self):
        # A six-decimal display makes the real limit indistinguishable from the median.
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            baseline = self.baseline(root, [1, 1, 1])
            row = self.compare(root, baseline, 1.00000005, relative_threshold=0.00000006)
            self.assertEqual(row['status'], 'stable')
            self.assertEqual(row['relative_upper'], 1.00000006)

    def test_outlier_p90_dominates_both_other_limits(self):
        # Sorted [1, 1, 1, 11] has median 1, MAD 0, and rank 2.7: p90 = 8.
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            baseline = self.baseline(root, [11, 1, 1, 1])
            for actual, expected in [(7.9, 'stable'), (8, 'stable'), (8.1, 'regression')]:
                with self.subTest(actual=actual):
                    row = self.compare(root, baseline, actual, relative_threshold=0.15)
                    self.assertEqual(row['relative_upper'], 1.15)
                    self.assertEqual(row['variability_upper'], 8)
                    self.assertEqual(row['status'], expected)

    def test_policy_overflow_has_domain_error(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            baseline = self.baseline(root, [100, 100, 100])
            with self.assertRaisesRegex(BaselineError, 'overflow'):
                self.compare(root, baseline, 115, relative_threshold=1e308)
