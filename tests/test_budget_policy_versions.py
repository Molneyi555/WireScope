"""Contract tests for budget --policy documents, on invented recordings."""
import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from wirescope.budget import load_budget_policy
from wirescope.cli import main


class BudgetPolicyVersionTests(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.directory = Path(td.name)
        self.policy = self.directory / "policy.json"

    def load(self, raw):
        self.policy.write_text(raw, encoding="utf-8-sig")
        return load_budget_policy(str(self.policy))

    def test_pinned_v1_matches_both_legacy_forms(self):
        limits = '{"max_transfer_bytes":9007199254740995.0,"max_requests":3}'
        for raw in (limits, '{"budgets":' + limits + '}',
                    '{"budgets":' + limits + ',"schema_version":1}'):
            with self.subTest(raw=raw):
                self.assertEqual(self.load(raw), {"max_requests": 3, "max_transfer_bytes": 9007199254740995})

    def test_unrecognized_versions_never_fall_back_to_legacy(self):
        for token in ('0', '2', '-1', 'true', 'false', '"1"', 'null', '1.0', '1e0', '{}', '[]'):
            with self.subTest(token=token), self.assertRaisesRegex(ValueError, "policy schema_version"):
                self.load('{"budgets":{"max_requests":4},"schema_version":' + token + '}')

    def test_malformed_envelopes_do_not_weaken_limits(self):
        for raw in (
            '{"schema_version":1}', '{"schema_version":1,"max_requests":1}',
            '{"budgets":{},"schema_version":1,"max_requests":1}',
            '{"schema_version":1,"budgets":{"max_request":1}}',
            '{"schema_version":1,"budgets":[]}', '{"schema_version":1,"budgets":{}}',
            '{"schema_version":1,"budgets":{"max_requests":1,"max_errors":null}}',
            '{"schema_version":1,"schema_version":1,"budgets":{"max_requests":1}}',
            '{"schema_version":1,"budgets":{"max_requests":0,"max_requests":3}}',
            '{"schema_version":1,"budgets":{"max_requests":NaN}}',
            '{"version":1,"budgets":{"max_requests":3}}',
            '{"max_requests":2,"budgets":{"max_requests":0}}',
        ):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                self.load(raw)
        self.assertEqual(self.load('{"budgets":{"max_requests":0,"max_errors":null}}'), {"max_requests": 0})

    def test_v1_validation_reports_field_location_without_echoing_values(self):
        for limits, prefix in (({"max_request": 2}, "$.budgets.max_request:"),
                               ({"max_transfer_bytes": "not a size"}, "$.budgets.max_transfer_bytes:"),
                               ({"min_cache_percent": 101}, "$.budgets.min_cache_percent:"),
                               ({"unknown\nfield": 1}, "$.budgets[?]:")):
            with self.subTest(limits=limits), self.assertRaises(ValueError) as err:
                self.load(json.dumps({"schema_version": 1, "budgets": limits}))
            self.assertTrue(str(err.exception).startswith(prefix))
            self.assertNotIn("\n", str(err.exception))

    def test_summary_cli_golden_equals_legacy_for_each_exit(self):
        src = self.directory / "private-fixture.har"
        src.write_text(json.dumps({"log": {"version": "1.2", "entries": [{
            "startedDateTime": "2026-01-01T00:00:00Z", "time": 100,
            "request": {"method": "GET", "url": "https://example.test/"},
            "response": {"status": 200, "bodySize": 100, "headersSize": 20},
            "timings": {"wait": 50},
        }]}}), encoding="utf-8")
        def run(doc, *extra):
            self.policy.write_text(json.dumps(doc), encoding="utf-8")
            out, err = io.StringIO(), io.StringIO()
            dest = self.directory / "summary.json"
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                try:
                    main(["budget", str(src), "--policy", str(self.policy), "--summary-json", "-o", str(dest), *extra])
                    code = 0
                except SystemExit as exc:
                    code = exc.code
            artifact = None
            if dest.exists():
                artifact = dest.read_bytes()
                dest.unlink()
            return code, out.getvalue(), err.getvalue(), artifact

        for limits, expected in (({"max_requests": 1}, 0), ({"max_requests": 0}, 1),
                                 ({"max_navigation_onload_ms": 1000}, 2)):
            with self.subTest(limits=limits):
                pinned = run({"schema_version": 1, "budgets": limits})
                self.assertEqual(pinned[0], expected)
                self.assertEqual(pinned, run(limits))
                self.assertEqual(pinned, run({"budgets": limits}))
                if expected == 2:
                    self.assertIsNone(pinned[3])
                else:
                    self.assertEqual(json.loads(pinned[3])["metrics"], {"requests": 1})
        # A valid explicit override still wins; an invalid policy cannot be rescued by it.
        self.assertEqual(run({"schema_version": 1, "budgets": {"max_requests": 0}}, "--max-requests", "1")[0], 0)
        code, out, err, artifact = run({"schema_version": 2, "budgets": {"max_requests": 1}}, "--max-requests", "1")
        self.assertEqual((code, out, artifact), (2, "", None))
        self.assertNotIn(str(self.directory), err)


if __name__ == "__main__":
    unittest.main()
