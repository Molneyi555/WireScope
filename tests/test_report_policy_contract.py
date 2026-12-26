import copy
import json
import subprocess
import sys
import unittest
from pathlib import Path

from scripts import report_policy_contract as gate
from wirescope.redact import RedactionRules
from wirescope.report import prepare_share_safe_comparison, prepare_share_safe_report, report_sharing_metadata


class ReceiptTests(unittest.TestCase):
    def setUp(self):
        self.base = report_sharing_metadata(True)
        self.canary = "synthetic-only-CANARY"

    def status(self, value, expected=None):
        out = gate.check(json.dumps(value).encode(), expected)
        self.assertEqual(set(out), {"status", "safe_to_publish_without_review"})
        self.assertIs(out["safe_to_publish_without_review"], False)
        self.assertNotIn(self.canary, json.dumps(out))
        return out["status"]

    def test_real_producers_and_independent_expected_counts(self):
        rules = RedactionRules(key_patterns=("ONE", "one", "USERNAME"),
                               header_patterns=("X-New", "*", "x-new"),
                               path_patterns=("*.New", "*.new", "summary.path"))
        for make in (prepare_share_safe_report, prepare_share_safe_comparison):
            receipt = make({}, rules)["sharing_safety"]
            self.assertEqual(self.status(receipt, (1, 1, 1)), "v2_policy_only")
            self.assertEqual(self.status(receipt, (1, 0, 1)), "unexpected_counts")
        self.assertEqual(self.status(self.base, (0, 0, 0)), "v2_policy_only")

    def test_fail_closed_at_every_level(self):
        for path in ((), ("redactions",), ("redactions", "additional_pattern_counts")):
            obj = copy.deepcopy(self.base)
            node = obj
            for key in path:
                node = node[key]
            node[self.canary] = self.canary
            self.assertEqual(self.status(obj), "invalid")
        for key in self.base:
            obj = self.base.copy()
            del obj[key]
            self.assertEqual(self.status(obj), "invalid")

    def test_counts_are_exact_safe_nonnegative_integers(self):
        for bad in (-1, False, True, 1.0, gate.MAX_COUNT + 1, [1], None, "1"):
            self.base["redactions"]["additional_pattern_counts"]["keys"] = bad
            self.assertEqual(self.status(self.base), "invalid")
        del self.base["redactions"]["additional_pattern_counts"]["keys"]
        self.assertEqual(self.status(self.base), "invalid")

    def test_required_flags_messages_and_not_session_or_tui(self):
        for r in gate.FLAGS:
            for v in (1, False):
                obj = copy.deepcopy(self.base)
                obj["redactions"][r] = v
                self.assertEqual(self.status(obj), "invalid")
        for field in ("remaining_visible", "limitations"):
            self.assertEqual(self.status(dict(self.base, **{field: [self.canary]})), "invalid")
        for field in ("review_recommended", "share_safe"):
            self.assertEqual(self.status(dict(self.base, **{field: 1})), "invalid")
        self.assertEqual(self.status({"sharing_safety": self.base}), "invalid")

    def test_private_legacy_and_versions(self):
        private = report_sharing_metadata(False)
        self.assertEqual(self.status(private), "private")
        self.assertEqual(self.status(dict(private, extra=self.canary)), "invalid")
        self.assertEqual(self.status({"schema_version": 1, "raw": self.canary}), "legacy_regenerate")
        for version in (0, 3):
            self.assertEqual(self.status(dict(self.base, schema_version=version)), "unsupported_version")
        for version in (True, "2", 2.0):
            self.assertEqual(self.status(dict(self.base, schema_version=version)), "invalid")

    def test_json_strict_and_bounded(self):
        for raw in (b"\xff", b" "*gate.LIMIT+b"{}", b'{"a":1,"a":2}',
                    b'{"schema_version":1,"r":{"a":1,"a":2}}', b'{"schema_version":NaN}',
                    b"[", b"["*1400+b"]"*1400, b"{}{}"):
            self.assertEqual(gate.check(raw)["status"], "invalid")

    def test_subprocess_never_reflects_input_or_arguments(self):
        script = str(Path(__file__).resolve().parents[1] / "scripts" / "report_policy_contract.py")
        for args, obj, code, name in (([], self.base, 0, "v2_policy_only"),
                (["--expect-counts", "1", "0", "0"], self.base, 2, "unexpected_counts"),
                ([self.canary], {}, 2, "invalid_arguments"),
                ([], {"schema_version": 1, "selectors": [self.canary]}, 2, "legacy_regenerate")):
            run = subprocess.run([sys.executable, "-I", script] + args, input=json.dumps(obj),
                                 capture_output=True, text=True, check=False)
            self.assertEqual((run.returncode, run.stderr), (code, ""))
            self.assertNotIn(self.canary, run.stdout)
            self.assertEqual(json.loads(run.stdout)["status"], name)
