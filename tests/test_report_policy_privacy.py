"""Pattern definitions are configuration, not record evidence."""
import json
import tempfile
import unittest
from pathlib import Path

from wirescope.redact import RedactionRules, strict_share_safe_rules
from wirescope.report import (
    generate_comparison_html,
    generate_html_report,
    prepare_share_safe_comparison,
    prepare_share_safe_report,
    report_sharing_metadata,
)


class ReportPolicyPrivacyTests(unittest.TestCase):
    # Synthetic unused labels: their only possible source is local policy.
    patterns = ("paper-lantern*", "X-Orchid-Garden", "*.violet_drawer")
    rules = RedactionRules(key_patterns=(patterns[0],),
                           header_patterns=(patterns[1],),
                           path_patterns=(patterns[2],))

    def test_json_derivatives_never_publish_configuration_labels(self):
        for prepare in (prepare_share_safe_report, prepare_share_safe_comparison):
            with self.subTest(prepare=prepare.__name__):
                for pattern in self.patterns:
                    self.assertNotIn(pattern, json.dumps(prepare({}, self.rules)))

    def test_html_derivatives_never_embed_configuration_labels(self):
        with tempfile.TemporaryDirectory() as directory:
            for generate in (generate_html_report, generate_comparison_html):
                with self.subTest(generate=generate.__name__):
                    path = Path(directory) / "report.html"
                    generate({}, str(path), share_safe=True, redaction_rules=self.rules)
                    body = path.read_text(encoding="utf-8")
                    for pattern in self.patterns:
                        self.assertNotIn(pattern, body)

    def test_policy_counts_are_distinct_nonbaseline_selectors_not_hits(self):
        rules = RedactionRules(key_patterns=("ONE", "one", "USERNAME"),
                               header_patterns=("X-New", "*", "x-new"),
                               path_patterns=("*.New", "*.new", "summary.path"))
        for policy in (rules, strict_share_safe_rules(rules)):
            metadata = report_sharing_metadata(True, policy)
            self.assertEqual(metadata["schema_version"], 2)
            redactions = metadata["redactions"]
            self.assertEqual(redactions["additional_pattern_counts"], {"keys": 1, "headers": 1, "paths": 1})
            self.assertTrue(redactions["all_header_values"])
            self.assertTrue(metadata["review_recommended"])
            for old_field in ("custom_key_rules", "custom_header_rules", "custom_path_rules"):
                self.assertNotIn(old_field, redactions)
        self.assertEqual(report_sharing_metadata(True)["redactions"]["additional_pattern_counts"],
                         {"keys": 0, "headers": 0, "paths": 0})

    def test_additional_policy_still_applies_and_evidence_survives(self):
        source = {"paper-lantern-id": "fixture-value", "nested": {"violet_drawer": "fixture-value"},
                  "summary": {"requests": 0, "page_span_ms": None}}
        cleaned = prepare_share_safe_report(source, self.rules)
        self.assertEqual(cleaned["paper-lantern-id"], "[REDACTED]")
        self.assertEqual(cleaned["nested"]["violet_drawer"], "[REDACTED]")
        self.assertEqual(cleaned["summary"], source["summary"])
        self.assertEqual(source["nested"]["violet_drawer"], "fixture-value")

    def test_previous_receipt_is_replaced_only_in_new_derivative(self):
        old = {"schema_version": 1, "redactions": {"custom_key_rules": [self.patterns[0]]}}
        for prepare in (prepare_share_safe_report, prepare_share_safe_comparison):
            source = {"sharing_safety": old}
            self.assertNotIn(self.patterns[0], json.dumps(prepare(source)))
            self.assertEqual(source["sharing_safety"], old)
