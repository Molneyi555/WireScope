"""Rule canonicalization performance/semantics without caching observed hosts."""
import unittest
from unittest.mock import patch

from wirescope import tracker
from wirescope.public_suffix import canonical_host
from wirescope.tracker_data import TRACKER_DATASET, TRACKER_RULES


class TrackerRuleCacheTests(unittest.TestCase):
    def setUp(self):
        tracker._canonical_rule_domain.cache_clear()
        self.addCleanup(tracker._canonical_rule_domain.cache_clear)

    def test_only_bundled_rule_domains_are_cached(self):
        rules = {value for rule in TRACKER_RULES for value in rule.get("domains", ())}
        hosts = [f"host-{i}.example.invalid" for i in range(40)]
        with patch.object(tracker, "canonical_host", wraps=canonical_host) as canonical:
            for host in hosts:
                self.assertIsNone(tracker.classify_tracker(f"https://{host}/asset.js"))
        self.assertEqual(canonical.call_count, len(hosts) + len(rules))
        self.assertEqual(tracker._canonical_rule_domain.cache_info().currsize, len(rules))
        self.assertLessEqual(tracker._canonical_rule_domain.cache_info().maxsize, 256)
        self.assertEqual({call.args[0] for call in canonical.call_args_list}, set(hosts) | rules)

    def test_every_rule_and_label_boundary_preserve_full_evidence(self):
        for rule in TRACKER_RULES:
            domains = rule.get("domains", ())
            prefix = next(iter(rule.get("path_prefixes", ())), "")
            suffix = next(iter(rule.get("path_suffixes", ())), "")
            path = prefix + "/child" if prefix else "/asset" + suffix
            for host in domains or ("synthetic.example.invalid",):
                observed = "sub." + host if domains else host
                expected = {
                    "dataset": TRACKER_DATASET["name"], "dataset_version": TRACKER_DATASET["version"],
                    "rule_id": rule["id"], "owner": rule["owner"], "category": rule["category"],
                    "confidence": rule["confidence"],
                    "matched_on": "domain+path" if domains and (prefix or suffix) else "domain" if domains else "path",
                    "matched_value": prefix or suffix or host,
                    "domain": observed,
                    "explanation": rule["description"],
                }
                with self.subTest(rule=rule["id"], domain=host):
                    for _ in range(2):
                        self.assertEqual(tracker.classify_tracker("https://ignored.invalid"+path.upper(), observed.upper()+"."), expected)
                    if domains:
                        self.assertIsNone(tracker.classify_tracker("https://not"+host+path))
                        self.assertIsNone(tracker.classify_tracker("https://"+host+".example.invalid"+path))
                    if prefix:
                        self.assertIsNone(tracker.classify_tracker("https://"+host+prefix+"tail"))
                    if suffix:
                        self.assertIsNone(tracker.classify_tracker("https://"+host+"/?next="+suffix))

    def test_unicode_rule_retains_original_value_and_precedence(self):
        data = ({"id": "first", "owner": "Test", "category": "fixture", "confidence": "high",
                 "domains": ("BÜCHER.Example.",)},
                {"id": "second", "owner": "Test", "category": "fixture", "confidence": "low",
                 "domains": ("example",)})
        with patch.object(tracker, "TRACKER_RULES", data):
            for host in ("Bücher.Example.", "xn--bcher-kva.example"):
                result = tracker.classify_tracker("https://ignored.invalid/", host)
                self.assertEqual(result["rule_id"], "first")
                self.assertEqual(result["matched_value"], "BÜCHER.Example.")
                self.assertEqual(result["domain"], "xn--bcher-kva.example")
        with patch.object(tracker, "TRACKER_RULES", data[::-1]):
            self.assertEqual(tracker.classify_tracker("https://xn--bcher-kva.example/")["rule_id"], "second")
