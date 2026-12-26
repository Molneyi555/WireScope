"""Offline count coverage/provenance contracts; all rows are invented."""
import copy
import hashlib
import itertools
import json
import math
import operator
import os
from pathlib import Path
import tempfile
import unittest

from wirescope.rules import _ratio_decision, RulePackError, analyze_session_with_rules, builtin_rule_pack, load_rule_pack, show_rule, validate_rule_pack
from wirescope.session import EventEnvelope, SessionStore

COMPARE = {"eq": operator.eq, "ne": operator.ne, "gt": operator.gt,
           "gte": operator.ge, "lt": operator.lt, "lte": operator.le}
BASE_WHERE = {"field": "payload.duration", "op": "gte", "value": 500}


def fixture_rule():
    rule = builtin_rule_pack()["rules"][0]
    rule["when"] = {"count": {"source": "events", "where": BASE_WHERE}, "op": "gte", "value": 1}
    rule["evidence"] = {"source": "events", "where": BASE_WHERE}
    return rule


def fixture_pack():
    pack = builtin_rule_pack()
    pack["id"] = "example.coverage"
    pack["rules"] = [fixture_rule()]
    return pack


class RuleCoverageTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.path = str(self.root / "example.wsdb")
        with SessionStore(self.path) as store:
            sid = store.start_session()
            for payload in ({"duration": 800}, {"duration": 10}, {"note": "NOT-AN-OUTPUT"}, {}):
                store.add_event(EventEnvelope(event_type="test", source="fixture", payload=payload))
            store.finish_session(sid)

    def test_compare_every_completion_of_two_unobserved_rows(self):
        pack = fixture_pack()
        pack["rules"] = []
        expected = {}
        for op, limit in itertools.product(COMPARE, (0, 1, 1.5, 2, 3, 4)):
            rule = fixture_rule()
            rule["id"] = f"{op}-{limit}"
            rule["when"].update(op=op, value=limit)
            pack["rules"].append(rule)
            outcomes = {COMPARE[op](n, limit) for n in (1, 2, 3)}
            expected[rule["id"]] = (
                "unevaluable" if len(outcomes) > 1 else "matched" if True in outcomes else "not-matched")
        report = analyze_session_with_rules(self.path, [pack])
        for item in report["evaluations"]:
            self.assertEqual(item["status"], expected[item["rule_id"]], item)
            self.assertEqual(item["count_coverage"], {"rows": 4, "matched": 1, "not_matched": 1,
                                                       "unknown": 2, "minimum": 1, "maximum": 3})
        self.assertNotIn("NOT-AN-OUTPUT", json.dumps(report))

    def test_ratio_oracle_all_small_integer_rectangles(self):
        # Independent oracle enumerates every allowed pair; zero denominator
        # makes the entire question unevaluable, not a removable sample.
        ranges = list(itertools.combinations_with_replacement(range(5), 2))
        thresholds = {-1, 0, 0.3, 5}
        for n in range(5):
            for d in range(1, 5):
                q = n / d
                thresholds.update((q, math.nextafter(q, math.inf), math.nextafter(q, -math.inf)))
        for (nlo, nhi), (dlo, dhi), op, target in itertools.product(ranges, ranges, COMPARE, thresholds):
            result = _ratio_decision(nlo, nhi, dlo, dhi, False, op, target, [0])
            answers = {COMPARE[op](n / d, target)
                       for d in range(max(1, dlo), dhi + 1) for n in range(nlo, nhi + 1)}
            expected = answers.pop() if dlo and len(answers) == 1 else None
            self.assertIs(result, expected, (nlo, nhi, dlo, dhi, op, target))
        # Two adjacent small-denominator fractions near the source limit.
        near = 249998 / 249999
        self.assertIsNone(_ratio_decision(249998, 249999, 249999, 250000, False, "eq", near, [0]))
        self.assertIs(_ratio_decision(249998, 249999, 249999, 250000, False,
                                      "eq", math.nextafter(near, math.inf), [0]), False)

    def test_ratio_report_bounds_default_denominator_and_reopened_session(self):
        pack = fixture_pack()
        spec = {"source": "events", "where": BASE_WHERE}
        cases = {
            "lower-met": (spec, "gte", 0.25, "matched"),
            "above-upper": (spec, "gt", 0.75, "not-matched"),
            "missing-value-matters": (spec, "eq", 0.5, "unevaluable"),
            "in-range-unattainable": (spec, "eq", 0.3, "not-matched"),
            "same-selector": (dict(spec, denominator_where=BASE_WHERE), "eq", 1, "matched"),
            "independent-counts": ({"source": "events", "denominator_where": BASE_WHERE},
                                   "gt", 1, "matched"),
            "possibly-zero": (dict(spec, denominator_where={"field": "payload.duration", "op": "gt",
                                                            "value": 900}), "gte", -1, "unevaluable"),
        }
        pack["rules"] = []
        for rid, (ratio, op, target, _) in cases.items():
            rule = fixture_rule()
            rule.update(id=rid, when={"ratio": ratio, "op": op, "value": target})
            pack["rules"].append(rule)
        report = analyze_session_with_rules(self.path, [pack])
        self.assertEqual(report["evaluations"], analyze_session_with_rules(self.path, [pack])["evaluations"])
        for row in report["evaluations"]:
            rid = row["rule_id"]
            self.assertEqual(row["status"], cases[rid][-1])
            coverage = row["ratio_coverage"]
            self.assertEqual(set(coverage), {"rows", "numerator_minimum", "numerator_maximum",
                                            "denominator_minimum", "denominator_maximum"})
            self.assertNotIn("count_coverage", row)
            if rid == "lower-met":
                self.assertEqual(coverage, {"rows": 4, "numerator_minimum": 1, "numerator_maximum": 3,
                                            "denominator_minimum": 4, "denominator_maximum": 4})
            if rid == "possibly-zero":
                self.assertIn("zero", row["reason"])
                self.assertEqual((coverage["denominator_minimum"], coverage["denominator_maximum"]), (0, 2))

    def test_ratio_distinct_selectors_do_not_infer_membership(self):
        # Python considers True == 1; the rule language explicitly does not.
        with SessionStore(self.path) as store:
            sid = store.start_session()
            for value in (True, True, 1):
                store.add_event(EventEnvelope(event_type="test", source="fixture", payload={"v": value}))
            store.finish_session(sid)
        pack = fixture_pack()
        pack["rules"][0]["when"] = {"ratio": {"source": "events",
            "where": {"field": "payload.v", "op": "eq", "value": True},
            "denominator_where": {"field": "payload.v", "op": "eq", "value": 1}}, "op": "eq", "value": 2}
        report = analyze_session_with_rules(self.path, [pack], session_id=sid)
        self.assertEqual(report["evaluations"][0]["status"], "matched")

    def test_unrelated_event_does_not_hide_observed_slow_request(self):
        with SessionStore(self.path) as store:
            sid = store.start_session()
            store.add_event(EventEnvelope(event_type="dns.servfail", source="fixture", payload={}))
            store.add_event(EventEnvelope(event_type="http.request.observed", source="fixture",
                                          payload={"request": {"duration_ms": 1400}}))
            store.finish_session(sid)
        result = analyze_session_with_rules(self.path, session_id=sid)
        row = next(r for r in result["evaluations"] if r["rule_id"] == "slow-load-path")
        self.assertEqual(row["status"], "matched")
        self.assertEqual(row["count_coverage"]["unknown"], 1)
        finding = next(f for f in result["findings"] if f["rule_id"] == "slow-load-path")
        self.assertEqual([x["event_type"] for x in finding["evidence"]], ["http.request.observed"])

    def test_pack_identity_describes_data_not_origin(self):
        pack = fixture_pack()
        def metadata(p):
            return analyze_session_with_rules(self.path, [p])["packs"][0]
        a = metadata(pack)
        same = dict(reversed(list(pack.items())))
        self.assertEqual(a, metadata(same))
        self.assertEqual(a, show_rule(pack["rules"][0]["id"], [pack])["pack"])
        self.assertEqual(a["definition_sha256"], hashlib.sha256(json.dumps(pack, sort_keys=True,
                         separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()).hexdigest())
        self.assertEqual(a["definition_origin"], "custom")
        changed = copy.deepcopy(pack)
        changed["rules"][0]["when"]["value"] = 2
        self.assertNotEqual(a["definition_sha256"], metadata(changed)["definition_sha256"])
        core = builtin_rule_pack()
        self.assertEqual(metadata(core)["definition_origin"], "bundled-definition")
        core["rules"][0]["when"] = pack["rules"][0]["when"]
        with self.assertRaises(RulePackError):
            metadata(core)
        self.assertEqual(metadata(builtin_rule_pack())["definition_origin"], "bundled-definition")

    def test_container_in_enum_field_is_a_pack_error(self):
        for key, bad in (("predicate", {"field": "id", "op": []}),
                         ("predicate", {"count": {"source": {}}, "op": "eq", "value": 0}),
                         ("predicate", {"count": {"source": "events"}, "op": [], "value": 0}),
                         ("predicate", {"domain": {"field": "id", "mode": {}, "value": "test"}}),
                         ("severity", []), ("evidence", {})):
            with self.subTest(key=key):
                pack = fixture_pack()
                if key == "predicate":
                    pack["rules"][0]["when"] = bad
                elif key == "evidence":
                    pack["rules"][0]["evidence"]["source"] = bad
                else:
                    pack["rules"][0][key] = bad
                with self.assertRaises(RulePackError):
                    validate_rule_pack(pack)

    def test_pack_input_regular_utf8_bom_and_invalid_content(self):
        raw = json.dumps(fixture_pack()).encode()
        target = self.root / "policy.json"
        target.write_bytes(b"\xef\xbb\xbf" + raw)
        self.assertEqual(load_rule_pack(str(target)), fixture_pack())
        target.write_bytes(b"\xff")
        with self.assertRaises(RulePackError):
            load_rule_pack(str(target))
        target.write_bytes(raw)
        link = self.root / "symlink"
        link.symlink_to(target)
        with self.assertRaises(RulePackError):
            load_rule_pack(str(link))
        if hasattr(os, "mkfifo"):
            fifo = self.root / "fifo"
            os.mkfifo(fifo)
            with self.assertRaises(RulePackError):
                load_rule_pack(str(fifo))
