"""Known transfer totals, compatibility subtotals and exact policy boundaries."""
import json
import tempfile
import unittest
from pathlib import Path

from wirescope.manifest import check_manifest, discover_manifest
from wirescope.session import import_recording


def evaluate(source, maximum, optional=False):
    m = discover_manifest(str(source), profile="default")
    m.update(mode="policy", approved=True)
    p = m["profiles"]["default"]
    p.update(protocols=[], ports=[], domains={"allowed": [], "denied": [], "allowed_registrable": []},
             tls_minimum=None, budgets={"transfer_bytes": maximum},
             optional_checks=["rules.allowed", "trackers.allowed"] +
             (["budget.transfer_bytes"] if optional else []))
    result = check_manifest(m, str(source), profile_name="default")
    row = next(r for r in result["checks"] if r["id"] == "budget.transfer_bytes")
    return row["status"], row["actual"], result["passed"]


def har(path, responses):
    entries = [{"startedDateTime": "2026-01-01T10:00:00Z", "time": 1,
                "request": {"method": "GET", "url": "https://invented.test/file"},
                "response": {"status": 200, **r}, "timings": {"wait": 1}} for r in responses]
    path.write_text(json.dumps({"log": {"version": "1.2", "entries": entries}}), encoding="utf-8")


class ManifestTransferCoverageTests(unittest.TestCase):
    def assert_har_and_session(self, responses, limit, expected, optional=False):
        with tempfile.TemporaryDirectory() as d:
            raw, db = Path(d) / "tiny.har", Path(d) / "tiny.wsdb"
            har(raw, responses)
            self.assertEqual(import_recording(str(raw), str(db), importer_format="har")["status"], "complete")
            direct = evaluate(raw, limit, optional)
            raw.unlink()
            self.assertEqual(evaluate(db, limit, optional), expected)
            self.assertEqual(direct, expected)

    def test_partial_component_not_a_total(self):
        self.assert_har_and_session([{"bodySize": 7, "headersSize": -1}], 7, ("unevaluable", None, False))

    def test_unknown_pair_not_zero(self):
        self.assert_har_and_session([{}], 0, ("unevaluable", None, False))

    def test_one_missing_transfer_makes_total_unavailable(self):
        self.assert_har_and_session([{"_transferSize": 9}, {"headersSize": 0}],
                                    9, ("unevaluable", None, True), optional=True)

    def test_vendor_zero_and_complete_components_are_measured(self):
        self.assert_har_and_session([{"_transferSize": 0, "bodySize": 20}], 0, ("pass", 0, True))
        self.assert_har_and_session([{"bodySize": 7, "headersSize": 2}], 8, ("violation", 9, False))

    def test_exact_raw_integer_limit_above_binary64_boundary(self):
        with tempfile.TemporaryDirectory() as d:
            raw = Path(d) / "tiny.har"
            har(raw, [{"_transferSize": 2**53 + 1}])
            self.assertEqual(evaluate(raw, 2**53), ("violation", 2**53 + 1, False))

    def test_cdp_open_and_closed(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "tiny.jsonl"
            def event(method, **params):
                return json.dumps({"type": "cdp_event", "method": "Network." + method,
                                   "params": {"requestId": "1", **params}}) + "\n"
            start = event("requestWillBeSent", request={"url": "https://invented.test/a", "method": "GET"},
                          timestamp=1, wallTime=1767225600)
            path.write_text(start)
            self.assertEqual(evaluate(path, 0), ("unevaluable", None, False))
            complete = start + event("loadingFinished", timestamp=2, encodedDataLength=0)
            path.write_text(complete)
            self.assertEqual(evaluate(path, 0), ("pass", 0, True))
            path.write_text(complete + "{not-json}\n")
            self.assertEqual(evaluate(path, 0), ("unevaluable", None, False))
