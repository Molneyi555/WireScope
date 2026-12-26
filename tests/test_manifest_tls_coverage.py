"""Offline TLS-minimum policy tests; all observations and endpoints are invented."""
import json
import tempfile
import unittest
from pathlib import Path

from wirescope.manifest import check_manifest, discover_manifest
from wirescope.session import CorrelationEngine, SessionStore


def make_sources(directory, observations):
    root = Path(directory)
    cdp, db = root / "example.jsonl", root / "example.wsdb"
    events = []
    with SessionStore(str(db)) as store:
        sid = store.start_session(config={"capabilities": {}})
        engine = CorrelationEngine(store, sid)
        for i, (scheme, tag) in enumerate(observations):
            url = f"{scheme}://example.test/{i}"
            details = {} if tag is None else {"protocol": tag}
            method = {"url": url, "method": "GET"}
            response = {"status": 200, "protocol": "h2", "securityDetails": details}
            for offset, event, data in [
                (0, "requestWillBeSent", {"request": method, "wallTime": 1767225600 + i}),
                (.01, "responseReceived", {"response": response}),
                (.02, "loadingFinished", {"encodedDataLength": 0}),
            ]:
                events.append({"type": "cdp_event", "method": "Network." + event, "params": {
                    "timestamp": 10 + i + offset, "requestId": str(i + 1), **data,
                }})
            engine.observe_normalized_request({
                **method, "id": str(i + 1), "domain": "example.test", "scheme": scheme,
                "security_details": details, "protocol": "h2", "remote_port": 443,
                "duration_ms": 20, "transfer_bytes": 0, "status": 200, "failed": False,
                "timing": {"ttfb_ms": 10}, "tracker_match": None,
            }, source="synthetic")
        store.finish_session(sid)
    cdp.write_text("".join(json.dumps(event) + "\n" for event in events), encoding="utf-8")
    return cdp, db


class ManifestTlsCoverageTests(unittest.TestCase):
    def assert_decision(self, observations, status, evidence, optional=False):
        with tempfile.TemporaryDirectory() as d:
            for path in make_sources(d, observations):
                with self.subTest(source=path.suffix):
                    manifest = discover_manifest(str(path), profile="p")
                    manifest.update(mode="policy", approved=True)
                    profile = manifest["profiles"]["p"]
                    profile.update(tls_minimum="TLS 1.2", budgets={},
                                   optional_checks=["rules.allowed", "trackers.allowed"] +
                                                   (["tls"] if optional else []))
                    result = check_manifest(manifest, str(path), profile_name="p")
                    item = next(row for row in result["checks"] if row["id"] == "tls")
                    self.assertEqual((item["status"], item["actual"]), (status, evidence))
                    self.assertEqual(item["required"], not optional)
                    self.assertEqual(result["passed"], status == "pass" or
                                     (optional and status == "unevaluable"))

    def test_confirmed_weak_survives_missing_record(self):
        self.assert_decision([("https", "TLS 1.1"), ("https", None)], "violation", ["TLS 1.1"])

    def test_optional_confirmed_weak_still_fails_with_incomplete_data(self):
        self.assert_decision([("https", None), ("wss", "TLS 1.0")], "violation", ["TLS 1.0"], True)

    def test_secure_equal_plus_missing_is_unknown_not_pass(self):
        self.assert_decision([("https", "TLS 1.2"), ("https", None)], "unevaluable", None)

    def test_unknown_version_is_not_evidence_of_weak_tls(self):
        self.assert_decision([("https", "unmapped"), ("https", None)], "unevaluable", None, True)

    def test_cleartext_annotation_cannot_make_compliant_tls_fail(self):
        self.assert_decision([("https", "TLS 1.2"), ("http", "TLS 1.0")], "pass", [])

    def test_cleartext_only_not_policy_evidence(self):
        self.assert_decision([("http", "TLS 1.0")], "unevaluable", None)

    def test_non_scalar_version_is_unmeasured(self):
        self.assert_decision([("https", {"name": "TLS 1.0"})], "unevaluable", None)

    def test_known_bad_versions_sorted_and_deduplicated(self):
        self.assert_decision([("https", t) for t in ("TLS 1.1", "TLS 1.1", "TLS 1.0")],
                             "violation", ["TLS 1.0", "TLS 1.1"])
