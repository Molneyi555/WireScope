from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from wirescope.baseline import baseline_trend, build_baseline, compare_sessions, update_baseline
from wirescope.importers import get_importer, list_importers
from wirescope.session import CorrelationEngine, EventEnvelope, SessionStore, import_recording


def make_session(path: Path, index: int, *, domain: str = "example.com") -> None:
    with SessionStore(str(path)) as store:
        session_id = store.start_session(config={"capabilities": {"fixture": True}})
        CorrelationEngine(store, session_id).observe_normalized_request(
            {
                "id": f"request-{index}",
                "url": f"https://{domain}/resource",
                "domain": domain,
                "method": "GET",
                "status": 200,
                "failed": False,
                "transfer_bytes": 100 + index,
                "duration_ms": 10 + index,
                "timing": {"ttfb_ms": 5 + index},
            },
            source="fixture",
        )
        for _item in range(index):
            store.add_event(EventEnvelope(event_type="fixture", source="fixture"), session_id=session_id)
        store.finish_session(session_id)


class Version080Tests(unittest.TestCase):
    def test_baseline_annotations_and_segmented_trend_are_copy_forward(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            initial = []
            for index in range(3):
                path = root / f"blue-{index}.wsdb"
                make_session(path, index)
                initial.append(str(path))
            baseline = build_baseline(
                initial, annotations={"release": "blue", "environment": "canary"}
            )
            source = json.dumps(baseline, sort_keys=True)
            green = root / "green.wsdb"
            make_session(green, 4)
            updated = update_baseline(
                baseline,
                {"default": [str(green)]},
                annotations={"release": "green", "environment": "canary"},
            )
            self.assertEqual(json.dumps(baseline, sort_keys=True), source)
            result = baseline_trend(updated, metrics=["event_count"], segment_by="release")
            self.assertEqual(result["schema_version"], 2)
            self.assertEqual(result["segment_by"], "release")
            segments = {item["value"]: item for item in result["series"][0]["segments"]}
            self.assertEqual(segments["blue"]["samples"], 3)
            self.assertEqual(segments["green"]["samples"], 1)

    def test_session_diff_is_bounded_and_reports_compatibility(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            before = root / "before.wsdb"
            after = root / "after.wsdb"
            make_session(before, 0, domain="before.example")
            make_session(after, 2, domain="after.example")
            result = compare_sessions(str(before), str(after), max_changes=1)
            self.assertEqual(result["kind"], "wirescope-session-comparison")
            self.assertEqual(result["limits"]["max_changes"], 1)
            self.assertTrue(result["truncated"])
            self.assertTrue(result["compatibility"]["compatible"])
            self.assertGreater(result["summary"]["set_changes"], 1)

    def test_zeek_json_importer_maps_evidence_without_process_claims(self):
        self.assertIn("zeek-json", {item["id"] for item in list_importers()})
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "capture.zeek.jsonl"
            records = [
                {
                    "_path": "conn", "ts": 1700000000.0, "uid": "C1",
                    "id.orig_h": "192.0.2.10", "id.orig_p": 50123,
                    "id.resp_h": "198.51.100.8", "id.resp_p": 443,
                    "proto": "tcp", "service": "ssl", "conn_state": "SF",
                },
                {
                    "_path": "dns", "ts": 1700000000.1, "uid": "C1",
                    "query": "example.com", "qtype_name": "A",
                    "answers": ["198.51.100.8"],
                },
                {
                    "_path": "ssl", "ts": 1700000000.2, "uid": "C1",
                    "server_name": "example.com", "version": "TLSv13",
                    "cipher": "TLS_AES_128_GCM_SHA256",
                },
                {
                    "_path": "http", "ts": 1700000000.3, "uid": "C1",
                    "host": "example.com", "uri": "/", "method": "GET",
                    "status_code": 200, "id.resp_h": "198.51.100.8", "id.resp_p": 443,
                },
            ]
            source.write_text("".join(json.dumps(item) + "\n" for item in records), encoding="utf-8")
            importer = get_importer("zeek-json")
            self.assertEqual(importer.validate(source)["records"], 4)
            destination = root / "zeek.wsdb"
            result = import_recording(str(source), str(destination), importer_format="zeek-json")
            self.assertEqual(result["imported_events"], 4)
            self.assertIn(
                "Process ownership is unavailable",
                result["importer"]["visibility_limitations"][0],
            )
            with SessionStore(str(destination), read_only=True) as store:
                entity_types = {item["entity_type"] for item in store.entities(limit=100)}
                relation_types = {item["relation"] for item in store.relations(limit=100)}
            self.assertTrue(
                {"connection", "domain", "ip", "tls", "http_request"}.issubset(entity_types)
            )
            self.assertIn("CORRELATED_BY_SOURCE_ID", relation_types)
            self.assertNotIn("process", entity_types)


if __name__ == "__main__":
    unittest.main()
