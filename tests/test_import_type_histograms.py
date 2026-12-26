"""Aggregate labels stay bounded; private records are not silently discarded."""
import json
import tempfile
import unittest
from pathlib import Path

from wirescope.import_preview import inspect_import
from wirescope.importers import get_importer
from wirescope.session import SessionStore, import_recording


class ImportTypeHistograms(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "synthetic.jsonl"

    def write(self, records):
        with self.path.open("w", encoding="utf-8") as stream:
            for row in records:
                stream.write(json.dumps(row) + "\n")

    def check_summary(self, fmt, field, expected):
        validation = get_importer(fmt).validate(self.path)
        preview = inspect_import(str(self.path), fmt)
        self.assertEqual(preview["status"], "complete")
        self.assertEqual(validation["records"], sum(expected.values()))
        self.assertEqual(validation[field], expected)
        self.assertEqual(preview["counts"]["decoded"], validation["records"])
        self.assertEqual(preview["source_kind_counts"], {"basis": "recognized-types-or-other-v1", "counts": expected})
        self.assertNotIn("private-fixture", json.dumps([validation, preview]))

    def test_zeek_known_inferred_alias_paths_and_private_unknown(self):
        records = [{"_path": "fixtures/HTTP.log"}, {"path": "test/ssl.log"},
                   {"@path": "TLS.LOG"}, {"query": "example.invalid", "answers": []},
                   {"id.orig_h": "192.0.2.1", "id.resp_h": "192.0.2.2"},
                   {"_path": "private-fixture"}, {}, {"_path": "other"}]
        self.write(records)
        self.check_summary("zeek-json", "log_types", {"conn": 1, "dns": 1, "http": 1, "ssl": 1, "tls": 1, "other": 3})
        items = list(get_importer("zeek-json").stream_events(self.path))
        self.assertEqual([i["source_index"] for i in items], list(range(1, 9)))
        self.assertEqual(items[5]["event"]["zeek"], records[5])
        self.assertEqual(items[5]["event"]["zeek_kind"], "private-fixture")

    def test_eve_recognized_label_is_not_proof_of_decoded_component(self):
        known = ("alert", "dns", "flow", "http", "netflow", "ssl", "tls")
        records = [{"event_type": k.upper()} for k in known]
        records.extend([{"event_type": "private-fixture", "extra": 7}, {"event_type": "OTHER"}])
        self.write(records)
        self.check_summary("suricata-eve", "event_types", {**dict.fromkeys(known, 1), "other": 2})
        items = list(get_importer("suricata-eve").stream_events(self.path))
        self.assertEqual(items[-2]["event"]["suricata"], records[-2])
        self.assertEqual(items[-2]["event"]["suricata_kind"], "private-fixture")
        self.assertEqual(inspect_import(str(self.path), "suricata-eve")["projection_evidence"]["component_unavailable_records"], 5)

    def test_unique_unknowns_and_empty_source(self):
        for fmt, key, field in (("zeek-json", "_path", "log_types"), ("suricata-eve", "event_type", "event_types")):
            with self.subTest(fmt=fmt):
                self.write([])
                self.check_summary(fmt, field, {})
                self.write(({key: f"private-fixture-{i}"} for i in range(1024)))
                self.check_summary(fmt, field, {"other": 1024})

    def test_persisted_artifact_validation_matches_successful_preview(self):
        for fmt, key, field in (("zeek-json", "_path", "log_types"), ("suricata-eve", "event_type", "event_types")):
            with self.subTest(fmt=fmt):
                self.write([{key: "dns"}, {key: "private-fixture-a"}, {key: "private-fixture-b"}])
                preview = inspect_import(str(self.path), fmt)
                db = self.path.with_name(fmt + ".wsdb")
                import_recording(str(self.path), str(db), importer_format=fmt)
                with SessionStore(str(db), read_only=True) as store:
                    self.assertEqual(store.summary()["counts"]["events"], 3)
                    validation = store.artifacts()[0]["metadata"]["validation"]
                self.assertEqual(validation[field], {"dns": 1, "other": 2})
                self.assertEqual(validation[field], preview["source_kind_counts"]["counts"])
                self.assertNotIn("private-fixture", json.dumps(validation))

    def test_invalid_inputs_never_publish_partial_histogram(self):
        for fmt, first, bad in (
            ("zeek-json", '{"_path":"private-fixture"}', 'not json'),
            ("suricata-eve", '{"event_type":"private-fixture"}', '{"event_type":false}'),
            ("suricata-eve", '{"event_type":"private-fixture"}', '{"event_type":"tls","tls":[]}'),
        ):
            with self.subTest(fmt=fmt, bad=bad):
                self.path.write_text(first + "\n" + bad + "\n")
                summary = inspect_import(str(self.path), fmt)
                self.assertEqual(summary["status"], "invalid")
                self.assertEqual(summary["error"]["line"], 2)
                self.assertNotIn("source_kind_counts", summary)
                self.assertNotIn("private-fixture", json.dumps(summary))
