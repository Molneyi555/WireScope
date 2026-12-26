from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from wirescope.baseline import (
    BaselineError,
    build_cohort_baseline,
    compare_baseline,
    update_baseline,
)
from wirescope.importers import ImporterError, get_importer, list_importers
from wirescope.lifecycle import prune_session
from wirescope.manifest import init_manifest_template, list_manifest_templates
from wirescope.query import QueryError, query_session
from wirescope.rules import list_builtin_packs
from wirescope.session import (
    CorrelationEngine,
    EventEnvelope,
    SessionError,
    SessionStore,
    correlate_session,
    recover_session,
    retention_session,
    verify_session,
)
from wirescope.session_report import build_session_report_data, generate_session_html


def make_session(path: Path, index: int = 0) -> None:
    with SessionStore(str(path)) as store:
        session_id = store.start_session(config={"capabilities": {"fixture": True}})
        CorrelationEngine(store, session_id).observe_normalized_request(
            {
                "id": f"request-{index}",
                "url": "https://example.com/resource",
                "domain": "example.com",
                "scheme": "https",
                "method": "GET",
                "duration_ms": 100 + index,
                "transfer_bytes": 1000 + index,
                "status": 200,
                "failed": False,
                "protocol": "h2",
                "remote_port": 443,
                "timing": {"ttfb_ms": 20 + index},
            },
            source="fixture",
        )
        store.finish_session(session_id)


class SessionV3Tests(unittest.TestCase):
    def test_attachment_retention_forensic_chain_and_tamper_detection(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "evidence.log"
            source.write_text("evidence", encoding="utf-8")
            session = root / "forensic.wsdb"
            with SessionStore(str(session)) as store:
                session_id = store.start_session(forensic_chain=True)
                store.add_event(
                    EventEnvelope(
                        event_type="fixture.old",
                        source="fixture",
                        timestamp="2020-01-01T00:00:00+00:00",
                        payload={"value": 1},
                    ),
                    session_id=session_id,
                )
                attachment = store.add_attachment(
                    str(source), attachment_type="log", pinned=True, session_id=session_id
                )
                store.set_retention_policy(
                    {
                        "schema_version": 1,
                        "max_age_days": 1,
                        "max_unreferenced_events": 0,
                        "max_attachment_references": 0,
                    },
                    session_id=session_id,
                )
                store.commit()
            verification = verify_session(str(session))
            self.assertTrue(verification["passed"])
            self.assertEqual(verification["schema_version"], 3)
            preview = retention_session(str(session), apply=False)
            self.assertGreaterEqual(preview["candidate_events"], 1)
            with self.assertRaisesRegex(SessionError, "cannot be pruned in place"):
                retention_session(str(session), apply=True)
            with self.assertRaisesRegex(SessionError, "cannot be pruned in place"):
                prune_session(str(session), before="2021-01-01T00:00:00Z", apply=True)
            with SessionStore(str(session)) as store:
                detached = store.detach_attachment(attachment["id"])
                store.commit()
            self.assertFalse(detached["source_deleted"])
            self.assertTrue(source.exists())
            connection = sqlite3.connect(str(session))
            connection.execute("UPDATE events SET payload_json='{}' WHERE event_type='fixture.old'")
            connection.commit()
            connection.close()
            self.assertFalse(verify_session(str(session))["passed"])

    def test_copy_forward_recovery_preserves_source(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "interrupted.wsdb"
            destination = root / "recovered.wsdb"
            with SessionStore(str(source)) as store:
                session_id = store.start_session()
                store.add_event(EventEnvelope(event_type="fixture", source="fixture"), session_id=session_id)
                store.update_recovery_checkpoint(state="recording", sensors={"dns": "complete"})
                store.commit()
            before = source.read_bytes()
            result = recover_session(str(source), str(destination))
            self.assertEqual(source.read_bytes(), before)
            self.assertTrue(result["verification"]["passed"])
            self.assertEqual(len(result["recovered"]), 1)
            with SessionStore(str(destination), read_only=True) as store:
                self.assertEqual(store.summary()["sessions"][0]["status"], "interrupted")
                self.assertTrue(any(item["rule_id"] == "interrupted-recording-recovered" for item in store.findings()))

    def test_recovery_refuses_completed_source_without_publishing_destination(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "complete.wsdb"
            destination = root / "must-not-exist.wsdb"
            make_session(source)
            with self.assertRaisesRegex(SessionError, "does not contain an interrupted"):
                recover_session(str(source), str(destination))
            self.assertFalse(destination.exists())

    def test_repeatable_cross_sensor_correlation_and_query_dsl(self):
        with tempfile.TemporaryDirectory() as directory:
            session = Path(directory) / "correlated.wsdb"
            with SessionStore(str(session)) as store:
                session_id = store.start_session()
                domain_id = store.upsert_entity("domain", "example.com", label="example.com", session_id=session_id)
                connection_id = store.upsert_entity("connection", "socket-1", label="socket-1", session_id=session_id)
                store.add_event(
                    EventEnvelope(
                        event_type="dns.observed",
                        source="dns",
                        timestamp="2026-01-01T00:00:00+00:00",
                        entity_id=domain_id,
                        payload={"domain": "example.com", "answers": ["198.51.100.7"]},
                    ),
                    session_id=session_id,
                )
                store.add_event(
                    EventEnvelope(
                        event_type="connection.opened",
                        source="socket",
                        timestamp="2026-01-01T00:00:05+00:00",
                        entity_id=connection_id,
                        payload={"connection": {"remote": {"host": "198.51.100.7", "port": 443}}},
                    ),
                    session_id=session_id,
                )
                store.finish_session(session_id)
            first = correlate_session(str(session))
            second = correlate_session(str(session))
            self.assertEqual(first["relations_created"], second["relations_created"])
            with SessionStore(str(session), read_only=True) as store:
                relations = [item for item in store.relations() if item["relation"] == "CONNECTION_RESOLVED_DOMAIN"]
                self.assertEqual(len(relations), 1)
                self.assertEqual(relations[0]["rule_version"], "3")
                self.assertIn("evidence_ids", relations[0]["evidence"])
            result = query_session(
                str(session),
                'entities where entity_type in ("domain", "connection") order by label asc limit 10 traverse 2',
            )
            self.assertEqual(result["schema_version"], 1)
            self.assertEqual(result["count"], 2)
            self.assertFalse(result["truncated"])
            self.assertEqual(result["limits"]["max_seconds"], 2.0)
            self.assertLessEqual(result["result_bytes"], result["limits"]["max_result_bytes"])
            self.assertEqual(len(result["graph"]["entities"]), 2)
            self.assertIn("elapsed_ms", result["graph"])
            with self.assertRaises(QueryError):
                query_session(str(session), "events where 1=1; DROP TABLE events")
            with self.assertRaisesRegex(QueryError, "max_seconds"):
                query_session(str(session), "events limit 1", max_seconds=31)


class CohortImporterPresentationTests(unittest.TestCase):
    def test_cohort_build_selection_and_copy_forward_update(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cohorts = {"stable": [], "canary": []}
            for cohort_index, name in enumerate(cohorts):
                for index in range(3):
                    path = root / f"{name}-{index}.wsdb"
                    make_session(path, cohort_index * 10 + index)
                    cohorts[name].append(str(path))
            baseline = build_cohort_baseline(cohorts)
            self.assertEqual(baseline["schema_version"], 2)
            candidate = root / "candidate.wsdb"
            make_session(candidate, 5)
            with self.assertRaisesRegex(BaselineError, "multiple cohorts"):
                compare_baseline(baseline, str(candidate))
            comparison = compare_baseline(baseline, str(candidate), cohort="stable")
            self.assertEqual(comparison["schema_version"], 2)
            self.assertEqual(comparison["baseline"]["cohort"], "stable")
            addition = root / "canary-3.wsdb"
            make_session(addition, 13)
            source_bytes = json.dumps(baseline, sort_keys=True)
            updated = update_baseline(baseline, {"canary": [str(addition)]})
            self.assertEqual(json.dumps(baseline, sort_keys=True), source_bytes)
            self.assertEqual(updated["cohorts"]["canary"]["baseline"]["sample_count"], 4)

    def test_importer_and_rule_pack_catalogs_are_closed_and_versioned(self):
        descriptors = list_importers()
        self.assertEqual(
            {item["id"] for item in descriptors},
            {"har", "jsonl", "netlog", "pcap", "qlog", "zeek-json", "suricata-eve"},
        )
        self.assertTrue(all(item["schema_version"] == 1 and not item["network_access"] for item in descriptors))
        self.assertTrue(all(item["reviewed"] and item["provenance"]["source"] for item in descriptors))
        packs = list_builtin_packs()
        self.assertEqual({item["name"] for item in packs}, {"core", "privacy", "reliability", "tunnel", "browser"})
        self.assertTrue(all(item["source"] and item["license"] for item in packs))
        with tempfile.TemporaryDirectory() as directory:
            duplicate = Path(directory) / "bad.har"
            duplicate.write_text('{"log":{"entries":[],"entries":[]}}', encoding="utf-8")
            with self.assertRaisesRegex(ImporterError, "duplicate"):
                get_importer("har").validate(duplicate)
            deep = Path(directory) / "deep.jsonl"
            deep.write_text('{"value":' + "[" * 130 + "0" + "]" * 130 + "}\n", encoding="utf-8")
            with self.assertRaisesRegex(ImporterError, "nesting depth"):
                get_importer("jsonl").validate(deep)
            long_line = Path(directory) / "long.jsonl"
            long_line.write_text('{"value":"' + "x" * 64 + '"}\n', encoding="utf-8")
            with patch("wirescope.importers.MAX_JSONL_LINE_BYTES", 32):
                with self.assertRaisesRegex(ImporterError, "byte limit"):
                    get_importer("jsonl").validate(long_line)

    def test_manifest_template_and_offline_share_safe_report(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest_path = root / "manifest.json"
            manifest = init_manifest_template("browser", str(manifest_path), profile_name="ci")
            self.assertFalse(manifest["approved"])
            self.assertTrue(all(item["reviewed"] for item in list_manifest_templates()))
            session = root / "private.wsdb"
            evidence = root / "private-evidence.txt"
            evidence.write_text("private", encoding="utf-8")
            with SessionStore(str(session)) as store:
                session_id = store.start_session(config={"capabilities": {}})
                attachment = store.add_attachment(str(evidence), attachment_type="log", session_id=session_id)
                store.finish_session(session_id)
            data = build_session_report_data(str(session), share_safe=True)
            self.assertEqual(data["schema_version"], 2)
            self.assertEqual(data["attachments"][0]["uri"], "[REDACTED]")
            self.assertEqual(data["attachments"][0]["sha256"], attachment["sha256"])
            self.assertIn("Browser request timing is unavailable", data["visibility"]["waterfall_limitation"])
            report = root / "report.html"
            generate_session_html(str(session), str(report), share_safe=True)
            document = report.read_text(encoding="utf-8")
            self.assertIn('id="graph-svg"', document)
            self.assertIn('id="waterfall-svg"', document)
            self.assertNotIn(str(evidence), document)
            self.assertNotIn("fetch(", document)
            self.assertNotIn("XMLHttpRequest", document)


if __name__ == "__main__":
    unittest.main()
