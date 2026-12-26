from __future__ import annotations

import tempfile
import unittest
import json
from pathlib import Path

from wirescope.baseline import baseline_trend, build_cohort_baseline
from wirescope.importers import get_importer, list_importers
from wirescope.session import EventEnvelope, SessionError, SessionStore, import_recording
from wirescope.session_health import diagnose_session, optimize_session


class SessionHealthTests(unittest.TestCase):
    def test_doctor_reports_visibility_and_actionable_commands(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "health.wsdb"
            with SessionStore(str(path)) as store:
                session_id = store.start_session()
                store.add_event(
                    EventEnvelope(event_type="connection.opened", source="socket"),
                    session_id=session_id,
                )
                store.finish_session(session_id)
            result = diagnose_session(str(path))
            self.assertEqual(result["schema_version"], 1)
            self.assertEqual(result["kind"], "wirescope-session-health")
            self.assertEqual(result["state"], "ready-with-advisories")
            coverage = {item["id"]: item for item in result["coverage"]}
            self.assertEqual(coverage["process"]["status"], "not-observed")
            self.assertEqual(coverage["browser"]["status"], "not-observed")
            self.assertIn("Chrome DevTools", coverage["browser"]["remediation"])
            actions = {item["id"]: item for item in result["actions"]}
            self.assertEqual(actions["analyze"]["argv"][:3], ["wirescope", "session", "analyze"])

    def test_optimize_preview_apply_and_idempotence(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "legacy-v3-indexes.wsdb"
            with SessionStore(str(path)) as store:
                session_id = store.start_session()
                store.finish_session(session_id)
                for name in (
                    "artifacts_type_idx",
                    "entities_label_idx",
                    "findings_status_idx",
                    "relations_type_time_idx",
                ):
                    store.connection.execute(f'DROP INDEX "{name}"')
                store.commit()
            preview = optimize_session(str(path))
            self.assertFalse(preview["apply"])
            self.assertEqual(len(preview["missing_indexes"]), 4)
            applied = optimize_session(str(path), apply=True)
            self.assertEqual(len(applied["created_indexes"]), 4)
            self.assertFalse(applied["recommended"])
            repeated = optimize_session(str(path), apply=True)
            self.assertEqual(repeated["created_indexes"], [])

    def test_optimize_refuses_active_or_interrupted_recording(self):
        with tempfile.TemporaryDirectory() as directory:
            for status in ("recording", "interrupted"):
                path = Path(directory) / f"{status}.wsdb"
                with SessionStore(str(path)) as store:
                    session_id = store.start_session()
                    if status == "interrupted":
                        store.finish_session(session_id, status="interrupted")
                with self.assertRaisesRegex(SessionError, "cannot optimize"):
                    optimize_session(str(path), apply=True)


class TrendAndQlogTests(unittest.TestCase):
    def test_baseline_trend_is_deterministic_and_selects_cohort(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            sessions = []
            for index in range(3):
                path = root / f"sample-{index}.wsdb"
                with SessionStore(str(path)) as store:
                    session_id = store.start_session(config={"capabilities": {"fixture": True}})
                    for _item in range(index + 1):
                        store.add_event(EventEnvelope(event_type="fixture", source="fixture"), session_id=session_id)
                    store.finish_session(session_id)
                sessions.append(str(path))
            baseline = build_cohort_baseline({"stable": sessions})
            result = baseline_trend(baseline, cohort="stable", metrics=["event_count"])
            self.assertEqual(result["schema_version"], 2)
            self.assertEqual(result["sample_order"], "observed_at,fingerprint")
            self.assertEqual(len(result["series"][0]["points"]), 3)
            self.assertEqual(result, baseline_trend(baseline, metrics=["event_count"]))
            legacy_shape = json.loads(json.dumps(baseline))
            for snapshot in legacy_shape["cohorts"]["stable"]["sample_snapshots"]:
                snapshot.pop("observed_at")
            legacy_result = baseline_trend(legacy_shape, metrics=["event_count"])
            self.assertEqual(legacy_result["sample_order"], "fingerprint-legacy-fallback")

    def test_qlog_importer_is_bounded_and_maps_quic_events(self):
        self.assertIn("qlog", {item["id"] for item in list_importers()})
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "capture.qlog"
            path.write_text(
                json.dumps(
                    {
                        "qlog_version": "0.3",
                        "traces": [
                            {
                                "events": [
                                    [0, "transport", "packet_sent", {"header": {"packet_number": 1}}],
                                    [1, "recovery", "packet_lost", {"packet_number": 1}],
                                ]
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            importer = get_importer("qlog")
            self.assertEqual(importer.validate(path)["records"], 2)
            events = [item["event"]["type"] for item in importer.stream_events(path)]
            self.assertEqual(events, ["network.quic.packet", "network.quic.loss"])
            destination = Path(directory) / "qlog.wsdb"
            result = import_recording(str(path), str(destination), importer_format="qlog")
            self.assertEqual(result["imported_events"], 2)
            with SessionStore(str(destination), read_only=True) as store:
                stored_types = [item["event_type"] for item in store.timeline(limit=100)]
            self.assertIn("network.quic.packet", stored_types)
            self.assertIn("network.quic.loss", stored_types)


if __name__ == "__main__":
    unittest.main()
