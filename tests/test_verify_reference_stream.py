"""Integrity checks for the memory-bounded archive reference verification pass."""
import hashlib
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from wirescope import session


def event(store, sid, ident):
    store.connection.execute(
        """INSERT INTO events(event_id,schema_version,session_id,timestamp,source,event_type,severity,payload_json)
           VALUES(?,2,?,'2026-01-01T00:00:00Z','fixture','fixture.sample','info','{}')""",
        (ident, sid),
    )


def finding(store, sid, rule, refs):
    store.add_finding(session_id=sid, rule_id=rule, pack_id="fixture", pack_version="1",
                      title="Fixture", category="quality", severity="info", confidence=None,
                      evidence=refs, limitations=[], explanation="test", recommendation="test")


def ref_check(result):
    return next(x for x in result["checks"] if x["name"] == "evidence-references")


class ReferenceVerifierTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "fixture.wsdb"

    def test_exact_sorted_missing_count_dedup_and_archive_wide_ids(self):
        missing = [f"evt_absent{i:02}" for i in reversed(range(14))]
        with session.SessionStore(str(self.path)) as store:
            sid = store.start_session()
            event(store, sid, "evt_Found")
            store.finish_session(sid)
            other = store.start_session()
            src = store.upsert_entity("label", "x", session_id=other)
            dst = store.upsert_entity("label", "y", session_id=other)
            store.link(src, "RELATED", dst, session_id=other, evidence={"nested": {"event_id": "evt_absent04"}})
            finding(store, other, "check", [{"event_ids": missing + ["evt_Found", "evt_found", "ignored"]}])
            store.finish_session(other)
        before = hashlib.sha256(self.path.read_bytes()).digest()
        check = ref_check(session.verify_session(str(self.path)))
        self.assertEqual(check, {"name": "evidence-references", "passed": False, "count": 15,
                                 "detail": "missing: " + ", ".join(sorted(missing)[:10])})
        self.assertEqual(hashlib.sha256(self.path.read_bytes()).digest(), before)

    def test_zero_refs_and_unreadable_event_id_not_silently_accepted(self):
        with session.SessionStore(str(self.path)) as store:
            sid = store.start_session()
            event(store, sid, "evt_visible")
            store.finish_session(sid)
        self.assertTrue(session.verify_session(str(self.path))["passed"])
        with sqlite3.connect(str(self.path)) as db:
            db.execute("UPDATE events SET event_id=CAST(X'FF' AS TEXT)")
        db.close()
        self.assertFalse(session.verify_session(str(self.path))["passed"])

    def test_unique_reference_cap_enforced_before_any_id_removal(self):
        with session.SessionStore(str(self.path)) as store:
            sid = store.start_session()
            for n in range(3):
                ident = f"evt_{n}"
                event(store, sid, ident)
                finding(store, sid, ident, [{"event_id": ident}])
            store.finish_session(sid)
        with patch.object(session, "MAX_EVIDENCE_REFERENCES", 2):
            result = session.verify_session(str(self.path))
        self.assertFalse(result["passed"])
        self.assertIn("verification exceeds 2 evidence references", json.dumps(result))
        with patch.object(session, "MAX_VERIFY_REFERENCE_EVENTS", 2):
            self.assertEqual(ref_check(session.verify_session(str(self.path)))["count"], 3)

    def test_active_writer_new_commit_belongs_to_next_verification(self):
        with session.SessionStore(str(self.path)) as writer:
            sid = writer.start_session()
            event(writer, sid, "evt_known")
            finding(writer, sid, "fixture", [{"event_id": "evt_known"}])
            writer.commit()
            original = session._missing_evidence_references

            def publish_late(reader):
                self.assertTrue(reader.in_transaction)
                finding(writer, sid, "late", [{"event_id": "evt_missing"}])
                writer.commit()
                return original(reader)

            with patch.object(session, "_missing_evidence_references", side_effect=publish_late):
                first = session.verify_session(str(self.path))
            self.assertTrue(first["passed"], first)
            self.assertEqual(first["counts"]["findings"], 1)
            second = session.verify_session(str(self.path))
            self.assertEqual(second["counts"]["findings"], 2)
            self.assertEqual(ref_check(second)["detail"], "missing: evt_missing")

    def test_bad_evidence_does_not_publish_or_overwrite_migration(self):
        with session.SessionStore(str(self.path)) as writer:
            sid = writer.start_session()
            event(writer, sid, "evt_kept")
            finding(writer, sid, "fixture", [{"event_id": "evt_missing"}])
            writer.finish_session(sid)
        source_hash = hashlib.sha256(self.path.read_bytes()).digest()
        dest = self.path.with_name("copy.wsdb")
        with self.assertRaisesRegex(session.SessionError, "migrated session failed verification"):
            session.migrate_session(str(self.path), str(dest))
        self.assertFalse(dest.exists())
        dest.write_bytes(b"untouched")
        dest.chmod(0o600)
        with self.assertRaisesRegex(session.SessionError, "migrated session failed verification"):
            session.migrate_session(str(self.path), str(dest), overwrite=True)
        self.assertEqual(dest.read_bytes(), b"untouched")
        self.assertEqual(hashlib.sha256(self.path.read_bytes()).digest(), source_hash)
