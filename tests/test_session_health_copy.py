"""Offline regression fixtures: only locally constructed databases, never live capture."""
import hashlib
import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from wirescope import session_health as health
from wirescope.session import EventEnvelope, SessionError, SessionStore, verify_session


def seed(source, version=3):
    with SessionStore(str(source)) as store:
        ident = store.start_session()
        store.add_event(EventEnvelope(event_type="fixture", source="fixture"), session_id=ident)
        store.finish_session(ident)
    if version != 3:
        db = sqlite3.connect(str(source))
        try:
            if version == 2:
                # Model the actual v2 boundary: no v3 journal, retention,
                # attachment, or forensic chain columns. Never use user data.
                for table in ("recovery_journal", "retention_policies", "attachments"):
                    db.execute("DROP TABLE " + table)
                db.execute("DROP INDEX events_hash_idx")
                for table, columns in (("events", ("previous_hash", "event_hash")),
                                       ("sessions", ("forensic_chain", "chain_root", "parent_chain_root"))):
                    for column in columns:
                        db.execute("ALTER TABLE " + table + " DROP COLUMN " + column)
            db.execute("UPDATE schema_info SET version=? WHERE component='session'", (version,))
            db.execute("PRAGMA user_version=%d" % version)
            db.commit()
        finally:
            db.close()
    return ident


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def file_states(paths):
    """Compare identity and bytes, not assumptions about a particular SQLite VFS."""
    states = {}
    for path in paths:
        info = path.lstat()
        states[path] = (info.st_dev, info.st_ino, info.st_mode, digest(path))
    return states


class SessionHealthCopyTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.src = self.root / "source.wsdb"
        self.dst = self.root / "copy.wsdb"

    def test_bad_input_returns_error_without_second_open(self):
        self.src.write_bytes(b"NOT SQLITE PRIVATE-MARKER")
        self.src.chmod(0o600)
        before = digest(self.src)
        with patch.object(health, "SessionStore", side_effect=AssertionError("reopened unverified source")):
            result = health.diagnose_session(str(self.src))
        self.assertEqual(result["state"], "error")
        self.assertFalse(result["verification"]["passed"])
        self.assertIsNone(result["session_id"])
        self.assertEqual(result["coverage"], [])
        self.assertEqual([x["id"] for x in result["actions"]], ["verify"])
        self.assertNotIn("PRIVATE-MARKER", json.dumps(result))
        self.assertEqual(digest(self.src), before)

    def test_resource_limit_stops_before_readiness(self):
        seed(self.src)
        with patch("wirescope.session.MAX_VERIFY_SQLITE_BYTES", 512):
            result = health.diagnose_session(str(self.src))
        self.assertEqual(result["verification"]["failed_checks"], ["resource-limits"])
        self.assertEqual(result["state"], "error")
        self.assertEqual(result["coverage"], [])

    def test_future_version_never_changes_or_publishes(self):
        seed(self.src, 99)
        before = file_states(self.root.iterdir())
        self.assertEqual(health.diagnose_session(str(self.src))["state"], "error")
        with self.assertRaises((SessionError, sqlite3.Error)):
            health.compact_session(str(self.src), str(self.dst))
        self.assertEqual(file_states(self.root.iterdir()), before)

    def test_sqlite_reserved_destination_is_never_created(self):
        seed(self.src)
        before = file_states(self.root.iterdir())
        for base in (self.src, self.dst):
            for suffix in ("-wal", "-journal", "-SHM"):
                dest = Path(str(base) + suffix)
                with self.subTest(name=dest.name):
                    with self.assertRaisesRegex(SessionError, "companion filename"):
                        health.compact_session(str(self.src), str(dest))
                    # An Apple SQLite build may leave a -shm before this call.
                    # Neither create a new destination nor remove the original.
                    self.assertEqual(file_states(self.root.iterdir()), before)

    def test_late_companion_leaves_foreign_file_and_source_alone(self):
        seed(self.src)
        before = file_states(self.root.iterdir())
        companion = Path(str(self.dst) + "-wal")
        original_link = os.link

        def link_then_add(src, dest, **kwargs):
            result = original_link(src, dest, **kwargs)
            if Path(dest) == self.dst:
                companion.write_bytes(b"unrelated file")
            return result

        with patch.object(os, "link", side_effect=link_then_add), self.assertRaises(SessionError):
            health.compact_session(str(self.src), str(self.dst))
        self.assertEqual(companion.read_bytes(), b"unrelated file")
        self.assertEqual(file_states(p for p in self.root.iterdir() if p != companion), before)

    def test_malformed_journal_fails_even_for_fractional_numeric_values(self):
        seed(self.src)
        for value in (0.25, "PRIVATE-CHECKPOINT"):
            with self.subTest(value=value):
                db = sqlite3.connect(str(self.src))
                try:
                    db.execute("UPDATE recovery_journal SET last_sequence=?", (value,))
                    db.commit()
                finally:
                    db.close()
                before = digest(self.src)
                result = verify_session(str(self.src))
                self.assertFalse(result["passed"])
                failed = [x for x in result["checks"] if not x["passed"]]
                self.assertEqual([(x["name"], x["count"]) for x in failed], [("recovery-journal", 1)])
                self.assertNotIn("PRIVATE-CHECKPOINT", json.dumps(result))
                self.assertEqual(health.diagnose_session(str(self.src))["coverage"], [])
                self.assertEqual(digest(self.src), before)

    def test_source_update_before_publication_refuses_stale_derivative(self):
        ident = seed(self.src)
        genuine_verify = health.verify_session
        writer_state = {}

        def verify_then_update(path):
            result = genuine_verify(path)
            if Path(path) != self.src:
                with SessionStore(str(self.src)) as store:
                    store.add_event(EventEnvelope(event_type="fixture.changed", source="fixture"), session_id=ident)
                    store.commit()
                writer_state.update(file_states(p for p in self.root.iterdir() if p.name.startswith(self.src.name)))
            return result

        with patch.object(health, "verify_session", side_effect=verify_then_update), self.assertRaisesRegex(SessionError, "changed"):
            health.compact_session(str(self.src), str(self.dst))
        self.assertIn(self.src, writer_state)
        self.assertEqual(file_states(self.root.iterdir()), writer_state)
        with SessionStore(str(self.src), read_only=True) as db:
            self.assertEqual(db.timeline()[-1]["event_type"], "fixture.changed")

    def test_legacy_to_current_reopen_and_rollback_by_selecting_source(self):
        ident = seed(self.src, 2)
        before = file_states(self.root.iterdir())
        with patch.object(SessionStore, "summary", side_effect=AssertionError("loaded unrelated sessions")):
            doctor = health.diagnose_session(str(self.src), session_id=ident)
        self.assertEqual(doctor["state"], "action-required")
        self.assertNotEqual(next(x for x in doctor["checks"] if x["id"] == "optimization")["status"], "pass")
        result = health.compact_session(str(self.src), str(self.dst))
        self.assertTrue(result["verification"]["passed"])
        for path, version in ((self.dst, 3), (self.src, 2)):
            with SessionStore(str(path), read_only=True) as db:
                self.assertEqual(db.schema_version, version)
                self.assertEqual(db.timeline()[0]["event_type"], "fixture")
            self.assertTrue(verify_session(str(path))["passed"])
        self.assertEqual(file_states(p for p in self.root.iterdir() if p != self.dst), before)

    def test_compact_preserves_active_wal_and_its_committed_events(self):
        ident = seed(self.src)
        wal = Path(str(self.src) + "-wal")
        shm = Path(str(self.src) + "-shm")
        with SessionStore(str(self.src)) as writer:
            writer.connection.execute("PRAGMA wal_autocheckpoint=0")
            writer.add_event(EventEnvelope(event_type="fixture.wal", source="fixture"), session_id=ident)
            writer.commit()
            self.assertGreater(wal.stat().st_size, 32)
            before = file_states((self.src, wal))
            # SHM is a mutable SQLite coordination file: readers can change its lock/index data.
            shm_before = shm.stat()
            result = health.compact_session(str(self.src), str(self.dst))
            self.assertTrue(result["verification"]["passed"])
            self.assertEqual(file_states((self.src, wal)), before)
            self.assertEqual((shm.stat().st_dev, shm.stat().st_ino), (shm_before.st_dev, shm_before.st_ino))
            with SessionStore(str(self.dst), read_only=True) as copied:
                self.assertEqual([row["event_type"] for row in copied.timeline()], ["fixture", "fixture.wal"])
            # Still a usable writer; the independent derivative must not receive later commits.
            writer.add_event(EventEnvelope(event_type="fixture.later", source="fixture"), session_id=ident)
            writer.commit()
        with SessionStore(str(self.src), read_only=True) as original:
            self.assertEqual(original.timeline()[-1]["event_type"], "fixture.later")
        with SessionStore(str(self.dst), read_only=True) as copied:
            self.assertEqual(len(copied.timeline()), 2)
