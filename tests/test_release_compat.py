"""Portability of read-only snapshots and stable numeric policy errors."""

import sqlite3
import shutil
import tempfile
import unittest
from pathlib import Path

from wirescope.session import SessionStore


class SnapshotCompatibilityTests(unittest.TestCase):
    def test_closed_wal_export_can_be_read_without_creating_source_sidecars(self):
        with tempfile.TemporaryDirectory() as tmp:
            producer = Path(tmp) / "producer.wsdb"
            src = Path(tmp) / "isolated" / "legacy.wsdb"
            src.parent.mkdir()
            with SessionStore(str(producer)) as store:
                store.start_session(title="archived")
            # Produce a legacy, closed WAL-mode file using SQLite's own API.
            db = sqlite3.connect(str(producer))
            self.assertEqual(db.execute("PRAGMA journal_mode=WAL").fetchone()[0], "wal")
            db.close()
            shutil.copyfile(producer, src)
            before = src.read_bytes()
            self.assertEqual(before[18:20], b"\x02\x02")
            self.assertEqual({p.name for p in src.parent.iterdir()}, {src.name})
            with SessionStore(str(src), read_only=True) as reader:
                self.assertEqual(reader.summary()["sessions"][0]["title"], "archived")
                self.assertEqual({p.name for p in src.parent.iterdir()}, {src.name})
                with self.assertRaises(sqlite3.OperationalError):
                    reader.connection.execute("CREATE TABLE must_not_write (v TEXT)")
            self.assertEqual(src.read_bytes(), before)
            self.assertEqual({p.name for p in src.parent.iterdir()}, {src.name})

    def test_live_reader_sees_committed_wal_not_stale_main_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "active.wsdb"
            with SessionStore(str(path)) as writer:
                writer.start_session(title="live")
                writer.connection.commit()
                with SessionStore(str(path), read_only=True) as reader:
                    self.assertEqual(reader.summary()["sessions"][0]["title"], "live")
                    writer.start_session(title="next")
                    writer.connection.commit()
                    self.assertEqual({r["title"] for r in reader.summary()["sessions"]}, {"live", "next"})
