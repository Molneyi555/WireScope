"""Synthetic regressions for bounded event-row retention during import correlation."""
import json
import tempfile
import tracemalloc
import unittest
from pathlib import Path
from unittest.mock import patch

from wirescope import session as sm


def seed(db, sid, rows, pad):
    stamp = "2026-01-01T00:00:00Z"
    db.connection.execute(
        """INSERT INTO sessions(id,title,source,status,started_at,wirescope_version,
            host_json,config_json,summary_json) VALUES(?, 'Synthetic','fixture','complete',?,'0','{}','{}','{}')""",
        (sid, stamp),
    )
    db.connection.executemany(
        """INSERT INTO events(event_id,schema_version,session_id,timestamp,source,event_type,severity,payload_json)
           VALUES(?,2,?,?,'fixture','synthetic','info',?)""",
        ((f"{sid}-{i}", sid, stamp, json.dumps({"pad": "x"*pad})) for i in range(rows)),
    )


class CorrelationStreamTests(unittest.TestCase):
    def test_large_unrelated_payloads_not_retained_together(self):
        with tempfile.TemporaryDirectory() as tmp, sm.SessionStore(str(Path(tmp)/"s.wsdb")) as db:
            seed(db, "a", 512, 8192)
            db.commit()
            if tracemalloc.is_tracing():
                self.skipTest("requires isolated tracemalloc peak")
            tracemalloc.start()
            try:
                result = sm.correlate_store(db, session_id="a")
                peak = tracemalloc.get_traced_memory()[1]
            finally:
                tracemalloc.stop()
            self.assertEqual((result["relations_created"], result["skipped_events"]), (0, 0))
            # Input is 4 MiB; permit interpreter variance, not full materialization.
            self.assertLess(peak, 2 * 1024 * 1024)

    def test_cap_is_per_session_and_rejects_before_any_derived_writes(self):
        with tempfile.TemporaryDirectory() as tmp, sm.SessionStore(str(Path(tmp)/"s.wsdb")) as db:
            seed(db, "a", 3, 10)
            seed(db, "b", 4, 10)
            db.commit()
            with patch.object(sm, "MAX_INGEST_EVENTS", 3):
                sm.correlate_store(db, session_id="a")
                db.commit()
                changes = db.connection.total_changes
                with self.assertRaisesRegex(sm.SessionError, "3-event limit"):
                    sm.correlate_store(db, session_id="b")
                self.assertEqual(db.connection.total_changes, changes)
                self.assertIsNone(db.get_metadata("correlation_v3:b"))

    def test_bad_text_late_in_scan_rolls_back_but_preserves_outer_transaction(self):
        import sqlite3
        with tempfile.TemporaryDirectory() as tmp, sm.SessionStore(str(Path(tmp)/"s.wsdb")) as db:
            seed(db, "a", 5, 3)
            ids = [db.upsert_entity("synthetic", str(i), session_id="a") for i in range(2)]
            for seq, key in enumerate(ids, 1):
                db.connection.execute("UPDATE events SET entity_id=?,correlation_id='same' WHERE sequence=?", (key, seq))
            sm.correlate_store(db, session_id="a")
            db.commit()
            before = list(map(tuple, db.connection.execute("SELECT * FROM relations")))
            self.assertEqual(len(before), 1)
            db.set_metadata("unrelated", "pending")
            db.connection.execute("UPDATE events SET severity=CAST(x'ff' AS TEXT) WHERE sequence=5")
            with self.assertRaises(sqlite3.Error):
                sm.correlate_store(db, session_id="a")
            self.assertTrue(db.connection.in_transaction)
            db.commit()
            self.assertEqual(db.get_metadata("unrelated"), "pending")
            self.assertEqual(list(map(tuple, db.connection.execute("SELECT * FROM relations"))), before)
