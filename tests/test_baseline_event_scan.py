"""Conservative read-only SQLite plan selection for baseline snapshots."""
import hashlib
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from benchmarks.benchmark_baseline_snapshot import _prepare
from wirescope import baseline


class BaselineEventScanTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def test_dense_and_sparse_plans_preserve_full_snapshot_and_file_bytes(self):
        for stride, dense in ((1, True), (8, False)):
            with self.subTest(stride=stride):
                path = self.root / f"{stride}.wsdb"
                active, count, _ = _prepare(path, 240, stride)
                original = hashlib.sha256(path.read_bytes()).hexdigest()
                uri = path.resolve().as_uri() + "?mode=ro"
                conn = sqlite3.connect(uri, uri=True)
                try:
                    stats = conn.execute("SELECT COUNT(*),MIN(sequence),MAX(sequence) FROM events WHERE session_id=?",
                                         (active,)).fetchone()
                    sql, arguments = baseline._snapshot_event_scan(conn, active, *stats)
                    self.assertEqual("NOT INDEXED" in sql, dense)
                    self.assertEqual(len(conn.execute(sql, arguments).fetchall()), count)
                    if dense:
                        detail = " ".join(row[3] for row in conn.execute("EXPLAIN QUERY PLAN " + sql, arguments))
                        self.assertNotIn("TEMP B-TREE", detail)
                finally:
                    conn.close()
                legacy = ("SELECT event_type, payload_json FROM events WHERE session_id=? ORDER BY sequence", (active,))
                actual = baseline.session_snapshot(str(path))
                with patch.object(baseline, "_snapshot_event_scan", return_value=legacy):
                    expected = baseline.session_snapshot(str(path))
                self.assertEqual(actual, expected)
                self.assertEqual(actual["metrics"]["event_count"], count)
                self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), original)

    def test_bounded_range_still_excludes_interleaved_recordings(self):
        conn = sqlite3.connect(":memory:")
        self.addCleanup(conn.close)
        conn.execute("CREATE TABLE events(sequence INTEGER PRIMARY KEY, session_id TEXT, event_type TEXT, payload_json TEXT)")
        conn.executemany("INSERT INTO events VALUES(?,?,?,?)", [
            (9, "other", "x", "{}"), (10, "a", "first", "{}"), (11, "a", "second", "{}"),
            (12, "other", "x", "{}"), (13, "a", "third", "{}"), (14, "a", "fourth", "{}"),
            (80, "other", "x", "{}"),
        ])
        sql, arguments = baseline._snapshot_event_scan(conn, "a", 4, 10, 14)
        self.assertIn("NOT INDEXED", sql)
        self.assertEqual([row[0] for row in conn.execute(sql, arguments)], ["first", "second", "third", "fourth"])
        self.assertEqual(arguments, ("a", 10, 14))

    def test_sparse_empty_or_nonrowid_schema_uses_legacy_plan(self):
        for declaration in (
                "sequence INTEGER PRIMARY KEY DESC", "sequence TEXT PRIMARY KEY",
                "sequence INTEGER, other INTEGER, PRIMARY KEY(sequence, other)"):
            conn = sqlite3.connect(":memory:")
            try:
                # A composite table constraint must be placed after columns.
                chunks = declaration.split(", PRIMARY KEY")
                conn.execute(f"CREATE TABLE events({chunks[0]}, session_id TEXT, event_type TEXT, payload_json TEXT"
                             + (f", PRIMARY KEY{chunks[1]}" if len(chunks) > 1 else "") + ")")
                self.assertNotIn("NOT INDEXED", baseline._snapshot_event_scan(conn, "a", 2, 1, 2)[0])
            finally:
                conn.close()
        without_rowid = sqlite3.connect(":memory:")
        try:
            without_rowid.execute("CREATE TABLE events(sequence INTEGER PRIMARY KEY, session_id TEXT, event_type TEXT, payload_json TEXT) WITHOUT ROWID")
            self.assertNotIn("NOT INDEXED", baseline._snapshot_event_scan(without_rowid, "a", 2, 1, 2)[0])
        finally:
            without_rowid.close()
        conn = sqlite3.connect(":memory:")
        self.addCleanup(conn.close)
        conn.execute("CREATE TABLE events(sequence INTEGER PRIMARY KEY, session_id TEXT, event_type TEXT, payload_json TEXT)")
        for count, first, last in ((0, None, None), (2, 1, 20000), (2, "1", "2"), (2, 5, 4), (5, 1, 2)):
            self.assertNotIn("NOT INDEXED", baseline._snapshot_event_scan(conn, "a", count, first, last)[0])

    def test_dense_range_never_bypasses_strict_json_validation(self):
        path = self.root / "malformed.wsdb"
        _prepare(path, 200, 1)
        conn = sqlite3.connect(str(path))
        conn.execute("UPDATE events SET payload_json=? WHERE sequence=25", ('{"duplicate":1,"duplicate":2}',))
        conn.commit()
        conn.close()
        with self.assertRaisesRegex(baseline.BaselineError, "duplicate"):
            baseline.session_snapshot(str(path))

    def test_benchmark_smoke(self):
        from benchmarks.benchmark_baseline_snapshot import run
        receipt = run(rows=200, repeats=1)
        self.assertEqual(receipt["cases"]["dense"]["active_rows"], 200)
        self.assertEqual(receipt["cases"]["sparse"]["active_rows"], 25)
        self.assertTrue(all(len(item["snapshot"]["sha256"]) == 64 for item in receipt["cases"].values()))
