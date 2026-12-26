"""Offline-only checks for the real session ingestion path (synthetic inputs)."""
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from wirescope import session as sm
from wirescope.import_preview import inspect_import
from wirescope.session import SessionError, import_recording, ingest_session


class IngestIntegrityTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.db = self.root / "sample.wsdb"

    def snapshot(self):
        conn = sqlite3.connect(self.db.as_uri() + "?mode=ro", uri=True)
        try:
            return tuple(conn.iterdump())
        finally:
            conn.close()

    def test_incomplete_netlog_fails_atomically_even_in_fresh_store(self):
        source = self.root / "example.netlog"
        source.write_text(json.dumps({"events": [{"type": "x"}, None, {"type": "y"}]}))
        preview = inspect_import(str(source), "netlog")
        self.assertEqual(preview["counts"], {"declared": 3, "decoded": 2, "not_decoded": 1})
        with self.assertRaisesRegex(SessionError, r"declared 3.*decoded 2"):
            import_recording(str(source), str(self.db), importer_format="netlog")
        with sqlite3.connect(self.db) as conn:
            self.assertEqual(conn.execute("SELECT status FROM sessions").fetchone(), ("failed",))
            for table in ("artifacts", "events", "entities", "relations", "findings"):
                self.assertEqual(conn.execute("SELECT COUNT(*) FROM " + table).fetchone(), (0,))

    def test_multitrace_qlog_failure_preserves_entire_previous_session(self):
        source = self.root / "good.qlog"
        good = {"traces": [{"events": [[0, "transport", "packet_sent", {}]]},
                           {"events": [{"time": 1, "name": "recovery:packet_lost"}]}]}
        source.write_text(json.dumps(good))
        self.assertEqual(import_recording(str(source), str(self.db))["imported_events"], 2)
        before = self.snapshot()
        source = self.root / "next.qlog"
        good["traces"][1]["events"].append(["SYNTHETIC_PRIVATE"])
        source.write_text(json.dumps(good))
        with self.assertRaisesRegex(SessionError, r"declared 3.*decoded 2") as error:
            ingest_session(str(self.db), str(source))
        self.assertNotIn("SYNTHETIC_PRIVATE", str(error.exception))
        self.assertEqual(self.snapshot(), before)
        source.write_text('{"events":[]}')
        self.assertEqual(ingest_session(str(self.db), str(source))["imported_events"], 0)

    def test_real_jsonl_preserves_bom_and_strictly_rejects_bad_rows(self):
        source = self.root / "synthetic.jsonl"
        secret = "PRIVATE_EXAMPLE_DO_NOT_LOG"
        records = [
            b'\xef\xbb\xbf{"type":"fixture.one"}', b"",
            ('{"nested":{"%s":1,"%s":2}}' % (secret, secret)).encode(),
            b'{"value":"\xff"}', b'{"type":"generic","n":1e9999}',
            b'{"a":' + b"[" * 145 + b"0" + b"]" * 145 + b"}",
            ('{"type":"connection_open","connection":{"pid":"%s"}}' % secret).encode(),
            b'{"type":"fixture.end"}',
        ]
        source.write_bytes(b"\n".join(records) + b"\n")
        result = import_recording(str(source), str(self.db))
        self.assertEqual(result["status"], "partial")
        self.assertEqual((result["imported_events"], result["malformed_lines"], result["total_event_lines"]), (2, 5, 7))
        self.assertEqual([e["line"] for e in result["errors"]], [3, 4, 5, 6, 7])
        self.assertNotIn(secret, json.dumps(result))
        with sqlite3.connect(self.db) as conn:
            self.assertEqual(list(conn.execute("SELECT source_index FROM events ORDER BY sequence")), [(1,), (8,)])
            self.assertNotIn(secret, conn.execute("SELECT summary_json FROM sessions").fetchone()[0])

    def test_rejection_count_above_diagnostic_cap_is_exact(self):
        source = self.root / "many.jsonl"
        source.write_bytes(b'{"type":"fixture"}\n' + b'{"broken":\n' * 61)
        result = import_recording(str(source), str(self.db))
        self.assertEqual((result["imported_events"], result["malformed_lines"], result["total_event_lines"]), (1, 61, 62))
        self.assertEqual(len(result["errors"]), 50)
        self.assertEqual((result["errors"][0]["line"], result["errors"][-1]["line"]), (2, 51))

    def test_reopened_session_keeps_partial_append_counts_without_source(self):
        first = self.root / "original.jsonl"
        first.write_text('{"type":"fixture.start"}\n')
        import_recording(str(first), str(self.db))
        extra = self.root / "later.jsonl"
        extra.write_text('{"type":"fixture.extra"}\n\n{"private_example":1,"private_example":2}\n')
        report = ingest_session(str(self.db), str(extra))
        self.assertEqual(report["status"], "partial")
        extra.unlink()
        with sqlite3.connect(self.db) as conn:
            saved = json.loads(conn.execute("SELECT summary_json FROM sessions").fetchone()[0])["ingests"][-1]
        self.assertEqual(saved["status"], "partial")
        self.assertEqual((saved["imported_events"], saved["malformed_lines"], saved["total_event_lines"]), (1, 1, 2))
        self.assertEqual(saved["errors"], report["errors"])
        self.assertNotIn("private_example", json.dumps(saved))

    def test_oversize_rows_count_towards_atomic_file_limit(self):
        source = self.root / "too_many.jsonl"
        source.write_bytes(b'{"type":"x"}\n' + (b"x" * 110 + b"\n") * 2)
        with patch.object(sm, "MAX_JSONL_LINE_BYTES", 24), patch.object(sm, "MAX_INGEST_EVENTS", 2):
            with self.assertRaisesRegex(SessionError, "event import limit"):
                import_recording(str(source), str(self.db))
        with sqlite3.connect(self.db) as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM events").fetchone(), (0,))
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM artifacts").fetchone(), (0,))

    def test_registry_normalization_errors_have_only_safe_record_position(self):
        source = self.root / "normalization.netlog"
        source.write_text('{"events":[{"type":1},{"type":2}]}')
        original = sm.CorrelationEngine.observe_generic
        def fail_second(engine, event, **kw):
            if kw["source_index"] == 2:
                raise ValueError("SYNTHETIC_SECRET_FROM_SOURCE")
            return original(engine, event, **kw)
        with patch.object(sm.CorrelationEngine, "observe_generic", new=fail_second):
            with self.assertRaisesRegex(SessionError, r"record 2") as error:
                import_recording(str(source), str(self.db), importer_format="netlog")
        self.assertNotIn("SYNTHETIC_SECRET", str(error.exception))
        with sqlite3.connect(self.db) as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM events").fetchone(), (0,))
            self.assertNotIn("SYNTHETIC_SECRET", conn.execute("SELECT summary_json FROM sessions").fetchone()[0])
