"""Regression tests for streamed query projections; all values are synthetic."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from wirescope import query
from wirescope.session import SessionStore


class RelationalQueryTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.store = SessionStore(str(Path(directory.name) / "fixture.db"))
        self.addCleanup(self.store.close)
        self.sid = self.store.start_session(title="Synthetic data", source="fixture")
        self.first = self.store.upsert_entity("synthetic", "src", label="Source", session_id=self.sid)
        self.second = self.store.upsert_entity("synthetic", "dst", label="Target", session_id=self.sid)
        for i in range(10):
            timestamp = f"2026-03-01T00:00:{i:02}Z"
            self.store.link(
                self.first, f"fixture-{i}", self.second, confidence=0.9 if i % 2 else None,
                evidence={"number": i}, observed_at=timestamp, session_id=self.sid,
            )
            finding = self.store.add_finding(
                rule_id=f"fixture-{i}", pack_id="fixture", pack_version="1",
                title="Synthetic", category="fixture", severity="info" if i % 2 else "warning",
                confidence=None, evidence=[{"number": i}], limitations=[f"limit-{i}"],
                explanation="fixture", recommendation="fixture", session_id=self.sid,
            )
            self.store.connection.execute("UPDATE findings SET timestamp=? WHERE id=?", (timestamp, finding))

    def test_metadata_only_relation_and_finding_queries_decode_only_returned_rows(self):
        for clause, number in (("relations order by id limit 2", 2),
                               ("findings order by timestamp limit 2", 4)):
            with patch.object(query, "_load_json", wraps=query._load_json) as decode:
                report = query.execute_query(self.store, clause)
            self.assertEqual((report["matched"], report["scanned"]), (10, 10))
            self.assertEqual(decode.call_count, number)
            self.assertEqual(report["count"], 2)

    def test_returned_projections_match_storage_list_apis(self):
        for source in ("relations", "findings"):
            expected = getattr(self.store, source)(limit=20)
            # All timestamps are unique, so the default order cannot tie.
            result = query.execute_query(self.store, f"{source} order by " +
                                         ("last_seen" if source == "relations" else "timestamp") +
                                         " desc limit 20")
            self.assertEqual(result["results"], expected)
            self.assertEqual(result["result_bytes"], sum(
                len(json.dumps(row, ensure_ascii=False, sort_keys=True, default=str).encode("utf-8"))
                for row in expected
            ))

    def test_decoded_and_metadata_expressions_and_fallbacks(self):
        self.store.connection.execute("UPDATE relations SET evidence_json='invalid' WHERE id=1")
        self.store.connection.execute("UPDATE findings SET evidence_json='invalid' WHERE rule_id='fixture-1'")
        self.store.connection.execute("UPDATE findings SET limitations_json='invalid' WHERE rule_id='fixture-0'")
        result = query.execute_query(self.store, "relations where evidence.number >= 5 and source.label = Source "
                                                "order by evidence.number desc limit 20")
        self.assertEqual([r["id"] for r in result["results"]], [10, 9, 8, 7, 6])
        with patch.object(query, "_load_json", wraps=query._load_json) as decode:
            result = query.execute_query(self.store, 'findings where limitations contains "limit-1"')
        self.assertEqual(result["matched"], 1)
        self.assertEqual(decode.call_count, 11)  # all ten limitations, one selected evidence
        self.assertEqual(result["results"][0]["evidence"], [])
        self.assertEqual(query.execute_query(self.store, "findings where rule_id = fixture-0")
                         ["results"][0]["limitations"], [])

    def test_detects_scan_cap_even_when_no_visible_results_match(self):
        for source in ("relations", "findings"):
            with patch.object(query, "MAX_QUERY_SCAN", 9):
                result = query.execute_query(self.store, f"{source} where id = no-match limit 1")
            self.assertEqual((result["matched"], result["scanned"]), (0, 9))
            self.assertTrue(result["truncated"])
            with patch.object(query, "MAX_QUERY_SCAN", 10):
                result = query.execute_query(self.store, f"{source} where id = no-match limit 1")
            self.assertFalse(result["truncated"])

    def test_queries_never_use_eager_storage_list_apis(self):
        with patch.object(self.store, "relations", side_effect=AssertionError("not a stream")), \
                patch.object(self.store, "findings", side_effect=AssertionError("not a stream")):
            self.assertEqual(query.execute_query(self.store, "relations limit 3")["count"], 3)
            self.assertEqual(query.execute_query(self.store, "findings limit 3")["count"], 3)

    def test_equal_keys_preserve_descending_storage_order_and_missing_values_last(self):
        result = query.execute_query(self.store, "relations order by confidence desc limit 7")
        expected = [10, 8, 6, 4, 2, 9, 7]
        self.assertEqual([r["id"] for r in result["results"]], expected)

    def test_real_scan_cap_50001_nonmatching_rows_does_not_report_complete(self):
        # Recursive SQL inserts deterministic minimum-size fixtures, no personal data.
        # This catches the original list APIs clipping MAX_QUERY_SCAN + 1 to 50k.
        for source in ("relations", "findings"):
            if source == "relations":
                self.store.connection.execute(
                    """WITH RECURSIVE seq(i) AS (
                           SELECT 1 UNION ALL SELECT i+1 FROM seq WHERE i<50001
                       ) INSERT INTO relations(session_id,source_id,relation_type,target_id,
                           first_seen,last_seen,evidence_json)
                       SELECT ?,?,'cap-'||i,?,'2026-03-02','2026-03-02','{}' FROM seq""",
                    (self.sid, self.first, self.second),
                )
            else:
                self.store.connection.execute(
                    """WITH RECURSIVE seq(i) AS (
                           SELECT 1 UNION ALL SELECT i+1 FROM seq WHERE i<50001
                       ) INSERT INTO findings(id,session_id,timestamp,rule_id,title,category,
                            severity,evidence_json,explanation,recommendation)
                       SELECT 'cap-'||i,?,'2026-03-02','cap','cap','cap','info','[]','cap','cap' FROM seq""",
                    (self.sid,),
                )
            result = query.execute_query(self.store, f"{source} where id = no-match limit 1", max_seconds=30)
            self.assertEqual((result["matched"], result["scanned"]), (0, 50000))
            self.assertTrue(result["truncated"])

    def test_legacy_projections_without_v2_columns(self):
        import sqlite3
        from types import SimpleNamespace
        conn = sqlite3.connect(":memory:")
        self.addCleanup(conn.close)
        conn.row_factory = sqlite3.Row
        conn.executescript(
            """
            CREATE TABLE entities(id TEXT, entity_type TEXT, label TEXT);
            INSERT INTO entities VALUES('a','fixture','A'),('b','fixture','B');
            CREATE TABLE relations(id INTEGER,session_id TEXT,source_id TEXT,target_id TEXT,
                relation_type TEXT,first_seen TEXT,last_seen TEXT,confidence REAL,evidence_json TEXT);
            INSERT INTO relations VALUES(1,'old','a','b','link','2026-03-01','2026-03-01',NULL,'{}');
            CREATE TABLE findings(id TEXT,session_id TEXT,timestamp TEXT,rule_id TEXT,
                title TEXT,severity TEXT,evidence_json TEXT);
            INSERT INTO findings VALUES('f','old','2026-03-01','fixture','Legacy','info','[]');
            """
        )
        store = SimpleNamespace(connection=conn)
        relations = query.execute_query(store, "relations limit 3")["results"]
        findings = query.execute_query(store, "findings limit 3")["results"]
        self.assertEqual(relations, SessionStore.relations(store))
        self.assertEqual(findings, SessionStore.findings(store))
        self.assertNotIn("rule_id", relations[0])
        self.assertEqual(findings[0]["limitations"], [])

    def test_scale_benchmark_smoke_validates_every_workload(self):
        from benchmarks.benchmark_query_scale import run
        report = run(rows=250, repeats=1)
        self.assertEqual(report["rows_per_source"], 250)
        self.assertEqual(len(report["queries"]), 4)
        self.assertTrue(all(measure["scanned"] == 250 for measure in report["queries"].values()))
