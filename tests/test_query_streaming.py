"""Public query semantics and bounded work on entirely synthetic session data."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from wirescope import query
from wirescope.session import EventEnvelope, SessionStore


class StreamingQueryTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.store = SessionStore(str(Path(directory.name) / "fixture.db"))
        self.addCleanup(self.store.close)
        self.sid = self.store.start_session(title="Synthetic data", source="fixture")

    def add(self, payload, timestamp="2026-01-02T00:00:00Z", severity="info"):
        return self.store.add_event(
            EventEnvelope(event_type="fixture.event", source="fixture", payload=payload,
                          timestamp=timestamp, severity=severity), session_id=self.sid,
        )

    def run_query(self, query_text, **kwargs):
        return query.execute_query(self.store, query_text, **kwargs)

    def test_limit_with_stable_heterogeneous_order_and_missing_values(self):
        values = [None, "Same", 3, False, 3.0, "SAME", {}, [1], True, None, "A"]
        for value in values:
            self.add({"k": value} if value is not None else {})
        for order, expected in (
                ("asc", [4, 9, 3, 5, 11, 2, 6, 8, 7, 1, 10]),
                ("desc", [7, 8, 2, 6, 11, 3, 5, 9, 4, 1, 10])):
            for limit in (1, 4, 10, 11):
                result = self.run_query(f"events order by payload.k {order} limit {limit}")
                self.assertEqual([r["sequence"] for r in result["results"]], expected[:limit])
                self.assertEqual((result["matched"], result["scanned"]), (11, 11))
                self.assertEqual(result["truncated"], limit < 11)

    def test_metadata_only_query_decodes_only_selected_payloads(self):
        for i in range(60):
            self.add({"i": i}, severity="warning" if i % 2 == 0 else "info")
        with patch.object(query, "_load_json", wraps=query._load_json) as decode:
            report = self.run_query('events where severity = "warning" order by sequence desc limit 4')
        self.assertEqual(decode.call_count, 4)
        self.assertEqual([x["payload"]["i"] for x in report["results"]], [58, 56, 54, 52])
        self.assertEqual((report["matched"], report["scanned"]), (30, 60))

    def test_structured_fields_work_even_in_nested_boolean_expressions(self):
        self.add({"key": "a"})
        self.add({"key": "b"})
        self.add({"other": 1})
        r = self.run_query('events where not (payload.key = "a" or payload.key = "b") limit 5')
        self.assertEqual([row["sequence"] for row in r["results"]], [3])
        self.assertEqual(self.run_query('events where payload contains "key"')["matched"], 2)

    def test_byte_budget_measures_exact_decoded_prefix_without_skipping(self):
        self.add({"label": "ящерица"})
        self.add({"big": "z" * 2048})
        self.add({})
        r = self.run_query("events order by sequence limit 3", max_result_bytes=1024)
        self.assertEqual([row["sequence"] for row in r["results"]], [1])
        self.assertEqual(r["result_bytes"], len(json.dumps(r["results"][0], ensure_ascii=False,
                                                           sort_keys=True, default=str).encode()))
        self.assertEqual(r["matched"], 3)
        self.assertTrue(r["truncated"])

    def test_time_bounds_and_scan_sentinel_keep_distinct_semantics(self):
        for timestamp in ("bad", "2026-01-01T22:00:00Z", "2026-01-02T00:00:00+02:00", "bad"):
            self.add({}, timestamp)
        with patch.object(query, "MAX_QUERY_SCAN", 3):
            r = self.run_query('events since "2026-01-01T22:00:00Z" until "2026-01-01T22:00:00Z"')
        self.assertEqual((r["scanned"], r["matched"], r["truncated"]), (3, 2, True))
        with patch.object(query, "MAX_QUERY_SCAN", 4):
            self.assertFalse(self.run_query("events")["truncated"])
        self.assertEqual(self.run_query("events")["count"], 4)

    def test_attributes_and_invalid_stored_json_match_prior_fallback(self):
        for i in range(10):
            self.store.upsert_entity("synthetic", f"key-{i}", attributes={"rank": i},
                                     observed_at="2026-01-02T00:00:00Z", session_id=self.sid)
        self.store.connection.execute("UPDATE entities SET attributes_json='bad' WHERE entity_key='key-9'")
        with patch.object(query, "_load_json", wraps=query._load_json) as decode:
            result = self.run_query("entities order by entity_key desc limit 2")
        self.assertEqual(decode.call_count, 2)
        self.assertEqual([x["attributes"] for x in result["results"]], [{}, {"rank": 8}])
        r = self.run_query("entities where exists attributes.rank order by attributes.rank desc limit 2")
        self.assertEqual((r["matched"], [x["attributes"]["rank"] for x in r["results"]]), (9, [8, 7]))

    def test_expired_deadline_does_not_decode_or_scan_an_eager_source(self):
        self.add({"k": 1})
        # Pretend the cooperative time budget expired during parsing.
        with patch.object(query.time, "monotonic", side_effect=[0, 3, 3, 3]), \
                patch.object(query, "_rows", wraps=query._rows) as rows:
            result = self.run_query("events where payload.k = 1")
        self.assertTrue(result["truncated"])
        self.assertEqual((result["matched"], result["scanned"]), (0, 0))
        rows.assert_not_called()

    def test_invalid_time_bounds_fail_before_scanning(self):
        with patch.object(query, "_rows", wraps=query._rows) as rows:
            with self.assertRaisesRegex(query.QueryError, "ISO-8601"):
                self.run_query('events since "invalid"')
        rows.assert_not_called()

    def test_benchmark_smoke_validates_both_ordered_result_sets(self):
        from benchmarks.benchmark_query import run
        report = run(250, 1)
        self.assertEqual(report["queries"]["metadata"]["matched"], 63)
        self.assertEqual(report["queries"]["nested"]["matched"], 31)
