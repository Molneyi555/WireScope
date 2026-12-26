"""Semantic clock predicate evaluation must be exact and query-local."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from wirescope import query
from wirescope.session import EventEnvelope, SessionStore


class CompiledClockPredicateTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.store = SessionStore(str(Path(directory.name) / "fixture.db"))
        self.addCleanup(self.store.close)
        self.sid = self.store.start_session(source="fixture")
        for timestamp, payload in (
            ("2026-03-01T03:00:00+03:00", {}),
            ("2026-03-01T00:00:00Z", {}),
            ("2026-03-01T00:00:01.123456789Z", {}),
            ("2026-03-01T00:00:03Z", {"clock": {"timestamp_is_event_time": False}}),
            ("2026-03-01T00:00:00", {}),
            ("2026-03-01T00:00:00Z", {"clock": {"timestamp_is_event_time": True,
                                              "wall_time_utc": "2026-03-01T00:00:02Z"}}),
        ):
            self.store.add_event(
                EventEnvelope(event_type="fixture.event", source="fixture", timestamp=timestamp, payload=payload),
                session_id=self.sid,
            )

    def sequence(self, clause):
        return [r["sequence"] for r in query.execute_query(
            self.store, f"events where {clause} order by sequence limit 10"
        )["results"]]

    def test_comparison_literals_parsed_once_per_query_and_rows_once(self):
        expr = 'events where timestamp >= "2026-03-01T00:00:00Z" and event_time_utc <= "2026-03-01T00:00:02Z"'
        with patch.object(query, "_instant", wraps=query._instant) as bounds, \
                patch.object(query, "_source_instant", wraps=query._source_instant) as source:
            report = query.execute_query(self.store, expr)
        self.assertEqual([r["sequence"] for r in report["results"]], [1, 2, 3, 6])
        self.assertEqual(bounds.call_count, 2)
        # One source projection for each applicable row, plus two query
        # literals. No reparse of formatted UTC strings in WHERE comparisons.
        self.assertEqual(source.call_count, 7)

    def test_membership_preserves_null_invalid_offset_and_precision(self):
        cases = {
            'timestamp in (null, "2026-03-01T03:00:00+03:00", "bad")': [1, 2, 4, 5],
            'timestamp in ("bad", "2026-03-01T00:00:00+00:99")': [],
            'timestamp in ("2026-03-01T00:00:01.123456999Z", "bad")': [3],
            'event_time_utc != "bad"': [],
            'event_time_utc != null': [1, 2, 3, 6],
            'timestamp = "2026-03-01T00:00:02"': [6],
            'timestamp < "2026-03-01T00:00:01Z"': [1, 2],
            'timestamp > "2026-03-01T00:00:01.123456Z"': [6],
            'not (timestamp in ("bad", null) or event_time_utc = "2026-03-01T00:00:00Z")': [3, 6],
            'timestamp contains ".000000"': [1, 2, 6],
            'event_time_utc glob "*123456+00:00"': [3],
        }
        for clause, expected in cases.items():
            with self.subTest(clause=clause):
                self.assertEqual(self.sequence(clause), expected)

    def test_membership_literal_parsing_is_bounded_by_query_not_row_count(self):
        with patch.object(query, "_instant", wraps=query._instant) as bounds:
            result = self.sequence('timestamp in ("2026-03-01T00:00:00Z", "2026-03-01T00:00:02Z", null, "bad")')
        self.assertEqual(result, [1, 2, 4, 5, 6])
        self.assertEqual(bounds.call_count, 3)

    def test_compiled_values_do_not_escape_or_persist_between_queries(self):
        self.assertEqual(self.sequence('timestamp = "2026-03-01T00:00:00Z"'), [1, 2])
        self.assertEqual(self.sequence('timestamp = "2026-03-01T00:00:02Z"'), [6])
        parsed = query.parse_query('events where timestamp = "2026-03-01T00:00:00Z"')
        self.assertEqual(set(parsed["where"]), {"op", "field", "value"})

    def test_compiled_clock_queries_preserve_continuation_checks(self):
        expression = ('events where timestamp >= "2026-03-01T00:00:00Z" or timestamp = null '
                      'order by timestamp desc limit 2')
        cursor = None
        seen = []
        while True:
            result = query.execute_query(self.store, expression, page=True, cursor=cursor)
            seen.extend(r["sequence"] for r in result["results"])
            self.assertEqual(result["event_time"]["checked"], 6)
            self.assertEqual(result["event_time"]["known"], 4)
            cursor = result["pagination"]["next_cursor"]
            if cursor is None:
                break
        self.assertEqual(seen, [6, 3, 1, 2, 4, 5])
        first = query.execute_query(self.store, expression, page=True)
        self.store.connection.execute("UPDATE events SET severity='warning' WHERE sequence=5")
        with self.assertRaisesRegex(query.QueryError, "stale"):
            query.execute_query(self.store, expression, cursor=first["pagination"]["next_cursor"])

    def test_clock_benchmark_smoke_validates_all_query_shapes(self):
        from benchmarks.benchmark_query_clocks import run
        receipt = run(rows=200, repeats=1)
        self.assertEqual(receipt["scanned"], 200)
        self.assertEqual(receipt["known_times"], 100)
        self.assertEqual(set(receipt["queries"]), {
            "temporal_range", "temporal_membership", "time_window", "paged_continuation",
        })
        self.assertTrue(all(len(item["report_sha256"]) == 64 for item in receipt["queries"].values()))
