"""Decode independent structured sort keys after the predicate, not before."""
import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from wirescope import query
from wirescope.session import SessionStore


class SortHydrationTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "fixture.wsdb"
        with SessionStore(str(self.path)) as db:
            sid = db.start_session(title="Synthetic sort", source="fixture")
            for i, payload in enumerate(('{"n":2}', '{"n":3}', '{"n":2}', 'broken', '{"n":1}', '[]')):
                db.connection.execute(
                    """INSERT INTO events(event_id,schema_version,session_id,timestamp,source,
                    event_type,severity,payload_json) VALUES(?,2,?,'2026-03-01T00:00:00Z',
                    'fixture','fixture',?,?)""",
                    (str(i), sid, "skip" if i == 1 else "show", payload))
            origin = db.upsert_entity("skip", "origin", session_id=sid)
            for i in range(3):
                tag = "skip" if i == 1 else "show"
                dst = db.upsert_entity(tag, f"d{i}", attributes={"rank": i}, session_id=sid)
                db.link(origin, tag, dst, evidence={"rank": i}, session_id=sid)
                db.add_finding(rule_id=f"r{i}", pack_id="fixture", pack_version="1",
                               title=f"t{i}", category="fixture", severity=tag, confidence=.5,
                               evidence=[{"rank": i}], limitations=[f"k{i}"],
                               explanation="fixture", recommendation="fixture", session_id=sid)
            db.commit()
        self.store = SessionStore(str(self.path), read_only=True)
        self.addCleanup(self.store.close)

    def test_selective_sort_decoder_count_stability_and_malformed_fallback(self):
        expr = 'events where severity = "show" order by payload.n'
        with patch.object(query, "_load_json", wraps=query._load_json) as loader:
            report = query.execute_query(self.store, expr + " limit 20")
        self.assertEqual(loader.call_count, 5)
        self.assertEqual((report["matched"], report["scanned"]), (5, 6))
        self.assertEqual([r["event_id"] for r in report["results"]], ["4", "0", "2", "3", "5"])
        self.assertEqual(report["results"][-2]["payload"], {})
        self.assertEqual(report["results"][-1]["payload"], [])

    def test_zero_matches_skip_sort_only_json_and_do_not_mutate_source(self):
        digest = hashlib.sha256(self.path.read_bytes()).digest()
        with patch.object(query, "_load_json", side_effect=AssertionError("unexpected decoding")):
            result = query.execute_query(self.store, 'events where severity = "none" order by payload.n', page=True)
        self.assertEqual((result["pagination"]["status"], result["scanned"], result["matched"]), ("complete", 6, 0))
        self.assertEqual(hashlib.sha256(self.path.read_bytes()).digest(), digest)

    def test_stop_after_filter_does_not_change_cursor_or_duplicate_tie(self):
        q = 'events where severity = "show" order by payload.n desc limit 2'
        pages = []
        cursor = None
        for expected_previous in (0, 2, 4):
            result = query.execute_query(self.store, q, page=True, cursor=cursor)
            self.assertEqual(result["pagination"]["previous_matches"], expected_previous)
            cursor = result["pagination"]["next_cursor"]
            pages.extend(r["event_id"] for r in result["results"])
        self.assertIsNone(cursor)
        self.assertEqual(pages, ["0", "2", "4", "3", "5"])
        with self.assertRaisesRegex(query.QueryError, "page cursor"):
            query.execute_query(self.store, q, cursor="!!!")

    def test_predicate_on_same_json_root_remains_eager(self):
        with patch.object(query, "_load_json", wraps=query._load_json) as loader:
            report = query.execute_query(self.store, "events where payload.n >= 2 order by payload.n limit 9")
        self.assertEqual(loader.call_count, 6)
        self.assertEqual([r["event_id"] for r in report["results"]], ["0", "2", "1"])

    def test_temporal_coverage_not_changed_even_for_skipped_sort_rows(self):
        expr = 'events where severity = "show" order by payload.n since "2020-01-01T00:00:00Z"'
        report = query.execute_query(self.store, expr)
        self.assertEqual(report["event_time"]["checked"], 6)
        self.assertEqual(report["event_time"]["known"], 5)
        self.assertEqual(report["event_time"]["excluded_unknown_by_window"], 1)

    def test_all_structured_source_columns_sort_and_hydrate(self):
        for source, predicate, order, key, values in (
                ("entities", "entity_type", "attributes.rank", "entity_key", ["d2", "d0"]),
                ("relations", "relation", "evidence.rank", "evidence", [{"rank": 2}, {"rank": 0}]),
                ("findings", "severity", "limitations", "title", ["t2", "t0"]),
                ("findings", "severity", "evidence", "limitations", [["k2"], ["k0"]])):
            with self.subTest(source=source, order=order):
                expr = f'{source} where {predicate} = "show" order by {order} desc limit 9'
                report = query.execute_query(self.store, expr)
                self.assertEqual([r[key] for r in report["results"]], values)
                self.assertEqual(report["matched"], 2)

    def test_change_in_skipped_sort_payload_still_invalidates_continuation(self):
        exp = 'events where severity = "show" order by payload.n limit 1'
        token = query.execute_query(self.store, exp, page=True)["pagination"]["next_cursor"]
        self.assertIsNotNone(token)
        self.store.close()
        with SessionStore(str(self.path)) as writer:
            writer.connection.execute("UPDATE events SET payload_json=? WHERE severity='skip'", ('{"n":99}',))
            writer.commit()
        with SessionStore(str(self.path), read_only=True) as reader:
            with self.assertRaisesRegex(query.QueryError, "stale"):
                query.execute_query(reader, exp, cursor=token)
