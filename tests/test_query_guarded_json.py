"""Leading scalar AND guards may reject rows before decoding a nested predicate."""
import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from wirescope import query
from wirescope.session import SessionStore


class GuardedPredicateTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "guard.wsdb"
        with SessionStore(str(self.path)) as db, patch("wirescope.session.platform.node", return_value="fixture"):
            sid = db.start_session(title="Synthetic guarded filters", source="fixture")
            for i, (level, payload) in enumerate((
                ("skip", '{"n":4}'), ("show", '{"n":2}'), ("skip", 'bad'),
                ("show", '{"n":2}'), ("show", 'null'), ("show", 'bad'), ("skip", '{"n":7}'),
            )):
                db.connection.execute(
                    """INSERT INTO events(event_id,schema_version,session_id,timestamp,source,
                    event_type,severity,payload_json) VALUES(?,2,?,'2026-03-01T00:00:00Z',
                    'fixture','fixture',?,?)""", (str(i), sid, level, payload))
            origin = db.upsert_entity("skip", "origin", session_id=sid)
            for i in range(4):
                tag = "skip" if i % 2 == 0 else "show"
                dst = db.upsert_entity(tag, f"d{i}", attributes={"rank": i}, session_id=sid)
                db.link(origin, tag, dst, evidence={"rank": i}, session_id=sid)
                db.add_finding(rule_id=f"r{i}", pack_id="fixture", pack_version="1",
                               title=f"t{i}", category="fixture", severity=tag, confidence=.5,
                               evidence=[{"rank": i}], limitations=[str(i)],
                               explanation="fixture", recommendation="fixture", session_id=sid)
            db.commit()
        self.store = SessionStore(str(self.path), read_only=True)
        self.addCleanup(self.store.close)

    def test_selective_guard_drives_decode_count_not_scan_count(self):
        with patch.object(query, "_load_json", wraps=query._load_json) as loader:
            answer = query.execute_query(self.store,
                'events where severity = "show" and payload.n >= 2 order by sequence desc limit 9')
        self.assertEqual(loader.call_count, 4)
        self.assertEqual((answer["scanned"], answer["matched"]), (7, 2))
        self.assertEqual([r["event_id"] for r in answer["results"]], ["3", "1"])

    def test_nested_left_and_null_malformed_fallback(self):
        exp = ('events where (severity = "absent" or severity = "show") and '
               '(payload.n = null or not payload.n = 2) order by sequence')
        ans = query.execute_query(self.store, exp)
        self.assertEqual([r["event_id"] for r in ans["results"]], ["4", "5"])
        self.assertEqual([r["payload"] for r in ans["results"]], [None, {}])

    def test_other_sources_and_two_distinct_encoded_fields(self):
        for source, clause, order, key, values in (
                ("entities", 'entity_type = "show" and attributes.rank >= 1', "attributes.rank", "entity_key", ["d3", "d1"]),
                ("relations", 'relation = "show" and evidence.rank >= 1', "evidence.rank", "evidence", [{"rank": 3}, {"rank": 1}]),
                ("findings", 'severity = "show" and limitations contains "1"', "evidence", "title", ["t1"])):
            with self.subTest(source=source):
                report = query.execute_query(self.store, f"{source} where {clause} order by {order} desc")
                self.assertEqual([r[key] for r in report["results"]], values)

    def test_or_reverse_and_and_time_windows_remain_eager(self):
        for filt, end, expected in (
                ('severity = "show" or payload.n >= 7', "order by sequence", 5),
                ('payload.n >= 2 and severity = "show"', "order by sequence", 2),
                ('severity = "show" and payload.n >= 2', 'since "2020-01-01" order by sequence', 2)):
            with self.subTest(filt=filt, end=end), patch.object(query, "_load_json", wraps=query._load_json) as loader:
                result = query.execute_query(self.store, "events where " + filt + " " + end)
                self.assertGreaterEqual(loader.call_count, 7)
                self.assertEqual(result["matched"], expected)
                if "since" in end:
                    self.assertEqual(result["event_time"]["checked"], 7)

    def test_cursor_tracks_nonmatches_and_read_only_session(self):
        h = hashlib.sha256(self.path.read_bytes()).digest()
        exp = 'events where severity = "show" and payload.n = 2 order by payload.n limit 1'
        first = query.execute_query(self.store, exp, page=True)
        token = first["pagination"]["next_cursor"]
        second = query.execute_query(self.store, exp, cursor=token)
        self.assertEqual([first["results"][0]["event_id"], second["results"][0]["event_id"]], ["1", "3"])
        self.assertEqual(second["pagination"]["status"], "complete")
        self.assertEqual(h, hashlib.sha256(self.path.read_bytes()).digest())
        self.store.close()
        with SessionStore(str(self.path)) as db:
            db.connection.execute("UPDATE events SET payload_json='{}' WHERE severity='skip'")
            db.commit()
        with SessionStore(str(self.path), read_only=True) as db:
            with self.assertRaisesRegex(query.QueryError, "stale"):
                query.execute_query(db, exp, cursor=token)
