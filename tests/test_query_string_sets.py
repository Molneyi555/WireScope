"""String-list fast path must exactly match typed scalar comparison."""
import copy
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from wirescope import query
from wirescope.session import EventEnvelope, SessionStore


class StringSetQueryTests(unittest.TestCase):
    def test_exact_membership_and_nested_boolean_nodes(self):
        spec = query.parse_query('events where not (payload.host in ("a","b","b","1","ß","SS","", "İ")) or severity in ("c","d","e","f","g","h","i","j")')
        untouched = copy.deepcopy(spec["where"])
        query._compile_string_sets(spec["where"], True)
        self.assertIn("_string_set", spec["where"]["left"]["value"])
        self.assertIn("_string_set", spec["where"]["right"])
        self.assertEqual(query.parse_query('events where payload.host in ("a","b","c","d","e","f","g","h")')["where"].keys(),
                         {"op", "value", "field"})
        for value in (None, True, 1, 1.0, {}, [], "A", "a", "", "i", "İ", "SS", "ß", "ss", "1"):
            for severity in ("unknown","h"):
                row = {"payload":{"host":value}, "severity":severity}
                self.assertEqual(query._matches(untouched,row), query._matches(spec["where"],row),value)

    def test_skip_nonstring_short_and_event_clock_predicates(self):
        for clause in ('timestamp in ("a","b","c","d","e","f","g","h")',
                       'event_time_utc in ("a","b","c","d","e","f","g","h")',
                       'payload.v in ("1",1,true,null,1.0,"f","g","h")', 'severity in ("a","b")'):
            node = query.parse_query('events where '+clause)["where"]
            query._compile_string_sets(node,True)
            self.assertNotIn("_string_set",node)
        # Finding timestamps use ordinary typed equality, not semantic event clocks.
        node = query.parse_query('findings where timestamp in ("a","b","c","d","e","f","g","h")')["where"]
        query._compile_string_sets(node,False)
        self.assertIn("_string_set",node)

    def test_benchmark_smoke_checks_small_dense_sparse_and_control(self):
        from benchmarks.benchmark_query_domains import run
        receipt = run(rows=256, repeats=1)
        self.assertTrue(receipt["source_db_bytes_unchanged"])
        cases = receipt["cases"]
        self.assertEqual(cases["small-table"]["matched"], 32)
        self.assertEqual(cases["dense-long-list"]["matched"], 96)
        self.assertEqual(cases["sparse-long-list"]["matched"], 1)
        self.assertEqual(cases["short-list-control"]["matched"], 3)
        for record in cases.values():
            self.assertEqual(len(record["full_fixed_clock_sha256"]), 64)

    def test_paged_result_order_coverage_fingerprint_and_source_are_identical(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/"page.wsdb"
            with SessionStore(str(path)) as writable:
                sid = writable.start_session(source="fixture")
                for i in range(24):
                    writable.add_event(EventEnvelope(source="fixture",event_type="fixture.event",
                        timestamp="2026-03-01T00:00:00Z",payload={"host":f"d{i%4}"}),
                        session_id=sid)
            original = path.read_bytes()
            expression = 'events where payload.host in ("d1","d1","d2","x","y","z","a","b") order by sequence desc limit 4'
            with SessionStore(str(path),read_only=True) as db, patch.object(query.time,"monotonic",lambda:1.0):
                def pages():
                    first = query.execute_query(db,expression,page=True)
                    second = query.execute_query(db,expression,cursor=first["pagination"]["next_cursor"])
                    return first,second
                with patch.object(query,"_compile_string_sets",lambda *_:None):
                    old = pages()
                new = pages()
                self.assertEqual(json.dumps(new),json.dumps(old))
                self.assertEqual([[r["sequence"] for r in page["results"]] for page in new],
                                 [[23,22,19,18],[15,14,11,10]])
                self.assertEqual(new[0]["matched"],12)
            self.assertEqual(path.read_bytes(),original)
