"""Timezone-aware query projection tests with invented source clocks."""
import json
import tempfile
import unittest
from pathlib import Path

from wirescope.query import execute_query
from wirescope.session import EventEnvelope, SessionStore, import_recording


class QueryEventClockTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.store = SessionStore(str(self.root / "events.db"))
        self.addCleanup(self.store.close)
        self.sid = self.store.start_session(source="fixture")

    def add(self, stamp, payload=None, source="fixture"):
        self.store.add_event(EventEnvelope(source=source, event_type="fixture.event",
                                           payload=payload or {}, timestamp=stamp), session_id=self.sid)

    def test_ingest_index_excluded_and_actual_clock_estimate_usable(self):
        same_index = "2026-01-02T03:00:00Z"
        self.add(same_index, {"clock": {"timestamp_is_event_time":False,
                                       "storage_timestamp_basis":"ingest-time-index-only",
                                       "wall_time_utc":None}})
        self.add(same_index, {"clock":{"normalization":"ingest-time"}})
        self.add(same_index, {"clock":{"normalization":"unparseable-source-time"}})
        self.add(same_index, {"clock":{"normalization":"assumed-utc"}})
        self.add(same_index, {"clock":{"timestamp_is_event_time":True,
                                       "storage_timestamp_basis":"source-wall-clock-estimate",
                                       "wall_time_utc":"2026-01-02T02:00:00.1Z"}})
        self.add(same_index)
        result = execute_query(self.store,
                               'events since "2026-01-02T03:00:00Z" until "2026-01-02T03:00:00Z"')
        self.assertEqual([x["sequence"] for x in result["results"]], [6])
        self.assertEqual(result["event_time"]["excluded_unknown_by_window"], 4)
        result = execute_query(self.store, 'events since "2026-01-02T02:00:00.1Z" until "2026-01-02T02:00:00.1Z"')
        self.assertEqual([x["sequence"] for x in result["results"]], [5])
        self.assertEqual(result["results"][0]["event_time_basis"], "source-wall-clock-estimate")

    def test_semantic_timestamp_order_predicate_and_storage_alias(self):
        self.add("2026-01-02T03:00:00+03:00")
        self.add("2026-01-02T00:01:00Z")
        self.add("2026-01-02T00:02:00Z", {"clock":{"timestamp_is_event_time":False}})
        self.add("2026-01-02T00:00:00Z")
        self.add("2026-01-02T00:00:00")
        for order, expected in (("asc",[1,4,2,3,5]), ("desc",[2,1,4,3,5])):
            result = execute_query(self.store, f"events order by timestamp {order}")
            self.assertEqual([x["sequence"] for x in result["results"]], expected)
        result = execute_query(self.store, 'events where timestamp = "2026-01-02T03:00:00+03:00"')
        self.assertEqual([x["sequence"] for x in result["results"]], [1,4])
        result = execute_query(self.store, 'events where timestamp >= "2026-01-02T00:00:01Z"')
        self.assertEqual([x["sequence"] for x in result["results"]], [2])
        result = execute_query(self.store, 'events where storage_timestamp = "2026-01-02T00:02:00Z"')
        row = result["results"][0]
        self.assertIsNone(row["timestamp"])
        self.assertIsNone(row["event_time_utc"])
        self.assertEqual(row["storage_timestamp"], "2026-01-02T00:02:00Z")
        self.assertEqual(row["event_time_basis"], "unavailable")

    def test_malformed_clock_never_falls_through_to_storage(self):
        for clock in ({"timestamp_is_event_time":"true","wall_time_utc":"2026-01-02T00:00:00Z"},
                      {"timestamp_is_event_time":True,"wall_time_utc":None},
                      {"timestamp_is_event_time":True,"wall_time_utc":"2026-01-02T00:00:00+00:99"},
                      "[REDACTED]"):
            self.add("2026-01-02T00:00:00Z", {"clock":clock})
        rows = execute_query(self.store,"events order by sequence")["results"]
        self.assertTrue(all(r["timestamp"] is None for r in rows))
        self.assertEqual(execute_query(self.store,"events where timestamp = null")["matched"], 4)

    def test_actual_har_import_after_source_deletion(self):
        path = self.root / "input.har"
        def entry(ts):
            return {"startedDateTime":ts, "time":5,
                    "request":{"url":"https://example.invalid/","method":"GET"},
                    "response":{"status":200}}
        path.write_text(json.dumps({"log":{"entries":[entry("2026-01-02T03:00:00+03:00"),
                                                     entry("2026-01-02T00:00:00"),
                                                     entry(None),entry("bad")]}}))
        db = self.root / "har.db"
        import_recording(str(path), str(db))
        path.unlink()
        with SessionStore(str(db), read_only=True) as store:
            result = execute_query(store, 'events since "2026-01-02T00:00:00Z" until "2026-01-02T00:00:00Z"')
            self.assertEqual([x["source_index"] for x in result["results"]], [1])
            self.assertEqual(result["event_time"]["excluded_unknown_by_window"], 3)
            self.assertEqual(result["results"][0]["event_time_basis"], "har-request-start")
            rows = execute_query(store,"events order by timestamp desc")["results"]
            self.assertEqual([r["source_index"] for r in rows],[1,2,3,4])
            self.assertIsNone(rows[-1]["event_time_utc"])

    def test_actual_qlog_import_known_estimate_and_unknown_index(self):
        path = self.root / "sample.qlog"
        path.write_text(json.dumps({"qlog_version":"draft-16", "traces":[
            {"common_fields":{"time_format":"relative_to_epoch",
                              "reference_time":{"clock_type":"system","epoch":"2026-01-02T00:00:00Z"}},
             "events":[{"time":2.5,"name":"quic:packet_received","data":{}}]},
            {"common_fields":{"time_format":"relative_to_epoch",
                              "reference_time":{"clock_type":"monotonic","epoch":"unknown"}},
             "events":[{"time":2.5,"name":"quic:packet_received","data":{}}]}]}))
        db = self.root / "qlog.db"
        import_recording(str(path), str(db), importer_format="qlog")
        path.unlink()
        with SessionStore(str(db), read_only=True) as store:
            result = execute_query(store, 'events since "2026-01-02T00:00:00.002Z" until "2026-01-02T00:00:00.003Z"')
            self.assertEqual(len(result["results"]), 1)
            self.assertEqual(result["event_time"]["excluded_unknown_by_window"], 1)
            rows = execute_query(store,"events order by timestamp desc")["results"]
            self.assertEqual(rows[0]["timestamp"], "2026-01-02T00:00:00.002500+00:00")
            self.assertIsNone(rows[1]["timestamp"])
            self.assertIsNotNone(rows[1]["storage_timestamp"])

    def test_paged_unknowns_last_without_cursor_skips(self):
        self.add("2026-01-02T00:00:01Z")
        self.add("2026-01-02T00:00:00Z",{"clock":{"normalization":"ingest-time"}})
        self.add("2026-01-02T00:00:00Z")
        self.add("bad")
        expr = "events order by timestamp desc limit 1"
        seen, cursor = [],None
        for _ in range(5):
            result = execute_query(self.store,expr,page=True,cursor=cursor)
            seen.extend(r["sequence"] for r in result["results"])
            cursor = result["pagination"]["next_cursor"]
            if cursor is None:
                break
        self.assertEqual(seen,[1,3,2,4])
