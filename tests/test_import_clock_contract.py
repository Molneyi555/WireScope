"""Golden synthetic Chromium NetLog and qlog clock/provenance checks."""
from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from wirescope.importers import get_importer
from wirescope.session import import_recording, correlate_session

EPOCH = "2026-01-01T00:00:00Z"


class ImportClockTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def verify_import(self, fmt, value):
        file = self.root / ("test." + fmt)
        db = self.root / "sample.wsdb"
        file.write_text(json.dumps(value))
        decoded = list(get_importer(fmt).stream_events(file))
        report = import_recording(str(file), str(db), importer_format=fmt)
        self.assertEqual(report["status"], "complete")
        self.assertEqual(report["imported_events"], len(decoded))
        file.unlink()
        with sqlite3.connect(db) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                "SELECT source_index,timestamp,original_timestamp,payload_json FROM events ORDER BY source_index"
            ).fetchall()
            self.assertEqual(conn.execute("PRAGMA integrity_check").fetchone()[0], "ok")
            self.assertEqual(conn.execute("PRAGMA foreign_key_check").fetchall(), [])
        clocks = []
        for item, row in zip(decoded, rows):
            event = item["event"]
            payload = json.loads(row["payload_json"])
            if fmt == "qlog":
                self.assertIsNone(payload["packet_owner"])
                self.assertEqual(payload["qlog_name"], event["qlog_name"])
                self.assertEqual(payload["qlog_category"], event["qlog_category"])
                self.assertEqual(payload["data"], event["data"])
            clock = payload["clock"]
            self.assertEqual(clock, event["clock"])
            self.assertEqual(row["source_index"], item["source_index"])
            raw = clock["source_time"]
            self.assertEqual(row["original_timestamp"], None if raw is None else str(raw))
            if clock["timestamp_is_event_time"]:
                self.assertEqual(row["timestamp"], clock["wall_time_utc"])
            else:
                self.assertIsNone(clock["wall_time_utc"])
                self.assertEqual(clock["storage_timestamp_basis"], "ingest-time-index-only")
            clocks.append(clock)
        # Rebuild from the saved DB after source deletion, never use index time
        # or a clock-specific origin to make cross-sensor timing claims.
        rebuilt = correlate_session(str(db))
        self.assertEqual(rebuilt["relations_created"], 0)
        self.assertEqual(rebuilt["skipped_events"], len(decoded))
        return clocks

    def test_netlog_tick_plus_epoch_offset_and_unknown_malformed_tick(self):
        data = {"constants": {"timeTickOffset": "1767225599850", "logEventTypes": {"QUIC_SESSION": 9}},
                "events": [{"type": 9, "time": "150"}, {"type": 9, "time": 162.25},
                           {"type": 0, "time": "garbage"}, {"type": 9, "time": True},
                           {"type": 9}]}
        clocks = self.verify_import("netlog", data)
        self.assertEqual(clocks[0]["wall_time_utc"], "2026-01-01T00:00:00.000000+00:00")
        self.assertEqual(clocks[1]["wall_time_utc"], "2026-01-01T00:00:00.012250+00:00")
        self.assertEqual(clocks[0]["storage_timestamp_basis"], "source-wall-clock-estimate")
        self.assertEqual(clocks[0]["offset_ms"], 1767225599850)
        self.assertEqual(clocks[1]["source_time_ms"], 162.25)
        self.assertTrue(all(c["wall_time_utc"] is None for c in clocks[2:]))
        self.assertFalse(any(c["cross_sensor_time_comparable"] for c in clocks))

    def test_netlog_no_offset_never_treats_large_ticks_as_epoch(self):
        clocks = self.verify_import("netlog", {"events":[{"time":1767225600000,"type":1},{"time":"0","type":1}]})
        self.assertEqual([c["source_time_ms"] for c in clocks], [1767225600000,0])
        self.assertTrue(all(c["wall_time_utc"] is None for c in clocks))

    def test_modern_delta_is_trace_scoped_and_system_epoch_explicit(self):
        common = {"time_format":"relative_to_previous_event",
                  "reference_time":{"clock_type":"system","epoch":EPOCH}}
        data = {"qlog_version":"draft-16","traces":[
            {"common_fields": common, "events":[
                {"time":1.125,"name":"quic:packet_received","data":{}},
                {"time":2.5,"name":"quic:packet_lost","data":{}},
                {"time":10,"name":"http3:frame_created","data":{},"time_format":"relative_to_epoch"},
                {"time":-1,"name":"quic:packet_received","data":{}}]},
            {"common_fields": common, "events":[
                {"time":0.5,"name":"quic:packet_received","data":{}}]},
            {"common_fields":{"time_format":"relative_to_epoch",
                              "reference_time":{"clock_type":"monotonic","epoch":"unknown",
                                                "wall_clock_time":EPOCH}},
             "events":[{"time":22,"name":"quic:packet_sent","data":{}}]}]}
        clocks = self.verify_import("qlog", data)
        self.assertEqual([c["trace_index"] for c in clocks], [1,1,1,1,2,3])
        self.assertEqual([c["source_time_ms"] for c in clocks], [1.125,3.625,10,9,0.5,22])
        self.assertEqual(clocks[1]["wall_time_utc"], "2026-01-01T00:00:00.003625+00:00")
        self.assertEqual(clocks[4]["wall_time_utc"], "2026-01-01T00:00:00.000500+00:00")
        self.assertIsNone(clocks[5]["wall_time_utc"])
        self.assertEqual(clocks[5]["clock_type"], "monotonic")
        self.assertEqual(clocks[5]["reference_wall_clock_hint"], EPOCH)

    def test_legacy_fields_microseconds_and_alignment_offset_not_wall_clock(self):
        data = {"traces":[{"configuration":{"time_units":"us","time_offset":250},
                           "common_fields":{"reference_time":"1767225600000000"},
                           "event_fields":["event","data","relative_time","category"],
                           "events":[["packet_sent",{},1500,"transport"],
                                     ["packet_lost",{},2550,"recovery"]]}]}
        clocks = self.verify_import("qlog", data)
        self.assertEqual(clocks[0]["source_unit"], "us")
        self.assertEqual(clocks[0]["alignment_offset_ms"], 0.25)
        self.assertEqual(clocks[0]["source_time_ms"], 1767225600001.5)
        self.assertFalse(clocks[0]["alignment_offset_applied"])
        self.assertIsNone(clocks[0]["wall_time_utc"])
        self.assertEqual(clocks[1]["source_time"], 2550)

    def test_unknown_delta_gap_and_unknown_units_do_not_create_false_epoch(self):
        data = {"traces":[{"common_fields":{
            "reference_time":{"clock_type":"system","epoch":EPOCH},
            "time_format":"relative_to_previous_event"},
            "events":[{"time":3,"name":"quic:packet_sent"},{"time":"bad","name":"quic:packet_lost"},
                      {"time":2,"name":"quic:packet_sent"},
                      {"time":15,"time_format":"relative_to_epoch","name":"quic:packet_sent"},
                      {"time":3,"name":"quic:packet_sent"}]},
            {"configuration":{"time_units":"ticks"},"events":[[1,"transport","packet_sent",{}]]}]}
        clocks = self.verify_import("qlog", data)
        self.assertEqual([c["source_time_ms"] for c in clocks], [3,None,None,15,18,None])
        self.assertEqual([c["timestamp_is_event_time"] for c in clocks], [True,False,False,True,True,False])

    def test_bad_numeric_strings_and_invalid_offsets_are_unknown_not_crashes(self):
        data = {"constants":{"timeTickOffset":"1e999999999"},
                "events":[{"time":"1e999999999","type":1},{"time":"1_000","type":1},
                          {"time":"0e999999999","type":1},{"time":"10","type":1}]}
        clocks = self.verify_import("netlog", data)
        self.assertEqual([c["source_time_ms"] for c in clocks], [None,None,0,10])
        self.assertTrue(all(c["wall_time_utc"] is None for c in clocks))

    def test_modern_epoch_timezone_and_submillisecond_timestamp(self):
        data = {"file_schema":"urn:ietf:params:qlog:file:contained","traces":[
            {"common_fields":{"reference_time":{"clock_type":"system","epoch":"2026-01-01T03:00:00.1234+03:00"}},
             "events":[{"time":0.2,"name":"http3:frame_created"}]},
            {"common_fields":{"reference_time":{"clock_type":"system","epoch":"2026-01-01T00:00:00+00:99"}},
             "events":[{"time":1,"name":"quic:packet_sent"}]},
            {"events":[{"time":2,"name":"quic:packet_sent"}]}]}
        clocks = self.verify_import("qlog", data)
        self.assertEqual(clocks[0]["wall_time_utc"], "2026-01-01T00:00:00.123600+00:00")
        self.assertIsNone(clocks[1]["wall_time_utc"])
        self.assertEqual(clocks[2]["time_format"], "relative_to_epoch")
        self.assertIsNone(clocks[2]["wall_time_utc"])

    def test_missing_epoch_even_if_clock_is_system_never_guesses_calendar(self):
        data = {"traces":[{"common_fields":{"reference_time":{"clock_type":"system","epoch":"unknown"}},
                           "events":[{"time":1767225600000,"name":"quic:packet_sent"}]},
                          {"events":[{"time":1767225600000,"name":"quic:packet_sent"}]}]}
        clocks = self.verify_import("qlog", data)
        self.assertTrue(all(c["wall_time_utc"] is None for c in clocks))
