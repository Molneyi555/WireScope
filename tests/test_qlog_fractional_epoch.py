"""Fractional system epochs: independent, hand-computed UTC goldens; synthetic only."""
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from wirescope.importers import get_importer
from wirescope.import_preview import inspect_import
from wirescope.session import import_recording


class QlogFractionalEpochTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def verify(self, cases):
        source = self.root / "synthetic.qlog"
        traces = [
            {"common_fields": {"reference_time": {"clock_type": clock, "epoch": epoch}},
             "events": [{"time": ms, "name": "example:tick"}]}
            for clock, epoch, ms, _ in cases
        ]
        source.write_text(json.dumps({"traces": traces}))
        expected = [item[-1] for item in cases]
        events = [row["event"] for row in get_importer("qlog").stream_events(source)]
        self.assertEqual([event["timestamp"] for event in events], expected)
        self.assertEqual([event["clock"]["reference_epoch"] for event in events], [x[1] for x in cases])
        self.assertTrue(all(not event["clock"]["cross_sensor_time_comparable"] for event in events))
        report = inspect_import(str(source), "qlog")
        self.assertEqual(report["clock_counts"]["wall_time"], len(cases) - expected.count(None))
        self.assertEqual(report["clock_counts"]["unknown_wall_time"], expected.count(None))
        database = self.root / "case.wsdb"
        self.assertEqual(import_recording(str(source), str(database), importer_format="qlog")["status"], "complete")
        source.unlink()
        with sqlite3.connect(database) as con:
            rows = con.execute("SELECT timestamp,payload_json FROM events ORDER BY source_index").fetchall()
            self.assertEqual(con.execute("PRAGMA integrity_check").fetchone(), ("ok",))
        self.assertEqual(len(rows), len(cases))
        for (stored, payload), wanted in zip(rows, expected):
            clock = json.loads(payload)["clock"]
            self.assertEqual(clock["wall_time_utc"], wanted)
            if wanted is not None:
                self.assertEqual(stored, wanted)
            else:
                self.assertEqual(clock["storage_timestamp_basis"], "ingest-time-index-only")

    def test_fractional_epoch_signed_offsets_and_day_carry(self):
        self.verify([
            # In microseconds: .9 + .2 = 1.1 -> 1; .9 - .6 = .3 -> 0.
            ("system", "2026-01-01T03:00:00.0000009+03:00", .0002, "2026-01-01T00:00:00.000001+00:00"),
            ("system", "2026-01-01T03:00:00.0000009+03:00", -.0006, "2026-01-01T00:00:00.000000+00:00"),
            ("system", "2025-12-31T23:59:59.9999998Z", .0001, "2026-01-01T00:00:00.000000+00:00"),
        ])

    def test_ties_round_on_final_utc_instant_not_event_offset(self):
        self.verify([
            ("system", "2026-01-01T00:00:00.000001Z", .0005, "2026-01-01T00:00:00.000002+00:00"),
            ("system", "2026-01-01T00:00:00.000002Z", .0005, "2026-01-01T00:00:00.000002+00:00"),
            ("system", "2026-01-01T00:00:00.000001Z", -.0005, "2026-01-01T00:00:00.000000+00:00"),
        ])

    def test_long_fraction_distinguishes_either_side_of_half(self):
        self.verify([
            ("system", "2026-01-01T00:00:00.00000049999999999999999999999999999999Z", 0,
             "2026-01-01T00:00:00.000000+00:00"),
            ("system", "2026-01-01T00:00:00.00000050000000000000000000000000000001Z", 0,
             "2026-01-01T00:00:00.000001+00:00"),
        ])

    def test_unrepresentable_final_time_and_monotonic_hint_remain_unknown(self):
        self.verify([
            ("system", "9999-12-31T23:59:59.9999999Z", 0, None),
            ("monotonic", "2026-01-01T00:00:00.9999999Z", 0, None),
            ("system", "2026-01-01T00:00:00.9999999+00:99", 0, None),
        ])
