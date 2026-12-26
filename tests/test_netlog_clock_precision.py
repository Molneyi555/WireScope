"""Synthetic NetLog wall estimates use one rounding step, not caller policy."""
import json
import sqlite3
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from decimal import Inexact, ROUND_DOWN, localcontext
from fractions import Fraction
from pathlib import Path

from wirescope.importers import get_importer
from wirescope.session import import_recording


class NetLogClockPrecisionTests(unittest.TestCase):
    def fixture(self, root, offset, ticks):
        path = root / "synthetic.netlog"
        path.write_text(json.dumps({"constants": {"timeTickOffset": offset},
                                    "events": [{"type": 1, "time": t} for t in ticks]}))
        return path

    def times(self, path):
        return [row["event"]["clock"]["wall_time_utc"]
                for row in get_importer("netlog").stream_events(path)]

    def test_round_once_after_offset_and_persist_without_source(self):
        ticks = ["0.0005000000000000000001", "0.0014999999999999999999",
                 "0.0005", "0.0015", "-0.0005000000000000000001"]
        # Relative to 2026-01-01 00:00:00, in microseconds: +1, +1, 0, +2, -1.
        expected = ["2026-01-01T00:00:00.000001+00:00",
                    "2026-01-01T00:00:00.000001+00:00",
                    "2026-01-01T00:00:00.000000+00:00",
                    "2026-01-01T00:00:00.000002+00:00",
                    "2025-12-31T23:59:59.999999+00:00"]
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            path = self.fixture(root, "1767225600000", ticks)
            db = root / "synthetic.wsdb"
            direct = self.times(path)
            report = import_recording(str(path), str(db), importer_format="netlog")
            self.assertEqual(report["status"], "complete")
            path.unlink()
            with sqlite3.connect(db) as conn:
                rows = list(conn.execute("SELECT timestamp, original_timestamp FROM events ORDER BY source_index"))
            self.assertEqual(rows, list(zip(expected, ticks)))
            self.assertEqual(direct, expected)

    def test_embedding_decimal_context_does_not_change_wall_estimate_or_leak_flags(self):
        with tempfile.TemporaryDirectory() as td:
            path = self.fixture(Path(td), "1767225600000", ["123.45675"])
            with localcontext() as ctx:
                ctx.prec = 6
                ctx.rounding = ROUND_DOWN
                ctx.traps[Inexact] = True
                ctx.clear_flags()
                self.assertEqual(self.times(path), ["2026-01-01T00:00:00.123457+00:00"])
                self.assertFalse(any(ctx.flags.values()))

    def test_against_rational_oracle_across_half_microsecond_boundaries(self):
        epoch = datetime(1970, 1, 1, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as td:
            for offset in ("0", "1767225600000", "-31536000000.000125"):
                ticks = [f"{sign}{whole}.{fraction}" for sign in ("", "-")
                         for whole in (0, 123, 12345)
                         for fraction in ("0004999999999999999999", "0005", "0005000000000000000001",
                                          "0014999999999999999999", "0015", "0015000000000000000001")]
                expected = [(epoch + timedelta(microseconds=round((Fraction(offset) + Fraction(t)) * 1000)))
                            .isoformat(timespec="microseconds") for t in ticks]
                self.assertEqual(self.times(self.fixture(Path(td), offset, ticks)), expected)
