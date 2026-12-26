"""Offline regression tests for the recording CSV presentation boundary."""
import contextlib
import copy
import csv
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from wirescope import cli
from wirescope.analyzer import export_requests_csv


class CSVCellTests(unittest.TestCase):
    def roundtrip(self, rows):
        report = {"requests": rows}
        before = copy.deepcopy(report)
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "rows.csv"
            export_requests_csv(report, str(out))
            with out.open(encoding="utf-8", newline="") as stream:
                values = list(csv.DictReader(stream))
        self.assertEqual(report, before)
        return values

    def test_formula_like_text_is_literal_in_any_column(self):
        values = ["=1+1", "+2", "-3", "@x", " \t=1", "\r\n=1",
                  "\ufeff =1", "\x7f=1", "\ttext", "＝1", "＋2", "－3", "＠x"]
        rows = self.roundtrip([{"method": v, "duration_ms": v} for v in values])
        for row, value in zip(rows, values):
            with self.subTest(value=value):
                self.assertEqual(row["method"], "'" + value)
                self.assertEqual(row["duration_ms"], "'" + value)

    def test_controls_keep_cell_boundaries_types_and_order(self):
        row = {"method": "GET", "offset_ms": -2, "transfer_bytes": 0, "body_bytes": None,
               "from_cache": False, "url": 'https://example.test/a,"b"\r\n=1+1',
               "protocol": "'=1", "status": 200, "ignored": "=1"}
        rows = self.roundtrip([row, {"method": "PATCH"}])
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[1]["method"], "PATCH")
        self.assertNotIn("ignored", rows[0])
        self.assertNotIn(None, rows[0])
        self.assertEqual((rows[0]["method"], rows[0]["url"], rows[0]["protocol"]),
                         ("GET", row["url"], "'=1"))
        self.assertEqual(tuple(rows[0][k] for k in ("offset_ms", "transfer_bytes", "body_bytes", "from_cache")),
                         ("-2", "0", "", "False"))

    def test_har_cli_private_and_share_safe_preserve_input(self):
        entry = {"startedDateTime": "2026-01-01T00:00:00Z", "time": 10,
                 "request": {"method": "=1+1", "url": "https://example.test/"},
                 "response": {"status": 200, "bodySize": 0, "headersSize": 0,
                              "content": {"mimeType": "text/plain"}}, "timings": {"wait": 10}}
        fixture = json.dumps({"log": {"version": "1.2", "entries": [entry]}}).encode()
        with tempfile.TemporaryDirectory() as td, contextlib.redirect_stdout(io.StringIO()), \
                patch("wirescope.cli.load_config", return_value=({}, None, None)), \
                patch("wirescope.cli.MacOSAdapter", return_value=None), \
                patch("socket.socket.connect", side_effect=AssertionError("network")), \
                patch("socket.getaddrinfo", side_effect=AssertionError("DNS")):
            source = Path(td) / "invented.har"
            source.write_bytes(fixture)
            for mode in ("private", "share-safe"):
                dest = Path(td) / (mode + ".csv")
                cli.main(["--language", "en", "export", str(source), "--format", "csv",
                          "--" + mode, "-o", str(dest)])
                with dest.open(encoding="utf-8", newline="") as stream:
                    row, = csv.DictReader(stream)
                self.assertEqual(row["method"], "'=1+1", mode)
                self.assertEqual(row["status"], "200")
            self.assertEqual(source.read_bytes(), fixture)
