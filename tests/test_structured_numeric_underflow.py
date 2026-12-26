"""Synthetic source-number goldens: a nonzero measurement must not become zero."""
import json
import math
import sqlite3
import tempfile
import unittest
from decimal import Decimal
from pathlib import Path

from wirescope.import_preview import inspect_import
from wirescope.importers import ImporterError, decode_jsonl_object, get_importer
from wirescope.session import import_recording


class StructuredNumericUnderflowTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name)

    def test_numeric_literal_corpus(self):
        # Decimal literals below half the smallest binary64 subnormal round to zero.
        # An actually nonzero subnormal that rounds to a nonzero float stays supported.
        for token in ('1e-400', '-1e-400', '2e-324', '-2e-324', '10.05E-9999',
                      '0.00001e-400', '0.' + '0' * 340 + '1'):
            with self.subTest(token=token), self.assertRaisesRegex(ImporterError, r'^invalid JSONL record 9$'):
                decode_jsonl_object(('{"value":' + token + '}').encode(), 9)
        for token, sign in [('0e-400', 1), ('0.0000E+99999', 1), ('-0.00E-99999', -1)]:
            with self.subTest(token=token):
                value = decode_jsonl_object(('{"value":' + token + '}').encode(), 9)['value']
                self.assertEqual(value, 0)
                self.assertEqual(math.copysign(1, value), sign)
        for token, expected in [('3e-324', 5e-324), ('-5e-324', -5e-324), ('0.001', 0.001)]:
            self.assertEqual(decode_jsonl_object(('{"value":' + token + '}').encode(), 9)['value'], expected)

    def test_exact_half_subnormal_boundary_decimal_oracle(self):
        # binary64 nearest-even sends exact half of the minimum subnormal to zero:
        # 2**-1075 == 5**1075 * 10**-1075. No decoder or float used in the oracle.
        coefficient = 5 ** 1075
        half = Decimal(f'{coefficient}e-1075')
        tokens = [f'{sign}{m}e{e}' for sign in ('', '-') for m in (0, 1, 2, 3, 5, 9)
                  for e in range(-338, -313)]
        tokens += [f'{sign}{coefficient + offset}e-1075' for sign in ('', '-') for offset in (-1, 0, 1)]
        for token in tokens:
            with self.subTest(token=token):
                exact = Decimal(token)
                data = ('{"x":' + token + '}').encode()
                if not exact.is_zero() and exact.copy_abs() <= half:
                    with self.assertRaises(ImporterError):
                        decode_jsonl_object(data, 1)
                else:
                    value = decode_jsonl_object(data, 1)['x']
                    self.assertEqual(value == 0.0, exact.is_zero())
                    self.assertEqual(math.copysign(1, value) < 0, exact.is_signed())

    def recording(self, fmt, token):
        if fmt == 'netlog':
            raw = '{"constants":{"timeTickOffset":1000},"events":[{"time":2},{"time":' + token + '}]}'
        else:
            raw = ('{"traces":[{"common_fields":{"time_format":"relative_to_previous_event",'
                   '"reference_time":{"clock_type":"system","epoch":"2026-01-01T00:00:00Z"}},'
                   '"events":[{"time":2,"name":"transport:example"},{"time":' + token +
                   ',"name":"transport:example"}]}]}')
        path = self.directory / ('clock.' + fmt)
        path.write_text(raw, encoding='utf-8')
        return path

    def test_preview_stream_and_saved_import_reject_nonzero_underflow_atomically(self):
        for fmt in ('netlog', 'qlog'):
            with self.subTest(fmt=fmt):
                path = self.recording(fmt, '1e-400')
                original = path.read_bytes()
                report = inspect_import(str(path), fmt)
                self.assertEqual(report['status'], 'invalid')
                self.assertIsNone(report['clock_counts'])
                self.assertEqual(report['counts'], dict(declared=None, decoded=None, not_decoded=None))
                self.assertEqual(report['error']['code'], 'invalid_or_unreadable_input')
                with self.assertRaises(ValueError):
                    list(get_importer(fmt).stream_events(path))
                db = self.directory / (fmt + '.wsdb')
                with self.assertRaises(ValueError):
                    import_recording(str(path), str(db), importer_format=fmt)
                # The ordinary ingest API keeps a failed diagnostic database, not rows.
                with sqlite3.connect(db) as conn:
                    self.assertEqual(conn.execute('SELECT status FROM sessions').fetchall(), [('failed',)])
                    self.assertEqual(conn.execute('SELECT COUNT(*) FROM events').fetchone()[0], 0)
                self.assertEqual(original, path.read_bytes())

    def test_genuine_zero_and_an_unmapped_quoted_reading_stay_distinct(self):
        for fmt, wall_counter in [('netlog', 'estimated_wall_time'), ('qlog', 'wall_time')]:
            for token, mapped, missing in [('0.000e-9999', 2, 0), ('"1e-400"', 1, 1),
                                           ('5e-324', 1, 1)]:
                with self.subTest(fmt=fmt, token=token):
                    path = self.recording(fmt, token)
                    report = inspect_import(str(path), fmt)
                    self.assertEqual(report['status'], 'complete')
                    self.assertEqual(report['counts']['decoded'], 2)
                    self.assertEqual(report['clock_counts'][wall_counter], mapped)
                    self.assertEqual(report['clock_counts']['unknown_wall_time'], missing)

    def test_jsonl_preview_reports_exact_line_and_no_fragment(self):
        path = self.directory / 'redacted.jsonl'
        path.write_bytes(b'{"type":"ok"}\n\n{"type":"canary-private","metric":-1e-500}\n')
        report = inspect_import(str(path), 'jsonl')
        self.assertEqual(report['status'], 'invalid')
        self.assertEqual(report['error'], {'code': 'invalid_or_unreadable_input', 'line': 3})
        self.assertNotIn('canary-private', json.dumps(report))
