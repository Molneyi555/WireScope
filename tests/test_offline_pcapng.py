"""Invented PCAPNG block streams; no live capture, interfaces or user data."""
from __future__ import annotations

import json
import sqlite3
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tests.test_offline_pcap import dns_query, tcp, udp
from wirescope import importers as im
from wirescope import pcapng
from wirescope.import_preview import inspect_import
from wirescope.session import SessionError, SessionStore, import_recording, ingest_session


def block(order, kind, body):
    size = 12 + len(body)
    return struct.pack(order + "II", kind, size) + body + struct.pack(order + "I", size)


def option(order, code, value):
    return struct.pack(order + "HH", code, len(value)) + value + bytes(-len(value) % 4)


def options(order, *items):
    return b"".join(option(order, k, v) for k, v in items) + bytes(4)


def section(order, length=-1, opts=b"", version=(1, 0)):
    return block(order, 0x0A0D0D0A, struct.pack(order + "IHHq", 0x1A2B3C4D, *version, length) + opts)


def interface(order, snaplen=65535, link=1, opts=b""):
    return block(order, 1, struct.pack(order + "HHI", link, 0, snaplen) + opts)


def epb(order, frame, ident=0, ticks=2_000_001, orig=None, opts=b""):
    return block(order, 6, struct.pack(order + "IIIII", ident, ticks >> 32, ticks & 0xFFFFFFFF,
                                       len(frame), len(frame) if orig is None else orig)
                 + frame + bytes(-len(frame) % 4) + opts)


def dataset(order):
    note = b"CANARY-PRIVATE-COMMENT"
    secret = b"CANARY-PRIVATE-UDP"
    truncated = tcp()[:17]
    tail = (interface(order, opts=options(order, (2, note)))
            + epb(order, udp(dns_query()), opts=options(order, (1, note)))
            + interface(order, snaplen=0, opts=options(order, (9, b"\x09"), (12, note)))
            + epb(order, truncated, ident=1, ticks=1_767_225_600_123_456_789, orig=len(tcp()))
            + block(order, 5, struct.pack(order + "III", 1, 0, 0)
                    + options(order, (5, struct.pack(order + "Q", 99))))
            + epb(order, udp(secret, dst_port=2301)))
    return section(order, length=len(tail), opts=options(order, (3, note))) + tail


class PcapngTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.path = self.root / "example.pcapng"
        self.parser = im.get_importer("pcap")

    def test_literal_minimal_file_not_just_writer_roundtrip(self):
        # SHB little-endian v1.0; IDB Ethernet/snaplen64; EPB: 1 µs, no
        # captured bytes out of 14 originally reported bytes (unavailable).
        self.path.write_bytes(bytes.fromhex(
            "0a0d0d0a 1c000000 4d3c2b1a 01000000 ffffffffffffffff 1c000000 "
            "01000000 14000000 01000000 40000000 14000000 "
            "06000000 20000000 00000000 00000000 01000000 00000000 0e000000 20000000"
        ))
        self.assertEqual(self.parser.validate(self.path)["records"], 1)
        event = next(self.parser.stream_events(self.path))["event"]
        self.assertEqual(event["timestamp"], "1970-01-01T00:00:00.000001+00:00")
        self.assertEqual(event["pcap_decode_status"], "capture-truncated")
        self.assertIsNone(event["source"])

    def test_native_both_endians_per_interface_resolution_counts_and_privacy(self):
        for order, expected in (("<", "little"), (">", "big")):
            with self.subTest(order=order), patch("socket.socket", side_effect=AssertionError("no sockets")), \
                 patch("subprocess.Popen", side_effect=AssertionError("no subprocess")):
                self.path.write_bytes(dataset(order))
                self.assertIs(im.detect_importer(str(self.path)), self.parser)
                summary = self.parser.validate(self.path)
                self.assertEqual((summary["records"], summary["physical_blocks"], summary["statistics_blocks"]),
                                 (3, 7, 1))
                self.assertEqual((summary["container"], summary["byte_order"]), ("pcapng-1.0", expected))
                self.assertEqual([i["timestamp_precision"] for i in summary["interfaces"]],
                                 ["microseconds", "nanoseconds"])
                self.assertEqual(summary["capture_truncated_records"], 1)
                rows = list(self.parser.stream_events(self.path))
                events = [r["event"] for r in rows]
                self.assertEqual([r["source_index"] for r in rows], [1, 2, 3])
                self.assertEqual([e["pcapng_block_index"] for e in events], [3, 5, 7])
                self.assertEqual([e["pcapng_interface_id"] for e in events], [0, 1, 0])
                self.assertEqual(events[0]["domain"], "fixture.example")
                self.assertEqual(events[0]["pcap_timestamp_ns"], 2_000_001_000)
                self.assertEqual(events[1]["pcap_timestamp_ns"], 1_767_225_600_123_456_789)
                self.assertEqual(events[1]["clock"]["source_time"], 1_767_225_600_123_456_789)
                self.assertEqual(events[2]["destination"]["port"], 2301)
                self.assertTrue(all(not e["clock"]["cross_sensor_time_comparable"] for e in events))
                self.assertTrue(all(e["packet_owner"] is None and e["application"] is None for e in events))
                self.assertNotIn("CANARY", json.dumps([summary, rows]))
                self.assertEqual(inspect_import(str(self.path), "pcap")["status"], "complete")

    def test_empty_section_is_zero_observed_not_one_packet_per_block(self):
        for data in (section("<", length=0), section(">") + interface(">")):
            self.path.write_bytes(data)
            self.assertEqual(self.parser.validate(self.path)["records"], 0)
            self.assertEqual(list(self.parser.stream_events(self.path)), [])

    def test_unsupported_and_malformed_structures_fail_both_paths(self):
        s = section("<")
        i = interface("<")
        p = epb("<", tcp())
        cases = {
            "magic": s[:8] + bytes(4) + s[12:],
            "version": section("<", version=(1, 2)),
            "section_length": section("<", length=1),
            "section_trailer": s[:-4] + bytes(4),
            "second_section": s + i + p + section(">"),
            "partial_block": s + i + p[:-1],
            "unaligned": s + i + p[:4] + struct.pack("<I", 33) + p[8:],
            "trailer": s + i + p[:-4] + bytes(4),
            "unknown_interface": s + epb("<", tcp()),
            "link": s + interface("<", link=101),
            "snaplen": s + interface("<", snaplen=1) + p,
            "original_length": s + i + epb("<", tcp(), orig=1),
            "timestamp_resol": s + interface("<", opts=options("<", (9, b"\x86"))),
            "timestamp_offset": s + interface("<", opts=options("<", (14, bytes(8)))),
            "timestamp_overflow": s + i + epb("<", b"", ticks=2**64 - 1),
            "repeated_scale": s + interface("<", opts=options("<", (9, b"\x09"), (9, b"\x06"))),
            "missing_end_opt": s + interface("<", opts=option("<", 1, b"x")),
            "opt_overrun": s + interface("<", opts=struct.pack("<HH", 1, 9) + bytes(4)),
            "end_not_final": s + interface("<", opts=bytes(8)),
            "truncated_frame": s + i + block("<", 6, struct.pack("<IIIII", 0, 0, 0, 9, 9) + bytes(8)),
            "stats_no_interface": s + block("<", 5, bytes(12)),
            "simple_packet": s + i + block("<", 3, bytes(4)),
            "unknown_block": s + i + block("<", 0xF0FF00, bytes(4)),
        }
        for label, data in cases.items():
            with self.subTest(case=label):
                self.path.write_bytes(data)
                with self.assertRaises(im.ImporterError):
                    self.parser.validate(self.path)
                with self.assertRaises(im.ImporterError):
                    list(self.parser.stream_events(self.path))

    def test_limits_and_growth(self):
        self.path.write_bytes(dataset("<"))
        for mod, key, val in ((im, "MAX_PCAP_PACKETS", 1), (im, "MAX_PCAP_BYTES", 20),
                              (im, "MAX_PCAP_SECONDS", -1), (pcapng, "MAX_INTERFACES", 1),
                              (pcapng, "MAX_OPTIONS", 1), (pcapng, "MAX_CONTROL_BLOCKS", 2)):
            with self.subTest(field=key), patch.object(mod, key, val):
                with self.assertRaises(im.ImporterError):
                    self.parser.validate(self.path)
        stream = self.parser.stream_events(self.path)
        next(stream)
        with self.path.open("ab") as f:
            f.write(bytes(4))
        with self.assertRaises(im.ImporterError):
            list(stream)

    def test_session_keeps_all_packet_rows_partial_append_rolls_back(self):
        self.path.write_bytes(dataset(">"))
        db = self.root / "test.wsdb"
        result = import_recording(str(self.path), str(db), importer_format="pcap")
        self.assertEqual(result["imported_events"], 3)
        with SessionStore(str(db), read_only=True) as store:
            self.assertEqual({e["payload"]["pcapng_block_index"] for e in store.timeline(limit=20)}, {3, 5, 7})
            self.assertEqual(store.entities(entity_type="process", limit=20), [])
        with sqlite3.connect(db.as_uri() + "?mode=ro", uri=True) as conn:
            before = list(conn.iterdump())
        bad = self.root / "bad.pcapng"
        bad.write_bytes(section("<") + interface("<") + epb("<", tcp()) + epb("<", b"")[:-4])
        with self.assertRaises((SessionError, im.ImporterError)):
            ingest_session(str(db), str(bad), importer_format="pcap")
        with sqlite3.connect(db.as_uri() + "?mode=ro", uri=True) as conn:
            self.assertEqual(list(conn.iterdump()), before)
            self.assertEqual(conn.execute("PRAGMA integrity_check").fetchall(), [("ok",)])
            self.assertEqual(conn.execute("PRAGMA foreign_key_check").fetchall(), [])
