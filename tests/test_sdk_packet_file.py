"""Public read-only packet SDK: synthetic bytes, no capture or live network."""
import contextlib
import json
import os
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from tests.test_offline_pcap import file_header, fixture, record_bytes, tcp
from tests.test_offline_pcapng import block, dataset, epb, interface, section
from wirescope import importers as im
from wirescope.import_preview import inspect_import
from wirescope.sdk import SDKError, SDK_SCHEMA_VERSION, review_packet_file
from wirescope.session import SessionStore, import_recording


class PacketSDKTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.path = self.root / "private-canary.pcap"

    def assert_code(self, code, call, *args, **kwargs):
        with self.assertRaises(SDKError) as caught:
            call(*args, **kwargs)
        self.assertEqual(caught.exception.code, code)
        self.assertNotIn("private-canary", str(caught.exception))
        self.assertNotIn(str(self.root), str(caught.exception))

    def test_native_preview_equals_sdk_and_committed_fixture(self):
        for order in ("<", ">"):
            for name, data, container, n, trunc in (
                ("leak-name.pcap", fixture(order, nano=True), "classic-pcap-2.4", 5, 0),
                ("leak-name.CAP", dataset(order), "pcapng-1.0", 3, 1),
            ):
                with self.subTest(order=order, container=container), tempfile.TemporaryDirectory(dir=self.root) as td:
                    path = Path(td)/name
                    path.write_bytes(data)
                    preview = inspect_import(str(path), "pcap")
                    report = review_packet_file(path, max_frames=n, max_source_bytes=len(data))
                    db = Path(td)/"test.wsdb"
                    committed = import_recording(str(path), str(db), importer_format="pcap")
                    self.assertEqual(committed["imported_events"], n)
                    with SessionStore(str(db), read_only=True) as store:
                        self.assertEqual(len(store.timeline(limit=20)), n)
                    self.assertEqual(set(report), {"schema_version", "kind", "status", "container", "counts",
                                                   "header_coverage", "clock_coverage", "http_requests", "owning_processes"})
                    self.assertEqual((report["schema_version"], report["kind"], report["container"], report["status"]),
                                     (SDK_SCHEMA_VERSION, "wirescope-sdk-packet-review", container, "complete"))
                    self.assertEqual(report["counts"], {"declared": n, "decoded": n, "not_decoded": 0})
                    self.assertEqual(report["counts"], preview["counts"])
                    self.assertEqual(report["clock_coverage"], preview["clock_counts"])
                    self.assertEqual(dict(report["header_coverage"], container=container), preview["projection_evidence"])
                    self.assertEqual(report["header_coverage"]["capture_truncated_records"], trunc)
                    self.assertIsNone(report["http_requests"])
                    self.assertIsNone(report["owning_processes"])
                    encoded = json.dumps(report, allow_nan=False)
                    for marker in (str(path), name, "fixture.example", "other.example", "CANARY",
                                   "192.0.2.10", "2001:db8", "1767225600", "198.51.100", "203.0.113"):
                        self.assertNotIn(marker, encoded)

    def test_zero_only_for_valid_empty_inputs(self):
        for data in (file_header(), section("<")+interface("<")):
            self.path.write_bytes(data)
            result = review_packet_file(self.path)
            self.assertTrue(all(v == 0 for v in result["counts"].values()))
            self.assertTrue(all(v == 0 for v in result["clock_coverage"].values()))
            self.assertIsNone(result["http_requests"])
            self.assertIsNone(result["owning_processes"])

    def test_recognized_unsupported_distinct_from_corrupt_even_after_valid_data(self):
        for data, code in (
            (file_header(linktype=101), "unsupported-packet-variant"),
            (section(">")+interface(">", link=101), "unsupported-packet-variant"),
            (section("<")+interface("<")+epb("<", tcp())+block("<", 3, bytes(4)), "unsupported-packet-variant"),
            (b"", "invalid-input"), (b"secret-har", "invalid-input"),
            (file_header()+record_bytes(tcp())+bytes(3), "invalid-input"),
            (dataset(">")[:-2], "invalid-input"),
        ):
            with self.subTest(code=code, size=len(data)):
                self.path.write_bytes(data)
                self.assert_code(code, review_packet_file, self.path)

    def test_review_reads_only_regular_input_no_network_process_config_session_or_tmp(self):
        data = fixture()
        self.path.write_bytes(data)
        before = self.path.stat().st_mtime_ns
        with contextlib.ExitStack() as stack:
            for name in ("socket.socket", "socket.getaddrinfo", "subprocess.Popen", "sqlite3.connect",
                         "tempfile.TemporaryDirectory", "tempfile.mkstemp", "tempfile.TemporaryFile",
                         "tempfile.NamedTemporaryFile", "wirescope.config.load_config"):
                stack.enter_context(patch(name, side_effect=AssertionError(name)))
            original_open = os.open
            opens = []

            def guard_open(name, flags, *args, **kwargs):
                self.assertEqual(Path(name), self.path)
                self.assertEqual(flags & (os.O_WRONLY|os.O_RDWR|os.O_CREAT|os.O_TRUNC), 0)
                opens.append(name)
                return original_open(name, flags, *args, **kwargs)

            stack.enter_context(patch("os.open", side_effect=guard_open))
            self.assertEqual(review_packet_file(self.path)["counts"]["decoded"], 5)
            self.assertEqual(len(opens), 2)
        self.assertEqual((self.path.read_bytes(), self.path.stat().st_mtime_ns), (data, before))
        self.assertEqual(list(self.root.iterdir()), [self.path])

    def test_bad_path_kind_and_bounds_rejected(self):
        self.path.write_bytes(file_header())
        link = self.root/"symlink.cap"
        link.symlink_to(self.path)
        fifo = self.root/"named-pipe.cap"
        os.mkfifo(str(fifo))
        for bad in (link, fifo, self.root/"missing.pcap", self.root/"data.txt",
                    "https://private-canary.invalid/x.pcap", "", 4, b"file.pcap", "a\x00b.pcap"):
            self.assert_code("invalid-input", review_packet_file, bad)
        for kwargs in ({"max_frames": True}, {"max_frames": 0}, {"max_frames": 25001},
                       {"max_source_bytes": -1}, {"max_source_bytes": 1.0},
                       {"max_source_bytes": 32*1024*1024+1}):
            self.assert_code("invalid-limit", review_packet_file, self.path, **kwargs)

    def test_local_limits_stop_before_decode_and_are_not_global(self):
        for data in (fixture(), dataset(">")):
            self.path.write_bytes(data)
            with patch("wirescope.pcapng.is_pcapng", side_effect=AssertionError("too large before reading")):
                self.assert_code("source-limit", review_packet_file, self.path, max_source_bytes=len(data)-1)
            with patch("wirescope.pcap.decode_record", side_effect=AssertionError("validation must fail first")):
                self.assert_code("frame-limit", review_packet_file, self.path, max_frames=1)
            self.assertEqual(inspect_import(str(self.path), "pcap")["status"], "complete")
        with ThreadPoolExecutor(max_workers=2) as pool:
            low = pool.submit(review_packet_file, self.path, max_frames=1)
            high = pool.submit(review_packet_file, self.path, max_frames=3)
            self.assert_code("frame-limit", low.result)
            self.assertEqual(high.result()["counts"]["decoded"], 3)
        with patch.object(im, "MAX_PCAP_PACKETS", 1):
            self.assertEqual(inspect_import(str(self.path), "pcap")["error"]["code"], "invalid_or_unreadable_input")

    def test_replacement_between_passes_never_returns_stale_counts(self):
        self.path.write_bytes(fixture())
        validate = im.PcapImporter.validate

        def replace_after_validate(importer, path):
            result = validate(importer, path)
            replacement = path.with_suffix(".other")
            replacement.write_bytes(path.read_bytes())
            replacement.replace(path)
            return result
        with patch.object(im.PcapImporter, "validate", replace_after_validate):
            self.assert_code("invalid-input", review_packet_file, self.path)

    def test_decoding_pass_independently_rechecks_size_and_frame_limits(self):
        for data in (fixture(), dataset(">")):
            self.path.write_bytes(data)
            # Directly exercise pass 2; validation ordinarily stops these files earlier.
            for options, code in (({"byte_limit": len(data)-1}, "source-limit"), ({"frame_limit": 1}, "frame-limit")):
                with self.assertRaises(im.PacketImportLimit) as caught:
                    list(im.PcapImporter(**options).stream_events(self.path))
                self.assertEqual(caught.exception.code, code)


if __name__ == "__main__":
    unittest.main()
