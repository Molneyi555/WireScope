import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from wirescope import cli


class ImportPreviewTests(unittest.TestCase):
    def invoke(self, path, fmt=None):
        output = io.StringIO()
        error = io.StringIO()
        args = ["session", "importers", "inspect", str(path)]
        if fmt:
            args += ["--format", fmt]
        status = 0
        with patch("wirescope.cli.load_config", side_effect=AssertionError("no personal config")), \
                patch("wirescope.cli.MacOSAdapter", side_effect=AssertionError("no sensors")), \
                patch("socket.socket.connect", side_effect=AssertionError("no network")), \
                patch("socket.getaddrinfo", side_effect=AssertionError("no DNS")), \
                contextlib.redirect_stdout(output), contextlib.redirect_stderr(error):
            try:
                cli.main(args)
            except SystemExit as exc:
                status = exc.code
        return status, json.loads(output.getvalue()), error.getvalue()

    def test_preview_counts_and_no_payload_or_writes(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td)/"private-name.jsonl"
            path.write_text('{"type":"private-event","secret":"canary-value"}\n\n{"type":"demo"}\n')
            before = path.read_bytes()
            status, report, error = self.invoke(path)
            self.assertEqual(status, 0)
            self.assertEqual(report["format"], "jsonl")
            self.assertEqual(report["counts"], {"declared": 2, "decoded": 2, "not_decoded": 0})
            self.assertFalse(report["creates_session"])
            self.assertEqual(path.read_bytes(), before)
            self.assertEqual(list(Path(td).iterdir()), [path])
            self.assertNotIn("canary-value", json.dumps(report)+error)
            self.assertNotIn("private-name", json.dumps(report)+error)
            self.assertNotIn("private-event", json.dumps(report)+error)

    def test_partial_netlog_does_not_report_success(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td)/"sample.netlog"
            path.write_text('{"events":[{"time":"0","type":1},null]}')
            status, report, _ = self.invoke(path)
            self.assertEqual(status, 2)
            self.assertEqual(report["status"], "incomplete")
            self.assertEqual(report["counts"], {"declared": 2, "decoded": 1, "not_decoded": 1})

    def test_invalid_jsonl_has_line_number_but_not_private_field(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td)/"input.jsonl"
            for bad in ('{"secret-key":1,"secret-key":2}', '{"x":1e999}', '{"x":NaN}', 'null'):
                with self.subTest(bad=bad):
                    path.write_text('{"type":"ok"}\n'+bad+'\n')
                    status, report, error = self.invoke(path)
                    self.assertEqual(status, 2)
                    self.assertEqual(report["status"], "invalid")
                    self.assertEqual(report["error"]["line"], 2)
                    self.assertNotIn("secret-key", json.dumps(report)+error)
                    self.assertIsNone(report["counts"]["decoded"])

    def test_six_structured_formats_with_bom(self):
        cases = {
            "har": ('sample.har', '{"log":{"entries":[{"request":{"url":"https://demo.example.invalid/","method":"GET"},"response":{"status":200},"time":8,"startedDateTime":"2026-01-02T08:00:00Z"}]}}'),
            "jsonl": ("sample.jsonl", '{"type":"demo"}\n'),
            "netlog": ("sample.netlog", '{"events":[{"time":"0","type":1}]}'),
            "qlog": ("sample.qlog", '{"traces":[{"events":[[0,"transport","packet_sent",{}]]}]}'),
            "zeek-json": ("sample.zeek", '{"uid":"fixture","id.orig_h":"192.0.2.1","id.resp_h":"192.0.2.2"}\n'),
            "suricata-eve": ("sample.eve.jsonl", '{"event_type":"flow","flow_id":1}\n'),
        }
        with tempfile.TemporaryDirectory() as td:
            for fmt, (name, data) in cases.items():
                with self.subTest(fmt=fmt):
                    path = Path(td)/name
                    path.write_text(data, encoding="utf-8-sig")
                    status, report, _ = self.invoke(path, fmt)
                    self.assertEqual(status, 0)
                    self.assertEqual(report["format"], fmt)
                    self.assertEqual(report["counts"]["decoded"], 1)

    def test_truncated_pcap_header_invalid_without_external_decoder(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td)/"test.pcap"
            path.write_bytes(b"\xd4\xc3\xb2\xa1")
            with patch("wirescope.importers.subprocess.Popen", side_effect=AssertionError("no packet decoder")):
                status, report, _ = self.invoke(path)
            self.assertEqual(status, 2)
            self.assertEqual(report["status"], "invalid")
            self.assertIsNone(report["counts"]["decoded"])

    def test_packet_preview_private_offline_both_containers_and_committed_count(self):
        from tests.test_offline_pcap import fixture
        from tests.test_offline_pcapng import dataset
        from wirescope.session import SessionStore, import_recording
        for order in ("<", ">"):
            for name, data, container, n, trunc, full in (
                ("secret.pcap", fixture(order, nano=True), "classic-pcap-2.4", 5, 0, 5),
                ("secret.pcapng", dataset(order), "pcapng-1.0", 3, 1, 2),
            ):
                with self.subTest(order=order, container=container), tempfile.TemporaryDirectory() as td:
                    path = Path(td)/name
                    path.write_bytes(data)
                    before = path.stat()
                    with patch("subprocess.Popen", side_effect=AssertionError("no subprocess")):
                        status, report, error = self.invoke(path)
                    self.assertEqual(status, 0)
                    self.assertFalse(report["creates_session"])
                    self.assertEqual(report["counts"], {"declared": n, "decoded": n, "not_decoded": 0})
                    self.assertEqual(report["clock_counts"], {"wall_time": n, "estimated_wall_time": 0,
                                     "unknown_wall_time": 0, "not_normalized_by_preview": 0})
                    self.assertEqual(report["projection_evidence"], {
                        "container": container, "capture_truncated_records": trunc,
                        "headers_decoded_records": full, "capture_truncated_header_only_records": 0,
                        "other_header_status_records": n-full})
                    for canary in (str(path), name, "fixture.example", "other.example", "CANARY",
                                   "192.0.2.10", "2001:db8", "1767225600", "198.51.100", "203.0.113"):
                        self.assertNotIn(canary, json.dumps(report)+error)
                    self.assertEqual(list(Path(td).iterdir()), [path])
                    self.assertEqual((path.read_bytes(), path.stat().st_mtime_ns), (data, before.st_mtime_ns))
                    db = Path(td)/"test.wsdb"
                    imported = import_recording(str(path), str(db), importer_format="pcap")
                    self.assertEqual(imported["imported_events"], report["counts"]["decoded"])
                    with SessionStore(str(db), read_only=True) as store:
                        self.assertEqual(len(store.timeline(limit=20)), report["counts"]["decoded"])

    def test_empty_unsupported_invalid_and_limits_do_not_blur_together(self):
        from tests.test_offline_pcap import file_header, record_bytes, tcp
        from tests.test_offline_pcapng import block, epb, interface, section
        from wirescope import importers as im
        cases = [
            (file_header(), "complete"), (section("<")+interface("<"), "complete"),
            (file_header(linktype=101), "unsupported"),
            (section(">")+interface(">", link=101), "unsupported"),
            (section("<")+interface("<")+epb("<", tcp())+block("<", 3, bytes(4)), "unsupported"),
            (file_header()+record_bytes(tcp())+bytes(3), "invalid"),
            (section("<")+interface("<")+epb("<", tcp())[:-1], "invalid"),
        ]
        with tempfile.TemporaryDirectory() as td:
            path = Path(td)/"opaque"
            for data, expected in cases:
                with self.subTest(expected=expected, size=len(data)):
                    path.write_bytes(data)
                    status, report, _ = self.invoke(path, "pcap")
                    self.assertEqual((status, report["status"]), (0 if expected=="complete" else 2, expected))
                    if expected == "complete":
                        self.assertEqual(report["counts"], dict(declared=0, decoded=0, not_decoded=0))
                    else:
                        self.assertTrue(all(v is None for v in report["counts"].values()))
                        self.assertIsNone(report["projection_evidence"])
                        self.assertIsNone(report["clock_counts"])
                        self.assertEqual(report["error"]["code"], "unsupported_packet_variant"
                                         if expected=="unsupported" else "invalid_or_unreadable_input")
            path.write_bytes(file_header()+record_bytes(tcp())*2)
            with patch.object(im, "MAX_PCAP_PACKETS", 1):
                _, report, _ = self.invoke(path, "pcap")
            self.assertEqual(report["status"], "invalid")
            self.assertIsNone(report["counts"]["decoded"])

    def test_packet_source_replaced_between_passes_rejects_all_counts(self):
        from tests.test_offline_pcap import file_header, record_bytes, tcp
        from wirescope.importers import get_importer
        parser = get_importer("pcap")
        validate = parser.validate
        with tempfile.TemporaryDirectory() as td:
            path = Path(td)/"selected.pcap"
            path.write_bytes(file_header()+record_bytes(tcp()))

            def validate_then_replace(source):
                result = validate(source)
                replacement = source.with_suffix(".tmp")
                replacement.write_bytes(source.read_bytes())
                replacement.replace(source)
                return result

            with patch.object(parser, "validate", side_effect=validate_then_replace):
                status, report, _ = self.invoke(path, "pcap")
            self.assertEqual((status, report["status"]), (2, "invalid"))
            self.assertIsNone(report["counts"]["decoded"])
            self.assertIsNone(report["projection_evidence"])
            self.assertIsNone(report["clock_counts"])

    def test_partial_headers_and_private_content_invariance(self):
        from tests.test_offline_pcap import file_header, record_bytes, udp
        with tempfile.TemporaryDirectory() as td:
            path=Path(td)/"selected.pcap"
            reports=[]
            for secret, src in ((b"SECRET1", "192.0.2.1"), (b"SECRET2", "192.0.2.2")):
                frame=udp(secret, dst_port=2301, src=src)
                path.write_bytes(file_header()+record_bytes(frame[:42], original=len(frame))+record_bytes(frame))
                status, report, _ = self.invoke(path)
                self.assertEqual(status, 0)
                self.assertEqual(report["projection_evidence"]["capture_truncated_records"], 1)
                self.assertEqual(report["projection_evidence"]["capture_truncated_header_only_records"], 1)
                reports.append(report)
            self.assertEqual(reports[0], reports[1])

    def test_registry_rejects_malformed_records(self):
        from wirescope.importers import get_importer, ImporterError
        import random
        rng = random.Random(141)
        with tempfile.TemporaryDirectory() as td:
            path = Path(td)/"example.jsonl"
            bad = [b'\xff', b'null', b'{"a":1e999}', b'{"a":NaN}', b'{"a":1,"a":2}']
            bad.extend(b'{"x":'+b'['*rng.randrange(140, 400)+b'0'+b']'*n+b'}' for n in range(20))
            for record in bad:
                path.write_bytes(b'{"type":"ok"}\n'+record+b'\n')
                with self.assertRaisesRegex(ImporterError, "record 2"):
                    get_importer("jsonl").validate(path)
