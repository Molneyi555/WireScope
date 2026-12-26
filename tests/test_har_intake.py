"""Regression cases for incomplete and non-standard offline browser exports."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from wirescope.analyzer import analyze_recording
from wirescope.har import load_har
from wirescope.importers import ImporterError, get_importer
from wirescope.session import SessionError, SessionStore, ingest_session


def entry():
    return {"request": {"method": "GET", "url": "https://shop.example.test/asset"},
            "response": {"status": 200}, "time": 8, "startedDateTime": "2026-01-02T08:00:00Z"}


class HARIntakeTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.har = self.root / "example.har"
        self.registry = get_importer("har")

    def write(self, data, encoding="utf-8"):
        self.har.write_text(json.dumps(data), encoding=encoding)

    def rejected(self, message):
        for label, fn, error in (("analysis", lambda: load_har(str(self.har)), ValueError),
                                 ("registry", lambda: self.registry.validate(self.har), ImporterError),
                                 ("stream", lambda: list(self.registry.stream_events(self.har)), ImporterError)):
            with self.subTest(path=label):
                with self.assertRaises(error) as caught:
                    fn()
                self.assertIn(message, str(caught.exception))
                self.assertNotIn("PRIVATE_MARKER", str(caught.exception))

    def test_require_named_log_and_entries_but_empty_list_is_a_recording(self):
        for raw, location in (({}, "log must be an object"), ({"log": []}, "log must be an object"),
                              ({"log": {}}, "log.entries must be an array")):
            with self.subTest(raw=raw):
                self.write(raw)
                self.rejected(location)
        self.write({"log": {"entries": []}})
        self.assertEqual(self.registry.validate(self.har)["records"], 0)
        self.assertEqual(load_har(str(self.har))["requests"], [])

    def test_shape_errors_use_exact_location_without_input_values(self):
        bad_rows = [([], "[1] must be an object"), ({"request": []}, "[1].request"),
                    ({"request": {}}, "[1].request.url"),
                    ({"request": {"url": 42}}, "[1].request.url"),
                    (dict(entry(), response=[]), "[1].response"),
                    (dict(entry(), response={"content": "PRIVATE_MARKER"}), "[1].response.content"),
                    (dict(entry(), timings="PRIVATE_MARKER"), "[1].timings"),
                    (dict(entry(), cache=[]), "[1].cache")]
        for row, field in bad_rows:
            with self.subTest(field=field):
                self.write({"log": {"entries": [entry(), row]}})
                self.rejected("log.entries" + field)

    def test_invalid_numbers_and_urls_do_not_echo_the_value(self):
        for field, value in (("status", "PRIVATE_MARKER"), ("bodySize", 2.75),
                             ("headersSize", True), ("bodySize", 10 ** 30)):
            with self.subTest(field=field):
                row = entry()
                row["response"][field] = value
                self.write({"log": {"entries": [row]}})
                self.rejected("log.entries[0].response." + field)
        row = entry()
        row["request"]["url"] = "https://example.test:PRIVATE_MARKER/asset"
        self.write({"log": {"entries": [row]}})
        self.rejected("log.entries[0].request.url")

    def test_unexpected_structured_metadata_never_turns_into_a_printable_label(self):
        for parent, key, value in (("request", "method", {}), ("request", "httpVersion", []),
                                   ("response", "httpVersion", ["PRIVATE_MARKER"]),
                                   ("content", "mimeType", {"name": "PRIVATE_MARKER"}),
                                   (None, "serverIPAddress", {}), (None, "connection", [])):
            with self.subTest(field=key):
                row = entry()
                if parent == "content":
                    row["response"]["content"] = {key: value}
                    path = "response.content." + key
                elif parent:
                    row[parent][key] = value
                    path = parent + "." + key
                else:
                    row[key] = value
                    path = key
                self.write({"log": {"entries": [row]}})
                self.rejected("log.entries[0]." + path)

    def test_valid_json_number_outside_finite_range_is_not_a_fact(self):
        self.har.write_text('{"log":{"entries":[]},"producerMetadata":1e999}')
        self.rejected("non-finite number")

    def test_exporter_variants_bom_null_optional_fields_decimal_strings(self):
        row = entry()
        row.update({"cache": None, "timings": None})
        row["response"].update({"status": "200", "content": None, "headersSize": "-1", "bodySize": "1536"})
        self.write({"log": {"entries": [row]}}, encoding="utf-8-sig")
        report = analyze_recording(str(self.har))
        self.assertEqual(report["summary"]["transfer_bytes"], 1536)
        self.assertEqual(report["summary"]["page_span_ms"], 8)
        self.assertEqual(report["requests"][0]["status"], 200)
        self.assertFalse(report["requests"][0]["from_cache"])
        self.assertEqual(self.registry.validate(self.har)["records"], 1)
        self.assertEqual(list(self.registry.stream_events(self.har))[0]["event"], row)

    def test_invalid_json_identifies_position_not_content(self):
        self.har.write_text('{"log":\nPRIVATE_MARKER}', encoding="utf-8")
        self.rejected("line 2, column 1")

    def test_no_user_supplied_key_in_duplicate_field_diagnostic(self):
        self.har.write_text('{"log":{"entries":[]},"PRIVATE_MARKER":1,"PRIVATE_MARKER":2}')
        self.rejected("duplicate field")

    def test_event_limit_shared_before_normalization(self):
        self.write({"log": {"entries": [entry(), entry()]}})
        with patch("wirescope.har.MAX_HAR_ENTRIES", 1, create=True):
            self.rejected("1-entry limit")

    def test_session_import_does_not_keep_partial_batch(self):
        file = self.root / "intake.wsdb"
        with SessionStore(str(file)) as store:
            sid = store.start_session()
            store.finish_session(sid)
        self.write({"log": {"entries": [entry(), dict(entry(), response={"status": "PRIVATE_MARKER"})]}})
        with self.assertRaises(SessionError) as caught:
            ingest_session(str(file), str(self.har))
        self.assertIn("log.entries[1].response.status", str(caught.exception))
        self.assertNotIn("PRIVATE_MARKER", str(caught.exception))
        with SessionStore(str(file), read_only=True) as store:
            self.assertEqual(store.connection.execute("SELECT COUNT(*) FROM artifacts").fetchone()[0], 0)
            self.assertEqual(store.connection.execute("SELECT COUNT(*) FROM events").fetchone()[0], 0)
