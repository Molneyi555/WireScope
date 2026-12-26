"""Private decoder ownership, public rows and error-parity regressions."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from wirescope.har import _rows, iter_har_rows, load_har


def row(i):
    return {"request": {"method": "GET", "url": "https://example.invalid/a?token=WS_HAR_SECRET_CANARY_71F2"},
            "response": {"status": 200, "bodySize": 0 if i == 0 else -1},
            "startedDateTime": "2026-03-01T00:00:00Z", "time": i}


class HARRawLifetime(unittest.TestCase):
    def test_consumed_entries_released_but_yielded_values_remain_valid(self):
        rows = [row(i) for i in range(3)]
        log = {"entries": rows}
        head = rows[0]
        iterator = _rows(log, False, release_source_entries=True)
        raw, output = next(iterator)
        self.assertIsNone(rows[0])
        self.assertIsNotNone(rows[1])
        self.assertIs(raw, head)
        self.assertEqual(raw["request"]["url"], "https://example.invalid/a?token=WS_HAR_SECRET_CANARY_71F2")
        self.assertNotIn("WS_HAR_SECRET_CANARY_71F2", output["url"])
        self.assertEqual([x["source_index"] for _, x in iterator], [2, 3])
        self.assertEqual(rows, [None] * 3)
        self.assertEqual(head["response"]["bodySize"], 0)

    def test_shared_parser_default_and_public_raw_iterator_do_not_destroy_records(self):
        entries = [row(i) for i in range(2)]
        original = json.dumps(entries)
        self.assertEqual([r for r, _ in _rows({"entries": entries}, False)], entries)
        self.assertEqual(json.dumps(entries), original)
        with tempfile.TemporaryDirectory() as root:
            file = Path(root) / "fixture.har"
            file.write_text(json.dumps({"log": {"entries": entries}}), encoding="utf-8")
            self.assertEqual([r for r, _ in iter_har_rows(str(file))], entries)
            index = {}
            report = load_har(str(file), _comparison_index=index)
            self.assertEqual(list(index.values()), [[1, 2]])
            self.assertEqual([r["source_index"] for r in report["requests"]], [2, 1])
            evidence = report["summary"]["har_timing"]["response_evidence"]["body_bytes"]
            self.assertEqual(evidence, {"reported": 1, "unavailable": 1,
                                        "observed_sum": 0, "complete_total": None})
            self.assertNotIn("WS_HAR_SECRET_CANARY_71F2", json.dumps(report))
            self.assertEqual(json.loads(file.read_text())["log"]["entries"], entries)

    def test_load_path_releases_owned_slots_but_keeps_referenced_cache(self):
        cache = {"beforeRequest": {"comment": "exporter annotation"}}
        entries = [dict(row(0), cache=cache), row(1)]
        with patch("wirescope.har._load_bounded_har", return_value={"log": {"entries": entries}}):
            report = load_har("synthetic.har", sort_by_duration=False)
        self.assertEqual(entries, [None, None])
        self.assertIs(report["requests"][0]["cache"], cache)
        self.assertNotEqual(report["requests"][1]["cache"], cache)

    def test_late_malformed_entry_preserves_index_and_payload_free_error(self):
        entries = [row(0), row(1), {"request": {"url": "https://example.invalid/private"}}]
        for release in (False, True):
            with self.subTest(release=release):
                with self.assertRaisesRegex(ValueError, r"^HAR log\.entries\[2\]\.response must be an object$"):
                    list(_rows({"entries": entries.copy()}, False, release_source_entries=release))
