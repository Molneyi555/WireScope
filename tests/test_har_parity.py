"""Public CLI and reopened database timing agreement, invented inputs only."""
import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from wirescope import cli
from wirescope.analyzer import analyze_recording
from wirescope.session import SessionStore


class HARParityTests(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.root = Path(td.name)
        self.source = self.root / "example.har"
        self.db = self.root / "result.wsdb"
        self.log = {
            "entries": [self.row(2125, 475), self.row(0, 600), self.row(2000, 200)],
            "pages": [{"id": "p", "title": "private-title", "pageTimings": {"onLoad": 900}}]
        }

    def row(self, ms, time):
        return {
            "pageref": "p", "startedDateTime": f"2026-01-02T00:00:{ms//1000:02}.{ms%1000:03}Z", "time": time,
            "request": {"method": "GET", "url": "https://demo.example.invalid/" + str(ms)},
            "response": {"status": 200}, "timings": {"connect": 40, "ssl": 15, "wait": 60}
        }

    def invoke(self, *args):
        buf, err = io.StringIO(), io.StringIO()
        with patch("wirescope.cli.load_config", return_value=({}, None, None)), \
                patch("wirescope.cli.MacOSAdapter", autospec=True), contextlib.redirect_stdout(buf), contextlib.redirect_stderr(err):
            try:
                cli.main(list(map(str, args)))
            except SystemExit as exc:
                return exc.code, buf.getvalue(), err.getvalue()
        return 0, buf.getvalue(), err.getvalue()

    def save(self):
        self.source.write_text(json.dumps({"log": self.log}), encoding="utf-8")

    def circuit(self):
        self.save()
        direct = json.loads(self.invoke("analyze", self.source, "--json")[1])
        raw = json.loads(self.invoke("har", self.source, "--json")[1])
        self.assertIn("har_timing", direct["summary"])
        timing = direct["summary"]["har_timing"]
        self.assertEqual(raw["summary"]["har_timing"], timing)
        self.assertEqual(self.invoke("session", "import", self.source, "-o", self.db)[0], 0)
        self.source.unlink()
        show = json.loads(self.invoke("session", "show", self.db, "--json")[1])
        self.assertEqual(show["sessions"][0]["summary"]["har_timing"], timing)
        self.assertEqual(show["counts"]["events"], timing["requests"])
        self.assertNotIn("private-title", json.dumps(timing))
        return direct, timing

    def test_out_of_order_overlap_source_indices_and_navigation(self):
        self.log["entries"][1]["response"].update(status=302, redirectURL="/2000")
        self.log["entries"][2]["cache"] = {"beforeRequest": {"hitCount": 1}}
        self.log["entries"][2]["timings"] = {"dns": -1, "connect": -1, "ssl": -1, "wait": 0}
        direct, timing = self.circuit()
        self.assertEqual((timing["requests"], timing["timed_requests"], timing["request_span_ms"],
                          timing["navigation_onload_ms"]), (3, 3, 2600, 900))
        self.assertEqual(direct["summary"]["redirects"], 1)
        self.assertEqual([r["offset_ms"] for r in direct["requests"]], [0, 2000, 2125])
        self.assertIsNone(direct["requests"][1]["timing"]["dns_ms"])
        self.assertEqual(direct["requests"][1]["timing"]["ttfb_ms"], 0)
        with SessionStore(str(self.db), read_only=True) as db:
            events = sorted(db.timeline(), key=lambda ev: ev["payload"]["request"]["offset_ms"])
        self.assertEqual([ev["source_index"] for ev in events], [2,3,1])
        self.save()
        self.assertEqual(self.invoke("budget", self.source, "--max-page-span", "1000")[0], 1)
        self.assertEqual(self.invoke("budget", self.source, "--max-navigation-onload", "1000")[0], 0)

    def test_missing_duration_and_load_remain_unknown(self):
        self.log["entries"][0]["time"] = -1
        self.log["pages"][0]["pageTimings"] = {}
        direct, t = self.circuit()
        self.assertIsNone(t["request_span_ms"])
        self.assertEqual(t["observed_lower_bound_ms"], 2200)
        self.assertEqual(t["timed_requests"], 2)
        self.assertIsNone(t["navigation_onload_ms"])
        self.save()
        self.assertEqual(self.invoke("budget", self.source, "--max-page-span", "9999")[0], 2)
        self.assertEqual(self.invoke("budget", self.source, "--max-navigation-onload", "9999")[0], 2)

    def test_multiple_pages_are_not_one_navigation_and_zero_is_measured(self):
        for pages, expected in (([], None), ([{}], None), ([{"pageTimings":{"onLoad":-1}}], None),
                                ([{"pageTimings":{"onLoad":0}}], 0), ([{"pageTimings":{"onLoad":2}}]*2, None),
                                ([{"pageTimings":{"onLoad":True}}], None), ("bad-pages", None)):
            with self.subTest(pages=pages):
                self.log["pages"] = pages
                self.save()
                result = analyze_recording(str(self.source))["summary"]
                self.assertIn("har_timing", result)
                self.assertEqual(result["har_timing"]["navigation_onload_ms"], expected)
                self.assertEqual(result["har_timing"]["request_span_ms"], 2600)

    def test_both_paths_reject_malformed_entry_without_committing_events(self):
        self.log["entries"][0]["response"] = []
        self.save()
        a = self.invoke("analyze", self.source, "--json")
        b = self.invoke("session", "import", self.source, "-o", self.db)
        self.assertEqual((a[0], b[0]), (2, 2))
        self.assertIn("log.entries[0].response", a[2])
        self.assertIn("log.entries[0].response", b[2])
        with SessionStore(str(self.db), read_only=True) as db:
            self.assertEqual(db.artifacts(), [])
            self.assertEqual(db.summary()["counts"]["events"], 0)

    def test_second_archive_does_not_replace_first_and_html_labels_both_clocks(self):
        self.save()
        self.assertEqual(self.invoke("session", "import", self.source, "-o", self.db)[0], 0)
        self.log["pages"][0]["pageTimings"]["onLoad"] = 0
        self.save()
        self.assertEqual(self.invoke("session", "ingest", self.db, self.source)[0], 0)
        text = self.invoke("session", "show", self.db)[1]
        self.assertIn("Navigation onLoad: 900ms", text)
        self.assertIn("Navigation onLoad: 0ms", text)
        summary = json.loads(self.invoke("session", "show", self.db, "--json")[1])["sessions"][0]["summary"]
        self.assertEqual(summary["har_timing"]["navigation_onload_ms"], 900)
        self.assertEqual(summary["ingests"][0]["har_timing"]["navigation_onload_ms"], 0)
        output = self.root / "example.html"
        self.assertEqual(self.invoke("report", self.source, "-o", output)[0], 0)
        html = output.read_text()
        self.assertIn("Navigation onLoad</span><strong>0.0ms", html)
        self.assertIn("Request span</span><strong>2.60s", html)

    def test_failed_after_revalidation_does_not_turn_304_into_redirect(self):
        self.log["entries"][2]["response"].update(status=304)
        self.log["entries"][0]["response"].update(status=0)
        self.log["entries"][1]["timings"] = {"connect": 40, "ssl": 15, "send": 5, "wait": 540, "receive": 15}
        direct, timing = self.circuit()
        self.assertEqual((timing["requests"], timing["timed_requests"], timing["request_span_ms"]), (3, 3, 2600))
        self.assertEqual(direct["summary"]["failed"], 1)
        self.assertEqual(direct["summary"]["redirects"], 0)
        first = direct["requests"][0]
        self.assertEqual((first["timing"]["connect_ms"], first["timing"]["ssl_ms"], first["duration_ms"]), (40, 15, 600))
