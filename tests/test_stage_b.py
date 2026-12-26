from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import re
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from wirescope import cli
from wirescope.analyzer import analyze_recording
from wirescope.demo import demo_events


class StageBTests(unittest.TestCase):
    def offline_cli(self, args):
        out = io.StringIO()
        with patch("wirescope.cli.load_config", side_effect=AssertionError("no personal config")), \
                patch("wirescope.cli.MacOSAdapter", side_effect=AssertionError("no sensors")), \
                patch("socket.socket.connect", side_effect=AssertionError("no network")), \
                patch("socket.getaddrinfo", side_effect=AssertionError("no DNS")), \
                contextlib.redirect_stdout(out):
            cli.main(args)
        return out.getvalue()

    def test_preview_uses_no_input_config_or_sensor_and_prints_no_values(self):
        with patch("wirescope.cli.analyze_recording", side_effect=AssertionError("no source")), \
                patch("wirescope.cli.export_session", side_effect=AssertionError("no export")):
            value = json.loads(self.offline_cli([
                "--language", "en", "export", "private-filename.har", "--format", "csv",
                "--share-safe", "--redact-key", "private-canary", "--preview", "--json",
            ]))
            session = json.loads(self.offline_cli([
                "session", "export", "private-filename.wsdb", "--format", "jsonl",
                "--private", "--preview", "--json",
            ]))
        self.assertEqual(value["sharing_mode"], "share-safe")
        self.assertFalse(value["source_read"])
        self.assertFalse(value["source_validated"])
        self.assertFalse(value["writes_files"])
        self.assertTrue(value["human_review_required"])
        self.assertEqual(value["custom_rule_counts"]["keys"], 1)
        self.assertNotIn("private-canary", json.dumps(value))
        self.assertNotIn("private-filename", json.dumps(value))
        self.assertIn("domain names", value["may_remain_visible"])
        self.assertIn("IP addresses", value["redaction_categories"])
        self.assertEqual(session["sharing_mode"], "private")
        self.assertIn("event payloads", session["may_remain_visible"])
        self.assertNotIn("domain names", session["redaction_categories"])

    def test_russian_preview_all_formats_and_english_json(self):
        for kind, formats in (("export", ("json", "csv", "har", "html")),
                              ("session", ("json", "jsonl", "html"))):
            command = [kind] if kind == "export" else ["session", "export"]
            for fmt in formats:
                for mode in ("private", "share-safe"):
                    args = command + ["unused.input", "--preview", "--format", fmt, "--" + mode]
                    out = self.offline_cli(["--language", "ru", *args])
                    self.assertIn("Исходник не прочитан", out)
                    self.assertIn("Может оставаться видимым", out)
                    value = json.loads(self.offline_cli(["--language", "ru", *args, "--json"]))
                    self.assertIn("domain names", value["may_remain_visible"])

    def test_preview_output_and_conflicting_modes_rejected_without_writing(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td)/"out.json"
            for args in (
                ["export", "unused.har", "--format", "json", "--preview", "-o", str(out)],
                ["session", "export", "unused.wsdb", "--preview", "-o", str(out)],
                ["export", "unused.har", "--format", "json", "--preview", "--share-safe", "--private"],
                ["session", "export", "unused.wsdb"],
            ):
                with self.subTest(args=args), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as exc:
                    cli.main(args)
                self.assertEqual(exc.exception.code, 2)
                self.assertFalse(out.exists())

    def test_versioned_jsonl_demo_matches_report_and_is_new_private_file(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            rec = root / "synthetic.jsonl"
            html = root / "demo.html"
            self.offline_cli(["demo", "--format", "jsonl", "-o", str(rec)])
            self.offline_cli(["demo", "-o", str(html)])
            events = [json.loads(line) for line in rec.read_text().splitlines()]
            self.assertEqual(events, demo_events())
            self.assertEqual(events[0]["snapshot_version"], 1)
            self.assertTrue(events[0]["synthetic"])
            digest = hashlib.sha256(json.dumps(events, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()
            self.assertEqual(digest, "e322e37b945bc66f6963ff43f6557bbf4aabd9b7bdd655e10c4d297fe0d38487")
            report = analyze_recording(str(rec))
            payload = json.loads(re.search(r'<script id="wirescope-data" type="application/json">(.*?)</script>', html.read_text(), re.S).group(1))
            self.assertEqual(payload["source_metadata"]["snapshot_version"], 1)
            expected = {"requests": 8, "domains": 2, "transfer_bytes": 2344440, "page_span_ms": 1625.0,
                        "http_errors": 1, "failed": 0, "duplicate_requests": 1, "slow_requests": 1, "large_requests": 1}
            for key, value in expected.items():
                self.assertEqual(payload["summary"][key], value)
                self.assertEqual(report["summary"][key], value)
            self.assertEqual(stat.S_IMODE(rec.stat().st_mode), 0o600)
            self.assertNotIn("demo-only-secret", html.read_text())
            self.assertIn("Synthetic demo", html.read_text())
            before = rec.read_bytes()
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                self.offline_cli(["demo", "--format", "jsonl", "-o", str(rec)])
            self.assertEqual(rec.read_bytes(), before)

    def test_export_cannot_overwrite_input_even_via_alias(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            source = root / "original.har"
            source.write_text('{"log":{"version":"1.2","entries":[]}}')
            original = source.read_bytes()
            alias = root / "alias.har"
            os.link(source, alias)
            for path in (source, alias):
                with self.subTest(path=path), contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as exc:
                    cli.main(["export", str(source), "--format", "har", "-o", str(path)])
                self.assertEqual(exc.exception.code, 2)
                self.assertEqual(source.read_bytes(), original)
            with contextlib.redirect_stdout(io.StringIO()):
                cli.main(["export", str(source), "--format", "har"])
            self.assertEqual(source.read_bytes(), original)
            self.assertTrue((root / "original-export.har").exists())

    def test_share_safe_hides_relative_har_filename(self):
        from wirescope.report import prepare_share_safe_report
        with tempfile.TemporaryDirectory() as td:
            old_dir = Path.cwd()
            try:
                os.chdir(td)
                name = "private-customer-record.har"
                Path(name).write_text('{"log":{"version":"1.2","entries":[]}}')
                report = analyze_recording(name)
                clean = prepare_share_safe_report(report)
                self.assertIn(name, json.dumps(report))
                self.assertNotIn(name, json.dumps(clean))
            finally:
                os.chdir(old_dir)

    def test_synthetic_private_and_share_safe_exports_do_not_mutate_source(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            rec = root / "demo.jsonl"
            self.offline_cli(["demo", "--format", "jsonl", "-o", str(rec)])
            before = rec.read_bytes()
            for mode in ("private", "share-safe"):
                dest = root / (mode + ".json")
                with contextlib.redirect_stdout(io.StringIO()) as out:
                    cli.main(["export", str(rec), "--format", "json", "--"+mode, "-o", str(dest)])
                self.assertIn(mode, out.getvalue())
                data = dest.read_text()
                self.assertEqual(json.loads(data)["summary"]["requests"], 8)
                self.assertEqual("demo-only-secret" in data, mode == "private")
                self.assertEqual("192.0.2.10" in data, mode == "private")
                self.assertIn("shop.example.test", data)
                self.assertEqual(rec.read_bytes(), before)
