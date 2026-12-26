"""Regression tests for the explicit, path-free CI budget projection."""
import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from wirescope.cli import main


def fixture():
    return {"log": {"version": "1.2", "entries": [{
        "startedDateTime": "2026-01-01T00:00:00Z", "time": 100,
        "request": {"method": "GET", "url": "https://private-ci-canary.invalid/sensitive"},
        "response": {"status": 200, "bodySize": 100, "headersSize": 20},
        "timings": {"wait": 50},
    }]}}


class BudgetMinimizedTests(unittest.TestCase):
    def run_cli(self, args):
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            try:
                main(args)
                code = 0
            except SystemExit as exc:
                code = exc.code
        return code, stdout.getvalue(), stderr.getvalue()

    def test_summary_is_configless_and_omits_all_source_paths(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td)
            src = path / "private-ci-canary.har"
            policy = path / "private-ci-canary.json"
            dest = path / "summary.json"
            src.write_text(json.dumps(fixture()))
            policy.write_text(json.dumps({"max_requests": 1, "max_transfer_bytes": 1000}))
            with mock.patch("wirescope.cli.load_config", side_effect=AssertionError("config read")), \
                 mock.patch("wirescope.cli.MacOSAdapter", side_effect=AssertionError("adapter constructed")):
                code, out, err = self.run_cli(["budget", str(src), "--policy", str(policy),
                    "--summary-json", "-o", str(dest)])
            self.assertEqual((code, err), (0, ""))
            value = json.loads(out)
            self.assertEqual(value, json.loads(dest.read_text()))
            self.assertEqual(value["schema_version"], 1)
            self.assertEqual(value["mode"], "minimized-budget-summary")
            self.assertTrue(value["passed"])
            self.assertEqual(value["metrics"], {"requests": 1, "transfer_bytes": 120})
            for text in (out, dest.read_text()):
                self.assertNotIn("private-ci-canary", text)
                self.assertNotIn(td, text)
                self.assertNotIn("source", text.replace("source_type", "type"))
                self.assertLess(len(text.encode()), 8192)

    def test_output_must_not_replace_recording_or_policy_even_by_alias(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td)
            src, policy, alias = path/"source.har", path/"policy.json", path/"alias.json"
            src.write_text(json.dumps(fixture()))
            policy.write_text(json.dumps({"max_requests": 1}))
            os.link(src, alias)
            before_src, before_policy = src.read_bytes(), policy.read_bytes()
            for dest in (src, policy, alias):
                with self.subTest(dest=dest.name):
                    code, _, _ = self.run_cli(["budget", str(src), "--policy", str(policy),
                                               "-o", str(dest), "--json"])
                    self.assertEqual(code, 2)
                    self.assertEqual(src.read_bytes(), before_src)
                    self.assertEqual(policy.read_bytes(), before_policy)
                    self.assertEqual(alias.read_bytes(), before_src)

    def test_summary_violations_and_unavailable_metric_exit_codes(self):
        with tempfile.TemporaryDirectory() as td:
            src = Path(td)/"private-ci-canary.har"
            src.write_text(json.dumps(fixture()))
            code, out, err = self.run_cli(["budget", str(src), "--max-requests", "0", "--summary-json"])
            self.assertEqual((code, err), (1, ""))
            self.assertFalse(json.loads(out)["passed"])
            code, out, err = self.run_cli(["budget", str(src), "--max-navigation-onload", "100", "--summary-json"])
            self.assertEqual((code, out), (2, ""))
            self.assertNotIn(td, err)
            self.assertNotIn("private-ci-canary", err)
            # No output artifact is written on an invalid input or missing file.
            invalid = Path(td)/"bad-private-ci-canary.har"
            invalid.write_text("{broken")
            dest = Path(td)/"invalid-summary.json"
            for source in (invalid, Path(td)/"missing-private-ci-canary.har"):
                code, out, err = self.run_cli(["budget", str(source), "--max-requests", "1",
                                              "--summary-json", "-o", str(dest)])
                self.assertEqual((code, out), (2, ""))
                self.assertFalse(dest.exists())
                self.assertNotIn(td, err)
                self.assertNotIn("private-ci-canary", err)

    def test_summary_configuration_and_malformed_diagnostics_never_leak(self):
        with tempfile.TemporaryDirectory() as td:
            src = Path(td)/"private-ci-canary.har"
            src.write_text(json.dumps(fixture()))
            with mock.patch("wirescope.cli.load_config", side_effect=AssertionError("config read")):
                code, out, err = self.run_cli(["--lang", "en", "budget", str(src), "--summary-json",
                                              "--max-requests", "1"])
            self.assertEqual((code, err), (0, ""))
            self.assertTrue(json.loads(out)["passed"])
            code, out, err = self.run_cli(["budget", str(src), "--summary-json", "--max-requests",
                                           "private-ci-canary"])
            self.assertEqual((code, out), (2, ""))
            self.assertNotIn("private-ci-canary", err)
            malformed = Path(td)/"private-ci-canary.jsonl"
            for params in ({"requestId":"invented","request":["private-ci-canary"]}, [],
                           {"requestId":"invented","request":{}}, {"request": {"url":"https://demo.invalid","method":"GET"}}):
                malformed.write_text(json.dumps({"type":"cdp_event", "method":"Network.requestWillBeSent",
                    "params":params})+"\n")
                code, out, err = self.run_cli(["budget", str(malformed), "--summary-json", "--max-requests", "1"])
                self.assertEqual((code, out), (2, ""))
                self.assertNotIn("private-ci-canary", err)

    def test_summary_rejects_nonregular_and_oversized_input_without_opening_stream(self):
        with tempfile.TemporaryDirectory() as td:
            fifo = Path(td)/"private-ci-canary.jsonl"
            os.mkfifo(fifo)
            result = subprocess.run([sys.executable, "-m", "wirescope", "budget", str(fifo),
                                     "--summary-json", "--max-requests", "1"],
                                    capture_output=True, text=True, timeout=3)
            self.assertEqual((result.returncode, result.stdout), (2, ""))
            self.assertNotIn("private-ci-canary", result.stderr)
            oversized = Path(td)/"oversized.har"
            with oversized.open("wb") as stream:
                stream.truncate(64 * 1024 * 1024 + 1)
            code, out, _ = self.run_cli(["budget", str(oversized), "--summary-json", "--max-requests", "1"])
            self.assertEqual((code, out), (2, ""))
