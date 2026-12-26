"""Small regression/negative checks for the packaged offline acceptance gate."""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from scripts.offline_wheel_smoke import GUARD, SmokeError, exercise, verify_budget_summary, verify_demo, verify_watch, wheel_info
from wirescope.demo import demo_events
from wirescope.watch import WatchFilters
from wirescope.watch_demo import replay_watch


class OfflineWheelSmokeTests(unittest.TestCase):
    def test_digest_precedes_install(self):
        with tempfile.TemporaryDirectory() as tmp:
            wheel = Path(tmp) / "wirescope-0.11.1rc1-py3-none-any.whl"
            wheel.write_bytes(b"fixture, not a package")
            sha = hashlib.sha256(wheel.read_bytes()).hexdigest()
            self.assertEqual(wheel_info(wheel, sha.upper()), ("0.11.1rc1", sha))
            with patch("scripts.offline_wheel_smoke._run") as child:
                for bad in ("0" * 64, "typo"):
                    with self.assertRaisesRegex(SmokeError, "SHA-256"):
                        exercise(wheel, bad)
                child.assert_not_called()

    def test_refuses_unrelated_or_nonpure_wheel(self):
        for name in ("other-0.1-py3-none-any.whl", "wirescope-0.1-cp313-macosx-arm64.whl"):
            with self.assertRaisesRegex(SmokeError, "expected one local"):
                wheel_info(Path(name), None)

    def test_fixture_version_and_redaction_checked(self):
        events = demo_events()
        label = "Synthetic demo (not real traffic)"
        verify_demo(events, label)
        with self.assertRaisesRegex(SmokeError, "digest"):
            verify_demo([{}] + events[1:], label)
        with self.assertRaisesRegex(SmokeError, "33"):
            verify_demo(events[:-1], label)
        with self.assertRaisesRegex(SmokeError, "marker"):
            verify_demo(events, "report")
        with self.assertRaisesRegex(SmokeError, "exposed"):
            verify_demo(events, label + " demo-only-secret")

    def test_guard_records_even_a_caught_operation_without_real_sockets(self):
        # Emit Python audit events, not actual network connections/child processes.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "sitecustomize.py").write_text(GUARD, encoding="utf-8")
            env = {"HOME": tmp, "PATH": os.defpath, "PYTHONNOUSERSITE": "1", "PYTHONPATH": tmp,
                   "WIRESCOPE_SMOKE_READY": str(root / "ready"), "WIRESCOPE_SMOKE_ATTEMPTS": str(root / "attempts")}
            code = ("import sys\nfor event in ('socket.getaddrinfo','subprocess.Popen'):\n"
                    "    try: sys.audit(event)\n    except RuntimeError: pass")
            subprocess.run([sys.executable, "-c", code], cwd=tmp, env=env, check=True, timeout=30)
            self.assertTrue((root / "ready").is_file())
            self.assertEqual((root / "attempts").read_text().splitlines(), ["socket.getaddrinfo", "subprocess.Popen"])

    def test_watch_gaps_counts_and_synthetic_provenance(self):
        report = replay_watch(WatchFilters(processes=("browser", "editor"), protocols=("tcp",), remote_ports=(443,)))
        verify_watch(report)
        report["summary"]["unavailable_snapshots"] = 0
        with self.assertRaisesRegex(SmokeError, "counts"):
            verify_watch(report)
        report["scope"]["synthetic"] = False
        with self.assertRaisesRegex(SmokeError, "synthetic"):
            verify_watch(report)

    def test_budget_summary_oracle_detects_path_leak_and_metric_drift(self):
        value = {"schema_version": 1, "passed": True, "checked": 2,
                 "budgets": {"max_requests": 8, "max_page_span_ms": 2000},
                 "metrics": {"requests": 8, "page_span_ms": 1625},
                 "checks": [
                     {"policy": "max_page_span_ms", "metric": "page_span_ms", "label": "Request span",
                      "operator": "<=", "limit": 2000, "actual": 1625, "overage": 0, "passed": True},
                     {"policy": "max_requests", "metric": "requests", "label": "Requests",
                      "operator": "<=", "limit": 8, "actual": 8, "overage": 0, "passed": True}],
                 "violations": [], "source_type": "chrome-cdp", "mode": "minimized-budget-summary"}
        output = json.dumps(value)
        verify_budget_summary(output, output)
        value["source"] = "/private/recording.jsonl"
        with self.assertRaises(SmokeError):
            verify_budget_summary(json.dumps(value), json.dumps(value))
        del value["source"]
        value["metrics"]["requests"] = 9
        with self.assertRaises(SmokeError):
            verify_budget_summary(json.dumps(value), json.dumps(value))

    def test_budget_violation_oracle_distinguishes_measured_failure(self):
        value = {"schema_version": 1, "passed": False, "checked": 2,
                 "budgets": {"max_requests": 7, "max_page_span_ms": 2000},
                 "metrics": {"requests": 8, "page_span_ms": 1625},
                 "checks": [
                     {"policy": "max_page_span_ms", "metric": "page_span_ms", "label": "Request span",
                      "operator": "<=", "limit": 2000, "actual": 1625, "overage": 0, "passed": True},
                     {"policy": "max_requests", "metric": "requests", "label": "Requests",
                      "operator": "<=", "limit": 7, "actual": 8, "overage": 1, "passed": False}],
                 "source_type": "chrome-cdp", "mode": "minimized-budget-summary"}
        value["violations"] = [dict(value["checks"][1])]
        payload = json.dumps(value)
        verify_budget_summary(payload, payload, max_requests=7)
        value["violations"] = []
        with self.assertRaises(SmokeError):
            verify_budget_summary(json.dumps(value), json.dumps(value), max_requests=7)

    def test_expected_exit_contract_does_not_confuse_failure_and_invalid(self):
        from scripts.offline_wheel_smoke import _run
        with tempfile.TemporaryDirectory() as td:
            env = {"HOME": td, "PATH": os.defpath}
            command = [sys.executable, "-c", "import sys; sys.exit(2)"]
            self.assertEqual(_run(command, "known invalid", Path(td), env, expected_exit=2), "")
            with self.assertRaises(SmokeError):
                _run(command, "violation expected", Path(td), env, expected_exit=1)
            with self.assertRaises(SmokeError):
                _run(command, "success expected", Path(td), env)
