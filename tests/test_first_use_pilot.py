"""Simulations for the first-use kit, not human usability evidence."""
import json
import re
import stat
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

from scripts import first_use_pilot as pilot


class PilotTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        temp = stack.enter_context(tempfile.TemporaryDirectory())
        self.out = Path(temp) / "new"
        self.messages = []
        for method in ("socket.socket.connect", "socket.getaddrinfo", "subprocess.Popen", "webbrowser.open"):
            stack.enter_context(patch(method, side_effect=AssertionError(method)))

    def simulate(self, answers, lang="en"):
        stream = iter(answers)

        def read(_):
            try:
                return next(stream)
            except StopIteration:
                raise EOFError from None

        return pilot.run(self.out, lang, read, self.messages.append)

    def test_scoring_matches_actual_embedded_report(self):
        self.assertEqual(self.simulate(["8", "1480", "2", "y"]), 0)
        data = json.loads(re.search(
            r'<script id="wirescope-data" type="application/json">(.*?)</script>',
            (self.out / "report.html").read_text(), re.S).group(1))
        self.assertEqual(len(data["requests"]), 8)
        self.assertEqual(max(r["duration_ms"] for r in data["requests"]), 1480)
        self.assertEqual([r["status"] for r in data["requests"] if r["status"] >= 400], [503])
        receipt = self.out / "feedback.json"
        self.assertEqual(set(json.loads(receipt.read_text())["outcomes"].values()), {"correct_unaided"})
        self.assertIn(receipt.read_text(), self.messages)
        self.assertEqual(stat.S_IMODE(receipt.stat().st_mode), 0o600)

    def test_only_bounded_feedback_no_canary_or_answers(self):
        self.assertEqual(self.simulate(["SENSITIVE.invalid", "?", "8", "7", "-", "y"], "ru"), 0)
        content = (self.out / "feedback.json").read_text()
        self.assertEqual(json.loads(content), {"schema": "wirescope.first_use_pilot.v1", "demo_snapshot": 1,
                                               "basis": "unverified_local_exercise", "outcomes": {
                                                   "request_count": "correct_after_hint", "longest_ms": "incorrect_unaided",
                                                   "error_evidence": "skipped"}})
        self.assertNotIn("SENSITIVE", "".join(self.messages))

    def test_optional_save_defaults_to_no(self):
        self.assertEqual(self.simulate(["?", "-", "?", "123", "3", ""]), 0)
        self.assertEqual([p.name for p in self.out.iterdir()], ["report.html"])
        self.assertIn("incorrect_after_hint", "".join(self.messages))

    def test_interruption_abandons_partial_feedback(self):
        self.assertEqual(self.simulate(["8"]), 1)
        self.assertEqual([p.name for p in self.out.iterdir()], ["report.html"])

    def test_refuses_existing_directory(self):
        self.out.mkdir()
        (self.out / "report.html").write_text("keep")
        self.assertEqual(self.simulate([]), 2)
        self.assertEqual((self.out / "report.html").read_text(), "keep")

    def test_never_replaces_feedback_created_during_session(self):
        def read(_):
            if (self.out / "feedback.json").exists():
                return next(answers)
            (self.out / "feedback.json").write_text("keep")
            return "8"

        answers = iter(("1480", "2", "y"))
        self.assertEqual(pilot.run(self.out, "en", read, self.messages.append), 2)
        self.assertEqual((self.out / "feedback.json").read_text(), "keep")

    def test_snapshot_change_needs_review(self):
        with patch.object(pilot, "DEMO_SNAPSHOT_VERSION", 2):
            self.assertEqual(self.simulate([]), 2)
        self.assertFalse(self.out.exists())
