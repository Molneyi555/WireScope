"""Offline regression: a report's counts, guard, and rows describe one commit."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from wirescope import session_report
from wirescope.session import EventEnvelope, SessionError, SessionStore


class ReportSnapshotTests(unittest.TestCase):
    def test_writer_commit_after_preflight_does_not_change_open_report(self):
        for safe in (False, True):
            with self.subTest(share_safe=safe), tempfile.TemporaryDirectory() as td:
                path = Path(td) / "invented.wsdb"
                with SessionStore(str(path)) as writer:
                    sid = writer.start_session(title="invented")
                    writer.add_marker("before", session_id=sid)
                    writer.commit()
                    baseline = session_report.build_session_report_data(str(path), share_safe=safe)
                    check = session_report._bounded_report_text_size

                    def append_after_preflight(reader):
                        result = check(reader)
                        writer.add_event(EventEnvelope(source="invented", event_type="new.kind",
                                                       payload={"padding": "x" * 10000}), session_id=sid)
                        writer.commit()
                        return result

                    with patch.object(session_report, "_bounded_report_text_size", append_after_preflight), \
                         patch.object(session_report, "MAX_SESSION_REPORT_TEXT_CHARS", 2048):
                        report = session_report.build_session_report_data(str(path), share_safe=safe)
                    self.assertEqual(report, baseline)
                    self.assertEqual(report["summary"]["counts"]["events"], 1)
                    self.assertEqual(len(report["timeline"]), 1)
                    with patch.object(session_report, "MAX_SESSION_REPORT_TEXT_CHARS", 2048):
                        with self.assertRaisesRegex(SessionError, "exceeds"):
                            session_report.build_session_report_data(str(path), share_safe=safe)
                    latest = session_report.build_session_report_data(str(path), share_safe=safe)
                    self.assertEqual(latest["summary"]["counts"]["events"], 2)
                    self.assertEqual([r["event_type"] for r in latest["timeline"]], ["user.marker", "new.kind"])
