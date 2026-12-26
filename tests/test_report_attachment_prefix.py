"""Offline regression: an HTML report embeds only a bounded prefix of references."""
import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from wirescope.session import SessionStore
from wirescope.session_report import SESSION_REPORT_LIMITS, _report_attachments, build_session_report_data


class ReportAttachmentPrefixTests(unittest.TestCase):
    def test_limit_applied_before_projection_and_order_matches_attachment_api(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.wsdb"
            with SessionStore(str(path)) as store:
                session = store.start_session(title="Synthetic references")
                for i in reversed(range(12)):
                    store.add_attachment(f"urn://example.invalid/ref/{i}", session_id=session,
                                         provenance={"number": i}, pinned=bool(i % 2))
                # Exercise timestamp ties, not just insertion order.
                store.connection.execute("UPDATE attachments SET added_at='2026-03-01T00:00:00Z'")
                store.finish_session(session)
            before = hashlib.sha256(path.read_bytes()).digest()
            with SessionStore(str(path), read_only=True) as store:
                expected = store.attachments()[:3]
            original = SessionStore._attachment_value
            with patch.dict(SESSION_REPORT_LIMITS, attachments=3), \
                    patch.object(SessionStore, "_attachment_value", side_effect=original) as project:
                report = build_session_report_data(str(path))
                self.assertEqual(report["attachments"], expected)
                self.assertEqual(report["summary"]["counts"]["attachments"], 12)
                self.assertEqual(project.call_count, 3)
            self.assertEqual(hashlib.sha256(path.read_bytes()).digest(), before)

    def test_pre_attachment_schema_never_queries_absent_table(self):
        for version in (1, 2):
            with self.subTest(version=version):
                store = Mock(schema_version=version)
                self.assertEqual(_report_attachments(store), [])
                store.connection.execute.assert_not_called()

    def test_share_safe_capped_rows_still_hide_reference(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.wsdb"
            with SessionStore(str(path)) as store:
                session = store.start_session(title="Synthetic")
                for i in range(3):
                    store.add_attachment(f"urn://example.invalid/private-ref-{i}", session_id=session,
                                         display_name="Reference")
                store.finish_session(session)
            with patch.dict(SESSION_REPORT_LIMITS, attachments=1):
                report = build_session_report_data(str(path), share_safe=True)
                self.assertEqual(len(report["attachments"]), 1)
                self.assertEqual(report["attachments"][0]["uri"], "[REDACTED]")
                self.assertEqual(report["summary"]["counts"]["attachments"], 3)
