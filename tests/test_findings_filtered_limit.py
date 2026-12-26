"""Findings exports should cap matches, not all incidents ahead of a match."""
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from wirescope import findings_export as fx
from wirescope.session import SessionStore


class FilteredFindingLimitTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.db = Path(temp.name) / "fixture.wsdb"
        with SessionStore(str(self.db)) as store:
            self.sid = store.start_session()
            self.other = store.start_session()
            for sid, fid, time, severity, status in (
                (self.sid, "a", "2020-03", "info", "open"),
                (self.sid, "b", "2020-03", "notice", "open"),
                (self.sid, "x", "2020-03", "critical", "closed"),
                (self.sid, "d", "2020-01", "ERROR", "open"),
                (self.sid, "c", "2020-01", "warning", "open"),
                (self.other, "z", "2020-04", "critical", "open"),
            ):
                store.connection.execute(
                    "INSERT INTO findings(id,session_id,timestamp,rule_id,title,category,severity,"
                    "evidence_json,explanation,recommendation,status) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                    (fid, sid, time, "fixture", "fixture", "test", severity,
                     json.dumps(["private-evidence-canary-" + fid]), "", "", status),
                )
            store.connection.commit()

    def export(self, limit, **kw):
        with patch.object(fx, "MAX_FINDINGS_EXPORT", limit):
            return fx.export_findings(str(self.db), session_id=self.sid, **kw)

    def test_select_then_limit_and_exact_projection(self):
        before = hashlib.sha256(self.db.read_bytes()).digest()
        data = self.export(2, minimum_severity="Warning", statuses=["open", "open"])
        self.assertEqual([x["id"] for x in data["findings"]], ["c", "d"])
        self.assertEqual(data["counts"], dict(total=5, selected=2, by_severity=dict(info=0, warning=1, error=1, critical=0)))
        self.assertFalse(data["truncated"])
        self.assertEqual(data["filters"], dict(minimum_severity="warning", statuses=["open"]))
        self.assertEqual([x["evidence"] for x in data["findings"]],
                         [["private-evidence-canary-c"], ["private-evidence-canary-d"]])
        safe = fx.findings_to_sarif(data)
        self.assertNotIn("private-evidence-canary", json.dumps(safe))
        self.assertEqual([x["level"] for x in safe["runs"][0]["results"]], ["error", "warning"])
        self.assertEqual(hashlib.sha256(self.db.read_bytes()).digest(), before)

    def test_limit_has_lookahead_and_stable_tie_order(self):
        for _ in range(2):
            data = self.export(1, minimum_severity="warning", statuses=["open"])
            self.assertEqual([x["id"] for x in data["findings"]], ["c"])
            self.assertTrue(data["truncated"])
        empty = self.export(1, statuses=["OPEN"])
        self.assertEqual(empty["findings"], [])
        self.assertFalse(empty["truncated"])

    def test_unknown_severity_and_no_filter(self):
        data = self.export(3)
        self.assertEqual([x["id"] for x in data["findings"]], ["a", "b", "x"])
        self.assertEqual(data["counts"]["by_severity"]["info"], 2)
        self.assertTrue(data["truncated"])

    def test_only_retained_evidence_is_decoded(self):
        with patch.object(fx, "_load_json", wraps=fx._load_json) as decoder:
            data = self.export(1, minimum_severity="warning", statuses=["open"])
        self.assertTrue(data["truncated"])
        self.assertEqual([call.args[0] for call in decoder.call_args_list],
                         [json.dumps(["private-evidence-canary-c"]), "[]"])

    def test_many_statuses_not_sql_variables_or_patterns(self):
        statuses = ["unused-%s" % n for n in range(1024)] + ["%", "open"]
        data = self.export(2, statuses=statuses, minimum_severity="warning")
        self.assertEqual([x["id"] for x in data["findings"]], ["c", "d"])
        self.assertFalse(data["truncated"])
