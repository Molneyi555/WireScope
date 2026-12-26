"""Bounded query cursors tested only against disposable synthetic databases."""
import base64
import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from wirescope import query
from wirescope.cli import run
from wirescope.session import EventEnvelope, SessionStore


class QueryPaginationTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = str(Path(directory.name) / "query.db")
        self.store = SessionStore(self.path)
        self.addCleanup(self.store.close)
        self.sid = self.store.start_session(title="Synthetic pagination", source="fixture")

    def add(self, payload, severity="info"):
        return self.store.add_event(
            EventEnvelope(event_type="fixture", source="fixture", payload=payload, severity=severity,
                          timestamp="2026-03-01T00:00:00Z"),
            session_id=self.sid,
        )

    def page(self, expr, cursor=None, **kwargs):
        return query.execute_query(self.store, expr, page=True, cursor=cursor, **kwargs)

    def test_paginated_mixed_ordering_and_missing_values_match_single_query(self):
        for val in (None, "Same", 3, False, 3.0, "SAME", {}, [1], True, None, "A"):
            self.add({"k": val} if val is not None else {})
        for direction in ("asc", "desc"):
            expr = f"events order by payload.k {direction}"
            baseline = query.execute_query(self.store, expr + " limit 100")
            expected = baseline["results"]
            cursor = None
            got = []
            for _ in range(10):
                report = self.page(expr + " limit 3", cursor)
                p = report["pagination"]
                self.assertEqual(p["previous_matches"], len(got))
                self.assertEqual(report["matched"], 11)
                self.assertEqual(len(report["results"]), report["count"])
                self.assertTrue(p["scan_complete"])
                got.extend(report["results"])
                self.assertEqual(p["remaining_in_scan"], len(expected) - len(got))
                cursor = p["next_cursor"]
                if cursor is None:
                    self.assertEqual(p["status"], "complete")
                    self.assertFalse(report["truncated"])
                    break
            self.assertEqual(got, expected)

    def test_time_ties_stable_in_all_sources(self):
        stamp = "2026-03-01T00:00:00Z"
        first = self.store.upsert_entity("synthetic", "src", label="Same", observed_at=stamp, session_id=self.sid)
        for i in range(9):
            entity = self.store.upsert_entity("synthetic", f"e-{i}", label="Same",
                                              observed_at=stamp, session_id=self.sid)
            self.store.link(first, "link", entity, confidence=0.5, observed_at=stamp, session_id=self.sid)
            self.store.add_finding(rule_id=f"fixture-{i}", pack_id="fixture", pack_version="1",
                                   title="Same", category="fixture", severity="info", confidence=0.5,
                                   evidence=[], limitations=[], explanation="fixture", recommendation="fixture",
                                   session_id=self.sid)
        self.store.connection.execute("UPDATE findings SET timestamp=?", (stamp,))
        for source, field in (("entities", "label"), ("relations", "confidence"), ("findings", "title")):
            expr = f"{source} order by {field} desc limit 4"
            expected = [r[0] for r in self.store.connection.execute(f"SELECT id FROM {source} ORDER BY id")]
            seen = []
            cursor = None
            for _ in range(5):
                report = self.page(expr, cursor)
                seen.extend(r["id"] for r in report["results"])
                cursor = report["pagination"]["next_cursor"]
                if cursor is None:
                    break
            self.assertEqual(seen, expected)

    def test_scan_cap_is_never_represented_as_global_completeness(self):
        for i in range(7):
            self.add({"i": i})
        expr = "events order by sequence desc limit 2"
        with patch.object(query, "MAX_QUERY_SCAN", 5):
            seen = []
            cursor = None
            for _ in range(4):
                report = self.page(expr, cursor)
                p = report["pagination"]
                self.assertFalse(p["scan_complete"])
                self.assertTrue(p["scan_limit_reached"])
                self.assertTrue(report["truncated"])
                self.assertEqual(report["scanned"], 5)
                seen.extend(r["sequence"] for r in report["results"])
                cursor = p["next_cursor"]
                if cursor is None:
                    self.assertEqual(p["status"], "scan-limit")
                    break
            self.assertEqual(seen, [5, 4, 3, 2, 1])

    def test_changed_nonmatching_row_invalidates_cursor_and_different_query_rejected(self):
        expr = 'events where severity = "warning" order by sequence limit 1'
        self.add({}, "warning")
        self.add({}, "info")
        self.add({}, "warning")
        token = self.page(expr)["pagination"]["next_cursor"]
        self.assertIsNotNone(token)
        with self.assertRaisesRegex(query.QueryError, "different query"):
            self.page(expr + " ", token)
        self.store.connection.execute("UPDATE events SET payload_json=? WHERE sequence=2", ('{"changed":true}',))
        with self.assertRaisesRegex(query.QueryError, "stale"):
            self.page(expr, token)

    def test_byte_budget_never_skips_an_oversized_middle_row(self):
        self.add({})
        self.add({"pad": "x" * 2048})
        self.add({})
        expr = "events order by sequence limit 3"
        first = self.page(expr, max_result_bytes=1024)
        self.assertEqual([r["sequence"] for r in first["results"]], [1])
        token = first["pagination"]["next_cursor"]
        blocked = self.page(expr, token, max_result_bytes=1024)
        self.assertEqual(blocked["count"], 0)
        self.assertEqual(blocked["pagination"]["status"], "byte-limit")
        self.assertIsNone(blocked["pagination"]["next_cursor"])
        resumed = self.page(expr, token, max_result_bytes=4096)
        self.assertEqual([r["sequence"] for r in resumed["results"]], [2, 3])
        self.assertEqual(resumed["pagination"]["status"], "complete")

    def test_malformed_and_noncanonical_cursor_rejected_without_scanning(self):
        for i in range(3):
            self.add({"i": i})
        expr = "events order by sequence limit 1"
        token = self.page(expr)["pagination"]["next_cursor"]
        bad_tokens = ("", "!!!", "A"* (query.MAX_PAGE_CURSOR_CHARS + 1), token + "=", token.replace("e", "x", 1))
        for bad in bad_tokens:
            with patch.object(query, "_rows", side_effect=AssertionError("unexpected scan")):
                with self.assertRaisesRegex(query.QueryError, "cursor"):
                    self.page(expr, bad)
        raw = json.loads(base64.urlsafe_b64decode(token))
        raw["rank"] = [1, (44.0).hex(), 0]
        forged = base64.urlsafe_b64encode(json.dumps(raw, separators=(",", ":"), sort_keys=True).encode()).decode()
        with self.assertRaisesRegex(query.QueryError, "stale"):
            self.page(expr, forged)

    def test_time_limit_cannot_issue_or_verify_cursor(self):
        for i in range(3):
            self.add({"i": i})
        expr = "events order by sequence limit 1"
        token = self.page(expr)["pagination"]["next_cursor"]
        with patch.object(query.time, "monotonic", side_effect=[0, 3, 3, 3]):
            first = self.page(expr)
        self.assertEqual(first["pagination"]["status"], "time-limit")
        self.assertIsNone(first["pagination"]["next_cursor"])
        self.assertIsNone(first["pagination"]["remaining_in_scan"])
        self.assertFalse(first["pagination"]["scan_complete"])
        with patch.object(query.time, "monotonic", side_effect=[0, 3, 3]):
            with self.assertRaisesRegex(query.QueryError, "could not be verified"):
                self.page(expr, token)

    def test_oversized_cursor_boundary_is_explicit_and_graph_stays_nonpaged(self):
        self.add({"sort": "x" * 30000})
        self.add({"sort": "z"})
        report = self.page("events order by payload.sort limit 1")
        self.assertEqual(report["pagination"]["status"], "cursor-limit")
        self.assertIsNone(report["pagination"]["next_cursor"])
        self.assertTrue(report["truncated"])
        with self.assertRaisesRegex(query.QueryError, "graph traversal"):
            self.page("entities traverse 1")
        self.assertNotIn("pagination", query.execute_query(self.store, "events limit 1"))

    def test_cli_json_first_and_continuation_pages(self):
        for i in range(4):
            self.add({"i": i})
        self.store.commit()
        expr = "events order by sequence limit 2"
        def call(extra):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                run(["session", "query", self.path, expr, "--json", *extra])
            return json.loads(out.getvalue())

        first = call(["--page"])
        token = first["pagination"]["next_cursor"]
        second = call(["--cursor", token])
        self.assertEqual([row["sequence"] for row in first["results"] + second["results"]], [1, 2, 3, 4])
        self.assertEqual(second["pagination"]["status"], "complete")

    def test_completed_scan_can_resume_after_output_budget_expires(self):
        for i in range(3):
            self.add({"i": i})
        expr = "events order by sequence limit 3"
        # start, scan pre-check, row-zero check, post-ranking, first
        # row serialization, second row serialization, elapsed_ms.
        with patch.object(query.time, "monotonic", side_effect=[0, 0, 0, 0, 0, 3, 3]):
            report = self.page(expr)
        p = report["pagination"]
        self.assertEqual(report["count"], 1)
        self.assertTrue(p["scan_complete"])
        self.assertTrue(p["time_limit_reached"])
        self.assertEqual(p["remaining_in_scan"], 2)
        resumed = self.page(expr, p["next_cursor"])
        self.assertEqual([x["sequence"] for x in resumed["results"]], [2, 3])

    def test_blob_text_affinity_changes_do_not_collide_in_scan_digest(self):
        self.add({}, "warning")
        self.add({}, "info")
        self.add({}, "warning")
        self.store.connection.execute("UPDATE events SET severity=? WHERE sequence=2", (b"example",))
        expression = """events where severity = "warning" or severity = "b'example'" order by sequence limit 1"""
        token = self.page(expression)["pagination"]["next_cursor"]
        self.assertIsNotNone(token)
        self.store.connection.execute("UPDATE events SET severity=? WHERE sequence=2", ("b'example'",))
        with self.assertRaisesRegex(query.QueryError, "stale"):
            self.page(expression, token)
