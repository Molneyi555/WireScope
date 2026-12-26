from __future__ import annotations

import argparse
import io
import json
import os
import stat
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from wirescope.cli import build_parser, command_watch
from wirescope.models import Connection, Endpoint
from wirescope.watch import collect_watch_snapshot, diff_watch_snapshots, run_watch
from wirescope.watchlist import add_watch_terms, empty_watchlist, write_watchlist


def connection(process: str, host: str, port: str = "443", state: str = "ESTABLISHED") -> Connection:
    return Connection(
        process=process,
        pid=42,
        user="tester",
        fd="9u",
        family="IPv4",
        protocol="TCP",
        local=Endpoint("127.0.0.1", "50000"),
        remote=Endpoint(host, port),
        state=state,
        path="default",
    )


class Adapter:
    def __init__(self, snapshots):
        self.snapshots = list(snapshots)
        self.index = 0

    def connections(self):
        value = self.snapshots[min(self.index, len(self.snapshots) - 1)]
        self.index += 1
        return value


class FailingAdapter(Adapter):
    def connections(self):
        value = self.snapshots[min(self.index, len(self.snapshots) - 1)]
        self.index += 1
        if isinstance(value, Exception):
            raise value
        return value


class AlwaysFailingAdapter:
    def connections(self):
        raise RuntimeError("sensor unavailable")


class WatchTests(unittest.TestCase):
    def test_snapshot_filters_case_insensitively_and_defaults_to_remote(self):
        adapter = Adapter([[connection("Browser", "203.0.113.8"), connection("Agent", "198.51.100.5")]])
        snapshot, error, truncated = collect_watch_snapshot(adapter, ["browser"])
        self.assertIsNone(error)
        self.assertFalse(truncated)
        self.assertEqual([item["process"] for item in snapshot.values()], ["Browser"])

    def test_diff_and_report_keep_opened_and_closed_matches_bounded(self):
        before, _, _ = collect_watch_snapshot(Adapter([[connection("Browser", "203.0.113.8")]]))
        after, _, _ = collect_watch_snapshot(Adapter([[connection("Browser", "198.51.100.7")]]))
        self.assertEqual([event["code"] for event in diff_watch_snapshots(before, after)], [
            "watch-match-opened", "watch-match-closed"
        ])

        stable_before, _, _ = collect_watch_snapshot(Adapter([[
            connection("Browser", "203.0.113.8", state="ESTABLISHED")
        ]]))
        stable_after, _, _ = collect_watch_snapshot(Adapter([[
            connection("Browser", "203.0.113.8", state="CLOSE_WAIT")
        ]]))
        changed = diff_watch_snapshots(stable_before, stable_after)
        self.assertEqual([event["code"] for event in changed], ["watch-match-changed"])
        self.assertEqual(changed[0]["observed"]["changes"][0]["changed_fields"], ["state"])

        adapter = Adapter([
            [connection("Browser", "203.0.113.8")],
            [connection("Browser", "198.51.100.7")],
        ])
        report = run_watch(
            adapter,
            matches=["Browser"],
            duration=60,
            max_snapshots=2,
            sleep=lambda _seconds: None,
            monotonic=lambda: 0,
        )
        self.assertEqual(report["summary"]["opened"], 1)
        self.assertEqual(report["summary"]["closed"], 1)
        self.assertTrue(report["scope"]["passive_only"])

    def test_cli_parser_and_private_output(self):
        parsed = build_parser({}).parse_args(["watch", "--match", "Browser", "--duration", "0"])
        self.assertEqual(parsed.command, "watch")
        self.assertEqual(parsed.matches, ["Browser"])
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / "watch.json"
            args = argparse.Namespace(
                matches=["Browser"], duration=0.0, interval=1.0, include_local=False,
                max_events=20, max_connections=50, json=True, json_stream=False,
                output=str(destination), language="en",
            )
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                command_watch(args, Adapter([[connection("Browser", "203.0.113.8")]]))
            self.assertEqual(json.loads(stdout.getvalue())["kind"], "wirescope-watch-report")
            self.assertEqual(json.loads(destination.read_text(encoding="utf-8"))["summary"]["current_matches"], 1)
            self.assertEqual(stat.S_IMODE(os.stat(destination).st_mode) & 0o077, 0)

    def test_sensor_failure_does_not_invent_closed_connections(self):
        adapter = FailingAdapter([
            [connection("Browser", "203.0.113.8")],
            RuntimeError("temporary sensor failure"),
            [connection("Browser", "203.0.113.8")],
        ])
        report = run_watch(
            adapter,
            duration=60,
            max_snapshots=3,
            sleep=lambda _seconds: None,
            monotonic=lambda: 0,
        )
        self.assertEqual(report["summary"]["closed"], 0)
        self.assertEqual(report["summary"]["current_matches"], 1)
        self.assertEqual(
            [event["code"] for event in report["events"]],
            ["watch-sensor-unavailable", "watch-sensor-restored"],
        )
        self.assertFalse(report["truncated"])

    def test_connection_limit_is_reported_as_a_lower_bound(self):
        report = run_watch(
            Adapter([[
                connection("Browser", "203.0.113.8"),
                connection("Browser", "198.51.100.7"),
            ]]),
            duration=0,
            max_connections=1,
        )
        self.assertEqual(report["summary"]["current_matches"], 1)
        self.assertTrue(report["summary"]["current_matches_is_lower_bound"])
        self.assertTrue(report["truncated"])
        self.assertTrue(report["truncation"]["connection_limit_reached"])
        self.assertEqual(report["events"][0]["code"], "watch-connection-limit-reached")

    def test_watch_fails_closed_when_no_snapshot_was_available(self):
        args = argparse.Namespace(
            matches=[], duration=0.0, interval=1.0, include_local=False,
            max_events=20, max_connections=50, json=True, json_stream=False,
            output=None, language="en",
        )
        with redirect_stdout(io.StringIO()):
            self.assertEqual(command_watch(args, AlwaysFailingAdapter()), 1)

    def test_human_watch_summary_is_localized_in_russian(self):
        args = argparse.Namespace(
            matches=["nothing"], duration=0.0, interval=1.0, include_local=False,
            max_events=20, max_connections=50, json=False, json_stream=False,
            output=None, language="ru",
        )
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            command_watch(args, Adapter([[connection("Browser", "203.0.113.8")]]))
        self.assertIn("1 снимок", stdout.getvalue())
        self.assertIn("Только пассивное наблюдение", stdout.getvalue())
        self.assertNotIn("No matching connection", stdout.getvalue())

    def test_saved_watchlist_rules_are_used_by_watch(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "watchlist.json"
            watchlist, _added, _duplicates = add_watch_terms(empty_watchlist(), ["Browser"])
            write_watchlist(watchlist, path)
            args = argparse.Namespace(
                matches=[], saved=True, duration=0.0, interval=1.0, include_local=False,
                max_events=20, max_connections=50, json=True, json_stream=False,
                output=None, language="en",
            )
            stdout = io.StringIO()
            with mock.patch.dict(os.environ, {"WIRESCOPE_WATCHLIST": str(path)}), redirect_stdout(stdout):
                self.assertEqual(
                    command_watch(args, Adapter([[connection("Browser", "203.0.113.8")]])),
                    0,
                )
            report = json.loads(stdout.getvalue())
            self.assertTrue(report["scope"]["saved_watchlist"])
            self.assertEqual(report["summary"]["current_matches"], 1)


if __name__ == "__main__":
    unittest.main()
