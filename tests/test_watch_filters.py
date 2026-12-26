from __future__ import annotations

import io
import json
import unittest
from contextlib import redirect_stdout, redirect_stderr
from dataclasses import replace
from unittest import mock

from wirescope import cli
from wirescope.models import Connection, Endpoint
from wirescope.macos import MacOSAdapter, CommandDiagnostic
from wirescope.watch import WatchFilters, run_watch, collect_watch_snapshot


def socket_row(process="Browser", host="203.0.113.8", port="443", *, pid=42,
               state="ESTABLISHED", protocol="TCP", path="direct", fd="9u", family="IPv4"):
    return Connection(process, pid, "fixture", fd, family, protocol,
                      Endpoint("192.0.2.1", "50000"), Endpoint(host, port) if host else None,
                      state, path)


class Adapter:
    def __init__(self, frames):
        self.frames = iter(frames)

    def connections(self):
        value = next(self.frames)
        if isinstance(value, Exception):
            raise value
        return value


def track(rows, **kwargs):
    return run_watch(Adapter(rows), duration=60, max_snapshots=len(rows),
                     monotonic=lambda: 0.0, sleep=lambda _: None, **kwargs)


class WatchFiltersTests(unittest.TestCase):
    def test_exact_or_within_fields_and_across_fields(self):
        rows = [socket_row(), socket_row("Browser Helper", fd="10u"),
                socket_row("Editor", fd="11u"), socket_row("Editor", port="80", fd="12u"),
                socket_row(protocol="UDP", fd="13u"), socket_row(host="203.0.114.8", fd="14u")]
        selected, error, truncated = collect_watch_snapshot(Adapter([rows]), filters=WatchFilters(
            processes=("browser", "EDITOR"), protocols=("tcp",), remote_ports=(443,),
            hosts=("203.0.113.0/24",), paths=("direct",)))
        self.assertIsNone(error)
        self.assertFalse(truncated)
        self.assertEqual([r["process"] for r in selected.values()], ["Browser", "Editor"])

    def test_host_exact_ip_cidr_and_observed_domain_no_resolution(self):
        rows = [socket_row(host="example.test"),
                socket_row(host="notexample.test", fd="10u"),
                socket_row(host="2001:0db8::8", fd="11u", family="IPv6"),
                socket_row(host="2001:db9::8", fd="12u", family="IPv6")]
        selected, _, _ = collect_watch_snapshot(Adapter([rows]), filters=WatchFilters(
            hosts=("EXAMPLE.TEST.", "2001:db8::/32")))
        self.assertEqual([r["remote_host"] for r in selected.values()], ["example.test", "2001:0db8::8"])

    def test_typed_remote_port_does_not_match_local_pid_or_missing_remote(self):
        rows = [socket_row(port="50000", pid=443), socket_row(host="", pid=443),
                socket_row(port="443", fd="10u")]
        selected, _, _ = collect_watch_snapshot(Adapter([rows]), remote_only=False,
            filters=WatchFilters(remote_ports=(443,)))
        self.assertEqual(list(selected.values())[0]["remote_port"], "443")
        self.assertEqual(len(selected), 1)
        local, _, _ = collect_watch_snapshot(Adapter([rows]), remote_only=False,
            filters=WatchFilters(local_ports=(50000,), pids=(443,)))
        self.assertEqual(len(local), 2)

    def test_legacy_terms_kept_or_and_typed_filters(self):
        rows = [socket_row("Browser"), socket_row("Editor", fd="10u"),
                socket_row("Agent", fd="11u"), socket_row("Browser", protocol="UDP", fd="12u")]
        result, _, _ = collect_watch_snapshot(Adapter([rows]), [":443", "browser"],
            filters=WatchFilters(protocols=("TCP",), processes=("browser", "editor")))
        self.assertEqual(len(result), 2)

    def test_invalid_filter_fails_before_sensor(self):
        for opts in ({"hosts": ("https://example.test/a",)}, {"hosts": ("203.0.113.0/99",)},
                     {"remote_ports": (65536,)}, {"remote_ports": (True,)},
                     {"pids": (0,)}, {"protocols": ("QUIC",)}, {"paths": ("fake",)},
                     {"processes": (" ",)}):
            with self.subTest(opts=opts), self.assertRaises(ValueError):
                WatchFilters(**opts)

    def test_state_filter_exit_is_not_socket_disappearance(self):
        start = socket_row()
        result = track([[start], [replace(start, state="CLOSE_WAIT")]],
                       filters=WatchFilters(states=("ESTABLISHED",)))
        self.assertEqual(result["summary"]["closed"], 0)
        self.assertEqual(result["summary"]["left_filter"], 1)
        self.assertEqual(result["events"][0]["code"], "watch-match-left-filter")

    def test_cap_disappearance_is_uncertain_until_new_baseline(self):
        a, b = socket_row(), socket_row("Editor", fd="10u")
        result = track([[a], [b, a], [b], []], max_connections=1)
        self.assertEqual(result["summary"]["closed"], 1)
        self.assertEqual(result["summary"]["opened"], 0)
        self.assertEqual(result["summary"]["incomplete_snapshots"], 1)
        self.assertEqual([e["code"] for e in result["events"]],
                         ["watch-connection-limit-reached", "watch-visibility-restored", "watch-match-closed"])

    def test_sensor_loss_recovery_rebaselines_and_final_failure_is_unknown(self):
        a, b = socket_row(), socket_row("Editor", fd="10u")
        result = track([[a], RuntimeError("PRIVATE SECRET"), [b], RuntimeError("PRIVATE SECRET")])
        self.assertEqual(result["summary"]["closed"], 0)
        self.assertEqual(result["summary"]["opened"], 0)
        self.assertIsNone(result["summary"]["current_matches"])
        self.assertEqual(result["summary"]["current_status"], "unavailable")
        self.assertEqual(result["current"], [])
        self.assertNotIn("PRIVATE SECRET", json.dumps(result))

    def test_mac_sensor_ambiguous_exit_and_parse_errors_are_partial(self):
        header = "COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME\n"
        row = "Browser 42 test 9u IPv4 0x0 0t0 TCP 192.0.2.1:50000->203.0.113.8:443 (ESTABLISHED)\n"
        class FakeMac(MacOSAdapter):
            def __init__(self, raw, rc=0, warning=None):
                super().__init__()
                self.raw, self.rc, self.warning = raw, rc, warning
            def default_routes(self):
                return []
            def _run(self, spec):
                self._command_diagnostics.append(CommandDiagnostic(
                    spec.name, spec.argv, True, self.rc, 0.0, spec.valid_returncodes,
                    warning_kind=self.warning))
                return self.raw
        for raw, rc, warning in ((header+row+"corrupt\n", 0, None),
                                  ("", 1, None), (header+row, 0, "permission-denied")):
            with self.subTest(rc=rc, warning=warning, raw=raw[:12]):
                result = run_watch(FakeMac(raw, rc, warning), duration=0)
                self.assertEqual(result["summary"]["current_status"], "partial")
                self.assertEqual(result["summary"]["incomplete_snapshots"], 1)
        result = run_watch(FakeMac(header+row), duration=0)
        self.assertEqual(result["summary"]["current_status"], "visible")

    def test_cap_exactly_full_and_repeated_key_do_not_create_false_truncation(self):
        a = socket_row()
        result = track([[a, a]], max_connections=1)
        self.assertEqual(result["summary"]["current_status"], "visible")
        self.assertFalse(result["truncated"])
        result = track([[a, replace(a, state="CLOSE_WAIT")]], max_connections=1)
        self.assertEqual(result["summary"]["current_status"], "partial")
        self.assertFalse(result["summary"]["current_matches_is_lower_bound"])

    def test_counts_survive_event_limit(self):
        a, b = socket_row(), socket_row("Editor", fd="10u")
        result = track([[a], [b], []], max_events=1)
        self.assertEqual(result["summary"]["opened"], 1)
        self.assertEqual(result["summary"]["closed"], 2)
        self.assertEqual(result["summary"]["dropped_events"], 2)
        self.assertEqual(len(result["events"]), 1)

    def test_saved_group_is_combined_with_typed_filter(self):
        from wirescope.watchlist import add_watch_terms, empty_watchlist
        saved, _, _ = add_watch_terms(empty_watchlist(), ["Browser", "Editor"])
        parsed = cli.build_parser({}).parse_args(["watch", "--saved", "--protocol", "TCP", "--duration", "0", "--json"])
        parsed.language = "en"
        stdout = io.StringIO()
        with mock.patch.object(cli, "load_watchlist", return_value=(saved, [])), redirect_stdout(stdout):
            self.assertEqual(cli.command_watch(parsed, Adapter([[
                socket_row(), socket_row("Editor", protocol="UDP", fd="10u"),
                socket_row("Agent", fd="11u")
            ]])), 0)
        report = json.loads(stdout.getvalue())
        self.assertEqual(report["summary"]["current_matches"], 1)
        self.assertTrue(report["scope"]["saved_watchlist"])

    def test_invalid_cli_demo_options_fail_before_any_sensor_or_config(self):
        for opts in (["--saved"], ["--port", "0"], ["--host", "bad/url"], ["--duration", "10"]):
            with self.subTest(opts=opts), mock.patch.object(cli, "MacOSAdapter", side_effect=AssertionError), \
                 mock.patch.object(cli, "load_config", side_effect=AssertionError), \
                 mock.patch.object(cli, "load_watchlist", side_effect=AssertionError), \
                 redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as caught:
                cli.main(["watch", "--demo"] + opts)
            self.assertEqual(caught.exception.code, 2)

    def test_demo_is_deterministic_without_adapter_config_or_watchlist(self):
        command = ["watch", "--demo", "--process", "Browser", "--process", "Editor",
                   "--protocol", "TCP", "--port", "443", "--json"]
        results = []
        for _ in range(2):
            stdout = io.StringIO()
            with mock.patch.object(cli, "MacOSAdapter", side_effect=AssertionError("live sensor")), \
                 mock.patch.object(cli, "load_config", side_effect=AssertionError("config")), \
                 mock.patch.object(cli, "load_watchlist", side_effect=AssertionError("watchlist")), \
                 redirect_stdout(stdout), self.assertRaises(SystemExit) as caught:
                cli.main(command)
            self.assertEqual(caught.exception.code, 0)
            results.append(stdout.getvalue())
        self.assertEqual(*results)
        report = json.loads(results[0])
        self.assertTrue(report["scope"]["synthetic"])
        self.assertEqual(report["schema_version"], 2)
        self.assertTrue(all(event["synthetic"] for event in report["events"]))
        for name in ("opened", "closed", "changed"):
            self.assertGreater(report["summary"][name], 0)
        self.assertGreater(report["summary"]["sensor_errors"], 0)


if __name__ == "__main__":
    unittest.main()
