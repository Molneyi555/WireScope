from __future__ import annotations

import argparse
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest import mock

from wirescope.cli import build_parser, command_status
from wirescope.models import Connection, Endpoint, Interface
from wirescope.status import StatusCollector, format_status_details, format_status_metric
from wirescope.watchlist import add_watch_terms, empty_watchlist


class FakeClock:
    def __init__(self) -> None:
        self.value = 100.0

    def __call__(self) -> float:
        return self.value

    def advance(self, seconds: float) -> None:
        self.value += seconds


class StatusAdapter:
    def __init__(self) -> None:
        self.counter_read = 0

    def connections(self):
        return [
            Connection(
                process="Browser",
                pid=42,
                user="tester",
                fd="9u",
                family="IPv4",
                protocol="TCP",
                local=Endpoint("127.0.0.1", "50000"),
                remote=Endpoint("203.0.113.10", "443"),
                state="ESTABLISHED",
                path="vpn-default",
            ),
            Connection(
                process="LocalServer",
                pid=43,
                user="tester",
                fd="7u",
                family="IPv4",
                protocol="TCP",
                local=Endpoint("127.0.0.1", "8080"),
                remote=None,
                state="LISTEN",
                path="loopback",
            ),
        ]

    def interfaces(self):
        return [Interface(name="en0", status="active", mtu=1500)]

    def routes(self):
        return [{"destination": "default", "gateway": "192.0.2.1", "interface": "en0"}]

    def dns_resolvers(self):
        return [{"id": 1, "nameservers": ["1.1.1.1"]}]

    def vpn_status(self):
        return {"active": True, "warnings": []}

    def interface_counters(self):
        self.counter_read += 1
        if self.counter_read == 1:
            return {"en0": {"rx_bytes": 1_000, "tx_bytes": 500}}
        return {"en0": {"rx_bytes": 5_000, "tx_bytes": 1_500}}


def watchlist_fixture():
    document, _added, _duplicates = add_watch_terms(empty_watchlist(), ["Browser"])
    document, _added, _duplicates = add_watch_terms(document, [":8080"], enabled=False)
    return document, []


class StatusTests(unittest.TestCase):
    def test_status_is_passive_aggregate_and_derives_rates(self):
        clock = FakeClock()
        collector = StatusCollector(
            StatusAdapter(),
            watchlist_loader=watchlist_fixture,
            monotonic=clock,
        )
        collector.prime_rates()
        clock.advance(2.0)
        report = collector.collect()

        self.assertEqual(report["kind"], "wirescope-status")
        self.assertEqual(report["status"], "connected")
        self.assertEqual(report["summary"]["connections"], 2)
        self.assertEqual(report["summary"]["remote_connections"], 1)
        self.assertEqual(report["summary"]["applications"], 1)
        self.assertEqual(report["summary"]["watch_rules"], 1)
        self.assertEqual(report["summary"]["watch_matches"], 1)
        self.assertEqual(report["summary"]["rx_bytes_per_second"], 2_000.0)
        self.assertEqual(report["summary"]["tx_bytes_per_second"], 500.0)
        self.assertTrue(report["summary"]["rates_available"])
        self.assertTrue(report["visibility"]["passive_only"])
        self.assertFalse(report["visibility"]["active_probes"])

        encoded = json.dumps(report)
        self.assertNotIn("Browser", encoded)
        self.assertNotIn("203.0.113.10", encoded)
        self.assertIn("↓ 2.00 KB/s", format_status_metric(report, "traffic"))
        self.assertIn("VPN ON", format_status_metric(report, "all"))

    def test_sensor_failure_is_partial_without_leaking_the_error_message(self):
        class PartialAdapter(StatusAdapter):
            def connections(self):
                raise RuntimeError("private /Users/example path and 203.0.113.9")

        report = StatusCollector(
            PartialAdapter(),
            watchlist_loader=watchlist_fixture,
        ).collect()
        self.assertEqual(report["status"], "partial")
        encoded = json.dumps(report)
        self.assertNotIn("/Users/example", encoded)
        self.assertNotIn("203.0.113.9", encoded)
        self.assertEqual(report["sensor_errors"][0]["sensor"], "connections")

    def test_russian_details_and_metric_parser_are_available(self):
        report = StatusCollector(
            StatusAdapter(),
            watchlist_loader=watchlist_fixture,
        ).collect()
        details = format_status_details(report, "ru")
        self.assertIn("быстрый пассивный статус", details)
        self.assertIn("внешние проверки не запускались", details)

        parsed = build_parser({}).parse_args(["glance", "--metric", "warnings"])
        self.assertEqual(parsed.command, "glance")
        self.assertEqual(parsed.metric, "warnings")

    def test_cli_can_emit_one_json_status_contract(self):
        args = argparse.Namespace(
            watch=False,
            interval=1.0,
            sample=0.0,
            duration=0.0,
            metric="all",
            details=False,
            check=False,
            json=True,
            json_stream=False,
            language="en",
        )
        output = io.StringIO()
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "watchlist.json")
            with mock.patch.dict(os.environ, {"WIRESCOPE_WATCHLIST": path}):
                with redirect_stdout(output):
                    self.assertEqual(command_status(args, StatusAdapter()), 0)
        self.assertEqual(json.loads(output.getvalue())["kind"], "wirescope-status")


if __name__ == "__main__":
    unittest.main()
