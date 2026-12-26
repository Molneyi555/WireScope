from __future__ import annotations

import io
import json
import os
import unittest
from unittest import mock

from wirescope.i18n import resolve_language, set_language, tr
from wirescope.live_stream import stream_live
from wirescope.models import Connection, Endpoint, Interface
from wirescope.network_check import build_network_check


class LiveAdapter:
    def __init__(self, connection_count: int = 2) -> None:
        self.connection_count = connection_count
        self.active_calls = 0
        self.connection_calls = 0

    def connections(self):
        self.connection_calls += 1
        values = [
            Connection(
                process=f"Browser-{index}", pid=100 + index, user="fixture", fd=str(index),
                family="IPv4", protocol="TCP", local=Endpoint("127.0.0.1", str(5000 + index)),
                remote=Endpoint("203.0.113.10", "443"), state="ESTABLISHED", path="default",
            )
            for index in range(self.connection_count)
        ]
        return [] if self.connection_calls == 1 else values

    def interface_counters(self):
        return {"en0": {"rx_bytes": 1024, "tx_bytes": 512}}

    def interfaces(self):
        return [Interface(name="en0", status="active", mtu=1500, ipv4=["192.0.2.2"])]

    def routes(self):
        return [{"destination": "default", "gateway": "192.0.2.1", "interface": "en0"}]

    def dns_resolvers(self):
        return [{"id": 1, "nameservers": ["1.1.1.1"]}]

    def vpn_status(self):
        return {"active": False, "interfaces": [], "warnings": []}

    def proxy_config(self):
        return {"HTTPEnable": 0}

    def capabilities(self):
        return {"schema_version": 1, "capabilities": {"connections": {"available": True}}}

    def command_diagnostics(self):
        return []

    def parser_diagnostics(self):
        return []

    def native_network_quality(self, max_runtime=20):
        self.active_calls += 1
        return {"available": True, "responsiveness": 100, "runtime": max_runtime}


class Version010Tests(unittest.TestCase):
    def tearDown(self):
        set_language("en")

    def test_live_stream_schema_sequence_bounds_and_event_envelope(self):
        output = io.StringIO()
        stream_live(
            LiveAdapter(connection_count=4), output=output, interval=0.25,
            max_snapshots=2, max_connections=1, max_events=20, max_frame_bytes=16_384,
        )
        records = [json.loads(line) for line in output.getvalue().splitlines()]
        self.assertEqual(records[0]["kind"], "hello")
        self.assertEqual(records[-1]["kind"], "end")
        self.assertEqual([item["sequence"] for item in records], list(range(1, len(records) + 1)))
        self.assertTrue(all(item["schema_version"] == 1 for item in records))
        snapshots = [item for item in records if item["kind"] == "snapshot"]
        self.assertEqual(len(snapshots), 2)
        self.assertEqual(max(len(item["connections"]) for item in snapshots), 1)
        self.assertTrue(any(item["truncated"] for item in snapshots))
        self.assertTrue(all(len(line.encode("utf-8")) <= 16_384 for line in output.getvalue().splitlines()))
        events = [item for item in records if item["kind"] == "event"]
        self.assertTrue(events)
        self.assertTrue(all(item["event"]["schema_version"] == 2 for item in events))

    def test_passive_check_never_runs_active_network_probe(self):
        adapter = LiveAdapter()
        result = build_network_check(adapter, active=False)
        self.assertEqual(result["status"], "visible")
        self.assertIsNone(result["active_results"])
        self.assertEqual(adapter.active_calls, 0)
        with mock.patch("wirescope.network_check.quality_report", return_value={
            "score": 100, **{stage: {"ok": True} for stage in ("ping", "dns", "tls", "http")},
        }):
            active = build_network_check(adapter, active=True)
        self.assertNotEqual(active["status"], "visible")
        self.assertIsNotNone(active["active_results"])
        self.assertEqual(adapter.active_calls, 1)

    def test_language_precedence_and_machine_values_remain_english(self):
        with mock.patch.dict(os.environ, {"WIRESCOPE_LANGUAGE": "ru"}, clear=False):
            self.assertEqual(resolve_language(), "ru")
        self.assertEqual(resolve_language("en"), "en")
        set_language("ru")
        self.assertEqual(tr("Show this help message and exit."), "Показать справку и выйти.")
        result = build_network_check(LiveAdapter(), active=False)
        self.assertEqual(result["kind"], "wirescope-network-check")
        self.assertEqual(result["status"], "visible")


if __name__ == "__main__":
    unittest.main()
