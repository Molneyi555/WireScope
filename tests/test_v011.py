from __future__ import annotations

import io
import json
import unittest

from wirescope.diagnostics import guided_diagnose
from wirescope.evidence import build_activity_stories, connection_groups, route_classification
from wirescope.live_stream import snapshot_record
from wirescope.models import Connection, Endpoint, Interface


def connection(host: str, *, path: str = "direct", process: str = "Safari", fd: str = "12") -> Connection:
    return Connection(
        process=process,
        pid=42,
        user="tester",
        fd=fd,
        family="IPv4",
        protocol="TCP",
        local=Endpoint("192.168.1.2", "51000"),
        remote=Endpoint(host, "443"),
        state="ESTABLISHED",
        path=path,
    )


class Adapter:
    def __init__(self, connections, vpn_active=False):
        self._connections = connections
        self._vpn_active = vpn_active

    def connections(self):
        return list(self._connections)

    def interfaces(self):
        return [Interface("en0", ["UP"], 1500, ["192.168.1.2"], [], "active")]

    def routes(self):
        return [{"destination": "default", "gateway": "192.168.1.1", "interface": "en0"}]

    def default_routes(self):
        return self.routes()

    def dns_resolvers(self):
        return [{"nameservers": ["192.168.1.1"]}]

    def vpn_status(self):
        return {
            "active": self._vpn_active,
            "full_tunnel_likely": False,
            "interfaces": [{"name": "utun4"}] if self._vpn_active else [],
            "warnings": [],
        }

    def proxy_config(self):
        return {}


class EvidenceModelTests(unittest.TestCase):
    def test_local_endpoints_never_become_vpn_bypass(self):
        vpn = {"active": True, "full_tunnel_likely": False}
        self.assertEqual(route_classification(connection("127.0.0.1"), vpn), "local")
        self.assertEqual(route_classification(connection("192.168.1.1"), vpn), "local")
        self.assertEqual(route_classification(connection("1.1.1.1", path="vpn-default"), vpn), "vpn")

    def test_groups_are_stable_and_deduplicate_presentation(self):
        values = [connection("1.1.1.1", fd="12"), connection("1.1.1.1", fd="13")]
        first = connection_groups(values)
        second = connection_groups(list(reversed(values)))
        self.assertEqual(len(first), 1)
        self.assertEqual(first[0]["connection_count"], 2)
        self.assertEqual(first[0]["id"], second[0]["id"])
        self.assertEqual(first[0]["connection_ids"], second[0]["connection_ids"])

    def test_activity_stories_group_related_events_not_unique_socket_ids(self):
        events = [
            {
                "event_id": "evt_1",
                "timestamp": "2026-01-01T00:00:00+00:00",
                "event_type": "connection.opened",
                "source": "live",
                "entity_id": "conn_unique_1",
                "payload": {"process": "Safari"},
                "severity": "info",
            },
            {
                "event_id": "evt_2",
                "timestamp": "2026-01-01T00:00:04+00:00",
                "event_type": "connection.closed",
                "source": "live",
                "entity_id": "conn_unique_2",
                "payload": {"process": "Safari"},
                "severity": "info",
            },
        ]
        stories = build_activity_stories(events)
        self.assertEqual(len(stories), 1)
        self.assertEqual(stories[0]["event_count"], 2)
        self.assertEqual(stories[0]["evidence_path"], ["evt_1", "evt_2"])

    def test_guided_diagnostics_fail_closed_without_probe(self):
        result = guided_diagnose(Adapter([connection("1.1.1.1")]), "slow-internet")
        self.assertEqual(result["schema_version"], 1)
        self.assertEqual(result["status"], "unknown")
        self.assertTrue(result["required_probe"]["active"])

    def test_vpn_bypass_uses_remote_direct_only(self):
        adapter = Adapter([connection("127.0.0.1"), connection("1.1.1.1")], vpn_active=True)
        result = guided_diagnose(adapter, "vpn-bypass")
        self.assertEqual(result["status"], "attention")
        groups = [item for item in result["evidence"] if item.get("classification")]
        self.assertEqual(len(groups), 1)
        self.assertEqual(groups[0]["endpoint"]["host"], "1.1.1.1")


if __name__ == "__main__":
    unittest.main()
