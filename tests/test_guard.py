from __future__ import annotations

import unittest

from wirescope.guard import _diff_events, run_guard
from wirescope.models import Connection, Endpoint


def snapshot(*, endpoint: str = "", listener: bool = False, dns=("192.0.2.53",), vpn=(False, False, ()), direct=()):
    remote = {}
    if endpoint:
        remote["endpoint"] = {
            "key": "endpoint",
            "label": f"Safari → {endpoint}",
            "process": "Safari",
            "endpoint": endpoint,
            "classification": "direct",
        }
    listeners = {"Safari:8080": {"process": "Safari", "port": "8080"}} if listener else {}
    return {
        "remote": remote,
        "applications": {"Safari"} if endpoint else set(),
        "listeners": listeners,
        "dns": dns,
        "routes": ("default|192.0.2.1|en0|UGSc",),
        "vpn": vpn,
        "direct": {key: remote[key] for key in direct if key in remote},
        "status": {"vpn_active": vpn[0], "full_tunnel_likely": vpn[1], "remote_connections": len(remote)},
    }


class Adapter:
    def connections(self):
        return []

    def interfaces(self):
        return []

    def routes(self):
        return []

    def dns_resolvers(self):
        return []

    def vpn_status(self):
        return {"active": False, "full_tunnel_likely": False, "interfaces": []}


class BrokenAdapter(Adapter):
    def connections(self):
        raise RuntimeError("permission denied")


class GuardTests(unittest.TestCase):
    def test_diff_reports_security_relevant_changes(self):
        previous = snapshot()
        current = snapshot(
            endpoint="198.51.100.10:443",
            listener=True,
            dns=("198.51.100.53",),
            vpn=(True, True, ("utun4",)),
            direct=("endpoint",),
        )
        events = _diff_events(previous, current)
        codes = {item["code"] for item in events}
        self.assertTrue({"new-remote-endpoint", "new-public-listener", "dns-changed", "vpn-state-changed"}.issubset(codes))

    def test_one_snapshot_is_passive_and_bounded(self):
        result = run_guard(Adapter(), duration=0)
        self.assertEqual(result["kind"], "wirescope-guard-report")
        self.assertEqual(result["summary"]["snapshots"], 1)
        self.assertTrue(result["scope"]["passive_only"])
        self.assertFalse(result["scope"]["blocks_traffic"])

    def test_sensor_errors_are_visible(self):
        result = run_guard(BrokenAdapter(), duration=0)
        self.assertEqual(result["events"][0]["code"], "sensor-unavailable")
        self.assertEqual(result["events"][0]["severity"], "warning")


if __name__ == "__main__":
    unittest.main()
