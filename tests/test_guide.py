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

from wirescope.cli import command_check, command_guide
from wirescope.guide import build_guide, format_guide
from wirescope.models import Connection, Endpoint, Interface


class PassiveAdapter:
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
                path="default",
            )
        ]

    def interfaces(self):
        return [Interface(name="en0", status="active", mtu=1500, ipv4=["192.0.2.2"])]

    def routes(self):
        return [{"destination": "default", "gateway": "192.0.2.1", "interface": "en0"}]

    def dns_resolvers(self):
        return [{"id": 1, "nameservers": ["1.1.1.1"]}]

    def vpn_status(self):
        return {"active": False, "interfaces": [], "warnings": []}

    def proxy_config(self):
        return {}


class GuideTests(unittest.TestCase):
    def test_catalog_is_task_first_versioned_and_filterable(self):
        report = build_guide()
        self.assertEqual(report["schema_version"], 1)
        self.assertEqual(report["kind"], "wirescope-guide")
        self.assertGreaterEqual(report["task_count"], 10)
        self.assertTrue(report["safety"]["active_network_is_explicit"])
        self.assertNotIn("tags", report["tasks"][0])

        vpn = build_guide("vpn")
        self.assertGreaterEqual(vpn["task_count"], 1)
        self.assertTrue(all("vpn" in (item["id"] + item["title"] + item["description"]).lower() for item in vpn["tasks"]))
        self.assertGreaterEqual(build_guide("диагностика")["task_count"], 1)
        self.assertEqual(build_guide("отчёт")["tasks"][0]["id"], "share-report")
        shared = build_guide("shared")
        self.assertEqual(shared["tasks"][0]["id"], "shared-watchlist")
        self.assertIn("watch --saved", shared["tasks"][0]["command"])

    def test_human_guide_supports_russian_and_json(self):
        russian = format_guide(build_guide("share"), "ru")
        self.assertIn("ПЕРЕДАЧА", russian)
        self.assertIn("wirescope session report", russian)
        self.assertIn("очищенный HTML для передачи", russian)
        self.assertNotIn("local-read", russian)

        output = io.StringIO()
        with redirect_stdout(output):
            command_guide(argparse.Namespace(topic="ci", json=True, language="en"))
        payload = json.loads(output.getvalue())
        self.assertEqual(payload["kind"], "wirescope-guide")
        self.assertGreater(payload["task_count"], 0)

    def test_check_can_save_a_private_machine_readable_artifact(self):
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / "health.json"
            args = argparse.Namespace(
                active=False,
                host="1.1.1.1",
                domain="example.com",
                count=1,
                max_runtime=5,
                output=str(destination),
                json=True,
                language="en",
            )
            output = io.StringIO()
            with redirect_stdout(output):
                self.assertEqual(command_check(args, PassiveAdapter()), 0)
            self.assertEqual(json.loads(output.getvalue())["kind"], "wirescope-network-check")
            self.assertEqual(json.loads(destination.read_text(encoding="utf-8"))["status"], "visible")
            mode = stat.S_IMODE(os.stat(destination).st_mode)
            self.assertEqual(mode & 0o077, 0)


if __name__ == "__main__":
    unittest.main()
