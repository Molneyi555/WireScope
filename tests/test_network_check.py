from __future__ import annotations

import unittest
from unittest import mock

from wirescope.diagnostics import guided_diagnose
from wirescope.models import Interface
from wirescope.network_check import build_network_check
from wirescope.quality import dns_probe, ping_probe


def adapter():
    value = mock.Mock()
    value.connections.return_value = []
    value.interfaces.return_value = [Interface(name="en0", status="active", ipv4=["192.0.2.2"])]
    value.routes.return_value = [{"destination": "default", "interface": "en0"}]
    value.dns_resolvers.return_value = [{"nameservers": ["192.0.2.1"]}]
    value.vpn_status.return_value = {"active": False, "warnings": []}
    value.proxy_config.return_value = {}
    value.native_network_quality.return_value = {"available": True}
    return value


def quality(failed=None, score=100):
    return {"score": score, **{
        stage: {"ok": stage != failed, "error": "fixture failure" if stage == failed else None}
        for stage in ("ping", "dns", "tls", "http")
    }}


class NetworkCheckTests(unittest.TestCase):
    def test_any_failed_stage_prevents_healthy_even_with_high_score(self):
        for stage in ("ping", "dns", "tls", "http"):
            with self.subTest(stage=stage), mock.patch(
                "wirescope.network_check.quality_report", return_value=quality(stage, score=85)
            ):
                result = build_network_check(adapter(), active=True)
                self.assertEqual(result["status"], "advisory")
                self.assertIn(f"active_{stage}_failed", {item["code"] for item in result["issues"]})

    def test_incomplete_active_results_cannot_be_healthy(self):
        for incomplete in ({}, {"score": 100}, {"score": 100, "dns": {"ok": "true"}}):
            with self.subTest(result=incomplete), mock.patch(
                "wirescope.network_check.quality_report", return_value=incomplete
            ):
                result = build_network_check(adapter(), active=True)
                self.assertEqual(result["status"], "advisory")

    def test_degraded_score_matches_guided_threshold(self):
        with mock.patch("wirescope.network_check.quality_report", return_value=quality(score=70)):
            result = build_network_check(adapter(), active=True)
            self.assertEqual(result["status"], "advisory")
            self.assertIn("active_quality_degraded", {item["code"] for item in result["issues"]})

    def test_failed_sensors_do_not_manufacture_an_outage(self):
        value = adapter()
        value.interfaces.side_effect = OSError("unavailable")
        value.routes.side_effect = OSError("unavailable")
        result = build_network_check(value)
        self.assertEqual(result["status"], "advisory")
        self.assertNotIn("no_active_network", {item["code"] for item in result["issues"]})
        guided = guided_diagnose(value, "connection-loss")
        self.assertEqual(guided["status"], "unknown")
        self.assertIsNone(guided["confidence"])

    def test_connection_failure_is_reflected_in_visibility(self):
        value = adapter()
        value.connections.side_effect = OSError("denied")
        self.assertFalse(build_network_check(value)["visibility"]["process_ownership"])

    def test_real_empty_path_is_still_an_error(self):
        value = adapter()
        value.interfaces.return_value = []
        value.routes.return_value = []
        self.assertEqual(build_network_check(value)["status"], "error")

    def test_active_exception_preserves_passive_report_and_unknown_diagnosis(self):
        with mock.patch("wirescope.network_check.quality_report", side_effect=OSError("probe unavailable")):
            result = build_network_check(adapter(), active=True)
            self.assertEqual(result["status"], "advisory")
            self.assertTrue(result["sensor_errors"])
            guided = guided_diagnose(adapter(), "slow-internet", active=True)
            self.assertEqual(guided["status"], "unknown")

    def test_guided_scenarios_use_relevant_stages(self):
        for scenario, stage in (("dns-problems", "dns"), ("site-unavailable", "http"), ("slow-internet", "tls")):
            with self.subTest(scenario=scenario), mock.patch(
                "wirescope.network_check.quality_report", return_value=quality(stage, score=85)
            ):
                self.assertEqual(guided_diagnose(adapter(), scenario, active=True)["status"], "attention")
        with mock.patch("wirescope.network_check.quality_report", return_value=quality("http", score=85)):
            self.assertEqual(guided_diagnose(adapter(), "dns-problems", active=True)["status"], "healthy")

    def test_passive_check_does_not_contact_external_hosts(self):
        with mock.patch("wirescope.network_check.quality_report") as probe:
            value = adapter()
            build_network_check(value)
            probe.assert_not_called()
            value.native_network_quality.assert_not_called()


class ProbeEvidenceTests(unittest.TestCase):
    def test_unrecognized_ping_output_is_not_a_pass(self):
        with mock.patch("wirescope.quality.run_command", return_value="unrecognized output"):
            result = ping_probe("192.0.2.1")
            self.assertFalse(result.ok)
            self.assertIsNotNone(result.error)

    def test_ping_measurements_are_retained(self):
        with mock.patch("wirescope.quality.run_command", return_value=(
            "5 packets transmitted, 5 packets received, 0.0% packet loss\n"
            "round-trip min/avg/max/stddev = 1.0/2.0/3.0/0.5 ms"
        )):
            result = ping_probe("192.0.2.1")
            self.assertTrue(result.ok)
            self.assertEqual(result.details["avg_ms"], 2.0)

    def test_empty_dns_answer_is_not_a_pass(self):
        with mock.patch("wirescope.quality.socket.getaddrinfo", return_value=[]):
            self.assertFalse(dns_probe("example.invalid").ok)

    def test_invalid_sample_counts_are_rejected_before_collection(self):
        for count in (0, -1, 21):
            with self.subTest(count=count), self.assertRaises(ValueError):
                ping_probe("192.0.2.1", count=count)
            with self.subTest(count=count), self.assertRaises(ValueError):
                dns_probe("example.invalid", attempts=count)
