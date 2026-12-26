from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from wirescope.findings_export import export_findings, findings_to_sarif, write_findings
from wirescope.importers import get_importer, list_importers
from wirescope.session import EventEnvelope, SessionStore, import_recording, verify_session
from wirescope.session_health import compact_session


class Version090Tests(unittest.TestCase):
    def test_findings_filter_sarif_and_private_output(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            session = root / "findings.wsdb"
            with SessionStore(str(session)) as store:
                session_id = store.start_session()
                store.add_finding(
                    rule_id="fixture-warning", pack_id="fixture", pack_version="1.0.0",
                    title="Fixture warning", category="reliability", severity="warning",
                    confidence=0.9, evidence=[{"event_id": "evt_fixture"}],
                    limitations=["fixture only"], explanation="A fixture warning was observed.",
                    recommendation="Review the fixture.", session_id=session_id,
                )
                store.add_finding(
                    rule_id="fixture-info", pack_id="fixture", pack_version="1.0.0",
                    title="Fixture info", category="reliability", severity="info",
                    confidence=0.8, evidence=[], limitations=[], explanation="Informational.",
                    recommendation="None.", session_id=session_id,
                )
                store.finish_session(session_id)
            result = export_findings(str(session), minimum_severity="warning")
            self.assertEqual(result["counts"]["selected"], 1)
            sarif = findings_to_sarif(result)
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertEqual(sarif["runs"][0]["results"][0]["level"], "warning")
            output = root / "findings.sarif"
            write_findings(result, str(output), output_format="sarif")
            self.assertEqual(output.stat().st_mode & 0o777, 0o600)
            self.assertEqual(json.loads(output.read_text())["version"], "2.1.0")

    def test_compaction_is_verified_copy_forward_and_preserves_source(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "source.wsdb"
            with SessionStore(str(source)) as store:
                session_id = store.start_session(forensic_chain=True)
                for index in range(50):
                    store.add_event(
                        EventEnvelope(event_type="fixture", source="fixture", payload={"index": index}),
                        session_id=session_id,
                    )
                store.finish_session(session_id)
            source_hash = hashlib.sha256(source.read_bytes()).hexdigest()
            destination = root / "compact.wsdb"
            result = compact_session(str(source), str(destination))
            self.assertTrue(result["source_unchanged"])
            self.assertEqual(hashlib.sha256(source.read_bytes()).hexdigest(), source_hash)
            self.assertTrue(result["verification"]["passed"])
            self.assertTrue(verify_session(str(destination))["passed"])
            with SessionStore(str(destination), read_only=True) as store:
                self.assertEqual(store.summary()["counts"]["events"], 50)

    def test_suricata_eve_importer_maps_flow_dns_tls_http_and_alert(self):
        self.assertIn("suricata-eve", {item["id"] for item in list_importers()})
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "capture.eve.jsonl"
            base = {
                "timestamp": "2026-01-01T00:00:00Z", "flow_id": 42,
                "src_ip": "192.0.2.10", "src_port": 51000,
                "dest_ip": "198.51.100.9", "dest_port": 443, "proto": "TCP",
            }
            records = [
                {**base, "event_type": "flow", "app_proto": "tls", "flow": {"state": "established"}},
                {**base, "event_type": "dns", "dns": {"id": 7, "rrname": "example.com", "rrtype": "A", "rdata": ["198.51.100.9"]}},
                {**base, "event_type": "tls", "tls": {"sni": "example.com", "version": "TLS 1.3"}},
                {**base, "event_type": "http", "http": {"hostname": "example.com", "url": "/", "http_method": "GET", "status": 200}},
                {**base, "event_type": "alert", "alert": {"signature_id": 1001, "signature": "Fixture alert", "category": "Test", "severity": 2}},
            ]
            source.write_text("".join(json.dumps(item) + "\n" for item in records), encoding="utf-8")
            importer = get_importer("suricata-eve")
            self.assertEqual(importer.validate(source)["records"], 5)
            destination = root / "eve.wsdb"
            result = import_recording(str(source), str(destination), importer_format="suricata-eve")
            self.assertEqual(result["imported_events"], 5)
            self.assertIn("not identify the owning local process", result["importer"]["visibility_limitations"][0])
            with SessionStore(str(destination), read_only=True) as store:
                entity_types = {item["entity_type"] for item in store.entities(limit=100)}
                relation_types = {item["relation"] for item in store.relations(limit=100)}
            self.assertTrue(
                {"connection", "dns_query", "domain", "ip", "tls", "http_request", "security_alert"}
                .issubset(entity_types)
            )
            self.assertIn("ALERT_OBSERVED_ON_CONNECTION", relation_types)
            self.assertNotIn("process", entity_types)

    def test_cli_findings_and_diff_checks_have_stable_exit_codes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            before = root / "before.wsdb"
            after = root / "after.wsdb"
            with SessionStore(str(before)) as store:
                session_id = store.start_session()
                store.add_finding(
                    rule_id="gate", pack_id="fixture", pack_version="1", title="Gate",
                    category="reliability", severity="warning", confidence=1.0,
                    evidence=[], limitations=[], explanation="Gate warning.",
                    recommendation="Review.", session_id=session_id,
                )
                store.finish_session(session_id)
            with SessionStore(str(after)) as store:
                session_id = store.start_session()
                store.upsert_entity("domain", "new.example", session_id=session_id)
                store.finish_session(session_id)
            base = [sys.executable, "-m", "wirescope"]
            warning_gate = subprocess.run(
                base + ["session", "findings", str(before), "--minimum-severity", "warning", "--check"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(warning_gate.returncode, 1)
            error_gate = subprocess.run(
                base + ["session", "findings", str(before), "--minimum-severity", "error", "--check"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(error_gate.returncode, 0)
            identical = subprocess.run(
                base + ["session", "diff", str(before), str(before), "--check"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(identical.returncode, 0)
            new_domain = subprocess.run(
                base + [
                    "session", "diff", str(before), str(after), "--check",
                    "--fail-on", "new-domains",
                ],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(new_domain.returncode, 1)
            changes = subprocess.run(
                base + ["session", "changes", str(before), str(after), "--json"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(changes.returncode, 0)
            self.assertEqual(json.loads(changes.stdout)["kind"], "wirescope-session-comparison")


if __name__ == "__main__":
    unittest.main()
