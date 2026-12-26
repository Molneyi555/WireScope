"""Public-metadata-only SARIF, with deliberately hostile synthetic findings."""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from wirescope import __version__
from wirescope.findings_export import (
    SARIF_EXPORT_PROFILE, SARIF_SCHEMA_URI, export_findings, findings_to_sarif, write_findings,
)
from wirescope.rules import builtin_rule_pack, list_builtin_packs
from wirescope.session import SessionStore


CANARY = "MUST-NOT-EXPORT-SYNTHETIC-CANARY"
PRIVATE_PATH = "/Users/demo/Private/" + CANARY
PRIVATE_URL = "https://example.invalid/" + CANARY + "?token=" + CANARY


def known_finding(pack_name="core", rule_id="dns-failure"):
    pack = builtin_rule_pack(pack_name)
    rule = next(r for r in pack["rules"] if r["id"] == rule_id)
    return {
        "pack_id": pack["id"], "pack_version": pack["version"], "rule_id": rule["id"],
        "title": rule["title"], "category": rule["category"], "explanation": rule["explanation"],
        "recommendation": rule["remediation"], "limitations": list(rule["limitations"]),
        "severity": rule["severity"],
        # Even matched rules may have hostile record-specific fields.
        "id": "fnd_" + CANARY, "entity_id": "entity_" + CANARY, "session_id": CANARY,
        "confidence": float("nan"), "status": CANARY,
        "evidence": [{"event_id": "evt_" + CANARY, "artifact_id": CANARY,
                      "source_index": -1, "uri": PRIVATE_URL, "path": PRIVATE_PATH, "startLine": 999}],
        "locations": [{"physicalLocation": {"artifactLocation": {"uri": PRIVATE_PATH}}}],
        "fingerprints": {"local": CANARY},
    }


def hostile_finding():
    return {
        **known_finding(),
        "pack_id": CANARY, "pack_version": CANARY, "rule_id": CANARY, "title": CANARY,
        "category": PRIVATE_PATH, "explanation": PRIVATE_URL, "recommendation": CANARY,
        "limitations": [CANARY], "severity": "warning",
    }


def sample_result():
    # Tests known, hostile, incompatible, malformed identity, and unknown level.
    wrong_version = {**known_finding(), "pack_version": CANARY}
    spoofed = {**known_finding(), "title": CANARY}
    malformed_id = {**hostile_finding(), "rule_id": {"url": PRIVATE_URL}, "severity": ["error", CANARY]}
    unknown_level = {**hostile_finding(), "severity": CANARY}
    return {
        "schema_version": 1, "session_id": CANARY, "truncated": False,
        "findings": [known_finding(), hostile_finding(), spoofed, wrong_version, malformed_id,
                     unknown_level, known_finding(rule_id="network-state-change")],
        "counts": {"total": CANARY}, "filters": {"statuses": [CANARY]},
    }


class SafeSARIFTests(unittest.TestCase):
    def assert_projection(self, payload):
        encoded = json.dumps(payload, allow_nan=False, sort_keys=True)
        for marker in (CANARY, PRIVATE_PATH, PRIVATE_URL, "file:///"):
            self.assertNotIn(marker, encoded)
        self.assertEqual(payload["$schema"], SARIF_SCHEMA_URI)
        self.assertEqual(payload["version"], "2.1.0")
        run = payload["runs"][0]
        self.assertEqual(run["tool"]["driver"]["version"], __version__)
        self.assertEqual(run["properties"]["wireScopeExportProfile"], SARIF_EXPORT_PROFILE)
        self.assertFalse(run["properties"]["wireScopeRuleExecutionVerified"])
        rules = run["tool"]["driver"]["rules"]
        self.assertEqual(len({rule["id"] for rule in rules}), len(rules))
        for item in run["results"]:
            self.assertEqual(item["ruleId"], rules[item["ruleIndex"]]["id"])
            self.assertTrue(item["message"]["text"])
            self.assertIn(item["level"], {"note", "warning", "error", "none"})
            self.assertEqual(item["kind"], "review" if item["level"] == "none" else "fail")
            for key in ("locations", "relatedLocations", "fingerprints", "partialFingerprints", "analysisTarget",
                        "webRequest", "webResponse", "codeFlows", "stacks"):
                self.assertNotIn(key, item)
            for key in ("evidence", "entity_id", "confidence", "status", "limitations"):
                self.assertNotIn(key, item["properties"])
        self.assertNotIn("automationDetails", run)

    def test_sarif_is_deterministic_and_does_not_copy_hostile_fields(self):
        result = sample_result()
        value = findings_to_sarif(result)
        self.assert_projection(value)
        reversed_result = {**result, "findings": list(reversed(result["findings"]))}
        self.assertEqual(value, findings_to_sarif(reversed_result))
        run = value["runs"][0]
        self.assertEqual(len(run["results"]), len(result["findings"]))
        # Same claimed ID/version with rewritten public text does not qualify.
        self.assertEqual(sum(r["ruleId"] == "wirescope.core/dns-failure@1.0.0" for r in run["results"]), 1)
        self.assertEqual(sum(r["ruleId"] == "wirescope.unmatched-local-finding" for r in run["results"]), 5)
        self.assertEqual(sum(r["kind"] == "review" for r in run["results"]), 2)
        notice = next(r for r in run["results"] if "network-state-change" in r["ruleId"])
        self.assertEqual(notice["level"], "note")
        self.assertEqual(notice["properties"]["wireScopeRecordedSeverity"], "notice")
        descriptor = run["tool"]["driver"]["rules"][notice["ruleIndex"]]
        self.assertEqual(descriptor["properties"]["wireScopeRulePackVersion"], "1.0.0")
        self.assertEqual(descriptor["defaultConfiguration"]["level"], "note")

    def test_all_installed_rule_descriptors_map_to_safe_static_severity(self):
        rows = [known_finding(entry["name"], rule["id"])
                for entry in list_builtin_packs()
                for rule in builtin_rule_pack(entry["name"])["rules"]]
        value = findings_to_sarif({"findings": rows})
        self.assert_projection(value)
        self.assertEqual(len(value["runs"][0]["results"]), len(rows))
        self.assertTrue(all(item["ruleId"] != "wirescope.unmatched-local-finding"
                            for item in value["runs"][0]["results"]))

    def test_invalid_input_rejected_without_echoing_identifiers_empty_valid(self):
        for result in ({"findings": CANARY}, {"findings": [CANARY]}, {"findings": [None]}, {}):
            with self.subTest(result=type(result.get("findings")).__name__):
                with self.assertRaises(ValueError) as raised:
                    findings_to_sarif(result)
                self.assertNotIn(CANARY, str(raised.exception))
        empty = findings_to_sarif({"findings": [], "truncated": CANARY, "schema_version": CANARY})
        self.assert_projection(empty)
        self.assertEqual(empty["runs"][0]["results"], [])
        self.assertEqual(empty["runs"][0]["tool"]["driver"]["rules"], [])
        self.assertNotIn("truncated", empty["runs"][0]["properties"])

    def test_cli_export_safe_private_json_unchanged_and_source_collisions_blocked(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            session = root / "fixture.wsdb"
            with SessionStore(str(session)) as store:
                sid = store.start_session()
                fields = hostile_finding()
                store.add_finding(
                    rule_id=fields["rule_id"], pack_id=fields["pack_id"], pack_version=fields["pack_version"],
                    title=fields["title"], category=fields["category"], severity=fields["severity"],
                    confidence=.9, evidence=fields["evidence"], limitations=fields["limitations"],
                    explanation=fields["explanation"], recommendation=fields["recommendation"], session_id=sid,
                )
                store.finish_session(sid)
            initial = hashlib.sha256(session.read_bytes()).hexdigest()
            result = export_findings(str(session))
            self.assertIn(CANARY, json.dumps(result))  # deliberately private, unchanged
            command = [sys.executable, "-m", "wirescope", "session", "findings", str(session), "--format", "sarif"]
            stdout = subprocess.run(command, capture_output=True, text=True, timeout=20)
            self.assertEqual(stdout.returncode, 0, stdout.stderr)
            self.assert_projection(json.loads(stdout.stdout))
            destination = root / "findings.sarif"
            exported = subprocess.run(command + ["-o", str(destination)], capture_output=True, text=True, timeout=20)
            self.assertEqual(exported.returncode, 0, exported.stderr)
            self.assert_projection(json.loads(destination.read_text()))
            self.assertEqual(destination.stat().st_mode & 0o777, 0o600)
            rejected = subprocess.run(command + ["-o", str(session)], capture_output=True, text=True, timeout=20)
            self.assertNotEqual(rejected.returncode, 0)
            self.assertIn("must not replace", rejected.stderr)
            self.assertEqual(hashlib.sha256(session.read_bytes()).hexdigest(), initial)
            hardlink = root / "alias.wsdb"
            os.link(session, hardlink)
            with self.assertRaisesRegex(ValueError, "must not replace"):
                write_findings(result, str(hardlink), output_format="sarif", source_path=str(session))
            rejected = subprocess.run(command + ["-o", str(hardlink)], capture_output=True, text=True, timeout=20)
            self.assertNotEqual(rejected.returncode, 0)
            self.assertEqual(hashlib.sha256(session.read_bytes()).hexdigest(), initial)
            self.assertEqual(hashlib.sha256(hardlink.read_bytes()).hexdigest(), initial)
