"""Relationship proof UI uses only persisted evidence, not inferred clocks or IDs."""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from wirescope.redact import RedactionRules
from wirescope.session import EventEnvelope, SessionStore
from wirescope.session_report import generate_session_html
from tests.test_session_report_paged_views import _DOM


def make_relation_fixture(path: Path) -> None:
    source = path.with_suffix(".jsonl")
    source.write_text('{"synthetic":true}\n')
    with SessionStore(str(path)) as store:
        sid = store.start_session(title="Synthetic relationship rationale")
        artifact = store.register_artifact(str(source), source_type="jsonl", session_id=sid)
        aid = artifact["id"]
        one = store.upsert_entity("process", "one", label="Demo application", session_id=sid)
        two = store.upsert_entity("connection", "two", label="Demo socket", session_id=sid)
        three = store.upsert_entity("http_request", "three", label="Demo request", session_id=sid)
        four = store.upsert_entity("route", "four", label="Demo route", session_id=sid)
        five = store.upsert_entity("interface", "five", label="Demo interface", session_id=sid)

        def add(source_index, entity_id, clock, timestamp):
            seq = store.add_event(EventEnvelope(
                event_type="connection.opened", source="fixture",
                payload={"clock": clock, "synthetic": True}, timestamp=timestamp,
                entity_id=entity_id, artifact_id=aid, source_index=source_index,
            ), session_id=sid)
            return store.connection.execute("SELECT event_id FROM events WHERE sequence=?", (seq,)).fetchone()[0]

        good = add(1, one, {"normalization": "source-timezone", "timestamp_is_event_time": True,
                             "wall_time_utc": "2025-01-02T04:05:00Z", "cross_sensor_time_comparable": True},
                   "2025-01-02T04:05:00Z")
        unknown = add(2, two, {"normalization": "ingest-time", "timestamp_is_event_time": False,
                               "storage_timestamp_basis": "ingest-time-index-only",
                               "cross_sensor_time_comparable": False},
                      "2025-01-02T04:05:01Z")
        add(2, two, {}, "2025-01-02T04:05:02Z")
        store.link(one, "PROCESS_OWNS_CONNECTION", two, confidence=1.0,
                   rule_id="socket-owner-exact", rule_version="2",
                   confidence_basis="Process and socket recorded in one source record",
                   evidence={"artifact_id": aid, "source_index": 1}, session_id=sid)
        # An intentionally inconsistent historical fixture: report must not
        # validate the temporal claim just because a delta is persisted.
        store.link(three, "HTTP_CORRELATED_SOCKET", two, confidence=.78,
                   rule_id="correlate-v3-request-socket-window", rule_version="3",
                   confidence_basis="Recorded unique remote IP time match",
                   evidence={"event_id": good, "evidence_event_id": unknown, "time_delta_ms": 12.345},
                   session_id=sid)
        store.link(two, "DEMO_UNKNOWN_RULE", four, confidence=1.0, rule_id="direct-observation",
                   rule_version="1", evidence={"artifact_id": aid, "source_index": 2}, session_id=sid)
        store.link(four, "STATE_USES_INTERFACE", five, confidence=1.0,
                   rule_id="correlate-v3-state-interface-exact", rule_version="3",
                   evidence={"source_index": 1}, session_id=sid)
        store.link(one, "CORRELATED_BY_SOURCE_ID", three, confidence=1.0,
                   rule_id="correlate-v3-explicit-source-id", rule_version="3",
                   evidence={"event_ids": [good, "evt_missing"], "source_scope": "artifact:" + aid},
                   session_id=sid)
        store.link(two, "CONNECTION_RESOLVED_DOMAIN", five, confidence=.82,
                   rule_id="correlate-v3-dns-connection-window", rule_version="3",
                   evidence={"event_id": good, "evidence_ids": [unknown], "time_window_seconds": 30},
                   session_id=sid)
        store.link(five, "DNS_RESOLVED_TO_IP", three, confidence=1.0,
                   rule_id="dns-answer-within-ttl", rule_version="2",
                   evidence={"ttl": 60}, session_id=sid)
        relation_id = next(r["id"] for r in store.relations() if r["relation"] == "HTTP_CORRELATED_SOCKET")
        store.add_finding(
            rule_id="synthetic-review", pack_id="fixture", pack_version="7.2", title="Review recorded relation",
            category="demo", severity="warning", confidence=.78, evidence=[{"relation_id": relation_id}],
            limitations=["Timing evidence is not proof of cause."], explanation="Recorded synthetic match.",
            recommendation="Check source events.", session_id=sid,
        )
        store.finish_session(sid)
    source.unlink()


@unittest.skipUnless(shutil.which("node"), "Node unavailable: generated relation proof tests")
class SessionRelationRationaleTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.session = self.root / "fixture.wsdb"
        make_relation_fixture(self.session)

    def report(self, **kwargs):
        path = self.root / "report.html"
        data = generate_session_html(str(self.session), str(path), **kwargs)
        return path.read_text(encoding="utf-8"), data

    def run_script(self, html, data, assertions):
        script = re.search(r"<script>(.*?)</script>", html, re.DOTALL).group(1)
        result = subprocess.run(
            ["node", "-e", _DOM + script + assertions],
            input=json.dumps(data), capture_output=True, text=True, timeout=20,
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_exact_source_coordinate_and_ambiguous_coordinate(self):
        html, data = self.report()
        self.assertFalse(self.session.with_suffix(".jsonl").exists())
        self.run_script(html, data, r"""
const all=n=>[n.textContent,...n.children.flatMap(all)].join(' ');
const descend=n=>n.children.flatMap(c=>[c,...descend(c)]);
const find=type=>data.relations.find(r=>r.relation===type);
showView('relations');
const direct=find('PROCESS_OWNS_CONNECTION');
openRelationProof(direct);
let txt=all(get('relation-proof'));
assert.match(txt,/Explicit recorded linkage/);
assert.match(txt,/Recorded rule version 2/);
assert.match(txt,/Process and socket recorded in one source record/);
assert.match(txt,/0 \/ 0 explicit event IDs resolved · 1 \/ 1 exact source coordinates resolved/);
assert.match(txt,/source-timezone/);
assert.match(txt,/Source marked comparable; synchronization is not independently verified/);
assert.match(txt,new RegExp(data.timeline[0].event_id));
descend(get('relation-proof')).find(n=>n.tag==='button'&&n.textContent==='Reveal exact event in Timeline').onclick();
assert.equal(activeView,'timeline');
assert.equal(get('event-back-finding').textContent,'Back to relation');
get('event-back-finding').onclick();assert.equal(activeView,'relations');
assert.equal(currentRelation.record,direct);
openRelationProof(find('DEMO_UNKNOWN_RULE'));txt=all(get('relation-proof'));
assert.match(txt,/Linkage basis not classified/);
assert.match(txt,/Ambiguous source coordinate: 2 embedded rows/);
assert.match(txt,/0 \/ 1 exact source coordinates resolved/);
assert.ok(!descend(get('relation-proof')).some(n=>n.tag==='button'&&n.textContent==='Reveal exact event in Timeline'));
openRelationProof(find('STATE_USES_INTERFACE'));txt=all(get('relation-proof'));
assert.match(txt,/No readable explicit event ID or complete source coordinate stored/);
""")

    def test_inference_persisted_delta_clock_limits_and_missing_reference(self):
        html, data = self.report()
        self.run_script(html, data, r"""
const all=n=>[n.textContent,...n.children.flatMap(all)].join(' ');
showView('relations');openRelationProof(data.relations.find(r=>r.relation==='HTTP_CORRELATED_SOCKET'));
let txt=all(get('relation-proof'));
assert.match(txt,/Inferred correlation/);
assert.match(txt,/not a verified ownership match/);
assert.match(txt,/Stored rule window Unavailable/);
assert.match(txt,/Persisted absolute time difference 12.345 ms/);
assert.match(txt,/never recalculated/);
assert.match(txt,/Source explicitly not cross-sensor comparable/);
assert.match(txt,/Source wall time unavailable/);
assert.ok(!txt.includes('No measured time difference is stored'));
openRelationProof(data.relations.find(r=>r.relation==='CORRELATED_BY_SOURCE_ID'));
txt=all(get('relation-proof'));
assert.match(txt,/Recorded source association scope artifact:/);
assert.match(txt,/1 \/ 2 explicit event IDs resolved/);
assert.match(txt,/Event not available in the embedded report/);
openRelationProof(data.relations.find(r=>r.relation==='CONNECTION_RESOLVED_DOMAIN'));
txt=all(get('relation-proof'));
assert.match(txt,/Stored rule window 30 s/);
assert.match(txt,/No measured time difference is stored/);
openRelationProof(data.relations.find(r=>r.relation==='DNS_RESOLVED_TO_IP'));
assert.match(all(get('relation-proof')),/DNS TTL \(reported\) 60 s/);
""")

    def test_graph_and_finding_navigation_rule_versions_not_inferred(self):
        html, data = self.report()
        self.run_script(html, data, r"""
const all=n=>[n.textContent,...n.children.flatMap(all)].join(' ');
const descend=n=>n.children.flatMap(c=>[c,...descend(c)]);
showView('graph');
get('graph-svg').children.find(n=>n.tag==='line').onclick();
assert.equal(activeView,'relations');assert.equal(currentRelation.origin,'graph');
descend(get('relation-proof')).find(n=>n.tag==='button'&&n.textContent==='Back to graph').onclick();
assert.equal(activeView,'graph');
showView('findings');openFindingProof(data.findings[0]);
const proof=all(get('finding-proof'));
assert.match(proof,/Rule pack version 7.2/);
assert.match(proof,/Individual rule version \(if persisted\) Unavailable \(not recorded\)/);
descend(get('finding-proof')).find(n=>n.tag==='button'&&n.textContent==='Inspect relation rationale').onclick();
assert.equal(currentRelation.record.relation,'HTTP_CORRELATED_SOCKET');
assert.equal(currentRelation.origin,'findings');assert.equal(activeView,'relations');
""")

    def test_redacted_provenance_no_new_identifiers_or_version_recovery(self):
        html, data = self.report()
        hidden_id = data["timeline"][0]["event_id"]
        standard_html, standard = self.report(share_safe=True)
        scope = next(r["evidence"]["source_scope"] for r in standard["relations"] if r["relation"] == "CORRELATED_BY_SOURCE_ID")
        self.assertEqual(scope, "artifact:[REDACTED]")
        self.run_script(standard_html, standard, r"""
showView('relations');openRelationProof(data.relations.find(r=>r.relation==='CORRELATED_BY_SOURCE_ID'));
const all=n=>[n.textContent,...n.children.flatMap(all)].join(' ');
assert.match(all(get('relation-proof')),/Artifact-scoped \(identifier withheld\)/);
""")
        html, safe = self.report(share_safe=True, redaction_rules=RedactionRules(key_patterns=(
            "event_id", "event_ids", "evidence_event_id", "artifact_id", "source_scope", "rule_version",
        )))
        self.assertNotIn(hidden_id, html)
        self.run_script(html, safe, r"""
const all=n=>[n.textContent,...n.children.flatMap(all)].join(' ');
showView('relations');
openRelationProof(data.relations.find(r=>r.relation==='PROCESS_OWNS_CONNECTION'));
let txt=all(get('relation-proof'));
assert.match(txt,/Recorded rule version Unavailable \(redacted\)/);
assert.match(txt,/No readable explicit event ID or complete source coordinate stored/);
assert.match(txt,/Some references are unreadable, redacted, or beyond/);
openRelationProof(data.relations.find(r=>r.relation==='HTTP_CORRELATED_SOCKET'));
txt=all(get('relation-proof'));
assert.match(txt,/expected v3 rule version is not readable/);
assert.match(txt,/0 \/ 0 explicit event IDs resolved/);
assert.equal(currentRelation.refs.records.length,0);assert.equal(currentRelation.refs.coordinates.length,0);
""")
