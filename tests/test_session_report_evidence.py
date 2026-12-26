"""Offline finding explanation and source clock accuracy: synthetic recordings only."""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from wirescope.redact import RedactionRules
from wirescope.session import EventEnvelope, SessionStore
from wirescope.session_report import SESSION_REPORT_LIMITS, generate_session_html
from tests.test_session_report_paged_views import _DOM


def make_evidence_session(path: Path) -> None:
    with SessionStore(str(path)) as store:
        sid = store.start_session(title="Synthetic evidence fixture", source="fixture")
        actor = store.upsert_entity("process", "demo", label="Demo Browser", session_id=sid)
        remote = store.upsert_entity("domain", "example.test", label="example.test", session_id=sid)

        def add(i, payload, timestamp="2025-01-02T04:05:00Z"):
            seq = store.add_event(EventEnvelope(
                event_type="connection.opened", source="fixture", payload=payload,
                timestamp=timestamp, entity_id=actor, source_index=i,
            ), session_id=sid)
            return store.connection.execute("SELECT event_id FROM events WHERE sequence=?", (seq,)).fetchone()[0]

        observed = add(0, {"note": "reference target", "protocol": "TCP"})
        unknown = add(1, {"clock": {
            "timestamp_is_event_time": False, "wall_time_utc": None, "storage_timestamp_basis": "ingest-time-index-only",
            "source_time_ms": 123.5, "trace_index": 1,
        }}, "2025-01-02T04:06:00Z")
        estimate = add(2, {"clock": {
            "timestamp_is_event_time": True, "wall_time_utc": "2025-01-02T04:07:00Z",
            "storage_timestamp_basis": "source-wall-clock-estimate",
        }}, "2025-01-02T04:08:00Z")
        for i in range(3, 104):
            add(i, {"note": "unrelated"})
        hidden = add(104, {"note": "outside embedded report"})
        store.link(actor, "HTTP_CORRELATED_SOCKET", remote, confidence=.78,
                   rule_id="correlate-v3-request-socket-window", rule_version="1",
                   confidence_basis="Unique observed endpoint in a time window",
                   evidence={"event_ids": [unknown, hidden]}, session_id=sid)
        relation_id = store.relations()[0]["id"]
        store.add_finding(
            rule_id="synthetic-review", pack_id="fixture", pack_version="0.1",
            title="Synthetic link requires review", category="demo", severity="warning", confidence=.78,
            evidence=[{"event_id": observed, "entity_id": actor}, {"event_ids": [observed, hidden]},
                      {"relation_id": relation_id}, {"comment": estimate}, {"evidence_ids": ["evt_missing"]}],
            limitations=["Time correlation is not evidence of cause."],
            explanation="Synthetic rule flagged a connection.", recommendation="Review the source event.",
            session_id=sid,
        )
        store.finish_session(sid)


@unittest.skipUnless(shutil.which("node"), "Node unavailable: generated report evidence tests")
class SessionEvidenceReportTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.session = self.root / "synthetic.wsdb"
        make_evidence_session(self.session)

    def report(self, **kwargs):
        path = self.root / "report.html"
        with patch.dict(SESSION_REPORT_LIMITS, timeline=103):
            data = generate_session_html(str(self.session), str(path), **kwargs)
        html = path.read_text(encoding="utf-8")
        return html, data

    def run_script(self, html, data, assertions):
        script = re.search(r"<script>(.*?)</script>", html, re.DOTALL).group(1)
        result = subprocess.run(
            ["node", "-e", _DOM + script + assertions],
            input=json.dumps(data), capture_output=True, text=True, timeout=20,
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_exact_finding_evidence_and_scoped_timeline_reveal(self):
        html, data = self.report()
        self.assertEqual(len(data["timeline"]), 103)
        self.assertEqual(data["summary"]["counts"]["events"], 105)
        self.run_script(html, data, r"""
const all=n=>[n.textContent,...n.children.flatMap(all)].join(' ');
const button=(node,label)=>node.children.flatMap(n=>[n,...desc(n)]).find(n=>n.tag==='button'&&n.textContent===label);
function desc(n){return n.children.flatMap(c=>[c,...desc(c)])}
get('event-q').value='connection.opened';get('event-q').oninput();get('event-next').onclick();
assert.match(get('event-count').textContent,/Rows 101–103 · 103 matching/);
const original=get('event-count').textContent;
showView('findings');const card=get('finding-rows').children[0];
button(card,'Why this finding?').onclick();
const proof=get('finding-proof'), txt=all(proof);
assert.match(txt,/1 \/ 3 explicit event references resolved · 3 \/ 5 explicit record references resolved/);
assert.match(txt,/Time correlation is not evidence of cause/);
assert.match(txt,/Recorded rule confidence \(not a probability\).*78%/);
assert.match(txt,/Inferred correlation \(rule-based; not causal proof\)/);
assert.match(txt,/Relation-level event references \(not direct finding references\): 1 \/ 2 resolved/);
assert.ok(!currentProof.refs.some(r=>r.id===data.timeline[2].event_id));
assert.match(txt,/Referenced record is not available/);
button(proof,'Reveal exact event in Timeline').onclick();
assert.equal(activeView,'timeline');
assert.equal(get('events').children.length,1);
assert.equal(get('events').children[0].children[0].textContent,'1');
assert.match(get('event-count').textContent,/not the filtered view/);
assert.equal(get('event-focus').hidden,false);
assert.ok(get('event-q').disabled);
get('event-return').onclick();
assert.equal(get('event-q').value,'connection.opened');assert.equal(get('event-count').textContent,original);
assert.equal(get('event-focus').hidden,true);
assert.equal(get('event-q').disabled,false);
showView('findings');button(get('finding-proof'),'Reveal event').onclick();
assert.match(get('events').children[0].children[1].textContent,/Source wall time unavailable/);
get('event-back-finding').onclick();assert.equal(activeView,'findings');assert.equal(evidenceFocus,null);
const d=desc(proof).find(n=>n.tag==='details'&&n.children[0].textContent==='Raw finding evidence (embedded)');
assert.equal(d.children.length,1);d.open=true;d.ontoggle();assert.equal(d.children.length,2);
""")

    def test_source_time_filter_and_waterfall_exclude_import_index(self):
        html, data = self.report()
        self.run_script(html, data, r"""
const enter=(k,v)=>{get('event-'+k).value=v;get('event-'+k).oninput()};
assert.match(eventTimeLabel(data.timeline[1]),/indexed at import .*source clock 123.5 ms \(not UTC\).*trace 1/);
assert.match(eventTimeLabel(data.timeline[2]),/04:07:00Z.*estimated/);
enter('from','2025-01-02T04:06');enter('through','2025-01-02T04:06');
assert.match(get('event-count').textContent,/0 matching/);
enter('through','2025-01-02T04:07');
assert.match(get('event-count').textContent,/1 matching/);
assert.match(get('events').children[0].children[1].textContent,/estimated source wall time/);
showView('waterfall');
assert.match(get('waterfall-limitation').textContent,/102 plotted \/ 102 valid observations; 1 without/);
const groups=get('waterfall-svg').children.filter(n=>n.tag==='g');
assert.equal(groups.length,102);
assert.match(groups[1].children[2].textContent,/04:07:00Z.*estimated/);
""")

    def test_share_safe_redacted_ids_never_reconstructed(self):
        html, private = self.report()
        secret_id = private["timeline"][0]["event_id"]
        html, safe = self.report(share_safe=True, redaction_rules=RedactionRules(
            key_patterns=("event_id", "event_ids", "evidence_ids", "evidence_event_id"),
        ))
        self.assertNotIn(secret_id, html)
        self.run_script(html, safe, r"""
showView('findings');openFindingProof(data.findings[0]);
assert.equal(currentProof.refs.filter(r=>r.kind==='event').length,0);
assert.ok(currentProof.unreadable);
assert.equal(proofIndex().event.size,0);
assert.ok(!get('finding-proof').children.some(n=>n.textContent.includes('explicit event references resolved')&&n.textContent.includes('1 /')));
""")

    def test_ambiguous_identifier_never_reveals_wrong_event(self):
        html, data = self.report()
        data["timeline"][1]["event_id"] = data["timeline"][0]["event_id"]
        self.run_script(html, data, r"""
showView('findings');openFindingProof(data.findings[0]);
assert.equal(proofIndex().event.get(data.timeline[0].event_id),null);
const ref=currentProof.refs.find(r=>r.kind==='event'&&r.id===data.timeline[0].event_id);
const card=renderReference(ref);
assert.ok(card.children.some(n=>n.textContent.includes('Ambiguous embedded identifier')));
assert.ok(!card.children.some(n=>n.tag==='button'));
""")
