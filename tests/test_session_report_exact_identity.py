"""Offline viewer exact-identity and structural-redaction regressions."""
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
from wirescope.session_report import generate_session_html
from tests.test_session_report_paged_views import _DOM


def make_report_fixture(path: Path) -> None:
    with SessionStore(str(path)) as store:
        sid = store.start_session(title="Synthetic identity fixture")
        one = store.upsert_entity("process", "one", label="Demo One", session_id=sid)
        two = store.upsert_entity("process", "two", label="Demo Two", session_id=sid)
        three = store.upsert_entity("domain", "three", label="demo.example.test", session_id=sid)
        for i, entity in enumerate((one, two, three)):
            store.add_event(EventEnvelope(
                event_type="connection.opened", source="fixture", payload={"ordinal": i},
                entity_id=entity, timestamp="2025-01-02T04:05:00Z",
            ), session_id=sid)
        store.add_event(EventEnvelope("session.started", "fixture", payload={"note": "synthetic"}), session_id=sid)
        store.link(one, "OBSERVED", three, confidence=1.0, evidence={"ordinal": 0},
                   rule_id="socket-remote-exact", confidence_basis="Synthetic exact endpoint", session_id=sid)
        store.link(two, "OBSERVED", three, confidence=.6, evidence={"ordinal": 1},
                   rule_id="correlate-v3-request-socket-window", confidence_basis="Synthetic time correlation", session_id=sid)
        store.finish_session(sid)


class SessionReportIdentityTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.session = self.root / "fixture.wsdb"
        make_report_fixture(self.session)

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

    def test_explicit_aggregate_fields_remain_redacted_and_zero_not_fabricated(self):
        _, default = self.report(share_safe=True)
        self.assertEqual(default["summary"]["events_by_type"]["session.started"], 1)
        self.assertEqual(default["summary"]["counts"]["events"], 4)
        html, masked = self.report(share_safe=True, redaction_rules=RedactionRules(
            key_patterns=("events",),
            path_patterns=("summary.events_by_type.connection.opened", "summary.events_by_source.fixture"),
        ))
        summary = masked["summary"]
        self.assertEqual(summary["counts"]["events"], "[REDACTED]")
        self.assertEqual(summary["counts"]["entities"], 3)
        self.assertEqual(summary["events_by_type"]["connection.opened"], "[REDACTED]")
        self.assertEqual(summary["events_by_source"]["fixture"], "[REDACTED]")
        whole_html, whole = self.report(share_safe=True, redaction_rules=RedactionRules(
            key_patterns=("counts",),
        ))
        self.assertEqual(whole["summary"]["counts"], {})
        self.assertNotIn('"counts":{"events":0', whole_html)
        if shutil.which("node"):
            self.run_script(html, masked, r"""
assert.equal(get('cards').children[0].children[1].textContent,'Unavailable');
assert.equal(get('cards').children[1].children[1].textContent,'3');
assert.equal(get('cards').children[3].children[1].textContent,'0'); // measured zero
""")
            self.run_script(whole_html, whole, r"""
for(let i=0;i<4;i++)assert.equal(get('cards').children[i].children[1].textContent,'Unavailable');
""")

    @unittest.skipUnless(shutil.which("node"), "Node unavailable: exact linked identity tests")
    def test_share_safe_redacted_ids_do_not_link_or_overlay_graph(self):
        private_html, private = self.report()
        html, masked = self.report(share_safe=True, redaction_rules=RedactionRules(path_patterns=(
            "entities.*.id", "timeline.*.entity_id", "relations.*.source.id", "relations.*.target.id",
        )))
        self.assertEqual({e["id"] for e in masked["entities"]}, {"[REDACTED]"})
        self.run_script(html, masked, r"""
showView('graph');
assert.match(get('graph-count').textContent,/0 displayed \/ 0 linkable \/ 3 embedded entities/);
assert.match(get('graph-count').textContent,/3 entities and 2 relations .* excluded/);
assert.equal(get('graph-svg').children.filter(n=>n.tag==='g').length,0);
showView('timeline');get('events').children[0].onclick({});
assert.equal(selected.size,0);
assert.match(get('selection-status').textContent,/missing or redacted/);
showView('entities');get('entity-rows').children[0].onclick({});
assert.equal(selected.size,0);
showView('relations');get('relation-rows').children[0].onclick({ctrlKey:true});
assert.equal(selected.size,0);
assert.match(get('selection-status').textContent,/Cannot select both relation endpoints/);
""")
        self.run_script(private_html, private, r"""
showView('graph');assert.match(get('graph-count').textContent,/3 displayed \/ 3 linkable \/ 3 embedded/);
assert.equal(get('graph-svg').children.filter(n=>n.tag==='line').length,2);
""")

    @unittest.skipUnless(shutil.which("node"), "Node unavailable: duplicate identity tests")
    def test_ambiguous_identifier_and_missing_endpoint_preserve_valid_selection(self):
        html, data = self.report()
        valid = data["timeline"][2]["entity_id"]
        ambiguous = data["timeline"][0]["entity_id"]
        duplicate = data["timeline"][1]["entity_id"]
        for entity in data["entities"]:
            if entity["id"] == duplicate:
                entity["id"] = ambiguous
        self.run_script(html, data, r"""
const valid=data.timeline[2].entity_id, ambiguous=data.timeline[0].entity_id;
assert.equal(linkableEntity(ambiguous),false);
assert.equal(linkableEntity(valid),true);
assert.equal(choose(valid),true);
showView('graph');assert.match(get('graph-count').textContent,/1 displayed \/ 1 linkable \/ 3 embedded/);
assert.equal(get('graph-svg').children.filter(n=>n.tag==='line').length,0);
assert.equal(choose(ambiguous),false);
assert.equal(choose('not-embedded'),false);
assert.deepEqual([...selected],[valid]);
assert.match(get('selection-status').textContent,/not embedded/);
showView('relations');get('relation-rows').children[0].onclick({ctrlKey:true});
assert.deepEqual([...selected],[valid]);
get('selection-clear').onclick();
assert.equal(selected.size,0);
""")

    @unittest.skipUnless(shutil.which("node"), "Node unavailable: graph focus and finding-link tests")
    def test_selected_entity_beyond_graph_cap_and_exact_finding_links(self):
        html, data = self.report()
        data["entities"] = [{"id": f"entity_{i}", "entity_type": "process", "label": f"Demo entity {i}"}
                            for i in range(300)]
        data["relations"] = [{
            "id": 1, "source": {"id": "entity_0", "label": "Demo entity 0"},
            "target": {"id": "entity_299", "label": "Demo entity 299"},
            "relation": "OBSERVED", "rule_id": "socket-remote-exact", "confidence": 1,
            "evidence": {"memo": "synthetic"},
        }]
        data["findings"] = [
            {"id": "fnd_direct", "title": "Synthetic direct finding", "entity_id": "entity_299",
             "rule_id": "synthetic-rule", "confidence": .7, "evidence": [],
             "limitations": ["Synthetic conclusion only"]},
            {"id": "fnd_similar", "title": "Synthetic similar title", "entity_id": None,
             "rule_id": "other-rule", "evidence": [{"comment": "entity_299"}]},
        ]
        self.run_script(html, data, r"""
choose('entity_299');showView('graph');
assert.match(get('graph-count').textContent,/250 displayed \/ 300 linkable \/ 300 embedded/);
assert.equal(get('graph-svg').children.filter(n=>n.tag==='line').length,1);
const groups=get('graph-svg').children.filter(n=>n.tag==='g');
assert.equal(groups.length,250);
assert.equal(groups[0].children[0].attrs['aria-label'],'Demo entity 299');
assert.equal(groups[0].children[0].attrs['aria-pressed'],'true');
const flattened=n=>[n.textContent,...n.children.flatMap(flattened)].join(' ');
const explanation=flattened(get('explanation'));
assert.match(explanation,/Synthetic direct finding/);
assert.ok(!explanation.includes('Synthetic similar title'));
const descend=n=>n.children.flatMap(c=>[c,...descend(c)]);
descend(get('explanation')).find(n=>n.tag==='button'&&n.textContent==='Inspect finding evidence').onclick();
assert.equal(activeView,'findings');assert.equal(currentProof.finding.id,'fnd_direct');
get('selection-clear').onclick();
for(let i=0;i<20;i++)assert.equal(choose('entity_'+i,true),true);
assert.equal(choose('entity_20',true),false);assert.equal(selected.size,20);
assert.match(get('selection-status').textContent,/Selection limit reached/);
assert.equal(choose('entity_0',true),true);assert.equal(selected.size,19);
assert.equal(choose('entity_20',true),true);assert.equal(selected.size,20);
""")

    def test_whole_row_redaction_preserves_readable_structure(self):
        html, data = self.report(share_safe=True, redaction_rules=RedactionRules(path_patterns=(
            "timeline.0", "entities.0", "relations.0", "summary.sessions.0",
        )))
        self.assertEqual(len(data["timeline"]), 3)
        self.assertEqual(len(data["entities"]), 2)
        self.assertEqual(len(data["relations"]), 1)
        self.assertEqual(data["summary"]["sessions"], [])
        if shutil.which("node"):
            self.run_script(html, data, r"""
showView('graph');assert.match(get('graph-count').textContent,/2 embedded entities/);
showView('timeline');assert.match(get('event-count').textContent,/3 matching \/ 3 embedded/);
""")
