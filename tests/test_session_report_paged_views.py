"""Generated viewer regression checks with synthetic, entirely local report data.

Node's small DOM model tests behavior and allocation bounds, not browser layout.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from wirescope.session_report import generate_session_html


_DOM = r"""
const assert = require('node:assert/strict');
class Element {
  constructor(tag='') {
    this.tag=tag;this.children=[];this.value='';this.disabled=false;this.attrs={};
    this.classList={toggle:(k,b)=>{this[k]=b}};
  }
  set textContent(v){this._text=v;this.children.length=0}
  get textContent(){return this._text||''}
  append(...nodes){this.children.push(...nodes)}
  setAttribute(k,v){this.attrs[k]=v}
  addEventListener(k,v){this['on'+k]=v}
  focus(){}
  get parentElement(){return {clientWidth:800}}
}
const elements=new Map(), get=id=>{if(!elements.has(id))elements.set(id,new Element());return elements.get(id)};
const document={getElementById:get,createElement:t=>new Element(t),createElementNS:(_,t)=>new Element(t),querySelectorAll:()=>[]};
const window={};
get('wirescope-session-data').textContent=require('node:fs').readFileSync(0,'utf8');
"""


def _fixture():
    entities = [{
        "entity_type": "process", "label": f"App {i:03d}", "id": f"e{i}", "attributes": {"index": i},
    } for i in range(250)]
    events = [{
        "sequence": i + 1, "entity_id": f"e{i}", "timestamp": "2025-01-02T04:05:00Z",
        "source": "fixture", "event_type": "connection.opened", "severity": "info",
        "payload": {"process": "One" if i % 2 == 0 else "Two",
                    "note": "needle-suffix" if i % 3 == 0 else "other"},
    } for i in range(250)]
    relations = [{
        "source": {"id": f"e{i%250}", "label": f"App {i%250:03d}"},
        "target": {"id": f"e{(i+1)%250}", "label": f"App {(i+1)%250:03d}"},
        "relation": "OBSERVED", "evidence": {"index": i}, "confidence": .95,
    } for i in range(330)]
    findings = [{"severity": "info", "title": f"Finding {i}", "evidence": {"index": i}} for i in range(101)]
    attachments = [{"display_name": f"Fixture {i}", "uri": "[REDACTED]"} for i in range(201)]
    return {
        "summary": {"schema_version": 3, "sessions": [], "counts": {
            "events": 251, "entities": 251, "relations": 332, "findings": 101, "attachments": 201,
        }},
        "timeline": events, "entities": entities, "relations": relations,
        "findings": findings, "attachments": attachments,
        "visibility": {"waterfall_limitation": None}, "sharing_safety": {"mode": "private"},
    }


@unittest.skipUnless(shutil.which("node"), "Node unavailable: generated report viewer tests")
class SessionPagedViewTests(unittest.TestCase):
    def run_script(self, report, assertions):
        with tempfile.TemporaryDirectory() as directory:
            dest = Path(directory) / "report.html"
            with patch("wirescope.session_report.build_session_report_data", return_value=report):
                generate_session_html(str(Path(directory) / "synthetic.wsdb"), str(dest))
            html = dest.read_text(encoding="utf-8")
        script = re.search(r"<script>(.*?)</script>", html, re.DOTALL).group(1)
        result = subprocess.run(
            ["node", "-e", _DOM + script + assertions],
            input=json.dumps(report), capture_output=True, text=True, timeout=20,
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_lazy_pages_and_navigation_selection(self):
        self.run_script(_fixture(), r"""
const activate=v=>{activeView=v;renderActiveView()};
const rows=id=>get(id).children;
for(const id of ['entity-rows','relation-rows','finding-rows','attachment-rows','graph-svg','waterfall-svg'])
  assert.equal(rows(id).length,0,id);
assert.equal(get('raw-data').textContent,'');
activate('entities');
assert.equal(rows('entity-rows').length,100);
assert.match(get('entities-count').textContent,/250 matching \/ 250 embedded · 251 stored/);
get('entities-next').onclick();get('entities-next').onclick();
assert.equal(rows('entity-rows').length,50);
assert.equal(get('entities-next').disabled,true);
rows('entity-rows')[0].onclick({});
assert.ok(selected.has('e200'));
activate('timeline');get('event-next').onclick();get('event-next').onclick();
assert.equal(rows('events')[0].selected,true);
activate('entities');
assert.equal(rows('entity-rows').length,50);
assert.equal(rows('entity-rows')[0].selected,true);
get('entity-q').value='App 249';get('entity-q').oninput();
assert.equal(rows('entity-rows').length,1);
assert.match(get('entities-count').textContent,/1 matching \/ 250 embedded/);
activate('relations');assert.equal(rows('relation-rows').length,100);
for(let i=0;i<3;i++)get('relations-next').onclick();
assert.equal(rows('relation-rows').length,30);
rows('relation-rows')[0].onclick({ctrlKey:true});
assert.ok(selected.has('e50')&&selected.has('e51'));
activate('findings');assert.equal(rows('finding-rows').length,50);
get('findings-next').onclick();get('findings-next').onclick();
assert.equal(rows('finding-rows').length,1);
activate('attachments');assert.equal(rows('attachment-rows').length,100);
get('attachments-next').onclick();get('attachments-next').onclick();
assert.equal(rows('attachment-rows').length,1);
assert.equal(data.entities.length,250);assert.equal(data.relations.length,330);
""")

    def test_prefix_search_widens_and_rechecks_independent_filters(self):
        self.run_script(_fixture(), r"""
const input=(k,v)=>{get('event-'+k).value=v;get('event-'+k).oninput()};
const expect=n=>assert.match(get('event-count').textContent,new RegExp(n+' matching / 250 embedded'));
input('q','needle');expect(84);
input('q','needle-suffix');expect(84);
input('q','needle-suffix-absent');expect(0);
input('q','needle');expect(84);
input('app','One');expect(42);
input('app','Two');expect(42);
input('app','');expect(84);
input('q','');expect(250);
input('from','2025-01-02T04:06');expect(0);
input('from','2025-01-02T04:05');expect(250);
""")

    def test_large_raw_opt_in_and_share_safe_counts(self):
        report = _fixture()
        report["timeline"][249]["payload"]["padding"] = "x" * 1_000_001
        report["sharing_safety"]["mode"] = "share-safe"
        self.run_script(report, r"""
activeView='raw';renderActiveView();assert.equal(get('raw-data').textContent,'');
get('raw-load').onclick();
assert.deepEqual(JSON.parse(get('raw-data').textContent),data);
assert.ok(get('raw-load').disabled);
activeView='entities';renderActiveView();
assert.match(get('entities-count').textContent,/full database total not compared/);
assert.ok(!get('entities-count').textContent.includes('251 stored'));
""")

    def test_waterfall_uses_observed_times_only_and_explicit_duration_labels(self):
        report = _fixture()
        report["timeline"] = [
            {**report["timeline"][0], "timestamp": "2025-01-02T04:05:00Z", "payload": {"request": {"duration_ms": 2.5}}},
            {**report["timeline"][1], "timestamp": "2025-01-02T05:06:00+01:00", "payload": {"duration_ms": 0}},
            {**report["timeline"][2], "timestamp": "2025-01-02T04:06:00"},
            {**report["timeline"][3], "timestamp": "2025-02-31T04:06:00Z"},
            {**report["timeline"][4], "timestamp": "2025-01-02T24:00:00Z"},
            {**report["timeline"][5], "timestamp": "2025-01-02T04:06:00Z", "payload": {"duration_ms": "10"}},
        ]
        self.run_script(report, r"""
activeView='waterfall';renderActiveView();
const groups=get('waterfall-svg').children.filter(n=>n.tag==='g');
assert.equal(groups.length,3);
assert.match(get('waterfall-limitation').textContent,/3 plotted \/ 3 valid observations; 3 without/);
assert.match(get('waterfall-limitation').textContent,/not inferred time intervals/);
assert.equal(groups[0].children[1].tag,'circle');
assert.equal(groups[0].children[3].textContent,'2.5 ms');
assert.equal(groups[1].children[3].textContent,'0 ms');
assert.equal(groups[2].children[3].textContent,'—');
assert.ok(Number(groups[1].children[1].attrs.cx)>Number(groups[0].children[1].attrs.cx));
assert.equal(groups[1].children[1].attrs.cx,groups[2].children[1].attrs.cx);
groups[0].onclick({});
assert.ok(selected.has('e0'));
assert.equal(eventInstant('2025-01-02T24:00:00Z'),null);
""")
