"""Offline large-report benchmark: python3 -m benchmarks.benchmark_session_report.

Browser-like DOM stubs isolate generated JavaScript evaluation, not layout or
actual browser memory. Five runs by default; Node is required. The fixture
contains 10k events with 2KiB payload padding, 10k entities and 20k relations.
"""
from __future__ import annotations

import argparse
import json
import re
import shutil
import statistics
import subprocess
import tempfile
from pathlib import Path
from unittest.mock import patch

from wirescope.session_report import generate_session_html


_INSTRUMENTED_DOM = r"""
let made=0;
class Element {
  constructor() {
    this.children=[];this.value='';this.disabled=false;
    this.classList={toggle:(k,b)=>{this[k]=b}};
  }
  set textContent(v){this._text=v;this.children.length=0}
  get textContent(){return this._text||''}
  append(...nodes){this.children.push(...nodes)}
  setAttribute(){} addEventListener(){} focus(){}
  get parentElement(){return {clientWidth:800}}
}
const elements=new Map(), get=id=>{if(!elements.has(id))elements.set(id,new Element());return elements.get(id)};
const document={getElementById:get,createElement:()=>{made++;return new Element()},
  createElementNS:()=>{made++;return new Element()},querySelectorAll:()=>[]};
const window={};
get('wirescope-session-data').textContent=require('node:fs').readFileSync(0,'utf8');
const started=performance.now();
"""

_PROBE = r"""
const result = {};
result.startupMs = performance.now()-started;
result.startupNodes = made;
const getRows = id => get(id).children.length;
result.initialEntities = getRows('entity-rows');
result.initialRelations = getRows('relation-rows');
result.rawInitiallyChars = get('raw-data').textContent.length;
const enter = value => {const e=get('event-q');e.value=value;e.oninput()};
let t=performance.now();enter('needle');result.firstQueryMs=performance.now()-t;
t=performance.now();enter('needle-hit');result.refinedQueryMs=performance.now()-t;
result.count=get('event-count').textContent;
const before=made;t=performance.now();get('events').children[0].onclick({});
result.selectionMs=performance.now()-t;result.newNodesDuringSelection=made-before;
console.log(JSON.stringify(result));
"""


def make_data(payload_chars: int = 2048):
    template = {"process": "DemoBrowser", "protocol": "TCP", "remote": {"host": "example.test"},
                "pad": "x" * payload_chars}
    entities = [{
        "entity_type": "process", "label": f"Demo App {i}", "id": f"e{i}", "attributes": {"index": i},
        "first_seen": "2025-01-01T10:00:00Z", "last_seen": "2025-01-01T10:00:00Z",
    } for i in range(10000)]
    events = [{
        "event_type": "connection.opened", "source": "system.sockets", "sequence": i + 1,
        "timestamp": "2025-01-01T10:00:00Z", "severity": "info", "entity_id": f"e{i}",
        "payload": {"connection": {**template,
                                   "pad": ("needle-hit-" if i % 100 == 0 else "other-") + template["pad"]}},
    } for i in range(10000)]
    relations = [{
        "source": {"id": f"e{i%10000}", "label": f"Demo App {i%10000}"},
        "target": {"id": f"e{(i+1)%10000}", "label": f"Demo App {(i+1)%10000}"},
        "relation": "OBSERVED", "evidence": {"index": i}, "confidence": .95,
        "last_seen": "2025-01-01T10:00:00Z",
    } for i in range(20000)]
    findings = [{
        "severity": "info", "title": f"Synthetic finding {i}", "explanation": "Synthetic",
        "recommendation": "Review", "evidence": {"index": i},
    } for i in range(500)]
    attachments = [{
        "attachment_type": "marker", "display_name": str(i), "mime_type": "text/plain",
        "availability": "metadata only", "size_bytes": 0, "uri": "[REDACTED]", "sha256": "-",
    } for i in range(500)]
    return {
        "summary": {
            "counts": {"events": 10500, "entities": 10000, "relations": 20000, "findings": 500, "attachments": 500},
            "sessions": [], "schema_version": 3,
        },
        "timeline": events, "entities": entities, "relations": relations,
        "findings": findings, "attachments": attachments,
        "visibility": {"waterfall_limitation": None}, "sharing_safety": {"mode": "private"},
    }


def run(repeats: int = 5):
    if not 1 <= repeats <= 20:
        raise ValueError("use 1–20 repetitions")
    if not shutil.which("node"):
        raise RuntimeError("Node is required for JavaScript benchmark")
    data = make_data()
    payload = json.dumps(data)
    scores = []
    with tempfile.TemporaryDirectory(prefix="wirescope-viewer-bench-") as directory:
        root = Path(directory)
        out = root / "synthetic.html"
        with patch("wirescope.session_report.build_session_report_data", return_value=data):
            generate_session_html(str(root / "synthetic.wsdb"), str(out))
        size = out.stat().st_size
        script = re.search(r"<script>(.*?)</script>", out.read_text(encoding="utf-8"), re.DOTALL).group(1)
        for _ in range(repeats):
            result = subprocess.run(
                ["node", "-e", _INSTRUMENTED_DOM + script + _PROBE], input=payload,
                text=True, capture_output=True, timeout=60, check=True,
            )
            scores.append(json.loads(result.stdout))
    if any("100 matching / 10000 embedded" not in sample["count"] for sample in scores):
        raise AssertionError("query result changed")
    return {
        "nodeVersion": subprocess.check_output(["node", "--version"], text=True).strip(),
        "kind": "DOM-stub JavaScript benchmark, excludes disk parsing, layout, and paint",
        "samples": scores,
        "medians": {key: statistics.median(sample[key] for sample in scores)
                    for key in scores[0] if isinstance(scores[0][key], (int, float))},
        "dataBytes": len(payload.encode("utf-8")),
        "htmlBytes": size,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repeats", type=int, default=5)
    args = parser.parse_args()
    print(json.dumps(run(args.repeats), indent=2))
