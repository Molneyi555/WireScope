"""Offline investigation checks: synthetic local records, no sensor or network access."""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from wirescope.models import Connection, Endpoint
from wirescope.redact import RedactionRules
from wirescope.session import CorrelationEngine, EventEnvelope, SessionStore
from wirescope.session_report import SESSION_REPORT_LIMITS, generate_session_html


def fixture(path: Path) -> None:
    with SessionStore(str(path)) as store:
        sid = store.start_session(title="Investigation demo (synthetic)")
        engine = CorrelationEngine(store, sid)
        engine.observe_connection(Connection(
            process="DemoBrowser", pid=42, fd="7u", family="IPv4", protocol="TCP", user="demo",
            local=Endpoint("192.0.2.1", "40000"), remote=Endpoint("api.example.test.", "443"),
        ), "connection.opened", timestamp="2025-01-02T04:05:59.999999Z")
        engine.observe_normalized_request(
            {"id": "test", "domain": "api.example.test", "remote_ip": "192.0.2.5", "protocol": "h2"},
            source="import.har", timestamp="2025-01-02T05:06:00+01:00",
        )
        engine.observe_cdp_event(
            {"method": "Network.requestWillBeSent", "params": {
                "requestId": "c1", "request": {"url": "wss://cdn.example.test/demo"}
            }}, timestamp="2025-01-02T04:07:00Z",
        )
        for i in range(101):
            store.add_event(EventEnvelope(
                source="demo", event_type="demo.marker", payload={"ordinal": i, "comment": "unrelated.test"},
                timestamp="2025-01-02T04:08:00Z",
            ), session_id=sid)
        store.finish_session(sid)


# Minimal DOM for dependency-free Node execution of the *generated HTML script*.
# This covers event dispatch, row rendering and linked selection; it is not a layout test.
_DOM = r"""
const assert = require('node:assert/strict');
class Element {
  constructor() {
    this.children = []; this.value = ''; this.disabled = false;
    this.classList = { toggle: (k, b) => { this[k] = b; } };
  }
  set textContent(v) { this._text = v; this.children.length = 0; }
  get textContent() { return this._text || ''; }
  append(...nodes) { this.children.push(...nodes); }
  setAttribute() {} addEventListener() {} focus() {} get parentElement() { return {clientWidth: 800}; }
}
const elements = new Map();
const get = id => { if (!elements.has(id)) elements.set(id,new Element()); return elements.get(id); };
const document = { getElementById: get, createElement: () => new Element(),
                   createElementNS: () => new Element(), querySelectorAll: () => [] };
const window = {};
get('wirescope-session-data').textContent = require('node:fs').readFileSync(0,'utf8');
"""

_ACTIONS = r"""
const count = () => get('event-count').textContent;
const enter = (key, v) => { const n = get('event-'+key); n.value = v; n.oninput(); };
const reset = () => get('event-reset').onclick();
assert.equal(count(),'Rows 1–100 · 103 matching / 103 embedded · 104 stored in session database');
assert.equal(get('events').children.length, 100);
get('event-next').onclick();
assert.equal(count(),'Rows 101–103 · 103 matching / 103 embedded · 104 stored in session database');
get('event-prev').onclick();
enter('host','API.EXAMPLE.TEST.'); assert.match(count(),/2 matching/);
enter('app','demobrowser'); enter('protocol','tcp'); assert.match(count(),/1 matching/);
get('events').children[0].onclick({}); assert.equal(get('events').children[0].selected,true);
assert.ok(get('explanation').children.some(e => e.textContent.includes('api.example.test')));
enter('app','Browser'); assert.match(count(),/0 matching/);
assert.match(get('events').children[0].children[0].textContent,/No embedded events match/);
reset(); assert.equal(get('events').children[0].selected,true);
enter('host','example.test'); assert.match(count(),/0 matching/);
enter('host','unrelated.test'); assert.match(count(),/0 matching/);
enter('host','cdn.example.test'); assert.match(count(),/1 matching/);
enter('host','192.0.2.5'); assert.match(count(),/1 matching/);
enter('host','.'); assert.match(count(),/0 matching/);
reset(); enter('through','2025-01-02T04:06'); assert.match(count(),/2 matching/);
enter('from','2025-01-02T04:06'); assert.match(count(),/1 matching/);
enter('through','2025-01-02T04:05'); assert.match(count(),/0 matching/);
assert.match(get('events').children[0].children[0].textContent,/Invalid UTC range/);
get('clear-selection').onclick(); assert.match(get('events').children[0].children[0].textContent,/Invalid UTC range/);
reset(); enter('type','demo.marker'); enter('q','unrelated.test'); assert.match(count(),/100 matching/);
assert.equal(data.timeline.length,103); assert.equal(data.summary.counts.events,104);
assert.equal(eventInstant('2025-01-02T00:01:00'),null);
assert.equal(eventInstant('2025-02-31T00:00:00Z'),null);
"""

class SessionTimelineFilterTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.db = self.root / "sample.wsdb"
        fixture(self.db)

    def report(self, **kwargs):
        path = self.root / "report.html"
        with patch.dict(SESSION_REPORT_LIMITS, timeline=103):
            data = generate_session_html(str(self.db), str(path), **kwargs)
        return path.read_text(encoding="utf-8"), data

    def test_scoped_report_controls_and_real_bounded_fixture(self):
        html, data = self.report()
        self.assertEqual(len(data["timeline"]), 103)
        self.assertEqual(data["summary"]["counts"]["events"], 104)
        for key in ("app", "host", "protocol", "from", "through", "prev", "next", "reset"):
            self.assertIn(f'id="event-{key}"', html)
        self.assertIn("only this table", html)
        self.assertIn('aria-live="polite"', html)
        self.assertNotIn("<script src=", html)

    def test_share_safe_no_pre_redaction_facet_index(self):
        html, data = self.report(share_safe=True, redaction_rules=RedactionRules(key_patterns=("timeline",)))
        self.assertEqual(data["timeline"], [])
        self.assertNotIn('datalist id="event-app-list"><option', html)
        self.assertNotIn("timeline_facets", data)

    @unittest.skipUnless(shutil.which("node"), "Node unavailable: generated report JS interaction test")
    def test_js_exact_facets_counts_time_paging_and_evidence(self):
        html, data = self.report()
        script = re.search(r"<script>(.*?)</script>", html, re.DOTALL).group(1)
        result = subprocess.run(
            ["node", "-e", _DOM + script + _ACTIONS], input=json.dumps(data),
            capture_output=True, text=True, timeout=20,
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    @unittest.skipUnless(shutil.which("node"), "Node unavailable: generated share-safe empty state")
    def test_js_empty_redacted_scope(self):
        html, data = self.report(share_safe=True, redaction_rules=RedactionRules(key_patterns=("timeline",)))
        script = re.search(r"<script>(.*?)</script>", html, re.DOTALL).group(1)
        actions = """
assert.equal(get('event-count').textContent,'0 matching / 0 embedded · full database total not compared');
assert.equal(get('event-app-list').children.length,0);
assert.match(get('events').children[0].children[0].textContent,/No timeline events are embedded/);
"""
        result = subprocess.run(
            ["node", "-e", _DOM + script + actions], input=json.dumps(data),
            capture_output=True, text=True, timeout=20,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
