"""Reopened browser HAR request evidence; no real records or network access."""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from wirescope.analyzer import analyze_recording
from wirescope.redact import RedactionRules
from wirescope.session import import_recording, ingest_session
from wirescope.session_report import generate_session_html
from tests.test_session_report_paged_views import _DOM


def write_har(path: Path, *, second: bool = False):
    def row(name, started, duration, timings):
        return {
            "startedDateTime": started, "time": duration,
            "request": {"method": "GET", "url": "https://api.example.test/" + name + "?token=DEMO-TOKEN-NOT-REAL"},
            "response": {"status": 200, "httpVersion": "HTTP/2", "content": {"mimeType": "application/json"}},
            "timings": timings,
        }

    if second:
        entries = [row("second", "2025-01-02T04:05:00Z", 50, {
            "blocked": 0, "dns": 0, "connect": 0, "ssl": 0, "send": 5, "wait": 40, "receive": 5,
        })]
    else:
        entries = [
            row("slow", "2025-01-02T04:05:00Z", 1600, {
                "blocked": 10, "dns": 20, "connect": 100, "ssl": 60, "send": 5, "wait": 1400, "receive": 65,
            }),
            row("partial", "2025-01-02T04:05:01Z", 1200, {
                "blocked": 0, "dns": -1, "connect": -1, "ssl": -1, "send": 0, "wait": 1000, "receive": 200,
            }),
            row("clock-unknown", "2025-01-02T04:06:00", 100, {
                "blocked": 0, "dns": 20, "connect": 10, "ssl": 30, "send": 10, "wait": 70, "receive": 0,
            }),
            row("zero", "2025-01-02T04:05:02Z", 0, {
                "blocked": 0, "dns": 0, "connect": 0, "ssl": 0, "send": 0, "wait": 0, "receive": 0,
            }),
            row("no-total", "2025-01-02T04:05:03Z", -1, {"wait": 50}),
        ]
    path.write_text(json.dumps({"log": {
        "pages": [{"id": "p", "pageTimings": {"onLoad": 0 if second else 900}}],
        "entries": entries,
    }}))


class HARRequestViewTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.source = self.root / "example.har"
        self.session = self.root / "example.wsdb"
        write_har(self.source)
        self.original = analyze_recording(str(self.source))
        import_recording(str(self.source), str(self.session))
        self.source.unlink()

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

    def test_reopened_archive_keeps_direct_timings_and_original_entry_index(self):
        self.assertFalse(self.source.exists())
        html, data = self.report()
        originals = {r["source_index"]: r for r in self.original["requests"]}
        self.assertEqual(len(data["timeline"]), 5)
        for event in data["timeline"]:
            self.assertEqual(event["source"], "browser.har")
            payload = event["payload"]["request"]
            original = originals[event["source_index"]]
            for field in ("duration_ms", "offset_ms", "timing", "started_at"):
                self.assertEqual(payload[field], original[field])
            self.assertTrue(event["event_id"].startswith("evt_"))
        self.assertIn('id="har-requests"', html)
        self.assertNotIn("DEMO-TOKEN-NOT-REAL", html)

    @unittest.skipUnless(shutil.which("node"), "Node unavailable: HAR offline viewer behavior tests")
    def test_phase_totals_missing_zero_inconsistency_and_exact_reveal(self):
        html, data = self.report()
        self.run_script(html, data, r"""
const all=n=>[n.textContent,...n.children.flatMap(all)].join(' ');
const locate=entry=>data.timeline.findIndex(e=>e.source_index===entry);
const control=(key,v)=>{get('har-'+key).value=v;get('har-'+key).oninput()};
assert.equal(harRows,null);showView('har-requests');
assert.match(get('har-count').textContent,/5 matching \/ 5 embedded HAR request events/);
assert.equal(harMatches[0].event.source_index,1);
get('har-request-rows').children[0].children[6].children[0].onclick();
let info=harPhaseData(data.timeline[harSelected]),txt=all(get('har-request-detail'));
assert.equal(info.total,1600);assert.equal(info.primarySum,1600);assert.equal(info.phases.ssl_ms,60);
assert.equal(info.maximum,1400);assert.equal(info.known,6);
assert.match(txt,/TLS overlaps connection and is excluded/);
assert.match(txt,/Largest reported primary phase: Wait \/ first byte \(1400 ms\)/);
assert.match(txt,/not proof of cause/);
assert.match(txt,/Reported primary phases reconcile/);
assert.match(txt,/Navigation onLoad 900 ms/);
assert.match(txt,new RegExp(data.timeline[harSelected].event_id));
info=harPhaseData(data.timeline[locate(2)]);assert.equal(info.phases.dns_ms,null);
assert.equal(info.phases.queueing_ms,0);assert.equal(info.known,4);assert.equal(info.primarySum,1200);
inspectHarRequest(locate(2));txt=all(get('har-request-detail'));
assert.match(txt,/DNS lookup Unavailable/);assert.match(txt,/Blocked \/ queueing 0 ms/);
assert.match(txt,/Incomplete stage coverage/);
info=harPhaseData(data.timeline[locate(3)]);assert.ok(info.mismatch&&info.tlsMismatch);
inspectHarRequest(locate(3));txt=all(get('har-request-detail'));
assert.match(txt,/do not reconcile/);assert.match(txt,/TLS duration exceeds connect/);
assert.match(txt,/Source HAR start unavailable/);
inspectHarRequest(locate(4));txt=all(get('har-request-detail'));
assert.match(txt,/Reported request duration 0 ms/);assert.match(txt,/No positive reported primary phase/);
inspectHarRequest(locate(5));assert.equal(harPhaseData(data.timeline[harSelected]).total,null);
control('coverage','partial');assert.equal(harMatches.length,2);
control('coverage','mismatch');assert.equal(harMatches.length,1);
control('coverage','');control('sort','ttfb_ms');assert.equal(harMatches[0].event.source_index,1);
control('q','partial');assert.equal(harMatches.length,1);
inspectHarRequest(locate(2));
showView('timeline');get('event-q').value='slow';get('event-q').oninput();
const saved=get('event-count').textContent;
showView('har-requests');
get('har-request-detail').children.find(n=>n.tag==='button'&&n.textContent==='Reveal exact event in Timeline').onclick();
assert.equal(activeView,'timeline');assert.ok(get('event-q').disabled);
assert.match(get('event-focus-label').textContent,new RegExp(data.timeline[locate(2)].event_id));
get('event-back-finding').onclick();assert.equal(activeView,'har-requests');assert.equal(get('event-count').textContent,saved);
assert.equal(harQ.value,'partial');assert.equal(harSort.value,'ttfb_ms');assert.equal(harSelected,locate(2));
""")

    @unittest.skipUnless(shutil.which("node"), "Node unavailable: HAR clock and links tests")
    def test_unavailable_har_start_not_used_in_clock_filters_and_waterfall(self):
        html, data = self.report()
        self.run_script(html, data, r"""
const e=data.timeline.find(e=>e.source_index===3);
assert.equal(eventClock(e).wall,null);assert.match(eventTimeLabel(e),/Source HAR start unavailable/);
showView('timeline');get('event-from').value='2025-01-02T04:06';get('event-from').oninput();
get('event-through').value='2025-01-02T04:06';get('event-through').oninput();
assert.match(get('event-count').textContent,/0 matching/);
get('event-reset').onclick();
const timelineButton=get('events').children[0].children[6].children[0];
assert.equal(timelineButton.textContent,'Inspect HAR phases');timelineButton.onclick();
assert.equal(activeView,'har-requests');assert.equal(harSelected,0);
showView('waterfall');
assert.match(get('waterfall-limitation').textContent,/4 plotted \/ 4 valid observations; 1 without/);
const row=get('waterfall-svg').children.find(n=>n.tag==='g');
row.onclick({});
const b=get('waterfall-explanation').children.find(n=>n.tag==='button');
assert.equal(b.textContent,'Inspect clicked HAR request phases');b.onclick();
assert.equal(activeView,'har-requests');assert.equal(harSelected,0);
""")

    @unittest.skipUnless(shutil.which("node"), "Node unavailable: HAR paging tests")
    def test_request_paging_reveal_and_sort_preserve_exact_ids(self):
        html, data = self.report()
        template = data["timeline"][0]
        data["timeline"] = [
            {**template, "event_id": f"evt_synthetic_{i:03d}", "sequence": i + 1,
             "source_index": i + 1}
            for i in range(63)
        ]
        data["summary"]["counts"]["events"] = 63
        self.run_script(html, data, r"""
showView('har-requests');assert.equal(get('har-request-rows').children.length,50);
get('har-next').onclick();assert.equal(get('har-request-rows').children.length,13);
assert.match(get('har-count').textContent,/Rows 51–63/);
get('har-request-rows').children[12].onclick();
assert.equal(harSelected,62);
const reveal=get('har-request-detail').children.find(n=>n.tag==='button'&&n.textContent==='Reveal exact event in Timeline');
reveal.onclick();assert.match(get('event-focus-label').textContent,/evt_synthetic_062/);
get('event-back-finding').onclick();
assert.match(get('har-count').textContent,/Rows 51–63/);
assert.equal(harSelected,62);
get('har-q').value='evt_synthetic_062';get('har-q').oninput();
assert.match(get('har-count').textContent,/1 matching \/ 63 embedded/);
assert.equal(harMatches[0].index,62);
""")

    @unittest.skipUnless(shutil.which("node"), "Node unavailable: separate archive and redaction tests")
    def test_multiple_archives_keep_separate_clocks_and_redacted_timing_unknown(self):
        second = self.root / "second.har"
        write_har(second, second=True)
        ingest_session(str(self.session), str(second))
        second.unlink()
        html, data = self.report()
        self.run_script(html, data, r"""
showView('har-requests');
assert.equal(harMatches.length,6);
const first=data.timeline[0],last=data.timeline[data.timeline.length-1];
assert.notEqual(first.artifact_id,last.artifact_id);
assert.equal(exactHarArchive(first).navigation_onload_ms,900);
assert.equal(exactHarArchive(last).navigation_onload_ms,0);
get('har-artifact').value=last.artifact_id;get('har-artifact').oninput();
assert.equal(harMatches.length,1);inspectHarRequest(harMatches[0].index);
const all=n=>[n.textContent,...n.children.flatMap(all)].join(' ');
assert.match(all(get('har-request-detail')),/Navigation onLoad 0 ms/);
""")
        standard_html, standard = self.report(share_safe=True)
        self.run_script(standard_html, standard, r"""
const first=data.timeline[0],last=data.timeline[data.timeline.length-1];
assert.equal(exactHarArchive(first).navigation_onload_ms,900);
assert.equal(exactHarArchive(last).navigation_onload_ms,0);
""")
        safe_html, safe = self.report(share_safe=True, redaction_rules=RedactionRules(key_patterns=("timing", "artifact_id")))
        self.assertNotIn("DEMO-TOKEN-NOT-REAL", safe_html)
        self.run_script(safe_html, safe, r"""
showView('har-requests');
const info=harPhaseData(data.timeline[0]);assert.equal(info.known,0);assert.equal(info.primarySum,null);
assert.equal(exactHarArchive(data.timeline[0]),null);
inspectHarRequest(0);
const all=n=>[n.textContent,...n.children.flatMap(all)].join(' ');
assert.match(all(get('har-request-detail')),/No exact archive summary matched/);
assert.match(all(get('har-request-detail')),/DNS lookup Unavailable/);
""")
