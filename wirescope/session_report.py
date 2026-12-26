from __future__ import annotations

import json
import os
from fnmatch import fnmatchcase
from html import escape
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple

from .artifacts import atomic_binary_writer
from .redact import RedactionRules, is_sensitive_path, redact_structure, redact_text, strict_share_safe_rules
from .session import SessionError, SessionStore


SESSION_REPORT_SCHEMA_VERSION = 2
SESSION_REPORT_LIMITS = {
    "timeline": 10_000,
    "entities": 10_000,
    "relations": 20_000,
    "findings": 5_000,
    "attachments": 10_000,
}
MAX_SESSION_REPORT_TEXT_CHARS = 256 * 1024 * 1024
MAX_SESSION_HTML_BYTES = 256 * 1024 * 1024


def _bounded_report_text_size(store: SessionStore) -> int:
    finding_query = (
        """SELECT COALESCE(SUM(
               length(title) + length(explanation) + length(recommendation) +
               length(evidence_json) + COALESCE(length(limitations_json), 0)
           ), 0) FROM (
               SELECT title, explanation, recommendation, evidence_json, limitations_json
               FROM findings ORDER BY timestamp DESC LIMIT ?
           )"""
        if store.schema_version >= 2
        else
        """SELECT COALESCE(SUM(
               length(title) + length(explanation) + length(recommendation) + length(evidence_json)
           ), 0) FROM (
               SELECT title, explanation, recommendation, evidence_json
               FROM findings ORDER BY timestamp DESC LIMIT ?
           )"""
    )
    queries = (
        (
            """SELECT COALESCE(SUM(
                   length(timestamp) + length(source) + length(event_type) + length(severity) +
                   COALESCE(length(entity_id), 0) + COALESCE(length(correlation_id), 0) +
                   length(payload_json)
               ), 0) FROM (
                   SELECT timestamp, source, event_type, severity, entity_id, correlation_id, payload_json
                   FROM events ORDER BY sequence LIMIT ?
               )""",
            SESSION_REPORT_LIMITS["timeline"],
        ),
        (
            """SELECT COALESCE(SUM(
                   length(entity_type) + length(entity_key) + length(label) + length(attributes_json)
               ), 0) FROM (
                   SELECT entity_type, entity_key, label, attributes_json
                   FROM entities ORDER BY last_seen DESC LIMIT ?
               )""",
            SESSION_REPORT_LIMITS["entities"],
        ),
        (
            """SELECT COALESCE(SUM(
                   length(source_id) + length(relation_type) + length(target_id) + length(evidence_json)
               ), 0) FROM (
                   SELECT source_id, relation_type, target_id, evidence_json
                   FROM relations ORDER BY last_seen DESC LIMIT ?
               )""",
            SESSION_REPORT_LIMITS["relations"],
        ),
        (finding_query, SESSION_REPORT_LIMITS["findings"]),
    )
    total = 0
    for query, limit in queries:
        total += int(store.connection.execute(query, (limit,)).fetchone()[0])
        if total > MAX_SESSION_REPORT_TEXT_CHARS:
            raise SessionError(
                f"session report content exceeds {MAX_SESSION_REPORT_TEXT_CHARS} characters"
            )
    return total


def _share_safe_session_data(data: Dict[str, Any], rules: RedactionRules) -> Dict[str, Any]:
    """Sanitize report data without collapsing containers required by the UI."""

    result = redact_structure(data, rules)
    summary = result.get("summary")
    original_summary = data.get("summary")
    if not isinstance(original_summary, dict):
        raise SessionError("session report summary has an invalid structure")

    def explicit_key_match(key: str) -> bool:
        folded = key.casefold()
        return any(fnmatchcase(folded, pattern.casefold()) for pattern in rules.key_patterns)

    summary_redacted = explicit_key_match("summary") or is_sensitive_path(("summary",), rules)
    if not isinstance(summary, dict):
        if not summary_redacted:
            raise SessionError("session report summary has an invalid structure")
        summary = {
            "schema_version": "[REDACTED]",
            "path": "[REDACTED]",
            "sessions": [],
            "counts": {},
            "events_by_type": {},
            "events_by_source": {},
            "entities_by_type": {},
        }
        result["summary"] = summary

    # The database location is operational metadata, never report evidence.
    # Redact it explicitly even for portable paths such as /tmp/capture.wsdb
    # that do not contain a recognizable user-home component.
    summary["path"] = "[REDACTED]"

    original_sessions = original_summary.get("sessions", [])
    if not isinstance(original_sessions, list):
        raise SessionError("session report sessions must be an array")
    sessions_redacted = (
        summary_redacted
        or explicit_key_match("sessions")
        or is_sensitive_path(("summary", "sessions"), rules)
    )
    summary["sessions"] = (
        []
        if sessions_redacted
        else [
            redact_structure(item, rules, path=("summary", "sessions", str(index)))
            for index, item in enumerate(original_sessions)
        ]
    )

    # Aggregation maps are structural data. Event names such as
    # ``session.started`` must not be mistaken for credential-bearing keys.
    for field in ("counts", "events_by_type", "events_by_source", "entities_by_type"):
        original = original_summary.get(field, {})
        if isinstance(original, dict):
            field_redacted = summary_redacted or explicit_key_match(field) or is_sensitive_path(("summary", field), rules)
            if field_redacted:
                # A withheld aggregate is unknown, not a measured zero.
                summary[field] = {}
            else:
                projected: Dict[str, Any] = {}
                for key, value in original.items():
                    key_text = str(key)
                    output_key = redact_text(key_text, rules)
                    if output_key in projected:
                        base = output_key
                        suffix = 2
                        while f"{base}#{suffix}" in projected:
                            suffix += 1
                        output_key = f"{base}#{suffix}"
                    path = ("summary", field, key_text)
                    projected[output_key] = (
                        "[REDACTED]"
                        if explicit_key_match(key_text) or is_sensitive_path(path, rules)
                        else redact_structure(value, rules, path=path)
                    )
                summary[field] = projected

    # A custom path rule may replace an entire row with a scalar redaction
    # marker. Keep only readable record containers in the offline views, so no
    # collapsed placeholder is treated as an event/entity or used as an ID.
    for field in ("timeline", "entities", "relations", "findings", "attachments"):
        records = result.get(field)
        result[field] = [item for item in records if isinstance(item, dict)] if isinstance(records, list) else []
    for relation in result["relations"]:
        evidence = relation.get("evidence")
        if isinstance(evidence, dict) and "source_scope" in evidence:
            scope = evidence["source_scope"]
            if isinstance(scope, str) and scope.startswith("artifact:"):
                evidence["source_scope"] = "artifact:[REDACTED]"
            elif isinstance(scope, str) and scope.startswith("live:"):
                evidence["source_scope"] = "live:[REDACTED]"
            else:
                evidence["source_scope"] = "[REDACTED]"
    for attachment in result["attachments"]:
        attachment["uri"] = "[REDACTED]"
    if not isinstance(summary.get("sessions"), list):
        raise SessionError("share-safe report sessions must remain an array")
    summary["sessions"] = [item for item in summary["sessions"] if isinstance(item, dict)]
    return result


def _reject_source_output_collision(session_path: str, output: str) -> None:
    source = Path(session_path).expanduser().absolute()
    destination = Path(output).expanduser().absolute()
    try:
        if destination.exists() and os.path.samefile(source, destination):
            raise SessionError("session report output must not replace its source database")
    except FileNotFoundError:
        pass
    if os.path.normcase(os.path.realpath(str(source))) == os.path.normcase(os.path.realpath(str(destination))):
        raise SessionError("session report output must not replace its source database")


def _report_attachments(store: SessionStore) -> List[Dict[str, Any]]:
    """Project only references embedded in the report, never open their URIs."""
    if store.schema_version < 3:
        return []
    # Same total order and projection as SessionStore.attachments(). Its higher
    # management limit is intentional there, but not for HTML export.
    rows = store.connection.execute(
        "SELECT * FROM attachments ORDER BY added_at, id LIMIT ?",
        (SESSION_REPORT_LIMITS["attachments"],),
    )
    try:
        return [store._attachment_value(row) for row in rows]
    finally:
        rows.close()


def build_session_report_data(
    session_path: str,
    *,
    share_safe: bool = False,
    redaction_rules: Optional[RedactionRules] = None,
) -> Dict[str, Any]:
    with SessionStore(session_path, read_only=True) as store:
        # Pin the first read through the last projection. Without this a WAL
        # writer can commit after the size guard and before the rows are read.
        # The private read-only connection closes before redaction/rendering.
        store.connection.execute("BEGIN")
        summary = store.summary()
        _bounded_report_text_size(store)
        timeline = store.timeline(limit=SESSION_REPORT_LIMITS["timeline"])
        browser_timing = any(
            str(event.get("event_type", "")).startswith("browser.Network")
            or "request" in str(event.get("event_type", "")).lower()
            for event in timeline
        )
        data = {
            "schema_version": SESSION_REPORT_SCHEMA_VERSION,
            "summary": summary,
            "timeline": timeline,
            "entities": store.entities(limit=SESSION_REPORT_LIMITS["entities"]),
            "relations": store.relations(limit=SESSION_REPORT_LIMITS["relations"]),
            "findings": store.findings(limit=SESSION_REPORT_LIMITS["findings"]),
            "attachments": _report_attachments(store),
            "selection_model": {
                "schema_version": 1,
                "multi_select_limit": 20,
                "linked_views": ["graph", "waterfall", "timeline", "explanation"],
            },
            "visibility": {
                "browser_timing": browser_timing,
                "waterfall_limitation": (
                    None
                    if browser_timing
                    else "Browser request timing is unavailable. Ingest HAR/Chromium NetLog or enable browser capture."
                ),
            },
            "limits": dict(SESSION_REPORT_LIMITS),
            "sharing_safety": {
                "mode": "share-safe" if share_safe else "private",
                "safe_to_publish_without_review": False,
                "warnings": (
                    ["Strict redaction was applied.", "Domain names and event categories can still reveal activity; review before publishing."]
                    if share_safe
                    else ["This private report was not prepared for sharing."]
                ),
            },
        }
    if share_safe:
        data = _share_safe_session_data(data, strict_share_safe_rules(redaction_rules))
    return data


# Static offline viewer code; consumes only the (possibly redacted) embedded report.
_TIMELINE_SCRIPT = r"""
// Timeline filters only inspect metadata embedded in each observation. Never fan an
// inferred entity relationship or an IP-to-name lookup out across other events.
const timelinePageSize = 100;
const eventCtl = Object.fromEntries(
  ['q','type','app','host','protocol','from','through','count','prev','next','reset']
    .map(key => [key, document.getElementById('event-' + key)])
);
const eventBody = document.getElementById('events');
const folded = v => typeof v === 'string' ? v.trim().toLowerCase() : '';
const hostKey = v => folded(v).replace(/\.$/, '').replace(/^\[([a-f\d:.]+)\]$/i, '$1');

function eventTimeMs(value) {
  // Reject timestamps with no time zone rather than guessing the viewer's zone.
  if (typeof value !== 'string' ||
      !/^\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)$/i.test(value)) return null;
  const hour=Number(value.slice(11,13)), minute=Number(value.slice(14,16)), second=Number(value.slice(17,19));
  if(hour>23||minute>59||second>59)return null;
  const day = value.slice(0,10), midnight = Date.parse(day + 'T00:00:00Z');
  if (!Number.isFinite(midnight) || new Date(midnight).toISOString().slice(0,10) !== day) return null;
  const ms = Date.parse(value.replace(' ', 'T'));
  return Number.isFinite(ms) ? ms : null;
}
function eventInstant(value) {
  const ms=eventTimeMs(value);return ms===null?null:Math.floor(ms/60000);
}

// Explicit import-time indexes must never become observation times.
function eventClock(event){
  const clock=event.payload?.clock;
  if(typeof clock==='string'&&/\[redacted/i.test(clock))return {wall:null,label:'Source clock metadata redacted'};
  if(clock&&typeof clock==='object'){
    const marker=clock.timestamp_is_event_time,basis=clock.storage_timestamp_basis;
    if(marker===false||basis==='ingest-time-index-only'||clock.normalization==='ingest-time'||clock.normalization==='unparseable-source-time'){
      const parts=['Source wall time unavailable'];
      if(basis==='ingest-time-index-only'||marker===false)parts.push('indexed at import '+text(event.timestamp));
      else parts.push('storage index '+text(event.timestamp));
      if(Number.isFinite(clock.source_time_ms))parts.push('source clock '+clock.source_time_ms+' ms (not UTC)');
      if(Number.isInteger(clock.trace_index))parts.push('trace '+clock.trace_index);
      if(clock.cross_sensor_time_comparable===false)parts.push('not cross-sensor comparable');
      return {wall:null,label:parts.join(' · ')};
    }
    if(marker!==undefined&&marker!==true)return {wall:null,label:'Source wall time unavailable (clock marker unreadable)'};
    if(marker===true||Object.prototype.hasOwnProperty.call(clock,'wall_time_utc')){
      const wall=clock.wall_time_utc;
      if(eventTimeMs(wall)===null)return {wall:null,label:'Source wall time unavailable'};
      const estimated=basis==='source-wall-clock-estimate';
      return {wall,label:wall+(estimated?' · estimated source wall time':'')+(clock.cross_sensor_time_comparable===false?' · not cross-sensor comparable':''),estimated};
    }
  }
  if(isHarRequest(event)){
    const request=harRequestData(event),started=request.started_at;
    if(request.offset_ms===null||typeof started!=='string'||eventTimeMs(started)===null)
      return {wall:null,label:'Source HAR start unavailable · storage index '+text(event.timestamp)};
    return {wall:started,label:started+' · HAR request start'};
  }
  return {wall:event.timestamp,label:text(event.timestamp)+(clock?.normalization==='assumed-utc'?' · UTC assumed by importer':'')};
}
function eventTimeLabel(event){return eventClock(event).label}

function eventFacets(event) {
  const p = event.payload || {}, c = p.connection || {}, req = p.request || {};
  const params = p.params || {}, br = params.request || {}, res = params.response || {};
  const clean = values => values.filter(v => typeof v === 'string' && v.trim() && !/\[redacted\]/i.test(v));
  function urlHost(v) {
    if (!clean([v]).length || !/^(?:https?|wss?):\/\//i.test(v)) return '';
    try { return new URL(v).hostname; } catch (_) { return ''; }
  }
  return {
    app: clean([c.process, p.process]),
    host: clean([c.remote?.host, p.remote?.host, p.domain, p.server_name,
                 p.remote_ip, req.domain, req.host, req.remote_ip, res.remoteIPAddress, urlHost(req.url), urlHost(br.url), urlHost(res.url)]),
    protocol: clean([c.protocol, p.protocol, p.application_protocol, req.protocol, res.protocol,
                     req.security_details?.protocol, res.securityDetails?.protocol]),
    minute: eventInstant(eventClock(event).wall)
  };
}

const facets = data.timeline.map(eventFacets);
// Capped suggestions are not an inclusion limit: users can enter any exact value.
for (const key of ['app','host','protocol']) {
  const normalize = key === 'host' ? hostKey : folded;
  const seen = new Map();
  for (const f of facets) for (const value of f[key]) {
    const k = normalize(value);
    if (!seen.has(k) && seen.size < 100) seen.set(k, value);
  }
  const list = document.getElementById('event-' + key + '-list');
  for (const value of Array.from(seen.values()).sort()) {
    const option = el('option',''); option.value = value; list.append(option);
  }
}

[...new Set(data.timeline.map(e=>e.event_type))].sort().forEach(v=>eventCtl.type.append(el('option',v)));
let eventPage = 0, eventMatches = [], invalidTimeRange = false;
let previousScope=null, previousQuery='', drawnEventRows=[], evidenceFocus=null, evidenceReturnView='findings';
function filterEvents() {
  if(evidenceFocus!==null)return;
  eventPage = 0;
  const app = folded(eventCtl.app.value), host = hostKey(eventCtl.host.value);
  const protocol = folded(eventCtl.protocol.value), q = folded(eventCtl.q.value), type = eventCtl.type.value;
  const from = eventCtl.from.value ? eventInstant(eventCtl.from.value + ':00Z') : null;
  const through = eventCtl.through.value ? eventInstant(eventCtl.through.value + ':00Z') : null;
  invalidTimeRange = !!((eventCtl.from.value && from === null) || (eventCtl.through.value && through === null) ||
    eventCtl.from.validity?.badInput || eventCtl.through.validity?.badInput ||
    (from !== null && through !== null && from > through));
  const exact = (vals, normalize, key) => !key || vals.some(v => normalize(v) === key);
  const invalidHost=!!(folded(eventCtl.host.value) && !host);
  const scope=JSON.stringify([type,app,host,protocol,from,through,invalidTimeRange,invalidHost]);
  const refine=scope===previousScope&&q.startsWith(previousQuery);
  const matches=[];
  if(!invalidTimeRange&&!invalidHost){
    const visit=i=>{
      const e=data.timeline[i],f=facets[i];
      if ((!type || type === e.event_type) &&
          exact(f.app, folded, app) && exact(f.host, hostKey, host) && exact(f.protocol, folded, protocol) &&
          (from === null || (f.minute !== null && f.minute >= from)) &&
          (through === null || (f.minute !== null && f.minute <= through)) &&
          (!q || text([e.source,e.event_type,e.severity,e.payload]).toLowerCase().includes(q))) matches.push(i);
    };
    if(refine)eventMatches.forEach(visit);
    else for(let i=0;i<data.timeline.length;i++)visit(i);
  }
  eventMatches=matches;previousScope=scope;previousQuery=q;
  renderEvents();
}
function renderEvents() {
  eventBody.textContent = '';
  drawnEventRows=[];
  const focusBanner=document.getElementById('event-focus');
  const focusLabel=document.getElementById('event-focus-label');
  const focused=evidenceFocus!==null;
  focusBanner.hidden=!focused;
  for(const key of ['q','type','app','host','protocol','from','through','reset'])eventCtl[key].disabled=focused;
  if(focused){
    const event=data.timeline[evidenceFocus];
    focusLabel.textContent='Exact evidence event '+event.event_id+' · previous filters and page preserved.';
    document.getElementById('event-back-finding').textContent=evidenceReturnView==='har-requests'?'Back to HAR requests':evidenceReturnView==='relations'?'Back to relation':'Back to finding';
    eventCtl.count.textContent='1 exact evidence event / '+data.timeline.length+' embedded · not the filtered view';
    eventCtl.prev.disabled=eventCtl.next.disabled=true;
    appendEventRow(evidenceFocus,true);return;
  }
  const count = eventMatches.length, total = data.timeline.length;
  const start = eventPage * timelinePageSize, end = Math.min(start + timelinePageSize, count);
  const datasetTotal = data.summary.counts?.events;
  const privateCounts = data.sharing_safety?.mode === 'private' &&
    Number.isSafeInteger(datasetTotal) && datasetTotal >= total;
  const scope = privateCounts ? datasetTotal + ' stored in session database' : 'full database total not compared';
  eventCtl.count.textContent = (count ? 'Rows ' + (start+1) + '–' + end + ' · ' : '') +
    count + ' matching / ' + total + ' embedded · ' + scope;
  eventCtl.prev.disabled = start === 0;
  eventCtl.next.disabled = end >= count;
  if (!count) {
    const tr = el('tr','');
    const message = invalidTimeRange ? 'Invalid UTC range. Enter complete minutes, with From not after Through.' :
      total ? 'No embedded events match these filters. Clear filters to see the embedded timeline.' :
              'No timeline events are embedded in this report.';
    const cell = el('td',message,'muted'); cell.colSpan = 7; tr.append(cell); eventBody.append(tr);
    return;
  }
  for (const i of eventMatches.slice(start, end)) appendEventRow(i,false);
}
function appendEventRow(i,focused) {
  const e=data.timeline[i],tr=el('tr','');
  tr.classList.toggle('selected',selectedEntity(e.entity_id));
  if(!linkableEntity(e.entity_id))tr.setAttribute('title',linkStatus(e.entity_id));
  tr.classList.toggle('evidence-focused',focused);
  tr.onclick=click=>choose(e.entity_id,click.ctrlKey||click.metaKey);
  [e.sequence,eventTimeLabel(e),e.source,e.event_type,e.severity,e.entity_id||'',e.payload].forEach(
    (v,j)=>tr.append(el('td',v,j===3?'type':j===4?e.severity:'')));
  if(isHarRequest(e)){
    const action=proofButton('Inspect HAR phases',click=>{click?.stopPropagation?.();inspectHarRequest(i)});
    tr.children[6].append(action);
  }
  eventBody.append(tr);drawnEventRows.push([tr,e.entity_id]);
}
function revealEvidenceEvent(index,returnView='findings'){
  if(!Number.isInteger(index)||index<0||index>=data.timeline.length)return;
  evidenceFocus=index;evidenceReturnView=returnView;showView('timeline');
  document.getElementById('event-focus').scrollIntoView?.({block:'nearest'});
}
document.getElementById('event-return').onclick=()=>{evidenceFocus=null;renderEvents()};
document.getElementById('event-back-finding').onclick=()=>{
  evidenceFocus=null;renderEvents();showView(evidenceReturnView);
  (evidenceReturnView==='har-requests'?harPanel:evidenceReturnView==='relations'?relationPanel:proofPanel).scrollIntoView?.({block:'nearest'});
};
function refreshTimelineSelection(){
  for(const [row,id] of drawnEventRows)row.classList.toggle('selected',selectedEntity(id));
}
for (const key of ['q','type','app','host','protocol','from','through']) eventCtl[key].oninput = filterEvents;
eventCtl.prev.onclick = () => { if (evidenceFocus===null&&eventPage > 0) { eventPage--; renderEvents(); } };
eventCtl.next.onclick = () => {
  if (evidenceFocus===null&&(eventPage + 1) * timelinePageSize < eventMatches.length) { eventPage++; renderEvents(); }
};
eventCtl.reset.onclick = () => {
  if(evidenceFocus!==null)return;
  for (const key of ['q','type','app','host','protocol','from','through']) eventCtl[key].value = '';
  filterEvents(); eventCtl.q.focus();
};
filterEvents();
"""


_PAGED_VIEWS_SCRIPT = r"""
// Lazy, bounded DOM pages; navigation never changes the underlying evidence.
function reportPage(prefix, records, bodyId, pageSize, renderRow, empty) {
  const count = document.getElementById(prefix + '-count');
  const prev = document.getElementById(prefix + '-prev'), next = document.getElementById(prefix + '-next');
  const body = document.getElementById(bodyId);
  let page = 0, matches = records, drawn = [];
  function render() {
    body.textContent = '';
    drawn = [];
    const start = page * pageSize, end = Math.min(start + pageSize, matches.length);
    const total = data.summary.counts?.[prefix];
    const scope = data.sharing_safety?.mode === 'private' && Number.isSafeInteger(total) && total >= records.length
      ? total + ' stored in session database' : 'full database total not compared';
    count.textContent = (end ? 'Rows ' + (start+1) + '–' + end + ' · ' : '') +
      matches.length + ' matching / ' + records.length + ' embedded · ' + scope;
    prev.disabled = start === 0;
    next.disabled = end >= matches.length;
    if (!matches.length) {
      if (prefix === 'findings') body.append(el('p',empty,'muted'));
      else {
        const tr = el('tr',''), td = el('td',records.length ? 'No embedded records match the filter.' : empty,'muted');
        td.colSpan = prefix === 'attachments' ? 7 : 6; tr.append(td); body.append(tr);
      }
    }
    for (let i=start; i<end; i++) {
      const row = renderRow(matches[i]);
      drawn.push([row,matches[i]]);
      body.append(row);
    }
  }
  prev.onclick = () => { if(page>0) {page--;render()} };
  next.onclick = () => { if((page+1)*pageSize < matches.length) {page++;render()} };
  return {
    render,
    filter: predicate => { page=0;matches=records.filter(predicate);render() },
    refreshSelection: () => {for (const [row,item] of drawn) row.classList.toggle('selected',selectedEntity(item.id))}
  };
}

function tableRow(fields,typeIndex=-1) {
  const tr = el('tr','');
  fields.forEach((v,i)=>tr.append(el('td',v,i===typeIndex?'type':'')));
  return tr;
}

const entityQ = document.getElementById('entity-q'), entityType = document.getElementById('entity-type');
const entityPager = reportPage('entities',data.entities,'entity-rows',100,e=>{
  const tr = tableRow([e.entity_type,e.label,e.id,e.first_seen,e.last_seen,e.attributes],0);
  tr.classList.toggle('selected',selectedEntity(e.id));
  if(!linkableEntity(e.id))tr.setAttribute('title',linkStatus(e.id));
  tr.onclick=event=>choose(e.id,event.ctrlKey||event.metaKey);
  return tr;
},'No entities are embedded.');
[...new Set(data.entities.map(e=>e.entity_type))].sort().forEach(v=>entityType.append(el('option',v)));
entityQ.oninput = entityType.oninput = ()=>{
  const q = entityQ.value.toLowerCase(), type = entityType.value;
  entityPager.filter(e=>(!type||e.entity_type===type)&&(!q||text([e.id,e.entity_type,e.label,e.attributes]).toLowerCase().includes(q)));
};

const relationPager = reportPage('relations',data.relations,'relation-rows',100,r=>{
  const tr=tableRow([r.source?.label||'Unavailable',r.relation,r.target?.label||'Unavailable',recordedConfidence(r.confidence),r.last_seen,null],1);
  tr.children[5].append(proofButton('Inspect rationale',click=>{click?.stopPropagation?.();openRelationProof(r)}));
  if(!linkableRelation(r))tr.setAttribute('title','At least one exact relation endpoint is not linkable in this report.');
  tr.onclick=event=>chooseRelation(r,event.ctrlKey||event.metaKey);
  return tr;
},'No relations are embedded.');

const findingPager = reportPage('findings',data.findings,'finding-rows',50,f=>{
  const card=el('div','','panel');
  card.append(el('h3',`[${f.severity}] ${f.title}`,f.severity),el('p',f.explanation),
    el('p',f.recommendation,'muted'),proofButton('Why this finding?',()=>openFindingProof(f)));
  return card;
},'No findings are embedded.');

const attachmentPager = reportPage('attachments',data.attachments||[],'attachment-rows',100,a=>
  tableRow([a.attachment_type,a.display_name,a.mime_type,a.availability,a.size_bytes,a.sha256,a.uri]),'No attachment references are embedded.');

const rawData = document.getElementById('raw-data'), rawLoad = document.getElementById('raw-load');
let rawReady=false;
function renderRaw() {
  if(!rawReady){
    rawData.textContent=JSON.stringify(data,null,2);rawReady=true;rawLoad.disabled=true;
    rawLoad.textContent='Complete embedded JSON loaded';
  }
}
rawLoad.onclick=renderRaw;

function renderActiveView() {
  // Only allocate expensive pages on demand. A selected entity is synchronized
  // with each rendered view even if a different tab was active when selected.
  switch(activeView){
    case 'graph': renderGraph();renderExplanation();break;
    case 'waterfall': renderWaterfall();break;
    case 'har-requests': renderHarView();break;
    case 'timeline': renderEvents();break;
    case 'entities': entityPager.render();break;
    case 'relations': relationPager.render();renderRelationProof();break;
    case 'findings': findingPager.render();break;
    case 'attachments': attachmentPager.render();break;
    case 'raw':
      // Opening tiny reports behaves as before. Large full dumps are explicit.
      if(document.getElementById('wirescope-session-data').textContent.length<=1000000)renderRaw();
      break;
  }
}
"""

_WATERFALL_SCRIPT = r"""
const waterfallSvg=document.getElementById('waterfall-svg');
let waterfallHarIndex=null;
function renderWaterfall() {
  const detail=document.getElementById('waterfall-explanation');
  detail.textContent='';
  detail.append(el('h2','Selection'),el('p',selected.size?
      selected.size+' linked entity selection(s); highlighted observations share their entity IDs.'
      :'Select an observation to synchronize Graph and Timeline.','muted'));
  if(waterfallHarIndex!==null)detail.append(proofButton('Inspect clicked HAR request phases',()=>inspectHarRequest(waterfallHarIndex)));
  const timing = [];
  data.timeline.forEach((event,index)=>{if(/request|response|dns|tls|socket|connect/i.test(event.event_type))timing.push({event,index})});
  // Plot only valid recorded times. Never invent elapsed times from row indexes
  // or extrapolate an interval from duration metadata with unknown time basis.
  const valid = timing.map(({event,index})=>({event,index,ms:eventTimeMs(eventClock(event).wall)})).filter(item=>item.ms!==null);
  const candidates=valid.slice(0,160);
  const limitation=document.getElementById('waterfall-limitation');
  limitation.textContent=(data.visibility.waterfall_limitation||'Observation timing from embedded events.')+' '+
    candidates.length+' plotted / '+valid.length+' valid observations; '+(timing.length-valid.length)+' without a valid explicit timestamp.'+
    (valid.length>160?' First 160 valid observations in stored order.':'')+
    ' Points mark recorded wall times; estimated source wall times may be affected by clock changes or suspend. Reported durations are labels, not inferred time intervals.';
  const w=Math.max(320,waterfallSvg.parentElement.clientWidth-30),row=25,h=Math.max(440,60+candidates.length*row);
  waterfallSvg.setAttribute('viewBox',`0 0 ${w} ${h}`);
  waterfallSvg.textContent='';
  if(!candidates.length){
    const label=svgEl('text',{x:20,y:35,class:'water-label'});
    label.textContent='No valid observation timestamps to plot.';waterfallSvg.append(label);return;
  }
  const times=candidates.map(item=>item.ms),min=Math.min(...times),max=Math.max(...times);
  const left=Math.min(210,w*.42),span=Math.max(80,w-left-90),axisY=24;
  waterfallSvg.append(svgEl('line',{x1:left,y1:axisY,x2:left+span,y2:axisY,class:'axis'}));
  const axisTitle=svgEl('title');
  axisTitle.textContent=new Date(min).toISOString()+' — '+new Date(max).toISOString();
  waterfallSvg.append(axisTitle);
  const first=svgEl('text',{x:left,y:15,class:'water-label'});first.textContent='0 ms';waterfallSvg.append(first);
  if(max!==min){
    const last=svgEl('text',{x:left+span,y:15,class:'water-label','text-anchor':'end'});
    last.textContent=(max-min)+' ms';waterfallSvg.append(last);
  }
  candidates.forEach(({event, ms, index:eventIndex},index)=>{
    const y=45+index*row,x=left+(max===min?0:(ms-min)/(max-min)*span);
    const reported=event.payload?.request?.duration_ms??event.payload?.duration_ms;
    const duration=typeof reported==='number'&&Number.isFinite(reported)&&reported>=0?reported:null;
    const group=svgEl('g',{class:'water-row'});
    group.addEventListener('click',click=>{
      waterfallHarIndex=isHarRequest(event)?eventIndex:null;
      if(!choose(event.entity_id,click.ctrlKey||click.metaKey))renderWaterfall();
    });
    const label=svgEl('text',{x:5,y:y+4,class:'water-label'});
    label.textContent=(event.source+' · '+event.event_type).slice(0,34);
    const point=svgEl('circle',{cx:x,cy:y,r:4,class:'water-bar'+(selectedEntity(event.entity_id)?' active':'')});
    const note=svgEl('title');note.textContent=eventTimeLabel(event)+(duration===null?' · duration unavailable':' · reported duration '+duration+' ms');
    const durationLabel=svgEl('text',{x:left+span+6,y:y+4,class:'water-label'});
    durationLabel.textContent=duration===null?'—':duration+' ms';
    group.append(label,point,note,durationLabel);waterfallSvg.append(group);
  });
}
"""


_PROOF_PANEL_SCRIPT = r"""
// Resolve ONLY explicit identifiers against records already embedded in this
// (possibly redacted) offline report. Never infer a reference from a host,
// label, sequence number or textual similarity.
const proofPanel=document.getElementById('finding-proof');
const evidenceKinds={event:'timeline',entity:'entities',relation:'relations',finding:'findings',session:'sessions'};
let proofIndexes=null,currentProof=null;
function usableId(kind,v){
  if(kind==='relation'&&typeof v==='number')return Number.isSafeInteger(v)&&v>0;
  return typeof v==='string'&&v.trim()!==''&&!/\[redacted/i.test(v);
}
function proofIndex(){
  if(proofIndexes)return proofIndexes;
  proofIndexes={};
  for(const [kind,key] of Object.entries(evidenceKinds)){
    const map=new Map(),records=kind==='session'?(data.summary.sessions||[]):(data[key]||[]);
    records.forEach((record,index)=>{
      const id=kind==='event'?record.event_id:record.id;
      if(usableId(kind,id))map.set(id,map.has(id)?null:{record,index});
    });
    proofIndexes[kind]=map;
  }
  return proofIndexes;
}
function findingReferences(evidence) {
  const keys={event_id:'event',evidence_event_id:'event',entity_id:'entity',relation_id:'relation',
    finding_id:'finding',session_id:'session'};
  const refs=new Map();
  let unreadable=0,visited=0,bounded=false;
  const stack=[evidence],maxNodes=100000;
  function add(kind,id){
    if(typeof id==='string'&&/\[redacted/i.test(id)){unreadable++;return}
    if(!usableId(kind,id)||(kind==='event'&&!id.startsWith('evt_')))return;
    if(refs.size>=maxNodes){bounded=true;return}
    refs.set(kind+'\0'+typeof id+'\0'+id,{kind,id});
  }
  if(typeof evidence==='string')unreadable++;
  while(stack.length&&!bounded){
    const value=stack.pop();
    if(++visited>maxNodes){bounded=true;break}
    if(value&&typeof value==='object'){
      for(const key in value){
        if(!Object.prototype.hasOwnProperty.call(value,key))continue;
        if(++visited>maxNodes){bounded=true;break}
        const item=value[key];
        if(Object.prototype.hasOwnProperty.call(keys,key))add(keys[key],item);
        if(key==='event_ids'||key==='evidence_ids'){
          if(typeof item==='string'&&/\[redacted/i.test(item))unreadable++;
          if(Array.isArray(item))for(const id of item){if(++visited>maxNodes){bounded=true;break}add('event',id);if(bounded)break}
        }
        if(item&&typeof item==='object'){
          if(stack.length+visited>=maxNodes){bounded=true;break}
          stack.push(item);
        }
      }
    }
  }
  return {refs:Array.from(refs.values()).sort((a,b)=>a.kind.localeCompare(b.kind)||String(a.id).localeCompare(String(b.id))),unreadable,bounded};
}
function recordedConfidence(value){
  return typeof value==='number'&&Number.isFinite(value)&&value>=0&&value<=1?Math.round(value*100)+'%':'not available';
}
function proofField(label,value){
  const item=el('div','','proof-field');
  item.append(el('strong',label),el('span',value===null||value===undefined||value===''?'not supplied':value));
  return item;
}
const inferredRules=new Set(['correlate-v3-dns-connection-window','correlate-v3-active-network-state','correlate-v3-request-socket-window']);
const explicitRules=new Set(['browser-request-url-exact','browser-response-ip-exact','browser-security-details-exact',
  'correlate-v3-explicit-source-id','correlate-v3-state-interface-exact','dns-query-name-exact','dns-answer-within-ttl',
  'imported-zeek-endpoint-exact','normalized-request-domain-exact','normalized-request-ip-exact','normalized-request-tls-exact',
  'socket-owner-exact','socket-remote-exact','source-connection-id-exact','source-connection-ip-exact','suricata-alert-flow-id-exact']);
function relationBasis(relation) {
  // A confidence value, even 100%, is not evidence that a rule was direct.
  if(inferredRules.has(relation.rule_id))return 'Inferred correlation (rule-based; not causal proof)';
  if(explicitRules.has(relation.rule_id))return 'Explicit recorded linkage (rule-based)';
  return 'Linkage basis not classified; review the stored rule and evidence';
}
function proofButton(label,action){
  const b=el('button',label);b.type='button';b.onclick=action;return b;
}
function expandableEvidence(label,value){
  const details=el('details','');
  details.append(el('summary',label));
  let loaded=false;
  details.ontoggle=()=>{
    if(details.open&&!loaded){details.append(el('pre',value));loaded=true}
  };
  return details;
}
function renderReference(ref) {
  const indexes=proofIndex(),item=indexes[ref.kind].get(ref.id);
  const card=el('div','','proof-reference');
  card.append(el('strong',ref.kind.toUpperCase()+' · '+ref.id));
  if(!item){
    card.append(el('p',indexes[ref.kind].has(ref.id)?
      'Ambiguous embedded identifier; no exact record selected.':
      'Referenced record is not available in this embedded report (outside its bounds, redacted, or unavailable).','warning'));
    return card;
  }
  const record=item.record;
  if(ref.kind==='event'){
    card.append(el('p','Stored source event · '+(record.event_type||'unspecified type')+' · '+(record.source||'unspecified source'),'type'),
      proofField('Time',eventTimeLabel(record)),proofField('Sequence',record.sequence),proofField('Source record index',record.source_index),
      proofField('Source artifact ID',record.artifact_id),proofField('Original source timestamp',record.original_timestamp),
      el('p',clockComparability(record),'muted'),proofButton('Reveal exact event in Timeline',()=>revealEvidenceEvent(item.index)),expandableEvidence('Stored event payload',record.payload));
    if(isHarRequest(record))card.append(proofButton('Inspect HAR phases',()=>inspectHarRequest(item.index)));
  } else if(ref.kind==='relation'){
    card.append(el('p',relationBasis(record),'type'),
      proofField('Link',text(record.source?.label)+' → '+text(record.relation)+' → '+text(record.target?.label)),
      proofField('Stored confidence',recordedConfidence(record.confidence)),
      proofField('Rule',text(record.rule_id)+' @ '+text(record.rule_version)),
      proofField('Recorded basis',record.confidence_basis),
      proofButton('Inspect relation rationale',()=>openRelationProof(record,'findings')),expandableEvidence('Relation evidence (stored)',record.evidence));
    const nested=findingReferences(record.evidence),ids=nested.refs.filter(r=>r.kind==='event');
    const resolved=ids.filter(r=>!!indexes.event.get(r.id)).length;
    card.append(el('p','Relation-level event references (not direct finding references): '+resolved+' / '+ids.length+' resolved in this report.','muted'));
    if(nested.unreadable||nested.bounded)card.append(el('p','Relation reference inspection incomplete.','warning'));
    const controls=el('div','','page-actions');
    const rows=el('div','');
    let page=0;
    const prev=proofButton('Previous 10',()=>{if(page>0){page--;renderNested()}});
    const next=proofButton('Next 10',()=>{if((page+1)*10<ids.length){page++;renderNested()}});
    const count=el('output','','muted');
    function renderNested(){
      const start=page*10,end=Math.min(start+10,ids.length);
      rows.textContent='';prev.disabled=start===0;next.disabled=end>=ids.length;
      count.textContent='Relation event IDs '+(end?start+1+'–'+end+' / ':'')+ids.length;
      for(let i=start;i<end;i++){
        const ref=ids[i],target=indexes.event.get(ref.id),line=el('p',ref.id,'muted');
        if(target)line.append(proofButton('Reveal event',()=>revealEvidenceEvent(target.index)));
        else line.append(el('span',' · exact record unavailable','warning'));
        rows.append(line);
      }
    }
    if(ids.length){controls.append(prev,next,count);card.append(controls,rows);renderNested()}
  } else if(ref.kind==='entity'){
    card.append(el('p','Entity record · contextual metadata, not an independent event','muted'),
      proofField('Label',record.label),proofField('Type',record.entity_type),expandableEvidence('Stored attributes',record.attributes));
  } else if(ref.kind==='finding'){
    card.append(el('p','Referenced rule output; not an independent observation','muted'),
      proofField('Title',record.title),proofField('Rule',record.rule_id),
      proofButton('Inspect referenced finding',()=>openFindingProof(record)));
  } else {
    card.append(el('p','Recording-level context, not an independent event','muted'),
      proofField('Status',record.status),proofField('Recording started',record.started_at));
  }
  return card;
}
function openFindingProof(finding){
  const refResult=findingReferences(finding.evidence),indexes=proofIndex();
  currentProof={finding,...refResult,page:0};
  const available=refResult.refs.filter(r=>!!indexes[r.kind].get(r.id)).length;
  const eventRefs=refResult.refs.filter(r=>r.kind==='event'),eventAvailable=eventRefs.filter(r=>!!indexes.event.get(r.id)).length;
  proofPanel.textContent='';
  proofPanel.append(el('h2','Why this finding?'),el('h3',finding.title||'Finding'),
    el('p','Rule output—not proof of malicious activity or cause. No new observations are created by this report.','muted'),
    proofField('Finding ID',finding.id),proofField('Category',finding.category),proofField('Severity',finding.severity),
    proofField('Rule pack ID',recordedField(finding.pack_id)),proofField('Rule pack version',recordedField(finding.pack_version)),
    proofField('Rule ID',recordedField(finding.rule_id)),proofField('Individual rule version (if persisted)',recordedField(finding.rule_version)),
    proofField('Recorded rule confidence (not a probability)',recordedConfidence(finding.confidence)),
    el('h3','Recorded explanation'),el('p',finding.explanation||'No explanation supplied.'),
    el('h3','Recommended next step'),el('p',finding.recommendation||'No recommendation supplied.'),
    el('h3','Limitations'));
  if(Array.isArray(finding.limitations)&&finding.limitations.length){
    const limitations=el('ul','');
    finding.limitations.forEach(v=>limitations.append(el('li',v)));proofPanel.append(limitations);
  }else proofPanel.append(el('p','No readable limitations are embedded. This does not imply the finding has none.','muted'));
  proofPanel.append(el('h3','Exact evidence references'),
    el('p',eventAvailable+' / '+eventRefs.length+' explicit event references resolved · '+available+' / '+refResult.refs.length+
       ' explicit record references resolved in this report only.','muted'));
  if(refResult.unreadable||refResult.bounded)proofPanel.append(el('p','Reference enumeration is incomplete (redacted evidence or inspection limit).','warning'));
  if(!refResult.refs.length)proofPanel.append(el('p','No readable explicit record IDs in the embedded evidence. Review the stored rule evidence; do not infer a link.','warning'));
  proofPanel.append(expandableEvidence('Raw finding evidence (embedded)',finding.evidence));
  const controls=el('div','','page-actions');
  const prev=proofButton('Previous 25',()=>{if(currentProof.page>0){currentProof.page--;renderProofReferences()}});
  const next=proofButton('Next 25',()=>{if((currentProof.page+1)*25<currentProof.refs.length){currentProof.page++;renderProofReferences()}});
  const count=el('output','','muted');count.setAttribute('aria-live','polite');
  const rows=el('div','');
  controls.append(prev,next,count);proofPanel.append(controls,rows);
  Object.assign(currentProof,{prev,next,count,rows});
  renderProofReferences();
  proofPanel.scrollIntoView?.({block:'nearest'});
}
function renderProofReferences(){
  if(!currentProof)return;
  const {refs,page,prev,next,count,rows}=currentProof, start=page*25,end=Math.min(start+25,refs.length);
  rows.textContent='';prev.disabled=start===0;next.disabled=end>=refs.length;
  count.textContent=(end?'References '+(start+1)+'–'+end+' / ':'')+refs.length+' embedded IDs';
  for(let i=start;i<end;i++)rows.append(renderReference(refs[i]));
}
"""


_HAR_VIEW_SCRIPT = r"""
// HAR timings saved by the importer in each normalized request are the only
// numbers used here. TLS is included in HAR connect, never an added phase.
const harPhases=[
  ['queueing_ms','Blocked / queueing','blocked','Browser waiting before a connection is available; cause is not established.'],
  ['dns_ms','DNS lookup','dns','Browser-reported DNS duration; unavailable does not prove DNS was skipped.'],
  ['connect_ms','Connection (incl. TLS)','connect','Connection establishment, including TLS when reported. This does not identify a transport fault.'],
  ['ssl_ms','TLS (within connection)','ssl','TLS is a nested component of connect. Never add it again to the primary stage total.'],
  ['send_ms','Send request','send','Time recorded for sending the request.'],
  ['ttfb_ms','Wait / first byte','wait','Includes network transit and server handling. HAR alone does not distinguish them.'],
  ['receive_ms','Receive response','receive','Browser-reported response reception; elapsed time alone cannot establish throughput or a network fault.']
];
const harPrimary=harPhases.filter(phase=>phase[0]!=='ssl_ms');
function harMs(v){return typeof v==='number'&&Number.isFinite(v)&&v>=0?v:null}
function formatHarMs(v){return v===null?'Unavailable':String(v)+' ms'}
function isHarRequest(event){return event.source==='browser.har'&&event.event_type==='http.request.observed'}
function harRequestData(event){
  const value=event.payload?.request;
  return value&&typeof value==='object'&&!Array.isArray(value)?value:{};
}
function harPhaseData(event){
  const request=harRequestData(event),timing=request.timing;
  const phases=Object.fromEntries(harPhases.map(([key])=>[key,harMs(timing?.[key])]));
  const known=harPrimary.filter(([key])=>phases[key]!==null);
  const sum=known.reduce((value,[key])=>value+phases[key],0);
  const maximum=known.length?Math.max(...known.map(([key])=>phases[key])):null;
  const total=harMs(request.duration_ms);
  const tls=phases.ssl_ms,connect=phases.connect_ms;
  // HAR total is rounded to .01ms by the importer; tolerate that rounding.
  const primarySum=known.length&&Number.isFinite(sum)?sum:null;
  const tolerance=0.0100001;
  const mismatch=primarySum!==null&&total!==null&&
    (known.length===harPrimary.length?Math.abs(primarySum-total)>tolerance:primarySum-total>tolerance);
  return {request,phases,known:known.length,primarySum,total,maximum,mismatch,
    largest:known.filter(([key])=>phases[key]===maximum).map(([,label])=>label),
    tlsMismatch:tls!==null&&connect!==null&&tls-connect>tolerance};
}
function exactHarArchive(event){
  // Artifact IDs are database primary keys. A unique visible exact artifact ID
  // can match its embedded timing metadata even if session_id was redacted.
  // Never recover/display the session ID or guess from a URL or timestamp.
  const id=event.artifact_id,sessionId=event.session_id;
  if(!usableId('session',id))return null;
  const sessions=(data.summary.sessions||[]).filter(s=>!usableId('session',sessionId)||s.id===sessionId);
  const candidates=[];
  for(const session of sessions){
    const summary=session.summary||{};
    if(summary.artifact?.id===id&&summary.har_timing)candidates.push(summary.har_timing);
    if(Array.isArray(summary.ingests))for(const item of summary.ingests)
      if(item.artifact_id===id&&item.har_timing)candidates.push(item.har_timing);
  }
  return candidates.length===1?candidates[0]:null;
}

const harPanel=document.getElementById('har-request-detail');
const harTable=document.getElementById('har-request-rows');
const harQ=document.getElementById('har-q'),harSort=document.getElementById('har-sort'),
  harArtifact=document.getElementById('har-artifact'),harCoverage=document.getElementById('har-coverage');
const harPrev=document.getElementById('har-prev'),harNext=document.getElementById('har-next'),
  harCount=document.getElementById('har-count');
let harRows=null,harMatches=[],harPage=0,harSelected=null;
const harPageSize=50;
function initHarView(){
  if(harRows!==null)return;
  harRows=[];
  const artifacts=new Set();
  data.timeline.forEach((event,index)=>{
    if(!isHarRequest(event))return;
    const info=harPhaseData(event);
    harRows.push({event,index,info});
    if(usableId('session',event.artifact_id))artifacts.add(event.artifact_id);
  });
  for(const id of Array.from(artifacts).sort()) {
    const opt=el('option','Artifact '+id);opt.value=id;harArtifact.append(opt);
  }
  filterHarRequests();
}
function filterHarRequests(){
  if(harRows===null)return;
  const q=harQ.value.trim().toLowerCase(),sort=harSort.value||'total',artifact=harArtifact.value,coverage=harCoverage.value;
  harMatches=harRows.filter(({event,info})=>
    (!artifact||event.artifact_id===artifact)&&
    (coverage!=='partial'||info.known<harPrimary.length)&&
    (coverage!=='mismatch'||info.mismatch||info.tlsMismatch)&&
    (!q||text([event.event_id,info.request.domain,info.request.url,info.request.method,info.request.status,event.source_index]).toLowerCase().includes(q)));
  if(sort!=='stored'){
    const value=row=>sort==='total'?row.info.total:row.info.phases[sort]??null;
    harMatches.sort((a,b)=>{
      const x=value(a),y=value(b);
      if(x===null||y===null)return x===y?a.index-b.index:x===null?1:-1;
      return y-x||a.index-b.index;
    });
  }
  harPage=0;renderHarRows();
}
function renderHarRows(){
  harTable.textContent='';
  const start=harPage*harPageSize,end=Math.min(start+harPageSize,harMatches.length);
  harCount.textContent=(end?'Rows '+(start+1)+'–'+end+' · ':'')+harMatches.length+' matching / '+harRows.length+
    ' embedded HAR request events · '+data.timeline.length+' total embedded events; not a full database count';
  harPrev.disabled=start===0;harNext.disabled=end>=harMatches.length;
  if(!harMatches.length){
    const tr=el('tr','');
    const td=el('td',harRows.length?'No embedded HAR requests match these filters.':'No browser HAR request events are embedded. This view does not fabricate phase timings from other sources.','muted');
    td.colSpan=7;tr.append(td);harTable.append(tr);return;
  }
  for(const {event,index,info} of harMatches.slice(start,end)){
    const req=info.request,tr=el('tr','');
    tr.classList.toggle('selected',index===harSelected);
    const label=el('td','');
    label.append(el('strong',text(req.method||'?')+' '+text(req.domain||'Domain unavailable')),
      el('div',text(req.url),'muted har-url'));
    tr.append(label,el('td',req.status??'Unavailable'),el('td',formatHarMs(harMs(req.offset_ms))),
      el('td',formatHarMs(info.total)),el('td',formatHarMs(info.phases.ttfb_ms)),
      el('td',info.known+'/'+harPrimary.length+(info.mismatch||info.tlsMismatch?' · review':'')));
    const action=el('td','');
    tr.onclick=()=>inspectHarRequest(index);
    action.append(proofButton('Inspect phases',click=>{click?.stopPropagation?.();inspectHarRequest(index)}));
    tr.append(action);harTable.append(tr);
  }
}
function inspectHarRequest(index){
  if(!Number.isInteger(index)||!isHarRequest(data.timeline[index]||{}))return;
  // Only inspection changes; filters, sorting, page, and entity selections stay.
  initHarView();harSelected=index;
  if(activeView!=='har-requests')showView('har-requests');
  else {renderHarRows();renderHarDetail()}
  harPanel.scrollIntoView?.({block:'nearest'});
}
function renderHarDetail(){
  if(harSelected===null)return;
  const event=data.timeline[harSelected], info=harPhaseData(event),req=info.request;
  harPanel.textContent='';
  harPanel.append(el('h2','Request phase evidence'),
    el('h3',text(req.method||'?')+' '+text(req.domain||'Domain unavailable')),
    el('p',text(req.url),'muted har-url'),
    proofField('Exact event ID',event.event_id),
    proofField('Source artifact ID',event.artifact_id),proofField('HAR entry index (1-based)',event.source_index),
    proofField('Source start time',eventTimeLabel(event)),
    proofField('Start offset in this archive',formatHarMs(harMs(req.offset_ms))),
    proofField('Reported request duration',formatHarMs(info.total)),
    proofField('HTTP status',req.status),proofField('Protocol',req.protocol),
    proofButton('Reveal exact event in Timeline',()=>revealEvidenceEvent(harSelected,'har-requests')));
  const archive=exactHarArchive(event);
  if(archive){
    const group=el('div','','har-archive');
    group.append(el('h3','Stored archive clocks (not this request)'),
      proofField('Archive request span',formatHarMs(harMs(archive.request_span_ms))),
      proofField('Navigation onLoad',formatHarMs(harMs(archive.navigation_onload_ms))),
      proofField('Observed lower bound',formatHarMs(harMs(archive.observed_lower_bound_ms))),
      el('p','Navigation onLoad and the request interval are separate HAR measurements.','muted'));
    harPanel.append(group);
  }else harPanel.append(el('p','No exact archive summary matched this event. Start offsets are archive-relative, not comparable across separate HAR files.','muted'));
  harPanel.append(el('h3','Reported phase lengths'),
    el('p','Bars compare reported durations, not inferred start/end positions. TLS overlaps connection and is excluded from summed primary stages. Unavailable is not zero.','muted'));
  const max=Math.max(0,info.total??0,...Object.values(info.phases).filter(v=>v!==null));
  for(const [key,label,raw,definition] of harPhases){
    const value=info.phases[key],item=el('div','','phase-row'+(key==='ssl_ms'?' nested':''));
    const title=el('div','','phase-title');
    title.append(el('strong',label),el('span',formatHarMs(value),value===null?'muted':''));
    const track=el('div','','phase-track'+(value===null?' unavailable':''));
    if(value!==null){
      const bar=el('div','','phase-fill'+(key==='ssl_ms'?' tls':''));
      // Zero has zero width; never paint an unavailable component as zero.
      bar.setAttribute('style','width:'+(max>0?Math.min(100,value/max*100):0)+'%');track.append(bar);
    }
    item.append(title,track,el('p',definition,'muted'));harPanel.append(item);
  }
  harPanel.append(proofField('Reported primary phases',info.known+' / '+harPrimary.length),
    proofField('Sum of reported primary phases (TLS excluded; rounded to .01 ms)',
      formatHarMs(info.primarySum===null?null:Number(info.primarySum.toFixed(2)))));
  if(info.mismatch)harPanel.append(el('p','Reported primary phases and total do not reconcile. Recorded measurements are retained; no missing phase or residual is invented.','warning'));
  else if(info.total===null||info.known<harPrimary.length||info.primarySum===null)
    harPanel.append(el('p','Incomplete stage coverage or absent total: cannot attribute the whole request duration.','muted'));
  else harPanel.append(el('p','Reported primary phases reconcile to the total within importer rounding.','ok'));
  if(info.tlsMismatch)harPanel.append(el('p','Reported TLS duration exceeds connect. Treat both as inconsistent measurements; TLS is not added to the total.','warning'));
  if(info.largest.length&&info.maximum>0)harPanel.append(el('p','Largest reported primary phase'+(info.largest.length>1?'s':'')+': '+info.largest.join(' / ')+' ('+formatHarMs(info.maximum)+'). This is timing evidence, not proof of cause.','type'));
  else harPanel.append(el('p','No positive reported primary phase; a cause of delay cannot be identified from these measurements.','muted'));
  harPanel.append(el('p','Use server logs or correlated network observations to establish cause; HAR timings alone describe what was measured by the browser.','muted'));
}
function renderHarView(){
  initHarView();renderHarRows();renderHarDetail();
}
harQ.oninput=harSort.oninput=harArtifact.oninput=harCoverage.oninput=filterHarRequests;
harPrev.onclick=()=>{if(harRows!==null&&harPage>0){harPage--;renderHarRows()}};
harNext.onclick=()=>{if(harRows!==null&&(harPage+1)*harPageSize<harMatches.length){harPage++;renderHarRows()}};
"""


_IDENTITY_SCRIPT = r"""
// The report is offline and may contain redacted/ambiguous identifiers.
// Equality of display placeholders is never sufficient to establish identity.
const selected=new Set();
const selectionLimit=20;
const entityIdentities=new Map();
for(const entity of data.entities){
  if(usableId('entity',entity.id)){
    entityIdentities.set(entity.id,entityIdentities.has(entity.id)?null:entity);
  }
}
function linkableEntity(id){return usableId('entity',id)&&!!entityIdentities.get(id)}
function selectedEntity(id){return linkableEntity(id)&&selected.has(id)}
function linkableRelation(relation){return linkableEntity(relation.source?.id)&&linkableEntity(relation.target?.id)}
function linkStatus(id){
  if(!usableId('entity',id))return 'Entity identifier missing or redacted; no link inferred.';
  if(entityIdentities.has(id)&&!entityIdentities.get(id))return 'Ambiguous embedded entity identifier; no link inferred.';
  return 'Entity record not embedded in this report; no link inferred.';
}
function updateSelectionStatus(message=''){
  const status=document.getElementById('selection-status'),clear=document.getElementById('selection-clear');
  status.textContent=(message?message+' ':'')+selected.size+' / '+selectionLimit+' linked entities selected (exact embedded IDs only).';
  clear.disabled=selected.size===0;
}
function choose(id,additive=false){
  if(!linkableEntity(id)){updateSelectionStatus(linkStatus(id)+' Existing selection preserved.');return false}
  if(additive&&selected.has(id))selected.delete(id);
  else {
    if(additive&&selected.size>=selectionLimit){
      updateSelectionStatus('Selection limit reached; deselect an entity first.');return false;
    }
    if(!additive)selected.clear();
    selected.add(id);
  }
  syncSelection();return true;
}
function chooseRelation(relation,pair=false){
  if(!pair)return choose(relation.source?.id);
  if(!linkableRelation(relation)){
    updateSelectionStatus('Cannot select both relation endpoints: an exact embedded identifier is unavailable. Existing selection preserved.');
    return false;
  }
  selected.clear();
  selected.add(relation.source.id);selected.add(relation.target.id);
  syncSelection();return true;
}
function clearSelection(){selected.clear();syncSelection()}
function syncSelection(){
  updateSelectionStatus();refreshTimelineSelection();entityPager.refreshSelection();
  if(activeView==='graph')renderGraph();
  if(activeView==='waterfall')renderWaterfall();
  renderExplanation();
}
document.getElementById('clear-selection').onclick=clearSelection;
document.getElementById('selection-clear').onclick=clearSelection;
updateSelectionStatus();

function renderExplanation(){
  const panel=document.getElementById('explanation');panel.textContent='';panel.append(el('h2','Explanation'));
  if(!selected.size){panel.append(el('p','Select one or more entities to inspect confidence and evidence paths. Only unique readable embedded entity IDs can be linked.','muted'));return}
  for(const id of selected){
    const entity=entityIdentities.get(id);
    if(entity)panel.append(el('h3',text(entity.label)+' · '+text(entity.entity_type)),el('p',id,'muted'));
  }
  const adjacent=data.relations.filter(r=>selectedEntity(r.source?.id)||selectedEntity(r.target?.id));
  const relations=adjacent.filter(linkableRelation);
  panel.append(el('h3','Stored relations'),el('p',Math.min(50,relations.length)+' / '+relations.length+' linkable adjacent relations shown · '+(adjacent.length-relations.length)+' with unresolved endpoints excluded. Scope: embedded report only.','muted'));
  if(!relations.length)panel.append(el('p','No linkable stored relation reaches this bounded selection.','muted'));
  relations.slice(0,50).forEach(r=>{
    const confidence=recordedConfidence(r.confidence);
    panel.append(el('p',text(r.source.label)+' —'+text(r.relation)+'→ '+text(r.target.label)+
      ' · confidence '+confidence+' · '+text(r.rule_id||'rule unavailable')+'@'+text(r.rule_version||'unknown')),
      el('p',relationBasis(r),'muted'),el('p',r.confidence_basis||'No recorded confidence basis.','muted'),
      proofButton('Inspect relation rationale',()=>openRelationProof(r,'graph')),expandableEvidence('Stored relation evidence',r.evidence));
  });
  // Only top-level exact entity references establish this association. A
  // similar title, domain, or evidence string is not a linked finding.
  const findings=data.findings.filter(f=>selectedEntity(f.entity_id));
  panel.append(el('h3','Directly attached findings'),
    el('p',Math.min(20,findings.length)+' / '+findings.length+' findings with exact selected entity IDs shown. Other findings may exist; no indirect association is inferred.','muted'));
  for(const finding of findings.slice(0,20)){
    const card=el('div','','proof-reference');
    card.append(el('strong',text(finding.title||'Finding')),el('p','Stored rule confidence '+recordedConfidence(finding.confidence),'muted'),
      proofButton('Inspect finding evidence',()=>{showView('findings');openFindingProof(finding)}));
    panel.append(card);
  }
}

const graphSvg=document.getElementById('graph-svg');
function renderGraph(){
  const unique=data.entities.filter(entity=>linkableEntity(entity.id));
  // A selected record outside the normal first 250 is brought into the view;
  // no duplicate/redacted ID is used as a coordinate or an edge endpoint.
  const nodes=unique.filter(entity=>selectedEntity(entity.id))
    .concat(unique.filter(entity=>!selectedEntity(entity.id))).slice(0,250);
  const ids=new Set(nodes.map(n=>n.id));
  const linkable=data.relations.filter(linkableRelation);
  const eligible=linkable.filter(r=>ids.has(r.source.id)&&ids.has(r.target.id)),relations=eligible.slice(0,500);
  const w=Math.max(320,graphSvg.parentElement.clientWidth-30),h=Math.max(440,Math.min(900,220+nodes.length*2));
  graphSvg.setAttribute('viewBox','0 0 '+w+' '+h);graphSvg.textContent='';
  document.getElementById('graph-count').textContent=nodes.length+' displayed / '+unique.length+' linkable / '+data.entities.length+
    ' embedded entities · '+relations.length+' / '+eligible.length+' relations between displayed entities · '+
    (data.entities.length-unique.length)+' entities and '+(data.relations.length-linkable.length)+
    ' relations with unavailable or ambiguous identifiers/endpoints excluded'+
    (unique.length>nodes.length||eligible.length>relations.length?' · bounded view':'');
  if(!nodes.length){const label=svgEl('text',{x:20,y:35,class:'node-label'});label.textContent='No linkable embedded entities.';graphSvg.append(label);return}
  const positions=new Map();
  nodes.forEach((node,index)=>{
    const angle=Math.PI*2*index/nodes.length-Math.PI/2,r=Math.max(70,Math.min(w,h)*.38);
    positions.set(node.id,{x:w/2+Math.cos(angle)*r,y:h/2+Math.sin(angle)*r});
  });
  relations.forEach(r=>{
    const a=positions.get(r.source.id),b=positions.get(r.target.id);
    const edge=svgEl('line',{x1:a.x,y1:a.y,x2:b.x,y2:b.y,
      class:'edge'+(selectedEntity(r.source.id)&&selectedEntity(r.target.id)?' active':''),
      tabindex:0,role:'button','aria-label':'Inspect relation '+text(r.relation)});
    edge.addEventListener('click',()=>openRelationProof(r,'graph'));
    edge.addEventListener('keydown',event=>{if(event.key==='Enter'||event.key===' '){event.preventDefault?.();openRelationProof(r,'graph')}});
    graphSvg.append(edge);
  });
  nodes.forEach(node=>{
    const p=positions.get(node.id),group=svgEl('g'),active=selectedEntity(node.id);
    const circle=svgEl('circle',{cx:p.x,cy:p.y,r:active?9:6,class:'node'+(active?' active':''),
      tabindex:0,role:'button','aria-label':text(node.label||node.id),'aria-pressed':active?'true':'false'});
    circle.addEventListener('click',event=>choose(node.id,event.ctrlKey||event.metaKey));
    circle.addEventListener('keydown',event=>{
      if(event.key==='Enter'||event.key===' '){event.preventDefault?.();choose(node.id,event.ctrlKey||event.metaKey)}
    });
    const title=svgEl('title');title.textContent=text(node.label||node.id)+' · '+node.id;
    circle.append(title);group.append(circle);
    if(nodes.length<=60||active){const label=svgEl('text',{x:p.x+10,y:p.y+4,class:'node-label'});label.textContent=text(node.label||node.id).slice(0,34);group.append(label)}
    graphSvg.append(group);
  });
}
"""


_RELATION_PROOF_SCRIPT = r"""
// Relationship evidence is a stored assertion, not a reconstruction. Only
// explicit event IDs and exact (artifact ID, source index) pairs may reveal rows.
const relationPanel=document.getElementById('relation-proof');
let currentRelation=null,relationCoordinateIndex=null;
const relationReferencePageSize=20;
function recordedField(value){
  if(value===undefined||value===null||value==='')return 'Unavailable (not recorded)';
  if(typeof value==='string'&&/\[redacted/i.test(value))return 'Unavailable (redacted)';
  return value;
}
function clockComparability(event){
  const clock=event.payload?.clock;
  if(clock?.cross_sensor_time_comparable===false)return 'Source explicitly not cross-sensor comparable.'+(eventTimeMs(eventClock(event).wall)===null?' Source wall time unavailable.':'');
  if(eventTimeMs(eventClock(event).wall)===null)return 'Source wall time unavailable; no cross-sensor timing claim.';
  if(clock?.cross_sensor_time_comparable===true)return 'Source marked comparable; synchronization is not independently verified here.';
  if(eventClock(event).estimated)return 'Estimated source wall time; comparability not established.';
  return 'Clock comparability not explicitly recorded; no time delta inferred.';
}
function coordinateKey(artifact,index){return JSON.stringify([artifact,index])}
function coordinateIndex(){
  if(relationCoordinateIndex!==null)return relationCoordinateIndex;
  relationCoordinateIndex=new Map();
  data.timeline.forEach((event,index)=>{
    if(!usableId('session',event.artifact_id)||!Number.isSafeInteger(event.source_index)||event.source_index<0)return;
    const key=coordinateKey(event.artifact_id,event.source_index),prior=relationCoordinateIndex.get(key);
    relationCoordinateIndex.set(key,prior===undefined?{event,index,count:1}:{count:prior.count+1});
  });
  return relationCoordinateIndex;
}
function relationCoordinates(evidence){
  const pending=[evidence],refs=new Map();
  let visited=0,bounded=false,unreadable=false;
  while(pending.length&&!bounded){
    const value=pending.pop();
    if(++visited>100000){bounded=true;break}
    if(value===null||typeof value!=='object')continue;
    if(!Array.isArray(value)&&Object.prototype.hasOwnProperty.call(value,'artifact_id')){
      if(usableId('session',value.artifact_id)&&Number.isSafeInteger(value.source_index)&&value.source_index>=0){
        const key=coordinateKey(value.artifact_id,value.source_index);
        refs.set(key,{artifact:value.artifact_id,index:value.source_index});
      }else unreadable=true;
    }
    for(const key in value){
      if(!Object.prototype.hasOwnProperty.call(value,key))continue;
      if(++visited>100000){bounded=true;break}
      const item=value[key];
      if(item&&typeof item==='object')pending.push(item);
      else if(typeof item==='string'&&/\[redacted/i.test(item))unreadable=true;
      if(pending.length+visited>100000){bounded=true;break}
    }
  }
  return {refs:Array.from(refs.values()),bounded,unreadable};
}
function resolveCoordinate(ref){
  const result=coordinateIndex().get(coordinateKey(ref.artifact,ref.index));
  if(!result)return {reason:'No matching source record embedded in this report.'};
  if(result.count!==1)return {reason:'Ambiguous source coordinate: '+result.count+' embedded rows share it; no event selected.'};
  const identity=proofIndex().event.get(result.event.event_id);
  if(!usableId('event',result.event.event_id)||!result.event.event_id.startsWith('evt_')||!identity||identity.index!==result.index)
    return {reason:'Exact source coordinate found, but unique readable event ID unavailable; no event selected.'};
  return {item:identity};
}
function relationClockNote(relation){
  const rule=relation.rule_id,version=relation.rule_version;
  if(inferredRules.has(rule)){
    const parts=['The stored rule identifies a temporal inference. A matching time window is a rule condition, not proof of cause.'];
    if(version!=='3')parts.push('The expected v3 rule version is not readable here; no precise algorithm is assumed.');
    if(rule==='correlate-v3-active-network-state')parts.push('Snapshot context does not establish that a specific route, resolver, tunnel, or interface carried this connection.');
    if(rule==='correlate-v3-dns-connection-window')parts.push('A prior DNS answer does not prove which resolver result the process used.');
    if(rule==='correlate-v3-request-socket-window')parts.push('A time/IP association is not a verified ownership match between HTTP request and socket.');
    return parts.join(' ');
  }
  if(explicitRules.has(rule))return 'Stored rule ID denotes an explicit source linkage. This is not a causal claim; direct source IDs need not imply comparable clocks.';
  return 'Rule semantics are not classified from the stored record. No direct observation, temporal correlation, or causal relationship is assumed.';
}
function numberSeconds(value,nonnegative=true){
  return typeof value==='number'&&Number.isFinite(value)&&(!nonnegative||value>=0)?String(value)+' s':'Unavailable (not recorded or unreadable)';
}
function relationRefRows(relation){
  const eventResult=findingReferences(relation.evidence),coords=relationCoordinates(relation.evidence),index=proofIndex().event;
  const eventRefs=eventResult.refs.filter(r=>r.kind==='event');
  const records=eventRefs.map(ref=>{
    const item=index.get(ref.id);
    return {label:'Explicit event ID · '+ref.id,item,reason:item?null:index.has(ref.id)?
      'Ambiguous embedded event identifier; no exact record selected.':'Event not available in the embedded report.'};
  });
  const coordinates=coords.refs.map(ref=>{
    const {item,reason}=resolveCoordinate(ref);
    return {label:'Source coordinate · artifact '+ref.artifact+' · record '+ref.index,item,reason};
  });
  return {records,coordinates,partial:eventResult.unreadable||eventResult.bounded||coords.unreadable||coords.bounded};
}
function relationEvidenceCard(ref){
  const card=el('div','','proof-reference');
  card.append(el('strong',ref.label));
  if(!ref.item){card.append(el('p',ref.reason,'warning'));return card}
  const event=ref.item.record;
  card.append(el('p','Stored source event · '+text(event.event_type||'unspecified type')+' · '+text(event.source||'unspecified source'),'type'),
    proofField('Exact event ID',event.event_id),proofField('Source artifact ID',recordedField(event.artifact_id)),
    proofField('Source record index (stored)',recordedField(event.source_index)),
    proofField('Source time',eventTimeLabel(event)),
    proofField('Original source timestamp',recordedField(event.original_timestamp)),
    proofField('Recorded clock normalization',recordedField(event.payload?.clock?.normalization)),
    el('p',clockComparability(event),'muted'),
    proofButton('Reveal exact event in Timeline',()=>revealEvidenceEvent(ref.item.index,'relations')),
    expandableEvidence('Stored source event payload',event.payload));
  if(isHarRequest(event))card.append(proofButton('Inspect HAR phases',()=>inspectHarRequest(ref.item.index)));
  return card;
}
function openRelationProof(relation,origin='relations'){
  if(!relation||typeof relation!=='object')return;
  currentRelation={record:relation,origin,page:0,refs:relationRefRows(relation)};
  if(activeView!=='relations')showView('relations');
  else renderRelationProof();
  relationPanel.scrollIntoView?.({block:'nearest'});
}
function renderRelationProof(){
  if(!currentRelation)return;
  const {record:r,origin,refs}=currentRelation,e=r.evidence&&typeof r.evidence==='object'&&!Array.isArray(r.evidence)?r.evidence:{};
  relationPanel.textContent='';
  relationPanel.append(el('h2','Relation rationale'),
    el('p',relationBasis(r),'type'),el('p',relationClockNote(r),'muted'),
    proofField('Stored relation ID',recordedField(r.id)),
    proofField('Source endpoint',recordedField(r.source?.label)),proofField('Source identifier',recordedField(r.source?.id)),
    proofField('Relationship type',recordedField(r.relation)),proofField('Target endpoint',recordedField(r.target?.label)),
    proofField('Target identifier',recordedField(r.target?.id)),
    proofField('Recorded rule ID',recordedField(r.rule_id)),proofField('Recorded rule version',recordedField(r.rule_version)),
    proofField('Recorded confidence (not a probability)',recordedConfidence(r.confidence)),
    proofField('Stored confidence basis',recordedField(r.confidence_basis)),
    proofField('Relation first observed (stored metadata)',recordedField(r.first_seen)),
    proofField('Relation last observed (stored metadata)',recordedField(r.last_seen)));
  if(!linkableRelation(r))relationPanel.append(el('p','One or both endpoint entity records are unavailable or ambiguous. No link to another entity is inferred.','warning'));
  if(origin!=='relations')relationPanel.append(proofButton(origin==='graph'?'Back to graph':'Back to finding',()=>showView(origin)));
  relationPanel.append(el('h3','Recorded temporal context'),
    el('p','Relation timestamps are stored metadata, not necessarily a continuous interval. Values below are persisted, never recalculated from clock offsets.','muted'));
  if(inferredRules.has(r.rule_id)||Object.prototype.hasOwnProperty.call(e,'time_window_seconds'))
    relationPanel.append(proofField('Stored rule window',numberSeconds(e.time_window_seconds)));
  if(r.rule_id==='dns-answer-within-ttl'||Object.prototype.hasOwnProperty.call(e,'ttl'))
    relationPanel.append(proofField('DNS TTL (reported)',numberSeconds(e.ttl)));
  if(r.rule_id==='correlate-v3-active-network-state'||Object.prototype.hasOwnProperty.call(e,'state_type'))
    relationPanel.append(proofField('Recorded state type',recordedField(e.state_type)));
  // A number is displayed only if the relation actually persisted it, never
  // from subtracting event times with unknown comparability.
  if(Object.prototype.hasOwnProperty.call(e,'time_delta_ms')){
    const delta=e.time_delta_ms;
    relationPanel.append(proofField('Persisted absolute time difference',
      typeof delta==='number'&&Number.isFinite(delta)&&delta>=0?String(delta)+' ms':'Unavailable (not recorded or unreadable)'));
  }
  if(Object.prototype.hasOwnProperty.call(e,'delta_seconds'))
    relationPanel.append(proofField('Persisted time difference',numberSeconds(e.delta_seconds,false)));
  if(Object.prototype.hasOwnProperty.call(e,'source_scope')){
    const scope=e.source_scope,display=data.sharing_safety?.mode==='share-safe'&&typeof scope==='string'?
      scope.startsWith('artifact:')?'Artifact-scoped (identifier withheld)':scope.startsWith('live:')?'Live source-scoped (identifier withheld)':recordedField(scope):
      recordedField(scope);
    relationPanel.append(proofField('Recorded source association scope',display));
  }
  if(inferredRules.has(r.rule_id)&&!Object.prototype.hasOwnProperty.call(e,'delta_seconds')&&
      !Object.prototype.hasOwnProperty.call(e,'time_delta_ms'))
    relationPanel.append(el('p','No measured time difference is stored. The rule window is not a measured delay.','muted'));
  relationPanel.append(el('h3','Exact stored evidence'),
    el('p',refs.records.filter(x=>!!x.item).length+' / '+refs.records.length+' explicit event IDs resolved · '+
      refs.coordinates.filter(x=>!!x.item).length+' / '+refs.coordinates.length+' exact source coordinates resolved. Only embedded records are considered; the lists can refer to the same event.','muted'));
  if(refs.partial)relationPanel.append(el('p','Some references are unreadable, redacted, or beyond the inspection limit.','warning'));
  if(!refs.records.length&&!refs.coordinates.length)relationPanel.append(el('p','No readable explicit event ID or complete source coordinate stored. No event is guessed from labels, endpoint addresses, or timestamps.','warning'));
  relationPanel.append(expandableEvidence('Stored relationship evidence (embedded)',r.evidence));
  const controls=el('div','','page-actions');
  const previous=proofButton('Previous 20',()=>{if(currentRelation.page>0){currentRelation.page--;renderRelationReferences()}});
  const next=proofButton('Next 20',()=>{if((currentRelation.page+1)*relationReferencePageSize<currentRelation.all.length){currentRelation.page++;renderRelationReferences()}});
  const count=el('output','','muted');count.setAttribute('aria-live','polite');
  const rows=el('div','');
  controls.append(previous,next,count);relationPanel.append(controls,rows);
  Object.assign(currentRelation,{all:refs.records.concat(refs.coordinates),previous,next,count,rows});
  renderRelationReferences();
}
function renderRelationReferences(){
  const {all,page,previous,next,count,rows}=currentRelation;
  const start=page*relationReferencePageSize,end=Math.min(start+relationReferencePageSize,all.length);
  rows.textContent='';previous.disabled=start===0;next.disabled=end>=all.length;
  count.textContent=(end?'References '+(start+1)+'–'+end+' / ':'')+all.length+' stored references';
  for(let i=start;i<end;i++)rows.append(relationEvidenceCard(all[i]));
}
"""


def _session_json_chunks(data: Dict[str, Any]) -> Iterator[str]:
    """Encode table rows individually rather than duplicating the full report."""
    encoder = json.JSONEncoder(ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    yield "{"
    for index, (key, value) in enumerate(data.items()):
        yield ("," if index else "") + encoder.encode(key) + ":"
        if isinstance(value, list):
            yield "["
            for row_index, row in enumerate(value):
                if row_index:
                    yield ","
                yield encoder.encode(row)
            yield "]"
        else:
            yield from encoder.iterencode(value)
    yield "}"


def _write_session_document(output: str, prefix: Tuple[str, str, str], title: str,
                            data: Dict[str, Any], suffix: str, limit: int) -> None:
    remaining = limit
    with atomic_binary_writer(output) as stream:
        def emit(text: str, script_json: bool = False, html_title: bool = False) -> None:
            nonlocal remaining
            # Bound temporary UTF-8/HTML escaping overhead even for a long cell.
            for start in range(0, len(text), 16_384):
                chunk = text[start:start + 16_384]
                if script_json:
                    chunk = chunk.replace("<", "\\u003c")
                elif html_title:
                    chunk = escape(chunk)
                encoded = chunk.encode("utf-8")
                if len(encoded) > remaining:
                    raise SessionError(f"session HTML exceeds {limit} UTF-8 byte limit")
                stream.write(encoded)
                remaining -= len(encoded)

        try:
            for index, part in enumerate(prefix):
                if index:
                    emit(title, html_title=True)
                emit(part)
            for chunk in _session_json_chunks(data):
                emit(chunk, script_json=True)
            emit(suffix)
        except (UnicodeError, ValueError) as exc:
            raise SessionError("session HTML data cannot be encoded as valid UTF-8 JSON") from exc


def generate_session_html(
    session_path: str,
    output: str,
    *,
    title: str = "WireScope Session",
    share_safe: bool = False,
    redaction_rules: Optional[RedactionRules] = None,
    max_output_bytes: int = MAX_SESSION_HTML_BYTES,
) -> Dict[str, Any]:
    if type(max_output_bytes) is not int or not 1 <= max_output_bytes <= MAX_SESSION_HTML_BYTES:
        raise SessionError(f"session HTML byte limit must be between 1 and {MAX_SESSION_HTML_BYTES}")
    _reject_source_output_collision(session_path, output)
    if share_safe:
        title = redact_text(title, strict_share_safe_rules(redaction_rules))
    if len(title) > max_output_bytes:
        raise SessionError(f"session HTML exceeds {max_output_bytes} UTF-8 byte limit")
    data = build_session_report_data(session_path, share_safe=share_safe, redaction_rules=redaction_rules)
    mode = "share-safe · review before publishing" if share_safe else "private · not prepared for sharing"
    prefix = (f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>""", f"""</title><style>
:root{{color-scheme:dark;--bg:#090d14;--panel:#121a26;--line:#263246;--text:#eaf2fc;--muted:#91a1b7;--cyan:#47d8ff;--green:#52e39b;--yellow:#ffd166;--red:#ff6577}}
*{{box-sizing:border-box}}body{{margin:0;background:radial-gradient(circle at 10% -15%,#1b3b55,transparent 35%),var(--bg);color:var(--text);font:14px/1.45 -apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}}header{{position:sticky;top:0;z-index:5;background:#090d14e8;backdrop-filter:blur(14px);border-bottom:1px solid var(--line)}}header>div,main,footer{{max-width:1500px;margin:auto;padding:18px 24px}}h1{{font-size:20px;margin:0}}.subtitle,.muted{{color:var(--muted)}}nav{{display:flex;gap:5px;margin-top:14px;overflow:auto}}button,input,select{{background:var(--panel);color:var(--text);border:1px solid var(--line);border-radius:8px;padding:8px 11px}}nav button{{border-color:transparent;background:transparent;cursor:pointer}}nav button.active{{color:var(--cyan);border-bottom-color:var(--cyan)}}.view{{display:none}}.view.active{{display:block}}.cards{{display:grid;grid-template-columns:repeat(5,minmax(130px,1fr));gap:10px;margin-bottom:18px}}.card,.panel{{background:#121a26e8;border:1px solid var(--line);border-radius:12px;padding:15px}}.card span{{display:block;color:var(--muted);font-size:11px;text-transform:uppercase}}.card strong{{display:block;font-size:24px;margin-top:4px}}.toolbar{{display:flex;gap:8px;margin-bottom:12px;flex-wrap:wrap}}.toolbar input{{min-width:300px;flex:1}}.table{{overflow:auto;border:1px solid var(--line);border-radius:10px}}table{{border-collapse:collapse;width:100%;background:#0c121b}}th,td{{padding:9px 10px;border-bottom:1px solid #202b3b;text-align:left;white-space:nowrap}}th{{position:sticky;top:0;background:#151e2b;color:#9eb0c7;font-size:10px;text-transform:uppercase}}tr:hover,tr.selected{{background:#172b3d}}.type{{color:var(--cyan)}}.warning{{color:var(--yellow)}}.critical{{color:var(--red)}}.ok{{color:var(--green)}}pre{{white-space:pre-wrap;word-break:break-word;background:#080c12;border-radius:8px;padding:10px;max-height:480px;overflow:auto}}.linked{{display:grid;grid-template-columns:minmax(0,2fr) minmax(260px,1fr);gap:12px}}.visual{{min-height:480px;overflow:hidden}}.visual svg{{display:block;width:100%;height:auto;min-height:440px}}.edge{{stroke:var(--line);stroke-width:1}}.edge.active{{stroke:var(--yellow);stroke-width:2}}.node{{fill:#173149;stroke:var(--cyan);stroke-width:1;cursor:pointer}}.node.active{{fill:var(--cyan);stroke:var(--text);stroke-width:2}}.node-label{{fill:var(--text);font-size:11px;pointer-events:none}}.water-row{{cursor:pointer}}.water-label{{fill:var(--text);font-size:11px}}.water-bar{{fill:var(--cyan);opacity:.72}}.water-bar.active{{fill:var(--yellow);opacity:1}}.axis{{stroke:var(--line)}}footer{{color:var(--muted);border-top:1px solid var(--line);margin-top:24px}}@media(max-width:800px){{.cards{{grid-template-columns:repeat(2,1fr)}}.linked{{grid-template-columns:1fr}}.toolbar input{{min-width:180px}}header>div,main,footer{{padding-left:12px;padding-right:12px}}}}

.investigation{{margin-bottom:12px}}.investigation h2{{margin:0}}.facets{{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,190px),1fr));gap:10px}}.facets label{{display:grid;gap:4px;color:var(--muted);font-size:12px}}.facets input,.facets select{{width:100%;min-width:0}}.page-actions{{display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin-top:12px}}.view>.page-actions{{margin:0 0 12px}}.page-actions button:not(:disabled){{cursor:pointer}}.page-actions button:disabled{{opacity:.5}}

.proof-layout{{grid-template-columns:minmax(0,1.15fr) minmax(0,1fr)}}.proof-layout .panel{{min-width:0;overflow-wrap:anywhere}}.proof-layout #finding-rows>.panel{{margin-bottom:10px}}.proof-layout h3{{margin:12px 0 6px}}.proof-field{{display:grid;grid-template-columns:minmax(90px,0.7fr) minmax(0,1fr);gap:8px;margin:6px 0;font-size:12px}}.proof-field span{{overflow-wrap:anywhere}}.proof-field strong{{color:var(--muted);font-weight:500}}.proof-reference{{padding:10px;border:1px solid var(--line);border-radius:8px;margin:8px 0}}.proof-reference>strong{{font-size:12px;overflow-wrap:anywhere}}.proof-reference p{{margin:8px 0}}.proof-layout details{{margin:10px 0}}.proof-layout summary,.proof-layout button{{cursor:pointer}}.evidence-focus{{margin-bottom:10px;border-color:var(--cyan)}}.evidence-focused{{outline:2px solid var(--cyan);outline-offset:-2px}}@media(max-width:800px){{.proof-layout{{grid-template-columns:1fr}}}}

.har-layout{{grid-template-columns:minmax(0,1.35fr) minmax(0,1fr);align-items:start}}.har-layout .panel{{min-width:0;overflow-wrap:anywhere}}.har-url{{white-space:normal;overflow-wrap:anywhere;font-size:12px;max-width:230px}}.har-layout .panel .har-url{{max-width:none}}.har-archive{{border-top:1px solid var(--line);margin-top:12px}}.phase-row{{margin:12px 0}}.phase-row.nested{{padding-left:12px;border-left:2px solid var(--line)}}.phase-title{{display:flex;justify-content:space-between;gap:8px;font-size:12px;margin-bottom:4px}}.phase-track{{height:8px;border-radius:4px;background:var(--line);overflow:hidden}}.phase-track.unavailable{{background:repeating-linear-gradient(45deg,transparent 0 4px,var(--line) 4px 6px);border:1px dashed var(--muted)}}.phase-fill{{height:100%;background:var(--cyan);border-radius:4px}}.phase-fill.tls{{background:var(--yellow)}}.phase-row p{{font-size:11px;margin:4px 0}}#har-request-rows tr{{cursor:pointer}}#events button{{display:block;margin-top:8px;cursor:pointer}}@media(max-width:800px){{.har-layout{{grid-template-columns:1fr}}}}

.selection-bar{{display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;margin-top:8px;color:var(--muted);font-size:12px}}.selection-bar button{{padding:5px 8px;cursor:pointer}}.selection-bar button:disabled{{opacity:.55;cursor:default}}.node:focus{{stroke:var(--yellow);stroke-width:3}}.proof-reference button{{cursor:pointer}}

.relation-layout{{grid-template-columns:minmax(0,1.15fr) minmax(0,1fr);align-items:start}}.relation-layout .panel{{min-width:0;overflow-wrap:anywhere}}.relation-layout .table table{{table-layout:fixed;min-width:650px}}.relation-layout .table th,.relation-layout .table td{{white-space:normal;overflow-wrap:anywhere}}.relation-layout .table th:nth-child(1){{width:18%}}.relation-layout .table th:nth-child(2){{width:24%}}.relation-layout .table th:nth-child(3){{width:17%}}.relation-layout .table th:nth-child(4){{width:11%}}.relation-layout .table th:nth-child(5){{width:16%}}.relation-layout .table th:nth-child(6){{width:14%}}.relation-layout .table button{{padding:5px 8px;font-size:12px;white-space:normal}}.relation-layout details{{margin:8px 0}}.relation-layout summary,.relation-layout button{{cursor:pointer}}.edge[role=button]{{cursor:pointer}}.edge[role=button]:hover,.edge[role=button]:focus{{stroke:var(--cyan);stroke-width:3}}.relation-layout h3{{margin:12px 0 6px}}@media(max-width:800px){{.relation-layout{{grid-template-columns:1fr}}}}
</style></head><body><header><div><h1>""", f"""</h1><div class="subtitle">Record → Correlate → Explain · {escape(mode)}</div><nav>
<button class="active" data-view="overview">Overview</button><button data-view="graph">Graph</button><button data-view="waterfall">Waterfall</button><button data-view="har-requests">HAR requests</button><button data-view="timeline">Timeline</button><button data-view="entities">Entities</button><button data-view="relations">Relations</button><button data-view="findings">Findings</button><button data-view="attachments">Attachments</button><button data-view="raw">Raw</button>
</nav><div class="selection-bar"><span id="selection-status" role="status" aria-live="polite"></span><button id="selection-clear" type="button" disabled>Clear selection</button></div></div></header><main>
<section id="overview" class="view active"><div id="cards" class="cards"></div><div class="panel"><h2>Sessions</h2><div id="sessions"></div></div></section>
<section id="graph" class="view"><div class="toolbar"><span id="graph-count" class="muted"></span><button id="clear-selection">Clear selection</button></div><div class="linked"><div class="panel visual"><svg id="graph-svg" role="img" aria-label="Correlated entity graph"></svg></div><aside id="explanation" class="panel"><h2>Explanation</h2><p class="muted">Select one or more entities to inspect confidence and evidence paths.</p></aside></div></section>
<section id="waterfall" class="view"><div id="waterfall-limitation" class="panel muted"></div><div class="linked"><div class="panel visual"><svg id="waterfall-svg" role="img" aria-label="Recorded observation timestamps and reported duration labels"></svg></div><aside id="waterfall-explanation" class="panel"><h2>Selection</h2><p class="muted">Selection is synchronized with Graph and Timeline.</p></aside></div></section>
<section id="har-requests" class="view"><div class="panel investigation">
<h2>Browser HAR requests</h2><p class="muted">Inspect exact embedded requests, compare reported phase lengths, and reveal their source event. Multiple imports retain separate archive clocks.</p>
<div class="facets">
<label>Search<input id="har-q" type="search" placeholder="Domain, URL, event ID, entry"></label>
<label>Sort<select id="har-sort"><option value="total">Longest reported duration</option><option value="ttfb_ms">Longest reported wait / first byte</option><option value="dns_ms">Longest reported DNS</option><option value="connect_ms">Longest reported connection</option><option value="queueing_ms">Longest reported queueing</option><option value="ssl_ms">Longest reported TLS (within connection)</option><option value="send_ms">Longest reported send</option><option value="receive_ms">Longest reported receive</option><option value="stored">Stored order</option></select></label>
<label>Source archive<select id="har-artifact"><option value="">All embedded HAR archives</option></select></label>
<label>Timing coverage<select id="har-coverage"><option value="">All rows</option><option value="partial">Incomplete primary phases</option><option value="mismatch">Inconsistent timings</option></select></label>
</div><div class="page-actions"><button id="har-prev" type="button" disabled>Previous 50</button><button id="har-next" type="button" disabled>Next 50</button><output id="har-count" class="muted" aria-live="polite"></output></div></div>
<div class="linked har-layout"><div class="table"><table><thead><tr><th>Request</th><th>Status</th><th>Archive offset</th><th>Duration</th><th>Wait</th><th>Primary phases</th><th>Evidence</th></tr></thead><tbody id="har-request-rows"></tbody></table></div><aside id="har-request-detail" class="panel"><h2>Request phase evidence</h2><p class="muted">Choose a HAR request to inspect its measured phases, provenance and limitations.</p></aside></div></section>
<section id="timeline" class="view"><div class="panel investigation">
<h2>Investigate timeline</h2>
<p class="muted">Filters affect only this table, not the graph, evidence, raw data or session totals. App, remote host and protocol match exact observed values (case-insensitive). Missing fields do not match. No DNS lookups. Dates are UTC, inclusive to the minute. Events with explicitly unavailable source wall time do not match time filters.</p>
<div class="facets">
<label>Search details<input id="event-q" type="search" placeholder="Type, source, level or details"></label>
<label>Event type<select id="event-type"><option value="">All event types</option></select></label>
<label>App / process<input id="event-app" list="event-app-list" placeholder="Any app"><datalist id="event-app-list"></datalist></label>
<label>Remote host / domain / IP<input id="event-host" list="event-host-list" placeholder="Any observed host"><datalist id="event-host-list"></datalist></label>
<label>Observed protocol<input id="event-protocol" list="event-protocol-list" placeholder="Any protocol"><datalist id="event-protocol-list"></datalist></label>
<label>From minute (UTC)<input id="event-from" type="datetime-local" step="60"></label>
<label>Through minute (UTC)<input id="event-through" type="datetime-local" step="60"></label>
</div><div class="page-actions"><button type="button" id="event-reset">Clear filters</button><button type="button" id="event-prev">Previous 100</button><button type="button" id="event-next">Next 100</button><output id="event-count" class="muted" aria-live="polite"></output></div></div>
<div id="event-focus" class="panel evidence-focus" hidden><p id="event-focus-label"></p><button id="event-return" type="button">Return to filtered timeline</button> <button id="event-back-finding" type="button">Back to finding</button></div><div class="table"><table><thead><tr><th>#</th><th>Time</th><th>Source</th><th>Type</th><th>Level</th><th>Entity</th><th>Details</th></tr></thead><tbody id="events"></tbody></table></div></section>
<section id="entities" class="view"><div class="toolbar"><input id="entity-q" placeholder="Filter ID, type or label"><select id="entity-type"><option value="">All entity types</option></select></div><div class="page-actions"><button type="button" id="entities-prev" disabled>Previous 100</button><button type="button" id="entities-next" disabled>Next 100</button><output id="entities-count" class="muted" aria-live="polite"></output></div><div class="table"><table><thead><tr><th>Type</th><th>Label</th><th>ID</th><th>First seen</th><th>Last seen</th><th>Attributes</th></tr></thead><tbody id="entity-rows"></tbody></table></div></section>
<section id="relations" class="view"><div class="page-actions"><button type="button" id="relations-prev" disabled>Previous 100</button><button type="button" id="relations-next" disabled>Next 100</button><output id="relations-count" class="muted" aria-live="polite"></output></div><div class="linked relation-layout"><div class="table"><table><thead><tr><th>Source</th><th>Relation</th><th>Target</th><th>Confidence</th><th>Last seen</th><th>Rationale</th></tr></thead><tbody id="relation-rows"></tbody></table></div><aside id="relation-proof" class="panel"><h2>Relation rationale</h2><p class="muted">Inspect a stored relationship to see rule identity, version, clock limits and exact source evidence.</p></aside></div></section>
<section id="findings" class="view"><div class="page-actions"><button type="button" id="findings-prev" disabled>Previous 50</button><button type="button" id="findings-next" disabled>Next 50</button><output id="findings-count" class="muted" aria-live="polite"></output></div><div class="linked proof-layout"><div id="finding-rows"></div><aside id="finding-proof" class="panel"><h2>Why this finding?</h2><p class="muted">Choose a finding to inspect its recorded rule, limitations, and exact embedded evidence.</p></aside></div></section>
<section id="attachments" class="view"><div class="page-actions"><button type="button" id="attachments-prev" disabled>Previous 100</button><button type="button" id="attachments-next" disabled>Next 100</button><output id="attachments-count" class="muted" aria-live="polite"></output></div><div class="table"><table><thead><tr><th>Type</th><th>Name</th><th>MIME</th><th>Availability</th><th>Size</th><th>SHA-256</th><th>Reference</th></tr></thead><tbody id="attachment-rows"></tbody></table></div></section>
<section id="raw" class="view"><div class="toolbar"><button id="raw-load" type="button">Load complete embedded JSON</button><span class="muted">Large reports may take time. Filtered table views do not modify this data.</span></div><pre id="raw-data"></pre></section>
</main><footer>Generated locally by WireScope. This report contains no external assets and sends no telemetry. {escape(mode)}.</footer>
<script id="wirescope-session-data" type="application/json">""")
    suffix = f"""</script><script>
const data=JSON.parse(document.getElementById('wirescope-session-data').textContent);
const text=(v)=>v==null?'':typeof v==='string'?v:JSON.stringify(v);
const el=(tag,value,cls)=>{{const n=document.createElement(tag);n.textContent=text(value);if(cls)n.className=cls;return n}};
const svgEl=(tag,attrs={{}})=>{{const n=document.createElementNS('http://www.w3.org/2000/svg',tag);Object.entries(attrs).forEach(([k,v])=>n.setAttribute(k,String(v)));return n}};
{_IDENTITY_SCRIPT}
let activeView='overview';
function showView(view){{document.querySelectorAll('nav button').forEach(x=>x.classList.toggle('active',x.dataset.view===view));document.querySelectorAll('.view').forEach(v=>v.classList.toggle('active',v.id===view));activeView=view;renderActiveView()}}
document.querySelectorAll('nav button').forEach(b=>b.onclick=()=>showView(b.dataset.view));
const counts=data.summary.counts||{{}};[['Events',counts.events],['Entities',counts.entities],['Relations',counts.relations],['Findings',counts.findings],['Schema',data.summary.schema_version]].forEach(([k,v])=>{{const c=el('div','', 'card');c.append(el('span',k),el('strong',Number.isSafeInteger(v)&&v>=0?v:'Unavailable'));document.getElementById('cards').append(c)}});(data.summary.sessions||[]).forEach(s=>{{const p=el('p',`${{s.title}} · ${{s.status}} · ${{s.started_at}} → ${{s.ended_at||'interrupted/recording'}}`);document.getElementById('sessions').append(p)}});
{_TIMELINE_SCRIPT}
{_WATERFALL_SCRIPT}
{_PAGED_VIEWS_SCRIPT}
{_PROOF_PANEL_SCRIPT}
{_HAR_VIEW_SCRIPT}
{_RELATION_PROOF_SCRIPT}
if(window.ResizeObserver){{const observer=new ResizeObserver(()=>{{if(activeView==='graph')renderGraph();if(activeView==='waterfall')renderWaterfall()}});observer.observe(graphSvg.parentElement);observer.observe(waterfallSvg.parentElement)}}
</script></body></html>"""
    _write_session_document(output, prefix, title, data, suffix, max_output_bytes)
    return data
