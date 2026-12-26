# Data formats

## Live stream schema v1

`wirescope live --json-stream` emits one bounded JSON object per line. Every record contains `schema_version: 1`, `kind`, monotonic `sequence`, and an RFC 3339 `timestamp`. Kinds are `hello`, `snapshot`, `event`, `sensor_error`, `heartbeat`, and `end`. `event.event` is the existing event envelope v2; session schema remains v3.

Snapshots contain bounded connections, rates and 60-point history, interfaces, routes, DNS, VPN, proxy, capability health, limits, and `truncated`. WireScope 0.11 adds optional stable entity IDs, route `classification`, `connection_groups`, `activity_stories`, and `change_set`; existing v1 consumers can ignore them. The CLI caps connections, events and encoded frame bytes. A record that cannot fit is replaced by a minimal `frame_size_limit` record instead of growing memory without bound. `sensor_error.code` and other machine fields remain English and stable; clients localize presentation by code.

## Diagnostic result v1 and activity story v1

`wirescope diagnose --scenario ... --json` returns a versioned result containing the scenario, status, answer, optional confidence, evidence, visibility limitations, an optional explicit probe, remediation, and raw references. An unevaluable passive scenario returns `unknown`.

Activity stories group exact event IDs by subject, category, and a bounded time window. They are a presentation contract and do not replace event envelope v2 or session schema v3.

## JSONL recordings

Each line is one JSON object. Files begin with `session_start`, contain typed events, and end with `session_end` when collection completes normally.

Common types:

- `cdp_event` — raw redacted Chrome DevTools event;
- `cdp_command_result` — result of commands such as `Performance.getMetrics`;
- `response_body` — body metadata and optional content;
- `proxy_request` — one HTTP request or CONNECT tunnel;
- `connection_open` / `connection_close` — system socket lifecycle;
- `dns_packet` — parsed plaintext DNS packet.

JSONL remains streamable even for very large sessions.

## SQLite session databases (`.wsdb`)

`session record` and a `.wsdb` output from `record` create a portable SQLite database. Current session schema version `3` is independent from JSON analysis and event-envelope versions. The event envelope remains version `2`. The database contains:

- `schema_info` — independent component versions for session and event contracts;
- `sessions` — recording lifecycle, source, WireScope version, host/config context, and collector summary;
- `metadata` — store-level values such as the active session ID;
- `artifacts` — ingested-source provenance with SHA-256, byte size, source path/type, import time, and metadata;
- `events` — ordered event envelopes with source, type, severity, confidence, entity/correlation/artifact IDs, source index, original timestamp, and JSON payload;
- `entities` — stable typed identities, labels, attributes, and first/last observed timestamps;
- `relations` — directional typed edges with confidence, rule/version/basis metadata, and JSON evidence;
- `findings` — rule-pack metadata, category, severity, confidence, explanation, recommendation, evidence, limitations, and status;
- `attachments` — external references, MIME/name, size, SHA-256, availability, privacy mode, provenance, and optional event link; content is not copied;
- `retention_policies` — versioned age/count limits for unreferenced events and attachment references;
- `recovery_journal` — recorder state, heartbeat, last committed sequence, sensor completion, and recovery status.

Event envelopes use `schema_version: 2` and the logical fields `event_type`, `source`, `payload`, `timestamp`, `severity`, `confidence`, `entity_id`, `correlation_id`, `artifact_id`, `source_index`, and `original_timestamp`. The SQLite `sequence` is the canonical ordering within a file; `timestamp` is normalized to UTC while `original_timestamp` preserves the source representation when available.

Current system sessions use event types such as `connection.opened`, `connection.closed`, `network.routes.snapshot`, `network.routes.changed`, `network.dns.*`, `network.vpn.*`, `network.proxy.*`, `session.started`, `session.finished`, and `user.marker`. Imported browser events use `browser.<CDP method>`. Readers must preserve or ignore unknown future types rather than assuming this list is exhaustive.

Entity IDs are deterministic hashes of the entity type and natural key. Relations distinguish directly observed links from weaker inference through `confidence` and `evidence`; consumers must not treat an absent confidence value as certainty.

WireScope creates the database, WAL, shared-memory, and journal artifacts owner-only (`0600`) and refuses final-component symlinks and non-regular destinations. The database uses WAL while recording and is checkpointed on clean close. Copy the main file only after the recorder exits.

`session ingest` uses importer-descriptor schema version `1`. The fixed local registry supports HAR, WireScope JSONL, PCAP, Chromium NetLog, QLOG, Zeek JSON, and Suricata EVE JSON. Importers expose sniff/validate/stream behavior, capabilities, visibility, version, and provenance. Entry points, arbitrary Python, network importers, and remote loading are forbidden. PCAP importer version 2.1.0 supports bounded classic PCAP 2.4 unflagged Ethernet link type 1, both byte orders and microsecond/nanosecond record timestamps, through a local descriptor reader without subprocesses. Each physical packet record is represented once, including captured-but-truncated or unavailable metadata; the [strict PCAPNG 1.0 subset](PCAPNG.md) adds section-local interface IDs and block ordinals. Corrupt records or unsupported blocks/link types fail closed. It does not expose packet payloads, infer process/app ownership, decrypt TLS, or assert capture-clock synchronization across sources. The separate legacy `pcap` command using `tcpdump` is unchanged. QLOG is bounded structured JSON and exposes only the instrumented QUIC endpoint's evidence. Zeek JSON maps reviewed connection/DNS/TLS/HTTP fields and shared UIDs. Suricata EVE maps flow/DNS/TLS/HTTP/alert metadata and shared flow IDs; an alert remains an observed engine result rather than an independent WireScope finding. Neither format claims process ownership or encrypted payload visibility. Structured imports reject duplicate keys, non-finite numbers, hostile depth, oversized/changing input, and excess events.

`session verify` opens a database read-only and checks identity/schema, SQLite integrity, v3 foreign keys, attachment hashes/availability, recovery and retention metadata, relation/finding evidence, forensic roots/chains, and owner-only permissions without repairing. `session migrate` uses a WAL-aware SQLite backup into a private temporary file, applies v1→v3 or v2→v3 migrations, validates the result, and atomically publishes a separate destination; it never upgrades the source in place. Schema v1/v2 remains readable, exportable, and verifiable.

`session retention check` always previews safe deletion candidates and preserves markers plus relation/finding/attachment evidence. `--apply` removes only database rows and never source attachment files. Forensic event pruning is refused in place. `session recover` creates a verified copy-forward derivative, records chain ancestry, closes interrupted state, and adds a recovery finding.

Session-health schema version `1` combines integrity/readiness checks, sensor evidence coverage, and safe argv remediation. Session-optimization schema version `1` reports missing reviewed indexes and planner-statistics state. Optimization is preview-only unless `--apply` is supplied, retains all evidence, and refuses active/interrupted recordings.

### Query and correlation contracts

`session correlate` idempotently rebuilds derived relations. Every derived edge stores confidence, rule/version, temporal basis, evidence IDs, and explanation. Matching order is explicit source ID, exact endpoint/window, unambiguous DNS/IP candidate, then no relation. Default DNS→connection and request/TLS/socket windows are 30s and 10s; equal candidates stay ambiguous.

Query-result schema version `1` supports `events`, `entities`, `relations`, and `findings`; boolean `where` expressions; `=`, `!=`, `<`, `<=`, `>`, `>=`, `in`, `contains`, `glob`, and `exists`; ISO time ranges; sorting; limits; and bounded traversal. It is not SQL and cannot execute code. Results report scanned/matched counts, elapsed time, encoded result bytes, explicit row/byte/time/graph limits, and `truncated`. CLI callers can lower the query time and byte budgets with `--max-seconds` and `--max-bytes`; graph callers can set depth, nodes, paths, and time independently.

For event query results in this candidate, `timestamp` and `event_time_utc`
now mean source time with a defensible UTC basis (canonical UTC ISO string),
or null if unavailable. This intentionally corrects older outputs that used
storage order/ingest time as a timestamp. `storage_timestamp` retains the raw
stored value and is not evidence that an event occurred then. `event_time_basis`
distinguishes recorded source time from estimated source clocks and unavailable
values. Event `since`/`until`, timestamp predicates and timestamp ordering use
the semantic value; unknown values fall outside a time window and sort last
in either direction. The `event_time` coverage object explicitly distinguishes
returned-event coverage from scanned-event coverage. The database is unchanged.
Clock estimates do not establish synchronization across sensors. Temporal
cross-sensor correlation now requires defensible actual source clock evidence
and refuses index-only, assumed, unparseable or explicitly incomparable
clocks. Direct source IDs are independent of clock eligibility and scoped by
their source artifact (or live source); unrelated captures cannot create
a link solely because they reuse an identifier. Unknown source time does
not erase direct source-proven associations. Entity/relation stored clocks
and chronological traversal have additional limitations.

JSONL import is additive: malformed lines are counted and skipped, unknown object events are retained, and supported socket/CDP events receive entities and relations. It never rewrites the source recording.

New `session import` destinations must be absent, including SQLite
companions. In the local candidate a private sibling temporary database is
closed, checkpointed and exclusively published only after the operation is
finished. Existing sessions use `session ingest`; events, artifacts, relation
updates and ingest metadata commit together. Ctrl-C (or the explicit cooperative
cancellation callback) before publication/commit preserves the prior visible
state, returns cancellation (CLI exit 130) and cleans its own temporary work.
This is not instant interruption of native parsing or a hard-kill recovery
guarantee. Ordinary malformed input may still publish an empty failed diagnostic
session; it is not a successful import.

### Session derivatives and support bundles

`session export` writes `wirescope-session-export` schema version `1` as JSON, one-event-per-line JSONL, or self-contained HTML. Export is strict share-safe by default; `--private` is an explicit opt-in. Share-safe JSON/HTML contains the `sharing_safety` manifest described below.

`session merge` always creates a new schema-v3 database. Source hashes, optional clock offsets, chain ancestry, and deterministic ordering metadata are recorded; duplicate artifacts and identity collisions are rejected. Sources are reopened and rechecked before the verified destination is atomically published.

A support bundle is a deterministic ZIP with `manifest.json`, `session.json`, `report.html`, `capability.json`, `redaction-policy.json`, and `REVIEW.md`. Share-safe bundles omit the raw database. A private bundle adds `raw/session.wsdb` only after `--include-raw-private`. Every manifest payload has a byte count and SHA-256; verification also enforces owner-only mode, fixed file sets, regular safe entry names, size/compression limits, sharing-mode consistency, and ZIP integrity. Verification never makes a bundle safe to publish without human review.

## Normalized analysis

`analyze` and `export --format json` produce `schema_version: 2` with:

- `summary` — session totals;
- `aggregates` — domains, protocols, statuses, methods, resource and MIME types;
- `scores` — overall, performance, reliability, privacy, and security;
- `facts` — directly counted observations used by assessments;
- `assessments` — per-category confidence, limitations, evidence, and auditable score factors;
- `findings` — severity, category, code, recommendation, structured evidence, confidence, and limitations;
- `requests` — normalized correlated requests;
- `browser` — lifecycle, WebSocket, and Performance metrics when available.

Requests retain backward-compatible `third_party` and `tracker` booleans while adding `registrable_domain`, the primary-party comparison basis, and a structured `tracker_match` when a versioned local classifier rule matched.

Unknown future fields should be ignored by consumers.

## Deterministic rule packs and findings

Rule packs use `schema_version: 1` and contain a pack ID/version, minimum WireScope version, and bounded data-only rules. Each rule declares its ID, title, category, severity, confidence, predicate, evidence selector, limitations, explanation, and remediation. Supported predicates operate on explicitly bounded event/entity/relation/finding/session data; executable fields, unknown operators, remote includes, duplicate JSON keys, and oversized packs are rejected.

`session analyze` stores idempotent findings with the pack ID/version and evidence references. `session why` resolves those references back to the events/entities that supported the conclusion. Severity and confidence are separate properties. A missing or ambiguous observation evaluates as unknown rather than silently satisfying a rule.

## Statistical baselines (`.wsbaseline`)

Baseline schema version `2` stores named longitudinal cohorts, retained sample snapshots for copy-forward update, source fingerprints, session schema/capability/importer/rule-pack compatibility, robust metrics, topology, DNS answers, routes, TLS/ALPN, protocols, findings, domains, relation types, and optional single-run absolute budgets. Statistical cohorts require at least three distinct sessions. With multiple cohorts, compare/check selection is mandatory.

Comparison schema version `2` reports `pass`, `regression`, `unknown`, or `incompatible`. `baseline update` writes a new artifact and never mutates its source. Missing metrics or incompatible schema/capability/importer/rule-pack context never become false passes. `baseline check` uses exit `0` for pass, `1` for regression, and `2` for unknown/incompatible or invalid input.

Response transfer sizes are not wire-byte counts. For normalized HAR, use Chromium's
reported transfer or a complete response body + headers; one missing component
makes the request unknown. For normalized CDP, use the explicitly reported
transfer, not a display zero. For generic normalized requests only, the recorded
`transfer_bytes` remains the input. One unknown request, a fractional byte count,
or a total above the exact safe integer range (2^53−1) makes the whole metric
unknown; a measured zero stays zero. No raw CDP lifecycle reconstruction is
performed by the snapshot reader. New snapshots and their aggregate carry
`transfer_evidence_version: 1` (aggregate only when all samples qualify). Older
archives still load, but unversioned statistical byte baselines must be rebuilt
from source sessions; old byte trend points are unknown. Single-run absolute
budgets use the newly measured candidate rather than relying on historical bytes.
Older strict readers can reject the additive evidence field; use matching readers
for newly generated baseline files.

Trend-result schema version `2` contains a selected cohort, deterministic observation-time/fingerprint sample order, per-metric points, bounded sample annotations, optional single-key segment summaries, missing counts, first/last/delta, and direction. It uses normalized session start time rather than mutable filesystem metadata. Older schema-v2 baselines remain valid; missing annotations appear as `(unannotated)`, and snapshots without the additive `observed_at` field declare `fingerprint-legacy-fallback` order.

`session diff` emits `wirescope-session-comparison` schema version `2`. It contains metric deltas, bounded set additions/removals, schema/capability/importer/rule-pack compatibility, the effective `max_changes` limit, counts, explanation, and an explicit `truncated` flag. If any declared compatibility dimension differs, both raw metric
values remain visible, but their delta is null and their status unknown. Baseline
checks likewise make no individual stable/regression claim. Set differences are
differences in the observations, not proof the underlying network changed.

`session findings` emits `wirescope-findings` schema version `1`, containing the selected session, severity/status filters, total/selected/severity counts, truncation, and stored evidence-backed findings. Filters apply to the entire selected session before the 50,000 matching-row cap. Ties in descending timestamp order use ascending finding ID. Total counts all session findings; selected and severity counts cover returned matches only. Truncated means at least one additional matching finding was omitted, not merely that the session is large. The cap bounds row count, not the combined size of returned evidence. SARIF export uses SARIF `2.1.0` with the `bundled-rule-summary-v1` projection: it emits only installed public rule definitions whose stored identity and public metadata match, canonical static rule-pack version and severity, and recognized recorded severity. Other rules use one generic descriptor; unknown severity is a review result with level `none`. Local session/finding/entity IDs, fingerprints, instance-specific free text, confidence values, raw evidence, paths and source locations are not exported. A metadata match is not proof of rule execution integrity. The project link identifies the tool, not a network event or code location. Use private findings JSON / the offline session report for the full evidence; review exported SARIF before sharing. The CLI only writes locally, and refuses to replace the source database.

`session compact` emits `wirescope-session-compaction` schema version `1`. It records source/destination paths, sizes, saved bytes, source-unchanged state, migration details, and the complete verification result. The destination is a new schema-v3 derivative; the source database is never VACUUMed or rewritten.

## Network Manifests

A `wirescope-network-manifest` schema version `1` has named profiles for allowed/denied domains, registrable domains, protocols, ports, TLS minimums, resolvers, routes, interfaces, tunnel requirements, tracker/rule IDs, budgets, findings, and an optional local baseline.

`manifest discover` writes an unapproved `proposal`; generated data cannot approve itself. Reviewed built-in templates also initialize with `approved: false`. Enforcement requires a human-reviewed `policy` with `approved: true` and an explicit profile name. Every check is `pass`, `violation`, or `unevaluable`; unavailable required evidence fails and includes concrete sensor/importer remediation.

## Offline session report

Report-data schema version `2` contains the shared selection model, entities, relations, findings, attachments, Timeline, graph/waterfall visibility metadata, and explicit bounds. HTML embeds only local CSS/JavaScript/SVG and performs no runtime network requests. Share-safe output hides local attachment paths, identifiers, and private fields while retaining hashes, evidence types, confidence, and diagnostic meaning.

## Budget results

`budget --json` and `budget --output` produce `schema_version: 1` with:

- `passed` and `checked` — the overall result and number of evaluated limits;
- `budgets` and `metrics` — the normalized limits and observed values;
- `checks` — every comparison with its operator, limit, actual value, overage, and pass state;
- `violations` — the failing subset of `checks`;
- `source` and `policy_source` — the checked recording and optional reusable policy path.

Budget result schema versions are independent from normalized-analysis schema versions.

`budget --summary-json` is an explicit version-1 minimized projection with
`mode: "minimized-budget-summary"`, bounded policy keys and checked numeric
metrics, plus the known recording-format category. It excludes `source` and
`policy_source` (also when `-o` is supplied). The recording is a bounded regular local
file (64 MiB limit, final-component symlinks rejected); a reusable policy is
limited to 64 KiB. Private snapshots are parsed, and malformed, ambiguous mixed
CDP/proxy or missing request identity records cannot silently pass. Exit statuses match the private
budget command; a failed check emits the result and exits 1, an unavailable
metric or invalid input exits 2 without a result. Numeric values still need
review before publication.

## Redaction

Redaction happens before CDP events are written. Information replaced with `[REDACTED]` cannot be reconstructed by later HAR/CSV exports.

Strict share-safe JSON and HTML exports add a `sharing_safety` object with `schema_version`, `mode`, effective redaction categories, remaining visible evidence, limitations, and the requirement for human review. Share-safe sanitization is a non-mutating second pass: it removes bodies, header/query values, URL paths/fragments, common identifiers, local paths, recognized credential formats, and bounded high-entropy candidates. Domain names and network findings remain visible intentionally.

Custom key, header, and dotted object/URL path globs are additive. Consumers must not infer that an artifact without `sharing_safety.mode == "share-safe"` was prepared for publication.

## HAR

WireScope imports HAR 1.2 and exports normalized sessions back to HAR 1.2. CDP-only fields remain in JSON analysis because HAR cannot represent every browser event.


### Native selected HAR minimized local report

The optional **Save minimized JSON report** action produces a distinct
`wirescope-minimized-local-report`, schema version 1, mode `har-review`
or `har-comparison`. It includes a fixed privacy note, scope/coverage, typed
measurements and limitations. Unknown fields are explicit JSON null.
`review_ordinal` is the chronological review order, not original HAR position;
comparison `before_source_ordinal` and `after_source_ordinal` are one-based
original entry ordinals. Raw engine JSON is not retained or rewritten into
the file; only the validated minimal projection is encoded. Reports can still
reveal patterns, timing and counts. Saving is explicit and refuses to replace
existing files; it requires an owned local directory without shared write access
or extended allow ACLs, and stages in a private folder. No automatic upload or capture.

### Request CSV cells

Recording CSV is a spreadsheet-facing view, not a byte-preserving interchange
format. In both private and share-safe modes the writer prefixes a literal
apostrophe to text beginning with `=`, `+`, `-`, `@` or their full-width
forms, including after whitespace, ASCII controls or a BOM. A tab or line
break in that leading prefix also triggers the guard. CSV quoting alone is
not a formula guard. Numeric values (including negatives), nulls (empty
cells), column order and ordinary text keep their previous representation.
No source recording is modified. For exact report values use JSON with
the appropriate sharing mode; do not strip the CSV guard before opening
untrusted data in a spreadsheet. Importer settings and subsequent edits
can change how cells are interpreted; this is not a safety certification.
