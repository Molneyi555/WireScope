# Architecture

## Evidence-first native flow (0.11)

The Python engine remains the source of truth. It enriches bounded live snapshots with stable application/connection/endpoint identities, presentation groups, route classifications, capability health, and deterministic activity stories. Guided diagnostics emit a versioned result and fail closed when required evidence is unavailable.

The SwiftUI app owns one shared `LiveStore`/engine process for the application lifetime while each window owns its navigation, search, focus, session, and selection state. Window reference counting starts the collector for the first window and stops it after the last unless menu-bar monitoring was explicitly requested. Views consume the shared presentation contracts and progressively disclose Answer, Evidence, and Raw data.

WireScope uses a layered sensor model organized around **Record → Correlate → Explain**. Collection remains separate from deterministic analysis and presentation so a sensor's privilege or visibility boundary cannot silently become an analyzer claim.

```text
Native macOS commands ─┐                         ┌─> deterministic analysis/budgets
Chrome DevTools ───────┼─> typed event envelope ┼─> SQLite session + entity graph
HTTP/CONNECT proxy ────┤                         └─> live Timeline/EventBus
tcpdump/PCAP ──────────┘                                      │
                         SwiftUI app/terminal/TUI/JSON/CSV/HAR/offline HTML
```

## Design constraints

- Raw events are redacted before durable serialization whenever the sensor permits it.
- Direct observations, parser warnings, heuristics, and unavailable evidence remain distinguishable.
- Collection continues to work without a WireScope account or hosted service.
- Privileged operations are narrow and optional; most commands run as the current user.
- JSONL and normalized exports are public compatibility surfaces, not internal implementation details.
- Every durable capture artifact is created private (`0600`), rejects final-component symlinks and non-regular destinations, and is either streamed safely or replaced atomically.

## Native sensor

`macos.py` executes fixed native command arrays described by `CommandSpec` and converts their output into typed models. `lsof` supplies process/socket ownership, `ifconfig` interfaces, `netstat` routes/counters, `scutil` resolvers/proxy state, and `system_profiler` radio metadata. Exit-code policy is explicit per command; timeouts, unavailable tools, rejected exits, parser warnings, and missing fields are retained as structured diagnostics instead of being silently treated as empty data.

Native output changes across OS versions, so pure parser functions are separated from command execution and tested with real-output fixtures. Existing parser return values remain compatible; callers that need provenance can request `ParseResult` metadata. The adapter capability matrix lets the TUI and `doctor` explain which sensors are usable on the current Mac.

## Session core

`session.py` defines a versioned `EventEnvelope`, a synchronous `EventBus`, a deterministic `CorrelationEngine`, and a portable SQLite `SessionStore`. A `.wsdb` file keeps these layers separate:

- raw typed events, source, severity, confidence, correlation ID, and optional entity link;
- stable entities such as processes, connections, IPs, domains, HTTP requests, and TLS observations;
- directional relations with first/last seen timestamps, confidence, and evidence;
- evidence-backed findings, user markers, recorder metadata, and independent schema versions.
- external attachment references, retention policy, crash-recovery journal, and optional forensic event-chain roots.

System recording correlates socket ownership and endpoints while placing route, DNS, VPN, and proxy changes on the same timeline. JSONL import also recognizes browser request/response events and links requests to domains, remote IPs, and TLS details when those fields were directly observed. Unknown or unsupported event types are preserved rather than discarded.

Session schema v3 uses WAL while recording and writes recovery heartbeats/last-committed sequence. The main database and sidecars pass through the private-artifact boundary. Readers retain read-only v1/v2 support; new mutations require a copy-forward v3 migration. Recovery, migration, and baseline update always produce a separate verified derivative. Opt-in forensic sessions hash canonical events against the previous hash and refuse in-place pruning.

`lifecycle.py` handles session tags, verified multi-session merge, evidence-aware pruning, share-safe/private exports, and support bundles. Mutating operations use explicit transactions and safe defaults: merge never rewrites a source, prune is a preview unless applied, export is share-safe unless made private, and bundles omit the raw database unless explicitly requested.

`session_health.py` is the non-collection operations layer. It combines integrity, lifecycle, evidence coverage, correlation/rule state, and optimization readiness into bounded `session doctor` output. Its `session optimize` path uses only reviewed fixed indexes plus SQLite `ANALYZE`/`PRAGMA optimize`, previews by default, refuses unfinished recordings, and never deletes evidence. `session compact` builds a private copy through the migration path, VACUUMs only that derivative, refreshes planner statistics, verifies all evidence/forensic contracts, and atomically publishes only a successful result.

## Browser sensor

`cdp.py` implements the WebSocket protocol and Chrome DevTools Protocol without third-party dependencies. The transport validates the upgrade, opcodes, control frames, fragmentation, close payloads, UTF-8, and JSON shape, with configurable frame/message/event limits before accepting data. It writes every enabled event to JSONL before analysis. `analyzer.py` correlates request IDs, redirects, responses, body/transfer lengths, failures, timing, lifecycle, WebSocket totals, and final Performance metrics.

Chrome sees decrypted requests inside the selected browser target. This does not provide visibility into unrelated processes.

## Proxy sensor

`proxy.py` is an asyncio forward proxy. Plain HTTP exposes request/response metadata. HTTPS uses CONNECT and remains encrypted. The proxy does not install a root CA or weaken TLS.

## Packet sensor

`capture.py` constrains invocation of native `tcpdump`, parses plaintext DNS, and summarizes PCAPs. PCAP has packet visibility but generally cannot identify the owning process or decrypt TLS.

## Analysis

Normalized requests feed deterministic aggregations, scores, and explainable findings. Registrable domains use a bundled, integrity-checked Mozilla Public Suffix List snapshot, including exact, wildcard, exception, private, IDN, and IP handling without runtime network access. Tracker matching uses a versioned local dataset and boundary-aware host/path rules. A match is still a diagnostic classification rather than proof of harmful behavior, so its rule, dataset version, party basis, confidence, evidence, and limitations remain visible.

`budget.py` evaluates explicit upper and lower bounds against normalized summaries and scores. It has no collection side effects, so the same policy can gate HAR imports and WireScope recordings in CI.

`rules.py` is a deterministic, data-only explanation engine. Built-in `core`, `privacy`, `reliability`, `tunnel`, and `browser` packs declare bounded predicates, evidence selectors, severity, confidence, visibility requirements, limitations, explanation, and remediation. The validator rejects executable hooks and unknown syntax. Findings retain pack/rule versions and evidence references, so `session why` can reconstruct the chain without executing untrusted code.

`query.py` parses a bounded non-SQL expression language and evaluates it against materialized event/entity/relation/finding contracts. Graph depth, nodes, paths, scan size, time, result count, and encoded result bytes are explicit limits. `session correlate` deterministically rebuilds cross-sensor edges using explicit IDs, temporal windows, unambiguous DNS candidates, and state snapshots; ambiguity does not become false confidence.

`importers.py` is a closed registry for HAR, WireScope JSONL, PCAP, Chromium NetLog, QLOG, Zeek JSON, and Suricata EVE JSON. Descriptors declare visibility and provenance. Structured parsers are bounded; the strict registry PCAP v2 importer uses bounded native readers for classic Ethernet PCAP and [single-section Ethernet PCAPNG](PCAPNG.md), retains every record with explicit decoded/unavailable metadata and rejects physically malformed/unsupported containers. Separate legacy `capture.py` / `pcap` still use constrained native `tcpdump` arguments. QLOG contributes only instrumented QUIC/HTTP3 evidence. Zeek shared UIDs and Suricata flow IDs link connection/DNS/TLS/HTTP/alert metadata while never implying local process ownership. IDS alerts remain direct sensor observations and are not silently converted into WireScope rule findings. There is no entry-point discovery, arbitrary Python loading, network importer, or remote rule-pack execution.

`baseline.py` builds cohort baselines from robust metrics and topology/DNS/route/TLS/finding sets while retaining schema/capability/importer/rule-pack compatibility. Trend result v2 adds bounded release/deployment annotations and deterministic single-key segmentation while preserving old baseline-v2 artifacts. The same snapshot layer powers bounded session-to-session diffs with explicit truncation. Unknown or incompatible evidence is first-class, never a pass. `manifest.py` adds reviewed templates and a human-approved policy layer; generated and template-initialized documents cannot approve themselves.

`findings_export.py` is a read-only automation boundary for severity/status selection, deterministic findings JSON, CI exit decisions, and SARIF 2.1.0 projection. Private JSON/human output retains local findings; SARIF uses a strict installed-bundled-rule summary projection, omits local evidence and identifiers, and does not manufacture filesystem/source-code locations for network observations. The projection is local-only and does not verify rule execution integrity.

## Artifact and sharing boundary

`artifacts.py` is the only low-level path for capture/report outputs. It opens new files with owner-only permissions from the first byte, refuses final symlinks and non-regular files, uses same-directory temporary files plus `fsync` for atomic one-shot writes, verifies externally written files, and cleans failed temporary output.

Default collection redaction removes known secret fields and payloads before serialization. `--share-safe` is a second, non-mutating export policy that additionally strips identifiers, paths, header/query values, recognized credential formats, and bounded high-entropy candidates. Custom key/header/path rules are additive to the strict policy. The resulting manifest documents what remains visible and requires human review; it is a safety control, not a promise that arbitrary captured data can be published without inspection.

## Presentation

Active network health combines the per-stage results with the aggregate score: a failed or missing stage cannot be silently turned into healthy output. Guided diagnostics select the relevant stages for DNS, site reachability, or overall quality. Passive sensor failure retains an unavailable-evidence distinction rather than asserting that a physical network path is absent.

Native finding navigation consumes exact event IDs from the engine's evidence references and uses the existing read-only `session why` contract for older events. A bounded supplemental window keeps those linked events visible alongside the loaded timeline. Finding rechecks have independent request identities scoped to the current investigation, so a stale global check cannot become another finding's result.

The full-screen TUI consumes current adapter state and maintains bounded Graph, Waterfall, and Timeline views with linked multi-selection. When browser timing is unavailable, Waterfall shows that visibility limitation rather than an empty success state. `session_report.py` emits report-data v2 and a self-contained offline Graph/Waterfall/Timeline/explanation interface using only built-in CSS, JavaScript, and SVG. Reports contain no remote assets, telemetry, or runtime network requests.

The native app lives in `macapp/` and is a SwiftUI presentation client over the same versioned CLI/JSON contracts. `LiveStore` owns a bounded 15-minute/600-frame/500-event ring, while `EngineProcess` launches one bundled `wirescope live --json-stream` process directly without a shell and frames partial JSONL chunks off the main UI path. `AppStore` owns shared selection, saved sessions and explicit checks. The app uses `NavigationSplitView`, a conditional native inspector, Settings, Commands, and `MenuBarExtra`; custom Liquid Glass is reserved for dashboard content and actions. The bridge has no privileged daemon, listener, telemetry, cloud service, or private database parser of its own.

The Watchlist is a deliberately small cross-presentation state contract rather than app-only preferences. The Python CLI, curses dashboard, and SwiftUI app read and atomically publish schema-v1 `wirescope-watchlist` JSON with stable rule IDs, creation timestamps, enabled state, locale-independent canonical keys, deduplication, and a 32-rule bound. Mutations coordinate through a same-directory private advisory lock and reload-before-delta transaction, so concurrent or stale clients preserve unrelated changes. The default document and lock are owner-only (`0600`), reject final symlinks/non-regular files, and contain only user-entered match terms—not captured traffic or payloads.

`status.py` is the quick-glance terminal projection. It samples the same passive adapter, retains only one previous interface-counter frame for rate calculation, and emits schema-v1 `wirescope-status` aggregates without process names or endpoints. The adapter prefers the existing `netstat` parser and falls back to public, unprivileged Darwin `getifaddrs(3)` counters when macOS denies the supplemental interface sysctl. The CLI exposes one-shot, selected-metric, live line, JSON, and JSONL modes. The native `MenuBarExtra` independently projects the existing bounded `LiveStore` snapshot into the same user-facing metric choices; changing the pinned menu-bar metric never starts another collector.

## Privilege boundary

Most WireScope commands run as the current user. Packet capture, DNS watch, and deep Wi‑Fi diagnostics may require `sudo`. WireScope does not include a persistent privileged daemon.
