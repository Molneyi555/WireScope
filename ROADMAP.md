# WireScope roadmap

WireScope is a macOS-first, local **Record → Correlate → Explain** workflow. This roadmap communicates priorities rather than dates. Released behavior belongs in [CHANGELOG.md](CHANGELOG.md).

## Product principles

- Local and redacted by default; no account, telemetry, or hosted capture service.
- Direct evidence, inferred relationships, confidence, and visibility limits remain distinct.
- Privileges are narrow, explicit, optional, and auditable.
- CLI, TUI, and offline HTML share one bounded selection and explanation model.
- macOS quality and durable public contracts come before platform breadth.

## 0.5.0 — unified 0.3–0.5 release

The earlier 0.3 and 0.4 milestones were intentionally combined into one 0.5.0 contract. No separate 0.3.0 or 0.4.0 release is planned.

- Session schema v3 with read-only v1/v2 compatibility, copy-forward migration/recovery, attachment references, retention policies, recovery journals, and opt-in forensic hash chains.
- Idempotent cross-sensor correlation for DNS, sockets, processes, endpoints, routes, interfaces, resolvers, tunnels, browser requests, and TLS observations.
- Bounded non-SQL query DSL, multi-selection `who`/`what`/`explain`, and path-aware `session graph`.
- Deterministic `core`, `privacy`, `reliability`, `tunnel`, and `browser` data-only rule packs with explicit unevaluable results.
- Baseline/comparison schema v2 with longitudinal cohorts, copy-forward updates, topology/DNS/route/TLS/finding deltas, and compatibility profiles.
- Reviewed unapproved Manifest templates with sensor/importer-specific evidence remediation.
- Fixed built-in importer registry for HAR, WireScope JSONL, PCAP, and Chromium NetLog; no entry-point, remote, or executable-code loading.
- Linked Graph, Waterfall, Timeline, multi-selection, confidence, and evidence in the TUI and self-contained offline HTML.
- macOS command fixtures and contracts cover output variants, forced stable locale, permission denial, malformed rows, and interrupted recording recovery.
- Immutable CI artifacts, checksums, provenance attestations, and a verified draft GitHub Release that is never published automatically.

## 0.6.0 — contract stabilization

- Investigation-readiness `session doctor` with sensor-specific visibility gaps and concrete safe next commands.
- Preview/apply `session optimize` with fixed indexes and planner statistics for large schema-v3 sessions.
- Deterministic `baseline trend` series for retained longitudinal cohorts.
- Reviewed bounded QLOG ingestion for QUIC/HTTP3 evidence without executable plugin loading.
- Expanded query/optimization release benchmarks and stable-locale native command contracts.

## 0.8.0 — unified 0.7–0.8 investigation release

The 0.7 work is intentionally delivered as part of 0.8.0; no separate 0.7.0 release is planned.

- Bounded sample annotations and release/deployment segmentation for longitudinal cohort trends.
- Direct `session diff` for metrics, topology, evidence sets, and compatibility with explicit truncation.
- Reviewed Zeek JSON ingestion for connection, DNS, TLS, and HTTP metadata with shared-UID correlation.
- Explicit preservation of Zeek visibility limits: no inferred process ownership or encrypted payloads.
- Trend-result schema v2 while baseline schema v2, comparison schema v2, session schema v3, and event envelope v2 remain compatible.

## 0.9.0 — automation and investigation operations

- Filtered findings contract, severity/status gates, and local SARIF 2.1.0 export for CI/code-scanning ingestion.
- Policy-selectable `session diff --check` gates for any change, compatibility, new findings, or new domains.
- Verified copy-forward `session compact` using migration, `VACUUM`, planner statistics, integrity/foreign-key/evidence/forensic verification, and atomic private publication.
- Reviewed bounded Suricata EVE JSON ingestion for flows, DNS, TLS, HTTP, and IDS alerts with explicit flow-ID evidence links.
- Clear distinction between observed IDS alerts and independent WireScope findings; imported alerts do not prove malicious intent.
- Expanded release benchmarks for session diff and findings export.

## Toward 1.0

- Tune report generation and correlation against representative million-event investigations.
- Freeze the remaining CLI exit-code and report contracts after downstream CI feedback.
- Stabilize a separately versioned authenticated local-helper protocol before adding privileged native code.
- Graduate the SwiftUI desktop client from a local-engine developer build to a signed and notarized distribution.

## 0.11.0 — Evidence-first native investigation

- Shared app-level live collector with window-scoped navigation and stable selection.
- Application/destination groups, route classification, and engine-backed activity stories.
- Guided diagnostics that distinguish observed, unknown, healthy, and attention states and require explicit active probes.
- Incident Journal for titled, noted, verified snapshots of the bounded live window, with local search, evidence actions, and non-destructive journal cleanup.
- Consecutive live-snapshot change summaries for network status, warnings, and connection churn, with a direct path to capture an incident.
- Named local network profiles for Home, Office, and VPN contexts with explicit changed-signal explanations and no network-identity claims.
- Answer → Evidence → Raw across the primary native workflow, controllable verified recording, and native `.wsdb` registration.

## 0.10.0 — Native Live preview

- Primary live SwiftUI interface with Standard/Expert modes, automatic bounded passive monitoring, Now, Activity, Internet Check, Problems, History, expert investigation views and menu-bar controls.
- Adaptive Liquid Glass presentation with a white light canvas, system dark mode, and a material fallback on macOS 14–15.
- RU/EN presentation, stream schema v1, explicit-only active probes, 15-minute memory retention, verified retrospective save, and an embedded dependency-free Python engine built with pinned PyInstaller.
- Local CLI/JSON bridge keeps schema, query, verification, and export behavior shared with the tested engine; it invokes no shell and adds no telemetry.

## After 0.10 stabilization
- Evaluate a narrowly scoped Rust helper for higher-fidelity event collection.
- Authenticate local clients and keep the privileged protocol small and versioned.
- Extend the menu-bar companion with bounded local alerts after notification policy and evidence wording are reviewed.
- Publish signed/notarized artifacts only after the full release and security process exists.

## Explicit non-goals before 1.0

- Linux or Windows parity.
- A custom TLS interception stack or silent certificate-authority installation.
- Active LAN exploitation or stealth scanning.
- Required accounts, cloud storage, or behavioral telemetry.
- Claims that metadata alone proves malicious intent.
- Automated PyPI/Homebrew publication.

## Contributing

Start with a problem statement and a reproducible workflow in a [feature request](https://github.com/Molneyi555/WireScope/issues/new/choose). Fixture, privacy, explainability, documentation, and failure-message improvements are especially valuable.
