# WireScope

Public source preview (0.11.1rc1): [release boundaries, private data and rollback](docs/RELEASE-BOUNDARY.md).

[![CI](https://github.com/Molneyi555/WireScope/actions/workflows/test.yml/badge.svg)](https://github.com/Molneyi555/WireScope/actions/workflows/test.yml)
[![Python 3.9+](https://img.shields.io/badge/Python-3.9%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![macOS](https://img.shields.io/badge/platform-macOS-111111?logo=apple)](https://github.com/Molneyi555/WireScope)
[![License: Apache-2.0](https://img.shields.io/github/license/Molneyi555/WireScope)](https://github.com/Molneyi555/WireScope/blob/main/LICENSE)

**Record → Correlate → Explain network activity on your Mac.**

WireScope is a privacy-first network observability toolkit for macOS. It brings process sockets, routes, DNS, VPN, Wi‑Fi, browser requests, TLS, PCAP, diagnostics, and offline reports into one workflow with a native SwiftUI app, menu-bar controls, CLI, and TUI.

It is built for evidence, not magic: data stays on the Mac, secrets are redacted by default, and every sensor states what it can and cannot see.

[Quick start](#quick-start) · [Use cases](#what-can-i-do-with-it) · [Visibility](#visibility-boundaries) · [Website analysis](#website-and-browser-analysis) · [Architecture](https://github.com/Molneyi555/WireScope/blob/main/docs/ARCHITECTURE.md) · [Roadmap](https://github.com/Molneyi555/WireScope/blob/main/ROADMAP.md)

> [!IMPORTANT]
> WireScope is alpha software. Review recordings before sharing them, and capture only systems and networks you own or are authorized to diagnose.

## Start with one local evidence workflow

**Compare two completed HAR recordings before and after a change, without
recording new traffic.** WireScope reports request span separately from
navigation onLoad, keeps missing measurements distinct from zero, and does
not classify an unavailable metric as a measured regression.

If you do not have a recording, begin with the invented offline demo in the
[quick start](#quick-start). It includes a slow resource, one HTTP 503 and
a duplicate request and sends no traffic.

- [Bounded Python SDK](docs/PYTHON-SDK.md): aggregate HAR and packet reviews,
  HAR pair comparison with caller-confirmed workload; [consumer contract](docs/HAR-PAIR-CONSUMER.md).
- [Offline CI](docs/CI-OFFLINE.md): budget receipts and explicit
  pass/fail/unavailable exit codes.
- [Local wheel rehearsal](docs/OFFLINE-UPGRADE.md): verify exact trusted package
  bytes and synthetic database compatibility across upgrade and rollback.
- [iOS offline packet summary](iosapp/README.md): small, previously generated
  SDK JSON only, not a raw capture; local candidate simulator build is
  unsigned and not an iPhone installation.

The 0.11.1rc1 source preview is intended for evaluation. Local offline
checks and reproducible Python package builds are not a substitute for
hosted CI on this exact revision, signed native distribution or real-device
validation. Live monitoring and redistribution need separate review.

## What can I do with it?

| Question | Workflow | Result |
|---|---|---|
| What changed during a traffic spike? | [Mac app → Now → Rewind](docs/MAC_APP.md#workspace) | Jump to a peak and compare network state and visible connection counts by process |
| Which process is connecting where? | `wirescope` or `wirescope connections` | Live process, PID, endpoint, state, route, and lifecycle views |
| Is DNS or VPN routing leaking? | `wirescope diagnose` and `wirescope leaks` | Resolver, default-route, tunnel, and evidence-backed warnings |
| Why is a website slow or noisy? | `wirescope web https://example.com` | Offline waterfall, timing, protocol, third-party, cache, and failure report |
| Did a deployment regress network performance? | `wirescope budget page.har ...` | Reproducible pass/fail policy for CI |
| What changed while an app was running? | `wirescope session record ...` | Durable `.wsdb` timeline with processes, connections, endpoints, routes, DNS, VPN, proxy, and markers |
| Is this build behaving unlike normal? | `wirescope baseline check ...` | Robust session regression gate with explicit unknown/incompatible states |
| Did an app contact an unexpected service? | `wirescope manifest check ...` | Human-reviewed policy for domains, protocols, routes, resolvers, TLS, findings, and budgets |
| Which devices does this Mac already know? | `wirescope neighbors` | Existing ARP/NDP entries without active scanning |
| Do I need raw evidence? | `wirescope record`, `browser`, or `capture` | JSONL, HAR, CSV, HTML, or PCAP artifacts, depending on the sensor |

WireScope is useful for application developers, performance engineers, privacy-conscious Mac users, support teams, and authorized incident responders. It does not require an account or a WireScope cloud service.

## Quick start

Requirements: macOS and Python 3.9 or newer. The core has no third-party runtime dependencies.

### Try it without recording anything

From an existing trusted checkout:

```bash
python3 -m wirescope --version
python3 -m wirescope demo -o wirescope-demo.html
open wirescope-demo.html
```

No account, sudo, sensors, browser connection, or external network access is
needed for the demo. WireScope generates eight invented requests and their
interactive report, including one slow resource, an excess duplicate and
one HTTP 503 (zero transport failures). Open Overview, Requests, Waterfall
and Domains in your local browser. Existing demo files are never overwritten.

[English quickstart](docs/QUICKSTART.md) · [Русский быстрый старт](docs/QUICKSTART-RU.md) ·
[Demo snapshot metrics](docs/DEMO-SNAPSHOT.md) · [Troubleshooting / Решение проблем](docs/TROUBLESHOOTING.md) ·
[Private vs share-safe](docs/SAFE-REPRODUCTION.md) · [FAQ](docs/FAQ.md)

Before saving an export, use the policy preview. It does not read or validate
the source, create an output, or certify anonymity:

```bash
python3 -m wirescope demo --format jsonl -o invented.jsonl
python3 -m wirescope export invented.jsonl --format json --share-safe --preview
```

Ordinary recording exports default to private, while session exports default
to share-safe. Always choose the intended mode and review the result manually.


```bash
git clone https://github.com/Molneyi555/WireScope.git
cd WireScope
./bin/wirescope doctor
./bin/wirescope guide
./bin/wirescope status
./bin/wirescope
```

`guide` is a task-first catalog: filter it with a word such as `vpn`, `slow`, `report`, or `ci`, and add `--json` for automation. Running without a subcommand opens the interactive dashboard. Press `?` for keys and `q` to quit.

### Evidence-first Mac app (0.11)

The repository now includes a native SwiftUI application for macOS 14 or newer. It uses the full Liquid Glass APIs on macOS 26 and an adaptive material fallback on older supported systems. Light mode has a white canvas; dark mode follows the same hierarchy with native dark materials.

```bash
make bootstrap-native-engine
./script/build_and_run.sh
```

The one-time bootstrap target creates `/private/tmp/wirescope-pyinstaller-venv` and installs the pinned PyInstaller 6.17.0 build dependency. It is explicit and is not run by ordinary Python tests or CI. The build command then creates a self-contained Apple Silicon `dist/WireScope.app`, embeds the Python engine, applies an ad-hoc signature, and opens it. No repository, Terminal, or separately installed Python is needed after the app is built.

The first launch offers **Standard / Expert** modes and Russian / English. The main **Now** screen starts one shared bounded passive monitor and presents evidence as **Answer → Evidence → Raw**. Live activity is grouped by application and destination instead of exposing duplicate sockets first; local traffic is never presented as a VPN bypass. A bounded recent window of up to 15 minutes stays in memory and nothing is saved automatically. External probes run only after an explicit action. Use **Save recent observations** or the controllable **Record / Stop** flow when durable `.wsdb` evidence is wanted.

New windows start on Home. Recent investigations remain one click away and do not automatically block startup on a missing or cloud-backed database.

The native app also includes an **Incident Journal**. Capture the current bounded live window with a title and note, write a verified private `.wsdb`, and keep a local searchable index of the moment. The live **What changed** card summarizes route/status changes, new warnings, and connection churn between snapshots. Removing a journal entry never deletes its evidence file.

**Network profiles** let you save a local baseline for Home, Office, or a VPN context. Network Health compares the current visible interface, DNS, VPN state, application count, remote connections, and warnings against that profile, while explicitly avoiding claims about network identity.

The app accepts dropped `.wsdb`, HAR, JSONL, PCAP, NetLog, QLOG, Zeek, and Suricata evidence anywhere in its main window. A searchable command palette, numbered navigation shortcuts, Back/Forward history, adaptive dashboards, clickable metric drill-down, a persistent workspace status bar, and menu-bar quick actions keep frequent work one or two gestures away. The menu-bar item can pin one short aggregate beside the icon: network state, traffic rate, remote connections, application count, VPN, or warnings. Live Activity can be filtered to watched, direct, protected, or local routes while keeping table and Inspector selection synchronized. The local **Watchlist** follows applications, endpoints, ports, routes, or protocols already visible to WireScope and can hand the same terms to the terminal as a safely quoted `wirescope watch` command. Export labels make the privacy boundary explicit: **Share-Safe Report / JSON / JSONL** apply sanitization, while **Private Offline Report** preserves full local evidence. A copied session summary contains no local folder path.

Guided diagnostics fail closed when evidence is insufficient:

Active checks retain failures for each DNS, ping, TLS, and HTTP stage; a high aggregate score cannot hide a failed stage. Guided answers use the stages relevant to the selected question. Missing network sensors remain unknown rather than becoming a claimed outage.

In **Issues**, findings are prioritized by severity. **Show linked evidence** opens the exact event references and loads older references through `session why` when needed. **Check current network** runs a fresh passive check scoped to the selected finding and session, and compares observations with the previous completed check. Historical findings and manually recorded review status remain distinct from current network health.

```bash
wirescope diagnose --scenario slow-internet --json
wirescope diagnose --scenario slow-internet --active --json
wirescope diagnose --scenario vpn-bypass --json
```

Run the native contract tests or verify the generated bundle without opening it:

```bash
swift test
./script/build_and_run.sh --verify
```

See [Native Mac app](docs/MAC_APP.md) for architecture, privacy boundaries, and packaging status.

Install isolated command-line entry points for development:

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e .
wirescope doctor
```

Analyze a complete website load:

```bash
./bin/wirescope web https://github.com --open-report
```

The command creates a timestamped, local bundle:

```text
wirescope-results/github.com-YYYYMMDD-HHMMSS/
├── report.html      interactive, self-contained report
├── analysis.json    normalized requests and evidence-backed findings
├── network.jsonl    redacted Chrome DevTools event stream
├── requests.csv     spreadsheet-friendly request table
└── requests.har     portable HTTP Archive export
```

## How WireScope works

1. **Record** with the sensor that matches the question: macOS sockets, Chrome DevTools, proxy, DNS watcher, or PCAP.
2. **Correlate** related lifecycle events into requests, connections, timing, routes, and aggregates.
3. **Explain** findings with visible evidence and explicit confidence or visibility limits.

Browser analysis correlates request/response lifecycles. Durable `.wsdb` sessions apply the same model to long-lived system observations, preserving typed events, entities, evidence links, and user markers without turning WireScope into a cloud product.

## Visibility boundaries

| Sensor | Scope | Decrypted HTTPS | Process owner | Rich timing | Payload |
|---|---|---:|---:|---:|---:|
| Live/system sockets | Local processes visible to the user | No | Yes | Socket lifecycle | No |
| Chrome DevTools | Selected Chromium tab | Yes, in that tab | Browser process | Yes | Opt-in |
| HTTP/CONNECT proxy | Explicitly configured applications | Plain HTTP only | Sometimes | Duration/TTFB | HTTP opt-in |
| PCAP | Selected interface/filter | No | No | Packet timestamps | Encrypted/raw |
| HAR import | Exported browser session | Browser already decrypted it | Browser only | Usually | HAR-dependent |

Important limits:

- WireScope does not promise universal HTTPS, QUIC, DoH, or certificate-pinned traffic decryption.
- PCAP cannot reliably identify the owning process; system sockets cannot expose HTTP paths inside TLS.
- `neighbors` reads existing ARP/NDP state and is not an active network scanner.
- Tracker classification, reverse DNS, leak detection, and scores are diagnostic signals rather than proof of malicious behavior.
- Packet capture, DNS watch, and deep Wi‑Fi diagnostics may require narrowly scoped `sudo` access.
- macOS privacy controls can hide SSIDs, Bluetooth data, sockets owned by other users, or other metadata.

For a command-focused tour, continue below. Maintainers can also read the [architecture](https://github.com/Molneyi555/WireScope/blob/main/docs/ARCHITECTURE.md), [data formats](https://github.com/Molneyi555/WireScope/blob/main/docs/DATA_FORMAT.md), [security policy](https://github.com/Molneyi555/WireScope/blob/main/SECURITY.md), and [release process](https://github.com/Molneyi555/WireScope/blob/main/docs/RELEASING.md).

## Interactive dashboard

```bash
./bin/wirescope
# or
./bin/wirescope live --interval 1
```

Dashboard tabs:

- Overview — connections, traffic-rate history, recent typed events, and capability/parser/command health.
- Connections — process/PID, endpoint, state, path, filtering, sorting, details, reverse DNS, and effective routes.
- Processes — socket counts and unique remote targets per process.
- Interfaces — address, MTU, state, byte totals, and current rates when macOS exposes counters.
- DNS — scoped resolvers and system proxy configuration.
- VPN — tunnel interfaces, MTU, addresses, defaults, and warnings.
- Routes — complete IPv4 routing table with tunnel routes highlighted.
- Graph — linked process, endpoint, route, DNS, and evidence relationships.
- Waterfall — bounded event timing linked to the selected activity.
- Timeline — socket lifecycle, route/DNS/VPN/proxy changes, user markers, filtering, selection, and evidence details.
- Problems — one evidence-backed queue of errors, warnings, unavailable capabilities, parser diagnostics, and VPN concerns.

Keys:

```text
1–9 / 0 / !        open a tab directly (`!` opens Problems)
← → / h l / Tab    move between tabs
↑ ↓ / j k          move selection
/                  filter the current linked view
f                  focus linked views on the selected item
a                  show only significant timeline events
w / W              watch the selected destination / application and sync it
o                  show only Watchlist matches
L / P              reload / save the shared Watchlist
:                  search and run actions in English or Russian
m                  add a timestamped user marker
s                  sort by process, destination, state, or PID
x                  show/hide CLOSED sockets
d / Enter          connection or event details
n                  reverse-DNS selected destination
g                  inspect effective route
p / Space          pause/resume
r                  refresh immediately
e / E              export private / strictly redacted share-safe snapshot
c                  clear filter, counters, and timeline
mouse / wheel      select tabs and scroll rows
?                  help
q / Esc            quit
```

For scripts and non-interactive terminals:

```bash
./bin/wirescope live --plain
./bin/wirescope live --json-stream
./bin/wirescope status
./bin/wirescope status --details
./bin/wirescope status --watch --metric traffic
./bin/wirescope status --metric warnings
./bin/wirescope status --json
./bin/wirescope status --watch --json-stream
./bin/wirescope watch --match Safari --match :443 --duration 60
./bin/wirescope watchlist add Safari :443
./bin/wirescope watch --saved --duration 60
./bin/wirescope wl disable :443
./bin/wirescope watchlist export -o WireScope-Watchlist.json
./bin/wirescope watch --match api.example.test --json-stream
./bin/wirescope watch --duration 30 --output private-watch.json
./bin/wirescope check
./bin/wirescope check --active
./bin/wirescope check --output private-check.json
./bin/wirescope --language ru check
./bin/wirescope --language ru guide vpn
./bin/wirescope connections --remote-only --json
```

`status` (alias `glance`) is the lightest terminal surface. It emits passive aggregate counts only—no process names or endpoints—and never starts an external probe. Use `--metric network|traffic|connections|applications|vpn|warnings|watched` for shell prompts, tmux, SwiftBar, or similar local status tools; `--watch` updates continuously, while `--json` and `--json-stream` expose the versioned `wirescope-status` contract. Add `--check` when automation should return exit code 1 unless the passive state is fully connected. On macOS versions that restrict `netstat` interface counters, WireScope automatically uses the public unprivileged `getifaddrs(3)` fallback.

### Interactive terminal shortcuts and filters

Run `wirescope` to open the dashboard. Press `?` for keyboard help or `:` to enter an action or a tab name. Navigation accepts English and Russian: `connections` / `соединения`, `timeline` / `история`, `problems` / `проблемы`. Actions include `sort`, `details`, `attention`, `watch-process`, and `reset-filters`; the palette displays examples. Reverse DNS remains an explicit action (`reverse-dns` / `n`).

Press `/` to filter Connections, Processes, Graph, Waterfall, and Timeline. Space-separated terms are combined with AND; prefix a term with `-` to exclude it and quote phrases containing spaces.

| Example | Result |
| --- | --- |
| `process:"Google Chrome" port:443` | Chrome sockets with local or remote port 443 |
| `protocol:TCP -state:LISTEN` | TCP sockets excluding listeners |
| `pid:42` | Exact process ID 42 |
| `severity:warning -source:system.connections` | Warning events from other sources |
| `type:network. VPN` | Network events also containing VPN |

Socket fields: `process`, `pid`, `protocol`, `local`, `remote`, `port`, `state`, `path`. Event fields: `process`, `target`, `type`, `severity`, `source`, `kind`. Fields are view-specific. Matching ignores case; PID and port use exact matching, other fields use substrings. Bare addresses, including IPv6, remain searchable. Invalid quotes or empty field values keep the previous filter and show an explanation.

Press **`F`** to reset search, focus, linked selection, attention-only and watched-only filters **without clearing events or counters**. An empty `/` input clears only the search. The existing `c` command clears history and counters as well.

Try the typed watch filters offline: `python3 -m wirescope watch --demo --process Browser --process Editor --protocol TCP --port 443`. Exact field filters are AND-combined, with OR within each repeated option; the older `--match`/`--saved` group remains an OR text search. Filter by process/PID, remote host or CIDR, protocol, local/remote port, state, address family, or inferred route category. The live sensor normally exposes numeric IPs rather than domains; there is no DNS lookup or payload inspection. The demo never reads a real sensor or configuration. [Russian guide and event contract](docs/WATCH-FILTERS-RU.md).

`watch` passively samples bounded local socket metadata and reports matching connections as they appear, change state/path, or disappear. It does not proxy, block, decrypt, or change traffic; short-lived connections can still occur between snapshots. Use repeatable `--match`, `--saved` for every enabled shared Watchlist rule, machine-readable `--json` / `--json-stream`, and private atomic `--output` as needed. `watchlist` (short alias `wl`) lists, adds, removes, pauses, resumes, clears, imports, and exports rules shared by the macOS app, CLI, and interactive dashboard. The file defaults to `~/.config/wirescope/watchlist.json`, can be overridden with `WIRESCOPE_WATCHLIST`, is bounded to 32 normalized rules, rejects symlinks, and is kept owner-only (`0600`). Mutations use a private cross-process lock and reload the newest document before applying a delta, so a stale app, CLI, or TUI cannot silently erase another client's rule. In the TUI, `w`/`W` updates the shared list automatically after startup; `L` reloads changes made elsewhere and `P` saves explicitly.

Limits are explicit, a `+` count means the connection bound was reached, and the command fails closed if no valid snapshot was available. `check --output` likewise stores the complete private JSON result while keeping terminal output concise; review either artifact before sharing. Language precedence is `--language` → `WIRESCOPE_LANGUAGE` → config → system locale. Command names, JSON keys, event types, rule IDs and exit codes remain English and stable. A mistyped top-level command now suggests the closest valid command instead of failing opaquely.

## Correlated sessions and Network Timeline

Record a durable local investigation database:

```bash
./bin/wirescope session record --duration 60 --interval 1 -o investigation.wsdb
# Optional tamper-evident event chain:
./bin/wirescope session record --duration 60 --forensic-chain -o forensic.wsdb
# Equivalent shorthand: output suffix selects the session format.
./bin/wirescope record --duration 60 -o investigation.wsdb
```

The recorder creates typed lifecycle events and a deterministic entity graph connecting processes, sockets, endpoints, domains, requests, routes, DNS, VPN, and proxy state when the corresponding evidence is available. Add a marker while reproducing a problem, then inspect or explain it later:

```bash
./bin/wirescope session mark investigation.wsdb "Application became slow"
./bin/wirescope session show investigation.wsdb
./bin/wirescope session timeline investigation.wsdb --reverse
./bin/wirescope session entities investigation.wsdb --type process
./bin/wirescope session correlate investigation.wsdb
./bin/wirescope session query investigation.wsdb 'entities where entity_type = "process" order by last_seen desc limit 20' --max-seconds 2 --max-bytes 16777216
./bin/wirescope session explain investigation.wsdb "Chrome" github.com
./bin/wirescope session who investigation.wsdb github.com 198.51.100.4
./bin/wirescope session graph investigation.wsdb "Chrome" github.com --max-depth 4 --max-nodes 500 --max-paths 100 --max-seconds 2
./bin/wirescope session report investigation.wsdb -o investigation.html
./bin/wirescope session verify investigation.wsdb
./bin/wirescope session doctor investigation.wsdb
./bin/wirescope session optimize investigation.wsdb       # preview
./bin/wirescope session optimize investigation.wsdb --apply
./bin/wirescope session diff before.wsdb after.wsdb --max-changes 1000 -o session-diff.html
./bin/wirescope session diff before.wsdb after.wsdb --check --fail-on new-findings --fail-on new-domains
./bin/wirescope session findings investigation.wsdb --minimum-severity error --check
./bin/wirescope session findings investigation.wsdb --format sarif -o findings.sarif
./bin/wirescope session compact investigation.wsdb -o investigation-compact.wsdb
```

Organize recordings with deterministic, idempotent tags:

```bash
./bin/wirescope session tag investigation.wsdb vpn regression
./bin/wirescope session list-tags investigation.wsdb
```

Existing connection JSONL recordings remain useful and can be imported without recapturing traffic:

```bash
./bin/wirescope session import connections.jsonl -o imported.wsdb
```

HAR, WireScope JSONL, PCAP, Chromium NetLog, QLOG, Zeek JSON, and Suricata EVE JSON evidence can be added to a schema-v3 session through a fixed built-in importer registry. The strict session PCAP importer supports classic PCAP 2.4 unflagged Ethernet (link type 1, either endian, microsecond or nanosecond timestamp format), without invoking a packet tool. It also accepts a [strict PCAPNG 1.0 Ethernet subset](docs/PCAPNG.md) with one section and enhanced packets; unsupported options, blocks and link types are rejected. The separate legacy `pcap` command remains unchanged. WireScope hashes each source, records provenance/visibility, rejects accidental duplicate ingestion, and commits atomically. Autodetection must be unambiguous; otherwise pass `--format`:

```bash
./bin/wirescope session ingest investigation.wsdb browser.har
./bin/wirescope session ingest investigation.wsdb capture.pcap --format pcap
./bin/wirescope session ingest investigation.wsdb capture.qlog --format qlog
./bin/wirescope session ingest investigation.wsdb conn.zeek.jsonl --format zeek-json
./bin/wirescope session ingest investigation.wsdb capture.eve.jsonl --format suricata-eve
./bin/wirescope session importers list
```

The SQLite schema is versioned. `session verify` performs non-mutating schema, SQLite integrity, foreign-key, evidence-reference, and private-permission checks; it exits with `1` when any check fails. Upgrade an older database by copying it into a new current-schema artifact—the source is never rewritten:

```bash
./bin/wirescope session migrate legacy.wsdb -o upgraded.wsdb
```

Schema v1/v2 remains readable, exportable, and verifiable. New recording, correlation, attachment, retention, recovery, and forensic operations require schema v3. Interrupted recordings recover into a separate verified derivative:

```bash
./bin/wirescope session recover interrupted.wsdb -o recovered.wsdb
./bin/wirescope session attach recovered.wsdb ./console.log --type log --pinned
./bin/wirescope session attachments recovered.wsdb
./bin/wirescope session retention set recovered.wsdb --max-age-days 30 --max-events 100000
./bin/wirescope session retention check recovered.wsdb
./bin/wirescope session retention check recovered.wsdb --apply
```

Attachment content is not copied. Detaching a reference never deletes the source file. Retention always previews unless `--apply` is explicit, preserves markers/evidence, and refuses in-place event pruning for forensic sessions.

`session compact` is also copy-forward: it never rewrites the source, refuses unfinished recordings and existing destinations, preserves forensic evidence, VACUUMs only the derivative, and publishes it only after full verification. `session findings --check` returns `1` when selected findings exist and `2` when a bounded result is incomplete. SARIF output is minimized local JSON for downstream code-scanning ingestion. It excludes arbitrary evidence strings, session/source identifiers and invented code locations; private JSON is a separate local format.

Merge recordings into a new verified database. Sources remain unchanged; `--source` and per-source clock offsets are repeatable, and the destination must not already exist:

```bash
./bin/wirescope session merge \
  --source system.wsdb \
  --source browser.wsdb \
  --clock-offset browser.wsdb=125.5 \
  -o incident.wsdb
```

Pruning is a dry-run unless `--apply` is explicitly provided. User markers and events referenced by evidence are preserved:

```bash
./bin/wirescope session prune incident.wsdb --before 2026-08-01T00:00:00Z
./bin/wirescope session prune incident.wsdb --before 2026-08-01T00:00:00Z --apply
```

Create reviewable derivatives and verified support bundles. Session exports and bundles are share-safe by default:

```bash
./bin/wirescope session export incident.wsdb -o incident.json
./bin/wirescope session export incident.wsdb -o incident.html
./bin/wirescope session bundle create incident.wsdb -o support-bundle.zip
./bin/wirescope session bundle verify support-bundle.zip
```

Observations, inferred relationships, confidence, and evidence stay distinct so reports can explain what was directly seen and what was derived.

## Automatic diagnosis

Local-only audit:

```bash
./bin/wirescope diagnose
```

Include external ping, DNS, TLS, and HTTP probes:

```bash
./bin/wirescope diagnose --active -o diagnosis.json
```

WireScope checks active interfaces, DNS configuration, competing default routes, VPN routing, public listeners, socket churn, proxies, likely DNS/IPv6 tunnel bypasses, and active quality signals.

Focused commands:

```bash
./bin/wirescope interfaces
./bin/wirescope neighbors
./bin/wirescope routes --default
./bin/wirescope route 1.1.1.1
./bin/wirescope vpn
./bin/wirescope leaks
./bin/wirescope tls github.com
./bin/wirescope trace github.com
./bin/wirescope quality --domain github.com --url https://github.com --verbose
./bin/wirescope speed
```

`speed` uses Apple's native `networkQuality` tool for capacity and responsiveness measurements.
`neighbors` reads the existing ARP/NDP tables to show devices the Mac already knows about; it does not probe or scan other hosts.

## DNS

Configuration and system resolution:

```bash
./bin/wirescope dns
./bin/wirescope dns --resolve github.com
```

Directly compare resolvers without `dig`:

```bash
./bin/wirescope dns-test github.com
./bin/wirescope dns-test github.com --type AAAA --servers 1.1.1.1,8.8.8.8,9.9.9.9
```

Watch plaintext DNS packets (requires capture privileges):

```bash
sudo ./bin/wirescope dns-watch -i any --duration 60 -o dns-events.jsonl
```

DoH and DoT stay encrypted and are not misreported as ordinary port-53 DNS.

## Website and browser analysis

Recommended one-command workflow:

```bash
./bin/wirescope web https://example.com
```

Options:

```bash
./bin/wirescope web https://example.com \
  --duration 30 \
  --idle 4 \
  --capture-bodies \
  --max-body-bytes 2000000
```

The recorder captures Chrome DevTools `Network.*`, `Page.*`, `Security.*`, and `Performance.*` events, including:

- every request, redirect, response, failure, and cache hit;
- initiator data and resource type;
- connection reuse, protocol, IP, port, priority, and service-worker state;
- DNS/connect/TLS/send/TTFB timing when Chrome exposes it;
- TLS protocol, cipher, certificate/security details;
- WebSocket events and frame counts;
- page lifecycle events and final performance metrics;
- optional request and response bodies with size limits.

Advanced attachment to an existing debug-enabled browser:

```bash
./bin/wirescope browser \
  --launch \
  --headless \
  --navigate https://example.com \
  --idle 3 \
  --report \
  -o session.jsonl
```

## Analyze, report, compare, export

Supported inputs: WireScope CDP JSONL, proxy JSONL, connection JSONL, and HAR.

```bash
./bin/wirescope analyze session.jsonl --sort slowest --limit 50
./bin/wirescope analyze page.har --sort largest
./bin/wirescope report session.jsonl -o report.html
./bin/wirescope compare before.har after.har -o comparison.html
./bin/wirescope export session.jsonl --format json -o normalized.json
./bin/wirescope export session.jsonl --format csv -o requests.csv
./bin/wirescope export session.jsonl --format har -o requests.har
```

**Reading a HAR timeline.** Start offsets are measured from the earliest request with
a valid timezone-aware `startedDateTime`, not navigation start. Requests can
overlap. Page span ends when the last timed request finishes; it is **not**
the sum of durations or a browser load metric. For a multi-page recording the
span covers the recording, not an individual page. Primary domain is only a
low-confidence inference from the earliest dated request (file order breaks ties).

If a start or duration is missing or invalid, the request stays in the table
but not the waterfall. In JSON, `summary.timed_requests` counts usable intervals,
`observed_span_ms` is the covered portion (from the earliest known start),
and `page_span_ms` is null until every request has valid timing. Comparisons
show unavailable deltas; a page-span budget cannot silently pass. Use JSON
or CSV to export incomplete HAR input without fabricating timestamps.
`wirescope har` still lists slowest requests first.

**Importing browser exports.** `har`, `analyze` and HAR session ingestion
use the same local parser. Normal HAR and UTF-8 exports with a leading BOM
are accepted. Optional `content`, `cache` and `timings` may be null; an
integer written as a decimal string is accepted for status and sizes. A
size of `-1` means unreported and contributes no known bytes to the total.
An empty `log.entries: []` is a valid empty recording; a missing
`log.entries` is an error, not evidence that no requests occurred.

If a browser export fails, read the field path. For example,
`HAR log.entries[1].response.status must be an integer` refers to
the **second** request (indexing starts at zero). Read the file locally;
there is no need to share a URL, header, or payload. Structure and type
diagnostics identify fields, not source values. Invalid JSON has a line
and column. A failed session ingest rolls back the batch; no partial
requests or artifact is retained. The standalone parser limits input to
256 MiB and 500,000 entries (the session backend can impose lower limits).
This is validation of the fields WireScope uses, not full HAR schema certification.

Automated analysis includes:

- performance, reliability, privacy, security, and overall scores;
- slow and large resources;
- failed and HTTP-error requests;
- duplicate fetches and low cache usage;
- protocol and MIME distributions;
- third-party requests and likely trackers;
- unencrypted HTTP and legacy TLS;
- domain, status, method, resource, transfer, and timing aggregates.

The HTML report has no CDN, analytics, fonts, or external JavaScript. It works offline and includes filters, sortable requests, details, a waterfall, domain charts, findings, WebSocket totals, lifecycle events, and browser metrics.

### Performance budgets for CI

Turn a HAR or WireScope recording into a pass/fail quality gate:

```bash
./bin/wirescope budget page.har \
  --max-requests 80 \
  --max-transfer 2MB \
  --max-page-span 3000 \
  --max-errors 0 \
  --min-score 80
```

The command exits with `0` when every check passes, `1` for budget violations, and `2` for an invalid recording or policy. Use `--json` or `-o budget-result.json` for machine-readable output.

Reusable policies keep limits in source control:

```json
{
  "budgets": {
    "max_requests": 80,
    "max_transfer_bytes": "2MB",
    "max_page_span_ms": 3000,
    "max_errors": 0,
    "max_third_party_percent": 30,
    "max_trackers": 0,
    "min_cache_percent": 20,
    "min_overall_score": 80
  }
}
```

```bash
./bin/wirescope budget page.har --policy wirescope-budget.json
```

Inline flags override matching values from the policy file, which is useful for temporary CI experiments.

For CI artifacts, explicitly choose the minimized, path-free result:

```bash
./bin/wirescope budget page.har --policy wirescope-budget.json \
  --summary-json -o budget-summary.json
```

This mode emits only fixed policy identifiers, numeric limits/observations,
pass/fail checks, and source format. No input or policy filenames, URLs,
headers, local paths, or raw diagnostics are included in the result. It
does not read WireScope configuration or construct a network adapter. The
chosen recording must be a regular local file, up to 64 MiB, and the optional
policy up to 64 KiB; final-component symlinks are refused. Missing
metrics still return exit 2, not PASS; error output is deliberately generic.
Use private mode locally for detailed diagnostics. Numeric values and
policy thresholds may still reveal activity, so review before sharing.
Output may not replace either input file, including hard-link aliases. See [offline CI examples and exit contracts](docs/CI-OFFLINE.md) for a reproducible synthetic PASS/FAIL/unavailable workflow. For programmatic HAR and bounded aggregate packet-file analysis without a CLI process, see the [read-only Python SDK](docs/PYTHON-SDK.md).

### Deterministic rules and “Why?”

Run the built-in data-only explanation rules against a durable session, then follow the exact evidence chain behind a finding:

```bash
./bin/wirescope session analyze investigation.wsdb
./bin/wirescope rules list
./bin/wirescope rules packs list
./bin/wirescope session analyze investigation.wsdb --builtin-pack tunnel
./bin/wirescope rules show slow-load-path
./bin/wirescope session why investigation.wsdb slow-load-path
```

Rules keep severity, confidence, evidence, limitations, explanation, and remediation separate. Custom JSON packs are validated before use and cannot contain executable hooks:

```bash
./bin/wirescope rules validate company-rules.json
./bin/wirescope session analyze investigation.wsdb --pack company-rules.json
```

### Statistical baselines and regression gates

Build a noise-tolerant baseline from at least three comparable sessions, compare a candidate interactively, or enforce it in CI:

```bash
./bin/wirescope baseline build run-1.wsdb run-2.wsdb run-3.wsdb -o app.wsbaseline
./bin/wirescope baseline compare app.wsbaseline candidate.wsdb -o comparison.html
./bin/wirescope baseline check app.wsbaseline candidate.wsdb
./bin/wirescope baseline build \
  --cohort stable=run-1.wsdb --cohort stable=run-2.wsdb --cohort stable=run-3.wsdb \
  --cohort canary=canary-1.wsdb --cohort canary=canary-2.wsdb --cohort canary=canary-3.wsdb \
  -o app-cohorts.wsbaseline
./bin/wirescope baseline compare app-cohorts.wsbaseline candidate.wsdb --cohort canary
./bin/wirescope baseline update app-cohorts.wsbaseline --cohort canary=canary-4.wsdb \
  --annotation release=0.9.0 --annotation environment=canary -o updated.wsbaseline
./bin/wirescope baseline trend updated.wsbaseline --cohort canary \
  --metric failure_count --metric ttfb_p90_ms --segment-by release
```

Baseline v2 records cohort samples, bounded release/deployment annotations, schema/capability/importer/rule-pack compatibility, robust metrics, topology, DNS answers, routes, TLS/ALPN, findings, domains, and relation types. Updating always writes a new baseline. Trend-result v2 orders retained samples by their recorded observation time with fingerprint tie-breaking and can segment one annotation key; older unannotated samples remain valid. Missing or incompatible evidence is unknown/incompatible and uses exit code `2`; it never becomes a false pass.

### Application Network Manifest

Discover observed behavior as an explicitly unapproved proposal:

```bash
./bin/wirescope manifest discover candidate.wsdb -o network-manifest.json --profile ci
./bin/wirescope manifest templates list
./bin/wirescope manifest templates init browser -o browser-policy.json --profile ci
```

Review the JSON, narrow the allowed domains/protocols/routes/resolvers/TLS/budgets, change it from proposal to an approved policy, then validate and enforce it:

```bash
./bin/wirescope manifest validate network-manifest.json
./bin/wirescope manifest check network-manifest.json candidate.wsdb --profile ci
./bin/wirescope manifest check network-manifest.json candidate.wsdb \
  --profile ci --format junit -o manifest-result.xml
```

Discovery cannot self-approve. Required evidence that the selected sensor could not observe is `unevaluable` and fails closed; a reviewer may mark specific checks optional when that limitation is intentional.

## Local proxy

```bash
./bin/wirescope proxy -o proxy-events.jsonl

HTTP_PROXY=http://127.0.0.1:8080 \
HTTPS_PROXY=http://127.0.0.1:8080 \
curl https://example.com
```

The proxy records plain HTTP status, headers, TTFB, duration, and byte counts. HTTPS is an opaque CONNECT tunnel: destination and byte totals are visible, payload remains encrypted.

Plain HTTP body capture requires two deliberate flags:

```bash
./bin/wirescope proxy \
  --show-sensitive \
  --capture-http-bodies \
  --max-body-bytes 1000000
```

The proxy binds only to loopback by default and refuses remote exposure unless `--allow-remote` is supplied.

## Packets and PCAP

```bash
sudo ./bin/wirescope capture -i en0 --duration 30 -o traffic.pcap
sudo ./bin/wirescope capture -i en0 --duration 30 -o dns.pcap port 53
./bin/wirescope pcap traffic.pcap
./bin/wirescope pcap traffic.pcap --json
```

The separate legacy `pcap` analyzer summarizes protocols, endpoints, conversations, ports, observed payload bytes, and sample packet lines using native `tcpdump`. The strict offline `session import --format pcap` path uses a bounded pure-Python Ethernet decoder for classic PCAP and a [defined PCAPNG subset](docs/PCAPNG.md): one event per recorded packet, explicit missing/truncated metadata, no application/process ownership or raw payload. Non-Ethernet or unsupported PCAPNG inputs fail explicitly.

Only capture networks and devices you own or are authorized to diagnose.

## Wi‑Fi and Bluetooth

```bash
./bin/wirescope wifi
./bin/wirescope bluetooth
sudo ./bin/wirescope wifi --deep
```

Deep Wi‑Fi mode includes privileged `wdutil` radio/channel diagnostics when available. macOS may hide SSIDs or Bluetooth controller data based on Location Services, privacy permissions, radio state, and OS version.

## Recording system connections

```bash
./bin/wirescope record --duration 60 --interval 1 -o connections.jsonl
./bin/wirescope record --duration 60 --interval 1 -o investigation.wsdb
./bin/wirescope snapshot --radios -o snapshot.json
./bin/wirescope snapshot --radios --quality -o deep-snapshot.json
```

JSONL is append/stream friendly and works with `jq`, DuckDB, ClickHouse, and log pipelines. `.wsdb` is a private, portable SQLite session with indexed events, entities, relations, findings, metadata, and schema versions.

## Configuration and shell completion

Show effective settings:

```bash
./bin/wirescope config show
```

Create a local project configuration:

```bash
./bin/wirescope config init --local
```

Or create `~/.config/wirescope/config.json`:

```bash
./bin/wirescope config init
```

WireScope checks `.wirescope.json`, then the user config. `WIRESCOPE_CONFIG` can point to another file.

Zsh completion:

```bash
eval "$(./bin/wirescope completion zsh)"
```

Bash and Fish are also supported.

## Distribution status

The supported installation path during alpha is the source checkout shown in [Quick start](#quick-start). The repository now produces standard Python source distributions and wheels, but no PyPI package, Homebrew formula, signed binary, DMG, or notarized app is claimed as published until its release link appears here.

Maintainers preparing a source-based Homebrew Tap can use [the formula template and checklist](https://github.com/Molneyi555/WireScope/blob/main/docs/HOMEBREW.md). End users should not copy the template before its version and checksum placeholders are replaced by a tagged release.

## Privacy model

Default redaction covers:

- authorization, cookies, tokens, passwords, API keys, sessions, and credentials;
- JWT, Basic/Bearer credentials, PEM private keys, common GitHub/AWS/Stripe key formats, and bounded high-entropy candidates even when their field name looks harmless;
- sensitive URL query parameters and URL user information;
- request/response bodies, WebSocket payloads, and event-stream data;
- raw cookie structures and sensitive header text.

Prepare a stricter derivative before attaching a report to a public issue:

```bash
./bin/wirescope report session.jsonl --share-safe --output public-report.html
./bin/wirescope export session.jsonl --format json --share-safe --redact-key 'customer_*'
./bin/wirescope session report investigation.wsdb --share-safe -o public-session.html
./bin/wirescope session export investigation.wsdb -o public-session.json
./bin/wirescope session bundle create investigation.wsdb -o support-bundle.zip
./bin/wirescope session bundle verify support-bundle.zip
```

Share-safe mode additionally removes URL paths and all query/header values, IP, email and hardware addresses, and local file paths. It records a `sharing_safety` manifest in JSON/HTML and keeps domain names plus diagnostic evidence useful for review. `session export` and `session bundle create` use this mode by default; retaining identifiers requires explicit `--private`, while embedding the raw database in a bundle requires `--include-raw-private`. This is defense in depth, not a guarantee: inspect every artifact before publishing it. Repeat `--redact-key`, `--redact-header`, or `--redact-path` for organization-specific fields.

`--show-sensitive` is always explicit. Treat recordings made with it as secrets: do not commit, upload, or share them casually.

WireScope has no telemetry and sends no analysis data to a WireScope service. Active probes contact only the targets requested by the user. Website recording naturally contacts the requested website and its dependencies.

## Architecture

WireScope separates collection from correlation, assessment, and presentation. Native macOS commands, Chrome DevTools, proxy, and packet sensors produce local events; deterministic analyzers turn those events into terminal output, JSON/JSONL, CSV, HAR, and self-contained HTML.

See [docs/ARCHITECTURE.md](https://github.com/Molneyi555/WireScope/blob/main/docs/ARCHITECTURE.md) for trust boundaries and subsystem responsibilities, and [docs/DATA_FORMAT.md](https://github.com/Molneyi555/WireScope/blob/main/docs/DATA_FORMAT.md) for compatibility expectations.

## Development

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e '.[dev]'
make ci
```

Fast standard-library-only checks remain available without development extras:

```bash
make test
make check
```

Apple app checks require Xcode 26 or newer (the apps retain their older deployment targets):

```bash
make native-test
make ios-test
make ios-build
```

The app build script uses `/private/tmp/wirescope-native-build` for Swift intermediates to avoid File Provider metadata breaking code signatures. Set `WIRESCOPE_SWIFT_BUILD_PATH` to choose another local build directory.

See [CONTRIBUTING.md](https://github.com/Molneyi555/WireScope/blob/main/CONTRIBUTING.md), [CODE_OF_CONDUCT.md](https://github.com/Molneyi555/WireScope/blob/main/CODE_OF_CONDUCT.md), [SECURITY.md](https://github.com/Molneyi555/WireScope/blob/main/SECURITY.md), [CHANGELOG.md](https://github.com/Molneyi555/WireScope/blob/main/CHANGELOG.md), and [docs/RELEASING.md](https://github.com/Molneyi555/WireScope/blob/main/docs/RELEASING.md).

## Roadmap

WireScope stays macOS-first and implements the full **Record → Correlate → Explain** model: durable schema-v3 sessions, repeatable cross-sensor correlation, bounded queries/diffs/findings gates and graph explanations, annotated longitudinal cohorts, controlled importers, recovery/compaction/forensic verification, plus linked native SwiftUI, menu-bar, CLI, TUI, SARIF, and offline-HTML views. A narrowly scoped privileged helper remains separate future work requiring a versioned protocol and security review. See [ROADMAP.md](https://github.com/Molneyi555/WireScope/blob/main/ROADMAP.md) for priorities and explicit non-goals.

## License

WireScope code is licensed under the [Apache License 2.0](https://github.com/Molneyi555/WireScope/blob/main/LICENSE). The bundled Mozilla Public Suffix List snapshot remains under the [Mozilla Public License 2.0](https://github.com/Molneyi555/WireScope/blob/main/LICENSES/MPL-2.0.txt); its exact source, transformation, snapshot date, digest, and rule count are documented in [THIRD_PARTY_NOTICES.md](https://github.com/Molneyi555/WireScope/blob/main/THIRD_PARTY_NOTICES.md).

WireScope is intended for diagnostics, performance analysis, and authorized security work.

### Offline import inspection

Before creating a session, inspect a local structured recording:

```sh
wirescope session importers inspect synthetic.jsonl
wirescope session importers inspect browser.har --format har
wirescope session importers inspect transport.qlog --format qlog
```

The versioned JSON result includes the detected format, decoder version, file
size, declared and decoded record counts, and decoder visibility limitations.
Exit 0 means the decoder produced the declared number of records (including
zero); exit 2 means invalid/unreadable, unsupported, or incomplete. This is a
read-only inspection, not proof of valid event semantics, database ingestion,
or capture completeness. It does not expose record contents, event names or
the input filename, read personal config, start collectors or access the
network. For classic Ethernet PCAP 2.4 and the [PCAPNG subset](docs/PCAPNG.md),
counts are packet observations, not proof every protocol was decoded. An
unsupported packet variant has no counts, not a successful empty result.
HAR, JSONL, Chromium NetLog, QLOG, Zeek JSON and Suricata
EVE are supported. JSON and JSONL accept a leading UTF-8 BOM; malformed
JSONL records are rejected with a record number and no input field values.

### HAR: two clocks, one archived result

```sh
./bin/wirescope analyze sample.har --json
./bin/wirescope session import sample.har -o sample.wsdb
./bin/wirescope session show sample.wsdb --json
./bin/wirescope budget sample.har --max-page-span 1000
./bin/wirescope budget sample.har --max-navigation-onload 1000
```

The raw HAR and direct analyzer expose the same `summary.har_timing` object.
New imports persist it under `sessions[].summary.har_timing`; subsequent
ingests keep their own measurement in `sessions[].summary.ingests[].har_timing`.
Reopening the database does not require the HAR. Old databases are not
backfilled. Source indices refer to the **original one-based entry position**,
even when chronological order differs.

| Field in `har_timing` v1 | Meaning |
| --- | --- |
| `requests` / `timed_requests` | All entries / entries with both a usable zoned start and duration. |
| `request_span_ms` | Latest end minus earliest start, archive-wide (includes idle gaps; overlaps counted once). Null if incomplete or empty. Same metric as legacy `page_span_ms`. |
| `observed_lower_bound_ms` | Latest known end minus earliest known start. Not proof of a complete span. |
| `page_count` | Number of elements in the HAR pages array; null if missing or not an array. |
| `navigation_onload_ms` | Producer's `log.pages[0].pageTimings.onLoad` only for a single page with a finite nonnegative number. Null if unavailable or multiple pages. Never estimated from request timings. |

Example: a page can load in **900 ms** even if its last observed request
finishes at **2,600 ms**. Against a 1,000 ms budget that is a navigation
**pass** and a request-span **fail**. An unavailable measurement exits 2
(check unavailable), never 0 (pass). A measured zero is not null. The HTML
report displays both clocks. No page titles, IDs or URLs are copied into
the timing object. Detailed source rows and whole session files remain private.
