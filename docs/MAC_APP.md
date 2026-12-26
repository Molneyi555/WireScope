# Native Mac app 0.11

WireScope Mac 0.11 is the primary evidence-first real-time interface over the same local WireScope engine used by the CLI and TUI. Standard and Expert modes change presentation depth without creating a second collector or analysis implementation.

## Requirements and launch

- macOS 14 or newer;
- Xcode 26 or newer for the current developer build (the macOS 26 SDK is needed to compile the guarded glass APIs);
- Python 3.9 and pinned PyInstaller 6.17.0 are build-time requirements only.

```bash
make bootstrap-native-engine
./script/build_and_run.sh
```

`make bootstrap-native-engine` is an explicit one-time setup step: it creates `/private/tmp/wirescope-pyinstaller-venv` and installs exactly PyInstaller 6.17.0. Normal Python tests and CI do not run this network-dependent bootstrap. The build command then builds the Swift package, creates `dist/WireScope.app`, validates its property list, applies a local ad-hoc signature, and opens it. Other modes are:

```bash
./script/build_and_run.sh --build
./script/build_and_run.sh --verify
./script/build_and_run.sh --debug
./script/build_and_run.sh --logs
./script/build_and_run.sh --telemetry
swift test
```

For a reproducible local Apple Silicon build with Python 3.12, a separate
hash-pinned input is provided in
`packaging/release/macos-arm64-py312-build.txt` (PyInstaller 6.17.0 and
dependencies resolved from official PyPI). This is an explicit build task;
the ordinary application and tests do not fetch dependencies. Use a new
environment, not the system Python or a previously used environment:

```bash
build_env="$(mktemp -d "$HOME/WireScope-Build.XXXXXX")"
python3.12 -m venv "$build_env/venv"
PIP_CONFIG_FILE=/dev/null "$build_env/venv/bin/python" -m pip --isolated install \
  --index-url https://pypi.org/simple --only-binary=:all: --require-hashes \
  -r packaging/release/macos-arm64-py312-build.txt
WIRESCOPE_PYINSTALLER_VENV="$build_env/venv" ./script/build_and_run.sh --verify-local
```

The `--verify-local` mode creates a new `~/WireScope-Full.XXXXXX/WireScope.app`
and prints its path. It packages a frozen ARM64 Python engine, validates the
stage, delivered app, and a private copy with synthetic data, and never opens
the interface or overwrites a previous app. Its separate local bundle identity
keeps preferences/launch-state separate and does not register session files. The frozen engine includes a
`Notices/runtime-notices.json` manifest and collected CPython/build-tool license
texts, validated by hashes; it explicitly does not certify third-party
embedded-library distribution rights. Developer ID signing, notarization,
external installation and publication are separate release steps.

For a local synthetic-only build without installing PyInstaller, use
`./script/build_and_run.sh --review`. This assembles a separate Review.app
using your installed Python, does not launch a UI and cannot substitute for
a frozen full build. See [native offline review](NATIVE-OFFLINE-REVIEW.md).
The full `--verify` path also verifies only invented data; it does not start
the live collector. A previous full output is preserved rather than
overwritten; move the old bundle aside before making a new full build.

The packaged app embeds `Contents/Resources/wirescope-engine/` and prefers it in all release-like runs. An external CLI path is available only behind the explicit Developer override in Settings → Engine.

Swift intermediates live in a fresh private temporary directory by default (`WIRESCOPE_SWIFT_BUILD_PATH` explicitly overrides it). This keeps FinderInfo/resource-fork metadata attached by File Provider directories out of the compiler's code-signing stage. Build smoke captures use private, automatically removed temporary directories.

## Workspace

- **Now** works without a session and summarizes passive network state, current rates, traffic over up to 60 samples, applications, connections, DNS, VPN and visibility limits.
- **Now → Rewind** opens a fixed copy of the recent buffer after two samples. The buffer holds up to 600 samples from the last 15 minutes of collection. Pausing the view leaves collection running, so Rewind can include newer samples than the paused screen. Close and reopen to refresh.
- Drag A and B or use the sliders to compare two samples. The graph spaces samples evenly, so check the timestamps for gaps. Peak buttons select the peak and its preceding sample, or the first pair if the peak came first. Orange dots and change buttons track status, active interface names, DNS and warning codes.
- Process rows show changes in visible remote connection counts grouped by process name across PIDs. A zero can mean a connection was outside the sensor's view. Equal counts can hide socket turnover. Rates belong to the whole system and cannot identify the app responsible for a peak.
- **Live**, **Network Health**, **Issues**, and **Sessions** form the ordinary workflow. Active probes are explicit and never start with the window.
- Live groups duplicate sockets into stable application/destination activity. Selection survives refresh and Watchlist drill-down, stays synchronized with the Inspector, and can be filtered to watched, direct, VPN/tunnel, or local routes.
- Ask WireScope uses guided engine diagnostics. Missing evidence is presented as `unknown`, never as a guessed pass or failure.
- **Connections**, **DNS & VPN**, **Overview**, **Timeline**, **Findings**, **Query Lab**, and **Automation** extend Expert mode.
- **Overview** summarizes a saved session's event/entity/relation/finding counts, integrity, readiness, sensor visibility, and recent activity. Adaptive metric cards open the corresponding Timeline, Query Lab, Findings/Issues, Live, or Network Details view.
- **Timeline** presents bounded correlated events with selection synchronized to the evidence inspector.
- **Findings** keeps severity, confidence, rule identity, explanation, remediation, and visibility limits together.
- **Issues** orders findings by severity and links their exact event IDs to Timeline. Older linked events are fetched read-only with `session why`, with at most 100 supplemental events retained. Missing references never select an unrelated event. A fresh passive recheck belongs to one finding and investigation, has explicit loading/failure states, and compares observations with the previous completed check. Review status remains a manual local annotation.
- **Query Lab** runs the safe bounded WireScope query DSL and displays versioned JSON.
- **Automation** creates offline HTML, SARIF, and verified compact copies while keeping sources unchanged.
- **Share** defaults to a sanitized offline report and also offers share-safe JSON/JSONL, SARIF, and an explicitly labeled full private report. Copy Summary omits the local directory path.
- **Incident Journal** captures the bounded live window with a title and note, verifies a private `.wsdb`, and keeps a local searchable index without deleting evidence when a journal entry is removed.
- **What changed** compares consecutive live snapshots and explains status transitions, new warnings, and connection churn with a bounded, evidence-first summary.
- **Network profiles** save a local visible-signal baseline for a named context and report changed interface, DNS, VPN, application, connection, or warning signals without treating the profile as proof of network identity.
- **Watchlist** follows case-insensitive application, endpoint, port, route, or protocol terms against bounded live metadata, links matches back to Live Activity, supports per-rule and bulk pause/resume, and shares enabled rules with both Terminal interfaces. It can reload, reveal, merge/replace imports, create private exports, copy `wirescope watch --saved`, or copy a safely quoted portable command.
- **Menu bar** shows live status, receive/send rate and warning count, controls monitoring, Network Health and Record/Stop, and can pin one short aggregate beside the icon: network, traffic, connections, applications, VPN, or warnings.
- Files can be dropped anywhere in the main window: one `.wsdb` opens directly; supported HAR, JSONL, classic Ethernet PCAP and single-section Ethernet PCAPNG, NetLog, QLOG, Zeek, and Suricata inputs enter the import workflow. The import builds and verifies a candidate in a private same-volume directory before exclusively publishing a new sibling `.wsdb`. It refuses pre-existing output or SQLite companion names, and never deletes a public destination after an error. If a collision appears after publication, manual inspection may be needed; no foreign or user evidence files are removed. A saved packet record displays captured and reported bytes separately, with explicit undecoded/truncated status and unknown process ownership. Imported session evidence is private and may contain network metadata.

The navigation sidebar, toolbar, inspector, settings window, menus, and keyboard behavior use native macOS components. The command palette (`⌘K`) searches actions and runs its first enabled result with Return; `⌘1`…`⌘9` navigate the main workspaces, `⌘0` opens Watchlist, and `⌘[` / `⌘]` move through workspace history. Frequent operations include save recent (`⌘S`), incident capture (`⇧⌘I`), passive check (`⌥⌘D`), share-safe report (`⇧⌘E`), and copy summary (`⇧⌘C`). Menu commands are focused-scene actions, so a shortcut targets only the active investigation window; global menu-bar requests are accepted only by the key window. A persistent status bar keeps collector state, the active session, and the local-only privacy boundary visible. The complete shortcut reference is also available in Settings. On macOS 26, content cards and grouped actions use Liquid Glass. macOS 14–15 receive a native material fallback. Appearance can follow the system or be forced to Light or Dark; Light intentionally uses a white canvas.

## Privacy and security boundary

The app launches one bundled engine directly with `Foundation.Process`; it never builds a shell command. It asynchronously frames bounded live stream schema-v1 JSONL and keeps at most 600 decoded frames, 500 events, 32 MiB of raw saveable frames, and up to 15 minutes in memory. If the byte budget drops older raw frames, the status bar says so. Stable C locale settings keep JSON parsing deterministic. There is no telemetry, account, remote asset, executable plug-in discovery, cloud storage, or persistent privileged daemon.

Blocking pipe I/O and process waits use Dispatch queues rather than Swift's cooperative task threads. Finite commands enforce a 120-second deadline, 32 MiB stdout and 256 KiB stderr limits, terminate on cancellation/overflow, and force termination after a grace period if needed. Long-running recording drains its pipes continuously and retains only the last 64 KiB of each diagnostic stream.

Saving recent live observations creates a private temporary JSONL file, imports it into a same-directory staging schema-v3 database, verifies the result, and only then publishes it atomically. A failed import cleans its staging files and preserves any previous destination. Packet capture and deep sensors retain the CLI's explicit privilege and visibility boundaries.

Incident captures use the same verified path as recent-live saving, then store only a local metadata digest in the user's preferences: title, note, timestamp, session path, observed counts, status, warnings, and up to five visible destinations. No incident journal data is uploaded or sent to a notification service.

You can also add a title/note to an already opened, successfully verified local session without starting a live capture. These entries keep the displayed session identifiers and path; reopening checks that the stored identifiers still match. This does not authenticate the bytes or prevent a hostile local edit. A moved or missing evidence file remains visible in the journal until you explicitly remove the note; deleting the note never deletes the session file. The journal keeps at most 200 entries and a bounded encoded size, and refuses unreadable or full storage rather than silently dropping notes. Mutations from multiple windows in the same process read the most recent stored value; independent processes are not claimed to be synchronized.

Network profiles use the same local preferences boundary but contain only the saved name, timestamp, status, active interface, compact DNS summary, VPN state, and bounded counts. They are deliberately descriptive baselines, not authentication or network-attestation records.

Watchlist rules are stored in the versioned private JSON contract at `~/.config/wirescope/watchlist.json` (or `WIRESCOPE_WATCHLIST`). The app migrates its legacy preferences automatically, retains a compatibility copy, rejects a symbolic-link/non-regular destination, publishes through a same-directory temporary file, and enforces `0600` permissions on both document and lock. Every mutation acquires the shared advisory lock, reloads the newest document, and applies only its intended change, preventing stale app/CLI/TUI state from overwriting unrelated rules. Imports are read without changing their permissions; exports are private. At most 32 locale-independent normalized rules are accepted, and paused rules stay stored without producing matches.

The CLI manages the same contract through `wirescope watchlist` / `wirescope wl`, while `wirescope watch --saved` consumes every enabled rule. `wirescope status` / `glance` provides the same quick-glance idea for Terminal, tmux, and local status tools: one line, a selected metric, details, JSON, or bounded-cadence JSONL. Its contract contains aggregate counts only, omits process names and endpoints, and never starts an active probe. The interactive terminal dashboard loads the shared rules at launch, automatically persists `w`/`W` deltas, offers `L` to reload and `P` to save, `o` for watched-only activity, and `:` for an English/Russian action palette. `e` writes an explicitly private snapshot; `E` applies strict share-safe redaction and still requires review before publishing. Matching remains limited to metadata already visible to WireScope. Terminal watchers remain passive and bounded.

Share-safe HTML, JSON, and JSONL exports add the engine's sanitization pass and remain derivatives of the source session. The source `.wsdb` and private report can retain sensitive local evidence. SARIF is a separate bundled-rule summary: local identifiers, arbitrary rule text, evidence, paths and source locations are omitted; nonmatching rule metadata is withheld. Every export uses an argument array passed directly to the bundled engine—never a shell—and a share-safe label is not a substitute for reviewing the finished artifact before publishing it.

## Distribution status

`dist/WireScope.app` is a local developer artifact with an ad-hoc signature. It is not yet Developer ID signed, hardened-runtime reviewed, notarized, stapled, or distributed through an updater. A public binary release must complete the separate signing, entitlement, privacy, notarization, update-integrity, and privileged-helper review described in the release process.

### Workspace usability

- Live Activity distinguishes an empty filter result from an absence of observed activity. Reset Filters clears route scope, search and focus together; pausing the view displays an explicit reminder that collection continues.
- The activity inspector follows updated data for the selected destination and clears selection when that destination is no longer visible.
- Sessions search matches investigation names and folder paths, combines space-separated terms, and preserves recency order. Folder labels distinguish identically named files. Empty-library guidance stays inside the list so import, open and save actions remain available.
- The toolbar opens the command palette directly (also ⌘K). Keyboard selection scrolls the chosen action into view.
