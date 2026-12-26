# macOS: build a local Review app without downloading an engine

This is a **developer review**, not a signed/notarized distribution or a
complete standalone app. Requirements: macOS, the installed compatible
Xcode/SDK (currently Xcode 26+), a trusted reviewed source tree and an already
installed Python 3.9+. Do not run any command on an unreviewed archive.

```sh
WIRESCOPE_REVIEW_PYTHON="$(command -v python3)" ./script/build_and_run.sh --review
```

The command creates a new, distinct
`~/WireScope-Review.XXXXXX/WireScope Review.app` and prints its exact path.
It never automatically opens the app or stops a running application. No
PyInstaller bootstrap, package resolution, downloads, real network sensors,
system configuration changes or real recording inputs are part of this
review build. SwiftPM has no external package dependencies.

The app contains the **real compiled SwiftUI binary**, its localized resources,
icon and built-in offline demo fixture. Instead of the unavailable frozen
engine, this explicit mode embeds a restricted copy of the reviewed Python
sources and PSL dataset. It uses the chosen local Python interpreter in
isolated mode, so moving this app to another Mac is not supported.
The separate review identity does not register WireScope session documents.

The bundled review engine accepts only version/help, synthetic report creation,
a fixed synthetic watch replay, and **one or two explicitly selected HAR files**. All
other engine operations fail before the CLI starts, and Python socket and
child-process operations are blocked. The offline demo remains available
without choosing a file. Real monitoring, recording and investigation
commands still require the full engine.

### Select one HAR locally

Choose a previously saved and already downloaded local HAR in the Review UI,
or invoke the embedded engine from Terminal:

```sh
"/path/to/WireScope Review.app/Contents/Resources/wirescope-engine/wirescope-engine" review-har "/absolute/path/to/selected.har"
```

This command reads only the explicitly selected regular file (maximum 16 MiB
and 20,000 declared requests); it rejects symbolic links, malformed archives,
other formats, changed files and noncanonical paths. Use a real local path;
filesystem providers and remote/on-demand mounts are outside the Python
network guard. No browser, monitor, DNS resolver or other sensor is called.
The analyzer reads temporary private snapshots which are removed after normal
completion or cooperative SIGTERM/SIGINT cancellation (including the native
Cancel action). Forced termination such as SIGKILL, process or OS crashes,
power loss and filesystem failure cannot guarantee cleanup; a private temporary
copy may remain. The original is never edited. No output file option exists.

The engine prints one versioned JSON object with measured request timing,
known transfer sizes, HTTP status, captured cache-hit markers, summary and
bounded findings. Every unknown measurement remains null, and an incomplete
measurement status cannot be mistaken for an empty successful analysis.
Summary and slowest request describe all decoded rows; only the first 200
chronological rows are returned. The strict HAR parser rejects malformed rows
rather than silently omitting them.

Every host receives a local alias (Host 1, Host 2, …); request IDs are generated.
No original URLs, paths, query values, headers, IP addresses, file names,
source metadata or raw diagnostics are returned. Resource types and finding
explanations come from fixed allowlists. This is a minimized projection, not
an anonymity guarantee: counts, relative timing, sizes and patterns can
still identify activity. Keep it local unless reviewed before sharing.
The review wrapper is not a security sandbox for arbitrary code.

In either selected-file view, use **Save minimized JSON report…** only when
you want a durable result. The app creates a new file in the local directory
you select, never replaces an existing path, and does not upload the report.
The saved versioned projection uses only typed, validated measurements,
coverage, display aliases and fixed limitations; no original paths, URL,
headers or payload. Review ordinals describe the review order, while
comparison ordinals refer to original source entry numbers. Linked folders, shared-write or non-owned folders, extended allow ACLs,
linked/occupied destinations and non-local filesystems are rejected. The writer
uses a private 0700 staging folder before exclusive publication. A synced
folder may still synchronize through its operating system provider. The
private output mode (0600) is not an anonymity guarantee. Cancelling before
publication removes only the temporary file created by this operation.


### Compare two local HARs

Choose **Compare two local HARs**, then select the baseline and candidate
individually and press Compare. Choosing a file by itself does not start
analysis. Both archives must satisfy the same bounded input contract as the
single-file review. You can also use the embedded engine from Terminal:

```sh
"/path/to/WireScope Review.app/Contents/Resources/wirescope-engine/wirescope-engine" review-compare "/absolute/baseline.har" "/absolute/candidate.har"
```

The versioned minimized result explains the number of exactly matched requests,
ambiguous duplicates, entries only in one archive and unmatchable rows.
Matching uses unique original method and URL within the two temporary private
snapshots; raw keys are not returned. It does not imply matching request
bodies, page contexts or cache states. The at-most-100 prioritized pairs show
baseline/candidate duration, status, redirects and seven measured phases.
Unknown values are null, and a TCP/connect measurement includes TLS rather
than an independent additive phase. The largest observed increase is
descriptive, not proof of cause. Summary counts cover the complete decoded
archives; only the number of displayed pair details is capped. An incomplete
comparison is explicitly labeled even if some individual measurements are
available. No file names, URL/headers or private comparison keys appear in
engine output; numeric patterns still need review before sharing.

## Evidence

Before declaring success the builder validates the Info.plist, checks the
icon, licenses, and demo fixture against the reviewed source, applies a local
ad-hoc signature, checks it, and executes the embedded engine from a private,
disposable home and empty working directory. It verifies the pinned 33-event
demo, the share-safe HTML marker/redaction, and the five invented watch
snapshots with one visibility gap. In review mode it also checks the selected-HAR
projection and pair comparison on invented local HARs with explicit privacy canaries; no actual
recordings are used in build verification. The delivered bundle itself is verified, then the checks run again on a private copy. JSON receipts show the engine entry hash, version,
synthetic counts, and that no live command or GUI was exercised.

Ad-hoc code signing is not Developer ID signing, notarization, a validated
Gatekeeper launch, or proof of distribution compatibility. This procedure
does not exercise the native GUI or real sensors.

## Full native build (separate)

When the pinned PyInstaller 6.17.0 environment already exists,
`./script/build_and_run.sh --verify` builds the normal full app and validates
its frozen engine using the same offline fixtures. It refuses to overwrite a
prior `dist/WireScope.app`; move your earlier bundle to a safe location first.
Neither `--build` nor `--verify` launches the UI. The explicit `--verify-local` variant creates a separate home-level full app without launching or overwriting; see the hash-pinned Apple Silicon build in [MAC_APP.md](MAC_APP.md). A missing/wrong PyInstaller
or build error fails explicitly, never falling back to the review engine.
Bootstrapping PyInstaller is a separate, optional, network-dependent developer
step documented in [MAC_APP.md](MAC_APP.md). Real sensor testing and shipping
a signed/notarized distribution are also separate tasks.

## По-русски

Запусти `./script/build_and_run.sh --review` из проверенной папки исходников.
Будет собран настоящий SwiftUI-интерфейс и локальный тестовый движок на
существующем Python. Готовый .app появится в новой папке домашнего каталога, не в Applications.
Ничего не открывается автоматически, трафик не собирается. Можно открыть
выдуманное демо, выбрать локальный HAR или сравнить два HAR (до 16 МиБ / 20 000 запросов каждый). Сравнение явно различает однозначные запросы, дубликаты и неполные измерения.
Движок не сохраняет результат на диск и не изменяет исходник; неизвестные
значения остаются неизвестными, а имена узлов заменяются псевдонимами. Это не полноценный
дистрибутив и не приложение, подписанное Apple
Developer ID. Полная автономная сборка требует отдельного окружения
PyInstaller 6.17.0.
