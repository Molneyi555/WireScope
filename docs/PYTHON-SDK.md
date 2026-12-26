# Local read-only Python SDK (schema 1)

WireScope ships `wirescope.sdk.review_har` in the Python package. It reviews
one explicitly named local HAR without starting a browser, a sensor, a
background service or a subprocess. It does not read WireScope settings,
contact a network service, create a database, write a report, or make a
temporary copy of the input. The caller decides where (if anywhere) to save
the returned summary. Normal Python module import and package data reads
are not capture actions.

`review_har(path, *, budgets=None, max_source_bytes=16777216, max_requests=10000)`
accepts a local `.har` path (str or PathLike), not a URL. The final input
must be a regular non-symlink file. The decoder verifies the opened
descriptor and detects ordinary file changes during the read. The byte limit
can be lowered or raised up to 32 MiB; the entry limit up to 25,000. These
are SDK-specific ceilings; larger imports belong to other offline workflows.
Other formats and session databases are outside schema 1.

Errors raise `SDKError` (a ValueError subclass) with static messages and
a stable `.code`: `invalid-input`, `invalid-budget-policy`,
`invalid-limit`, `source-limit`, or `request-limit`. A malformed input
does not return a successful empty review. Errors do not expose file paths
or arbitrary source/budget values. This module is not a security sandbox;
applications should still obtain permission to read the selected capture.

## Local QA / CI usage

Use a sanitized or synthetic HAR under your control rather than uploading
private browsing data. For example, a QA job checking a recorded preview's
response count, complete response-transfer total, and request span:

```python
import json
from pathlib import Path
from wirescope.sdk import SDKError, review_har

try:
    review = review_har(
        Path("preview.har"),
        budgets={
            "max_requests": 30,
            "max_transfer_bytes": "2MiB",
            "max_page_span_ms": 1500,
        },
    )
except SDKError as error:
    print("cannot review:", error.code)
    raise SystemExit(2)

print(json.dumps(review, allow_nan=False))
state = review["budget"]["state"]
raise SystemExit(0 if state == "pass" else 1 if state == "fail" else 2)
```

A missing response body/header size may leave the complete transfer total
unknown; a recorded zero is valid. An unavailable measured value never
passes its budget by default. If a concrete violation and an unknown
measurement coexist, state is `fail` (the confirmed violation still counts).
With no confirmed violation and at least one unavailable selected metric,
state is `unknown`, not pass. Omitting `budgets` skips budget evaluation and
returns `budget: null`.

## Result schema

- `schema_version: 1`, `kind: "wirescope-sdk-har-review"`,
  `source_format: "har"`, `status: "complete"`: the selected file decoded,
  not a completeness or safety certification of the original traffic.
- `metrics`: numeric or null values for supported WireScope budget metrics,
  including request count, measured transfer total, request span,
  navigation onLoad, error counts, cache hit rate and heuristic scores.
- `counts`: observed request, domain, redirect, explicitly recorded status-zero
  (the HAR failure proxy) and valid 4xx/5xx counts. These observed error counts
  are lower bounds when status evidence is incomplete. A missing/null status
  is **not** an explicitly recorded zero. No domains or URLs are returned.
- `coverage.http_status` partitions records into `reported` (100–599),
  `explicit_zero` and `unusable` (missing/null or another out-of-range code
  accepted by the HAR reader). For HTTP errors, use `metrics.http_errors`
  for the complete count: it is null if any status is unreported. The combined
  error metric is likewise unavailable. The status-zero failure proxy is
  known only when no records are unusable. It does not diagnose the cause.
  Valid empty files have zero observed counts and zero complete error metrics.
  When an error ceiling is certainly exceeded by known records but the exact
  total is unknown, the SDK budget check gives `state: fail`, `actual: null`,
  `overage: null` and `observed_lower_bound`. At or below the ceiling, an
  incomplete count yields `unknown`, never an assumed pass. This correction
  is for the single-file SDK review; legacy CLI summaries are not changed.
- `coverage`: timed request count, observed request-span lower bound,
  page count, response transfer/body reported and incomplete counts,
  observed subtotals and nullable complete totals, explicit cache hit
  markers and unknown states.
- `budget`: null or object containing `state` (pass/fail/unknown),
  nullable `passed`, `failed`, `unknown`, `checked`, and sorted `checks`.
  Each check has a policy key, metric name, static label, operator, limit,
  nullable measured/overage values, nullable passed, and state. These
  use the same normalized rules and metric coverage as offline CLI budgets.
- `heuristic_metrics`: names of estimated metrics. Scores, third-party
  classification from an inferred host and tracker-signature matches
  are not definitive security or tracking verdicts.
- `limitations`: fixed scope statements.

This result intentionally excludes raw request/response data, identifiers,
headers, bodies, URLs, domains, local filenames, paths, source page titles,
and timestamps. A recorded response size is not a count of all network
packet bytes. The SDK's inference retains the offline analyzer's existing
meaning and caveats.

## Local packet-file review

`review_packet_file(path, *, max_source_bytes=16777216, max_frames=10000)`
reviews an explicitly selected local `.pcap`, `.pcapng` or `.cap`. The header,
not the extension, determines the actual container. It supports classic
Ethernet PCAP 2.4 and the same bounded PCAPNG 1.0 Ethernet subset as the
importer preview (one section, enhanced packet blocks, supported options).
Both validation and decoding enforce the limits independently on a verified
regular file. No network, sensor, helper command, config discovery, session,
or temporary copy is needed. The SDK ceiling is 32 MiB and 25,000 frames per
file. This is a summary, not a packet export or proof of complete traffic.

```python
from wirescope.sdk import SDKError, review_packet_file

try:
    review = review_packet_file("fixture.pcapng", max_frames=250)
    print(review["container"], review["counts"]["decoded"])
except SDKError as error:
    print(error.code)
```

Schema 1, kind `wirescope-sdk-packet-review`: `counts` are declared, decoded
and not-decoded **frame records**, not HTTP requests. `header_coverage` has
three disjoint decode-status counts and one overlapping count of all records
with capture length below original length. Other header status does not mean
a frame is missing. `clock_coverage` counts reported clock classes; it does not
expose timestamps or imply clock synchronization. `owning_processes` and
`http_requests` are always null (unknown, including on an empty capture). No
addresses, domains, packet contents, filenames or source-specific text appear.
Valid empty files have zero frame counts. Distinguish `invalid-limit`,
`source-limit`, `frame-limit`, `unsupported-packet-variant`, and `invalid-input`
using `SDKError.code`; no partial counts are returned on failure.

## Comparing two local HAR captures

`compare_har_files(before, after, *, same_workload=False, max_source_bytes=16777216, max_requests=10000)`
reads two explicit HAR files sequentially. Size and entry limits are **per file**,
not a combined limit. Both inputs must decode or the call raises SDKError without
a partial report. This is not an atomic two-file snapshot: use finished captures.

```python
from wirescope.sdk import compare_har_files
pair = compare_har_files("before.har", "after.har", same_workload=True)
print(pair["metrics"]["request_span_ms"])  # before, after, delta, state
```

Set `same_workload=True` only if you know the repeat runs used comparable
workloads and recording settings. By default you get the endpoints but **no
deltas**. The SDK does not compare sites, match requests, verify workload
identity, or declare regressions. Match the user's route/run settings yourself.

Schema 1, kind `wirescope-sdk-har-comparison`: six aggregate metrics, no
identifiers. `requests` counts decoded entries; `http_errors` counts 4xx/5xx
only if every row has a usable HTTP status. Measured zero differs from null.
`request_span_ms` requires all recorded intervals; `navigation_onload_ms`
is the sole page's own reported onLoad, never a request-span fallback.
`response_body_bytes` and `response_transfer_bytes` require complete response
size evidence. A transfer delta additionally requires that **both** captures
use the same single basis for all rows (Chromium's reported transfer size or
HAR body + headers). Mixed bases do not support a delta even if totals exist.
Response sizes are not packet-level wire volume.

Each metric contains `before`, `after`, `delta` (after minus before), and
`state`: `unavailable`, `unconfirmed-workload`, `incompatible-basis`, or
`measured`, checked in that order. Top-level workload and transfer-basis labels
are static. No filenames, URLs, headers, bodies, page IDs or timestamps are returned.
