# Offline network budget gate

WireScope can enforce measured request budgets in CI without running a browser,
opening a network connection or collecting live traffic. The input is an
explicitly chosen local recording. For a build-system artifact, use
`--summary-json` rather than the private detailed report. Numeric values can
still reveal activity; use a reviewed source and review before sharing.

For WireScope proxy JSONL, the request span runs from the earliest recorded
start to the latest reconstructed end (start plus elapsed duration), not the
longest request and not browser navigation time. Requests may overlap, and
completion order does not determine start order. The wall-clock stamps must
share a reliable time base; system clock adjustments can affect the estimate.
A missing or invalid timezone-aware start, duration, or malformed JSONL record
makes the full span unavailable. A known subset can still be inspected as
`observed_span_ms`; it cannot pass a full-span budget.

## Reproduce the three outcomes

From a clean source checkout with Python 3.9 or later, generate the bundled
invented recording in a fresh directory:

```sh
work="$(mktemp -d)"
python3 -m wirescope demo --format jsonl -o "$work/demo.jsonl"
python3 -m wirescope budget "$work/demo.jsonl" --max-requests 8 \
  --max-page-span 2000 --summary-json -o "$work/pass.json"
```

The example has 8 requests and a measured request span of 1625 ms. The two
checks pass and the command exits 0. Tightening the request budget to 7 produces
a measured violation (exit 1), including a minimized report in the chosen file:

```sh
if python3 -m wirescope budget "$work/demo.jsonl" --max-requests 7 \
  --max-page-span 2000 --summary-json -o "$work/fail.json"; then
  echo "unexpected pass" >&2
  exit 1
else
  code=$?
  test "$code" -eq 1 || exit "$code"
fi
```

Requesting a page-navigation timing metric the recording does not provide
exits 2. That outcome is **not a pass** and no result file is written:

```sh
if python3 -m wirescope budget "$work/demo.jsonl" --max-navigation-onload 1000 \
  --summary-json -o "$work/unknown.json"; then
  echo "unexpected pass" >&2
  exit 1
else
  code=$?
  test "$code" -eq 2 || exit "$code"
  test ! -e "$work/unknown.json"
fi
```

| Exit | Decision |
|---|---|
| 0 | All measured required budget checks passed |
| 1 | At least one measured budget violation |
| 2 | Input or policy invalid, output unavailable, or required metric unavailable; retry privately with an appropriate input/policy |

The summary diagnostic deliberately does not distinguish the last category in
a public log (no input paths or arbitrary diagnostics). Never silently turn
exit 2 into success. Treat an unexpected exit as an infrastructure failure.
The command refuses to overwrite the input recording or policy (including hard-link aliases). An explicitly chosen existing output report may be replaced; use a fresh job-owned directory.

## Build pipeline snippet

Prepare an explicitly reviewed recording and policy as local build inputs.
After installing the trusted WireScope wheel, the gate can be as small as:

```sh
# Run in a fresh job-owned directory (no existing summary.json).
wirescope budget "$RECORDING" --policy "$POLICY" --summary-json -o summary.json
```

With a strict shell or an ordinary check step, nonzero exits fail the build.
Keep raw input and detailed private reports local. Do not automatically
publish even minimized outputs; attach reviewed reports only where appropriate.

The existing package-verification CI job exercises the exact installed wheel
in a fresh offline reviewer environment. It checks a synthetic PASS and FAIL,
and verifies exit 2 with no report for an unavailable metric and malformed input,
in addition to guarding against any attempted socket or child-process calls.
It runs entirely on local invented data. Remote CI execution is not required
to reproduce the local examples above.

## Pin the policy file format

For a new CI job, save this as `policy.json` and pass it with `--policy`:

```json
{
  "schema_version": 1,
  "budgets": {
    "max_requests": 8,
    "max_transfer_bytes": "2 MiB",
    "max_page_span_ms": 2000
  }
}
```

The version applies to the **policy file**, not to the result JSON or the
Python SDK. Version 1 accepts exactly the two top-level fields shown above.
Use the literal JSON integer `1` (not `"1"`, `true`, or `1.0`). No version
negotiation, implicit download, or fallback: an unsupported version fails
the gate with exit 2. A future incompatible file format must use a new version.
The loader accepts UTF-8 (optional BOM), at most 64 KiB including whitespace.
Duplicate fields at any level are errors.

`budgets` is a nonempty object. Every entry is required; to disable a check,
remove the key rather than setting a version-1 limit to `null`.
Supported fields (inclusive thresholds):

| Keys | Limit |
|---|---|
| `max_requests`, `max_errors`, `max_failed`, `max_http_errors`, `max_trackers` | Count |
| `max_page_span_ms`, `max_navigation_onload_ms` | Milliseconds; request span and navigation onLoad are separate measurements |
| `max_transfer_bytes` | Bytes, or a size string such as `"2 MB"` (decimal) / `"2 MiB"` (binary); fractional bytes round down |
| `max_third_party_percent`, `min_cache_percent` | Percent (0–100) |
| `min_overall_score`, `min_performance_score`, `min_reliability_score`, `min_privacy_score`, `min_security_score` | Score (0–100) |

Limits are finite, non-negative JSON numbers except the byte-size shorthand.
Unknown keys are errors, never ignored. A field validation error from the
loader identifies the location (e.g. `$.budgets.max_requests`); the minimized
CLI deliberately omits private diagnostics. A CLI budget option replaces the
corresponding limit **after** the file has been validated. An override cannot
turn an invalid version or an empty policy into a passing job.

Both legacy formats still work: the flat object `{"max_requests":8}` and
the single-field wrapper `{"budgets":{"max_requests":8}}`. Migrating one
requires only wrapping the limits as shown above and removing any disabled
legacy `null` entries. For identical active limits, all three formats produce
the same checks, output and exit codes. A future policy version may require
a newer WireScope; older binaries predating this feature require the legacy
input form.
