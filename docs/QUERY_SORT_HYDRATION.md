# Filtering before a structured sort

An offline query such as `events where severity = "warning" order by payload.rank desc limit 20`
must examine the bounded input prefix, but it does not need the JSON sort key of a rejected event.
When the filter is independent of the sort key's JSON root, the query engine now decodes that
root after the filter matches. Conditions on the same JSON root, and event-clock queries, retain
their prior eager parsing. This also applies to entity attributes, relation evidence, and finding
evidence/limitations. Rows are still read from SQLite; this is not an index or partial DB scan.
Pagination still fingerprints the raw values of **all** scanned rows, even rejected rows.

## Synthetic test

Run `python3 -m benchmarks.benchmark_query_sort_hydration` in the source checkout. No network,
system capture or user database is used. It creates a fresh session with 20,000 synthetic events,
including a 96-integer measurements array, 31 possible rank values, and 200 warnings. The
read-only fixture is hashed before/after. To measure a reviewed reference, call `run(reference=...)`
with its `execute_query` function using the same store. The paired harness alternates candidate and
reference order, discards one warmup, compares complete reports (except elapsed time), and
also compares the continuation report for the paged case.

Local macOS arm64, five timed pairs, **median wall clock, milliseconds**:

| Supply of matches / sort | Python 3.9.6 old → new | Python 3.12.15 old → new |
| --- | ---: | ---: |
| 1%, structured sort | 452.116 → 131.116 | 286.790 → 73.526 |
| 1%, structured sort, first page | 734.490 → 398.332 | 358.174 → 202.545 |
| 100%, structured sort (control) | 465.917 → 439.951 | 293.317 → 258.179 |
| 1%, scalar sort (control) | 120.898 → 119.659 | 72.164 → 71.731 |

This measures the selective workload, not a general application speedup. Controls do not
establish an improvement, and shared-machine timings vary. Cursor strings, returned records,
coverage metadata, scan/match counts and byte accounting matched the reference on these
fixtures. Faster completion can change whether a time-limited query reaches its deadline.
Neither the scan cap nor the deadline/byte-budget logic was changed.
