# Offline queries over a list of observed domains

Given an imported session with a string field such as `payload.domain`, a query
can select multiple **exact, case-sensitive observed values**. It does not
resolve names, infer related hosts, capture or block traffic. For example:

```text
events where payload.domain in ("one.invalid","two.invalid","three.invalid","four.invalid","five.invalid","six.invalid","seven.invalid","eight.invalid") order by sequence limit 25
```

The previous evaluator checked every literal until the first match. In a Python
3.9.6 cProfile of 5,001 synthetic events and 96 mostly absent string literals,
it performed 480,096 calls to the generic typed equality helper. The candidate
indexes string-only lists of at least eight entries in a per-query frozen set.
Nested fields and boolean conditions work as before. Short and heterogeneous
lists retain typed comparison; the existing event-time evaluator still owns
semantic timestamps, including equivalent UTC offsets. Order, scan/return
limits, cursors, and payloads are unchanged. A query still scans candidate rows;
this is not a SQLite or cross-session index.

## Targeted evidence (synthetic only)

Mac arm64, CPython 3.12.15. End-to-end `execute_query`, five paired samples per
case, alternating baseline/candidate order on the same SQLite file after warmup.
The baseline here was the unmodified query module extracted from the source
archive, not a reconstruction. Numbers are medians, milliseconds **CPU / wall**:

| Case | Stored / scanned | Matched | Previous | Candidate |
|---|---:|---:|---:|---:|
| 96 domains, rare hits | 50,001 / 50,000 | 196 | 578.1 / 578.3 | 143.2 / 143.2 |
| 96 domains, many hits | 50,001 / 50,000 | 18,800 | 975.6 / 975.6 | 273.4 / 273.5 |
| 3 domains (control) | 50,001 / 50,000 | 587 | 249.5 / 249.5 | 248.5 / 248.5 |
| 32 domains, small table | 64 / 64 | 32 | 0.494 / 0.496 | 0.354 / 0.355 |

This isolates one workload, not overall application speed or detection accuracy.
SQLite caches, Python and CPU contention may change timings. Queries near their
real deadline can now complete more work before timing out. No elapsed time or
machine-specific speed threshold is a correctness assertion.

**Reproduce offline**: `python3 -m benchmarks.benchmark_query_domains --rows 50001 --repeats 5`.
In the standalone benchmark, the reference disables only string-set preparation.
Alternatively, the Python `run(..., baseline_execute=...)` API accepts the
previous version's `execute_query` function. It uses no existing DB or network:
the benchmark builds disposable SQLite fixtures, obtains expected sequence IDs
independently, compares all result fields except live elapsed time during
measurement, compares the full serialized results (including elapsed time) on
a separate fixed-clock pass and checks the DB SHA-256 before/after. Output
includes paired samples and result digests. The 50,001st record tests the actual
scan ceiling. Separate regressions check unchanged continuation tokens and page
ordering, typed/missing values, and parse-output isolation.
