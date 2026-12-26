# Query: scalar guard before nested JSON filter

For queries like `events where severity = "warning" and payload.rank >= 0 order by sequence desc limit 10`, a row failing the scalar left side of AND no longer needs its JSON decoded to evaluate the right side. This changes neither SQL nor schema. All rows in the bounded prefix still count as scanned; in page mode every raw row is fingerprinted before the guard. The original filter order, including short-circuiting, is retained. Event-clock projections, windows, OR roots and left sides referencing JSON keep the previous path. This is separate from skipping JSON used **only for sorting**.

## Offline evidence

Paired against verbatim trusted parent `query.py`, comparing every result field except `elapsed_ms`, including pagination tokens and continuation. Synthetic read-only SQLite databases, unchanged SHA-256 per run. Each fixture has 1% warning rows, 31 ranks and a 96-integer list per payload. One warm-up, alternating old/new order, then five measured pairs at 20,000 rows (Python 3.12.16) and three at 5,000 (Python 3.13.5). End-to-end median milliseconds:

|Query|3.12 base|3.12 candidate|3.13 base|3.13 candidate|
|---|---:|---:|---:|---:|
|rare|212.122|65.098|50.378|19.479|
|rare_page|350.979|224.754|82.488|47.547|
|dense|254.620|274.091|61.600|58.558|
|reversed_control|228.082|237.427|53.762|53.490|
|metadata_control|65.307|66.360|19.831|18.825|

This benefits selective predicates with JSON work to skip. The dense and control cases show no consistent gain, and some 3.12 controls were slower. Wall-clock timings on shared Linux do not predict live macOS performance. Time-limited scans can complete a different number of rows when processing speed changes; semantics here were compared with a nonbinding budget. No live capture, migration or SQLite write optimization is claimed.

Reproduce from the source directory:
```sh
python3 -m unittest discover -s tests -p 'test_query*.py'
python3 -m benchmarks.benchmark_query_guarded_json /path/to/trusted/original/query.py
```
Only use an original module you trust; the benchmark imports it as Python.
