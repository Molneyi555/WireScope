# Session verification: archive evidence references

A verification of a session (including the verified temporary copies used by
migration and compact) checks event references stored in relations and findings.
The result is archive-wide, not a per-session lookup. A repeated missing reference
counts once; the report displays the first ten missing IDs in sorted order.

The verifier formerly built both the set of every recorded event ID and the set
of referenced IDs. It now builds only the latter, then scans the event-ID
projection once, discarding matches. It still consumes the full cursor: unreadable
IDs are not silently ignored when evidence is empty. The event-count and evidence
limits remain in force. A read transaction pins integrity checks, counts,
references and IDs to the same committed SQLite snapshot; another WAL writer may
commit, but its newer rows are assessed on the next verification. File size and
permission checks still take place before this database snapshot.

This is a Python memory reduction for the verifier, not a change to schema,
hashes, recovery or wire capture. Dense evidence still consumes space proportional
to the bounded number of unique references; SQLite cache and OS memory are not
measured here. A full ID scan and SQLite integrity checks still take time.
A long reader can delay WAL checkpoints or a rollback-journal writer.

## Reproduce with synthetic data only

From the checkout root, provide the original, trusted `wirescope/session.py`
from the base source archive (the benchmark imports that code). Run:

    python3 -m benchmarks.benchmark_verify_references --baseline-session /path/to/original/session.py

The benchmark runs the entire original/current verifier against each same local
SQLite fixture: 10,000 and 100,000 events with two references, and a 10,000-event
dense control. It alternates first mover, excludes a warmup, measures CPU/wall
times without tracing, then runs a separate tracemalloc pass for Python's peak
allocation. Full reports must be equal, and the fixture directory contents,
including any companion files, must be byte-identical after all runs. Timing
depends on machine and load; no general speed increase or RSS bound is claimed.
