"""Offline desktop query benchmark: python3 -m benchmarks.benchmark_query.

Creates one deterministic temporary session. In-memory Python allocations are
measured in a separate pass; timing samples do not pay for tracemalloc.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import platform
import statistics
import tempfile
import time
import tracemalloc
from pathlib import Path
from typing import Any, Dict

from wirescope.query import execute_query
from wirescope.session import SessionStore

CASES = {
    "metadata": 'events where severity = "warning" order by sequence desc limit 25',
    "nested": 'events where payload.bucket = 3 order by payload.rank desc limit 25',
}


def run(rows: int = 12000, repeats: int = 7) -> Dict[str, Any]:
    if not 100 <= rows <= 50000 or not 1 <= repeats <= 25:
        raise ValueError("use 100–50000 rows and 1–25 repetitions")
    with tempfile.TemporaryDirectory(prefix="wirescope-query-bench-") as directory:
        path = str(Path(directory) / "synthetic.db")
        with SessionStore(path) as store:
            sid = store.start_session(title="Synthetic query benchmark", source="fixture")
            store.connection.executemany(
                """INSERT INTO events(event_id,schema_version,session_id,timestamp,source,
                   event_type,severity,payload_json) VALUES(?,1,?,'2026-01-01T00:00:00Z',
                   'fixture','synthetic',?,?)""",
                (
                    (f"event-{i}", sid, "warning" if i % 4 == 0 else "info", json.dumps({
                        "bucket": i % 8, "rank": (i * 31) % 97, "padding": "x" * 256,
                    }))
                    for i in range(rows)
                ),
            )
            store.commit()
        measures = {}
        with SessionStore(path, read_only=True) as db:
            for name, query in CASES.items():
                indices = (
                    list(reversed(range(0, rows, 4))) if name == "metadata"
                    else sorted(range(3, rows, 8), key=lambda i: (i * 31) % 97, reverse=True)
                )
                expected = [i + 1 for i in indices[:25]]

                def sample() -> float:
                    start = time.perf_counter()
                    report = execute_query(db, query, max_seconds=30)
                    elapsed = (time.perf_counter() - start) * 1000
                    actual = [row["sequence"] for row in report["results"]]
                    if (actual != expected or report["matched"] != len(indices)
                            or report["scanned"] != rows):
                        raise RuntimeError(f"incomplete or incorrect query result: {name}")
                    return elapsed

                sample()  # warm SQLite and code; never included in the interval
                times = sorted(sample() for _ in range(repeats))
                tracemalloc.start()
                try:
                    sample()
                    _, peak = tracemalloc.get_traced_memory()
                finally:
                    tracemalloc.stop()
                measures[name] = {
                    "p50_ms": round(statistics.median(times), 3),
                    "p95_nearest_rank_ms": round(times[math.ceil(0.95 * repeats) - 1], 3),
                    "peak_traced_python_bytes": peak,
                    "matched": len(indices),
                    "result_sequences_sha256": hashlib.sha256(json.dumps(expected).encode()).hexdigest(),
                }
    return {"schema_version": 1, "rows": rows, "repeats": repeats, "python": platform.python_version(),
            "system": platform.system(), "machine": platform.machine(), "queries": measures}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rows", type=int, default=12000)
    parser.add_argument("--repeats", type=int, default=7)
    args = parser.parse_args()
    print(json.dumps(run(args.rows, args.repeats), indent=2))
