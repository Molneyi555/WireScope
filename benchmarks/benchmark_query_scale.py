"""Reproducible, offline large-table DSL benchmark (100001 rows per source by default).

Run with python3 -m benchmarks.benchmark_query_scale. Creates disposable synthetic
SQLite tables and times only query evaluation. Results include Python allocation
peaks from separate traced passes, not SQLite heap size or total process RSS.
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
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict
from unittest.mock import patch

from wirescope.query import MAX_QUERY_SCAN, execute_query
from wirescope.session import SessionStore


def _stamp(index: int) -> str:
    return (datetime(2026, 3, 1, tzinfo=timezone.utc) + timedelta(seconds=index)).isoformat()


def _prepare(path: str, source: str, rows: int) -> None:
    with SessionStore(path) as db:
        with patch("wirescope.session.platform.node", return_value="synthetic"):
            sid = db.start_session(title="Scale fixture", source="fixture")
        first = db.upsert_entity("synthetic", "src", label="Source", session_id=sid)
        second = db.upsert_entity("synthetic", "dst", label="Target", session_id=sid)
        padding = "x" * 128
        if source == "events":
            db.connection.executemany(
                """INSERT INTO events(event_id,schema_version,session_id,timestamp,source,
                   event_type,severity,payload_json) VALUES(?,2,?,?,'fixture','synthetic',?,?)""",
                (
                    (f"event-{i}", sid, _stamp(i), "warning" if i % 4 == 0 else "info",
                     json.dumps({"bucket": i % 8, "pad": padding}))
                    for i in range(rows)
                ),
            )
        elif source == "relations":
            db.connection.executemany(
                """INSERT INTO relations(session_id,source_id,relation_type,target_id,
                   first_seen,last_seen,confidence,evidence_json) VALUES(?,?,?,?,?,?,?,?)""",
                (
                    (sid, first, f"fixture-{i:06}", second, _stamp(i), _stamp(i),
                     0.9 if i % 4 == 0 else 0.2, json.dumps({"pad": padding, "bucket": i % 8}))
                    for i in range(rows)
                ),
            )
        else:
            db.connection.executemany(
                """INSERT INTO findings(id,session_id,timestamp,rule_id,title,category,severity,
                   evidence_json,explanation,recommendation,limitations_json)
                   VALUES(?,?,?,'fixture','Synthetic','fixture',?,?,'fixture','fixture',?)""",
                (
                    (f"finding-{i:06}", sid, _stamp(i), "warning" if i % 4 == 0 else "info",
                     json.dumps([{"type": "fixture", "pad": padding}]),
                     '["signal"]' if i % 8 == 3 else '["none"]')
                    for i in range(rows)
                ),
            )
        db.commit()


def run(rows: int = 100001, repeats: int = 5) -> Dict[str, Any]:
    if not 100 <= rows <= 150000 or not 1 <= repeats <= 15:
        raise ValueError("use 100–150000 rows and 1–15 repetitions")
    scan = min(MAX_QUERY_SCAN, rows)
    recent = range(rows - scan, rows)
    fixtures = {
        "events": {
            "events_metadata": (
                'events where severity = "warning" order by sequence desc limit 25',
                [i + 1 for i in reversed(range(scan)) if i % 4 == 0], "sequence",
            ),
        },
        "relations": {
            "relations_metadata": (
                "relations where confidence >= 0.8 order by id desc limit 25",
                [i + 1 for i in reversed(recent) if i % 4 == 0], "id",
            ),
        },
        "findings": {
            "findings_metadata": (
                'findings where severity = "warning" order by id limit 25',
                [f"finding-{i:06}" for i in recent if i % 4 == 0], "id",
            ),
            "findings_structured": (
                'findings where limitations contains "signal" order by id limit 25',
                [f"finding-{i:06}" for i in recent if i % 8 == 3], "id",
            ),
        },
    }
    measures = {}
    # Use a separate fixture for each source and clean it up before moving on.
    for source, cases in fixtures.items():
        with tempfile.TemporaryDirectory(prefix="wirescope-scale-bench-") as directory:
            path = str(Path(directory) / "fixture.db")
            _prepare(path, source, rows)
            with SessionStore(path, read_only=True) as db:
                for name, (query, expected, key) in cases.items():
                    def sample() -> tuple[float, str]:
                        start = time.perf_counter()
                        report = execute_query(db, query, max_seconds=30)
                        elapsed = (time.perf_counter() - start) * 1000
                        result_ids = [row[key] for row in report["results"]]
                        if (result_ids != expected[:25] or report["matched"] != len(expected)
                                or report["scanned"] != scan):
                            raise RuntimeError(f"incomplete or incorrect result: {name}")
                        # Random synthetic database/session/entity identifiers vary across executions.
                        # The selected source identifiers and all remaining semantic fields must match.
                        clean = [
                            {k: v for k, v in row.items() if k != "session_id"}
                            for row in report["results"]
                        ]
                        if source == "relations":
                            for row in clean:
                                row["source"] = {k: v for k, v in row["source"].items() if k != "id"}
                                row["target"] = {k: v for k, v in row["target"].items() if k != "id"}
                        digest = hashlib.sha256(json.dumps(clean, sort_keys=True).encode()).hexdigest()
                        return elapsed, digest

                    _, expected_digest = sample()
                    elapsed_values = []
                    for _ in range(repeats):
                        duration, digest = sample()
                        if digest != expected_digest:
                            raise RuntimeError(f"unstable results: {name}")
                        elapsed_values.append(duration)
                    times = sorted(elapsed_values)
                    tracemalloc.start()
                    try:
                        _, digest = sample()
                        _, peak = tracemalloc.get_traced_memory()
                        if digest != expected_digest:
                            raise RuntimeError(f"unstable traced results: {name}")
                    finally:
                        tracemalloc.stop()
                    measures[name] = {
                        "p50_ms": round(statistics.median(times), 3),
                        "p95_nearest_rank_ms": round(times[math.ceil(0.95 * repeats) - 1], 3),
                        "peak_traced_python_bytes": peak,
                        "scanned": scan,
                        "matched": len(expected),
                        "result_sha256": expected_digest,
                    }
    return {"schema_version": 1, "rows_per_source": rows, "repeats": repeats,
            "python": platform.python_version(), "system": platform.system(),
            "machine": platform.machine(), "queries": measures}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rows", type=int, default=100001)
    parser.add_argument("--repeats", type=int, default=5)
    args = parser.parse_args()
    print(json.dumps(run(args.rows, args.repeats), indent=2))
