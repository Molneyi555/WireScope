"""Offline baseline-snapshot and SQLite event-scan benchmark.

Dense and sparse synthetic sessions share the actual WireScope schema. Reports
query plans, process CPU and wall medians/p95, exact event-order and baseline
snapshot digests. No persistent index, migration, or user DB is modified.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import platform
import sqlite3
import statistics
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any, Dict, Tuple
from unittest.mock import patch

from wirescope import baseline
from wirescope.session import SessionStore


def _prepare(path: Path, rows: int, stride: int) -> Tuple[str, int, str]:
    with SessionStore(str(path)) as store:
        with patch("wirescope.session.uuid.uuid4", new=lambda: uuid.UUID(int=1)), \
                patch("wirescope.session.utc_now", new=lambda: "2026-03-01T00:00:00Z"), \
                patch("wirescope.session.platform.node", new=lambda: "synthetic"):
            other = store.start_session(title="Other synthetic recording", source="fixture")
            store.finish_session(other)
        with patch("wirescope.session.uuid.uuid4", new=lambda: uuid.UUID(int=2)), \
                patch("wirescope.session.utc_now", new=lambda: "2026-03-02T00:00:00Z"), \
                patch("wirescope.session.platform.node", new=lambda: "synthetic"):
            active = store.start_session(title="Active synthetic recording", source="fixture")
            fixture_hash = hashlib.sha256()
            count = 0

            def records():
                nonlocal count
                for index in range(rows):
                    belongs = index % stride == 0
                    if belongs:
                        count += 1
                    event_type = "http.request.observed" if index % 4 else "fixture.other"
                    payload: Dict[str, Any] = {"index": index, "padding": "x" * 512}
                    if event_type == "http.request.observed":
                        payload["request"] = {"duration_ms": 10 + index % 50, "transfer_bytes": 100 + index % 200,
                                              "protocol": "h2", "status": 404 if index % 5 == 0 else 200,
                                              "timing": {"ttfb_ms": 5 + index % 17}, "remote_port": 443}
                    item = (f"event-{index:06}", active if belongs else other,
                            f"2026-03-02T00:00:{index%60:02}Z", event_type,
                            json.dumps(payload, sort_keys=True, separators=(",", ":")))
                    fixture_hash.update(json.dumps(item, ensure_ascii=True).encode("ascii") + b"\n")
                    yield item

            store.connection.executemany(
                """INSERT INTO events(event_id,schema_version,session_id,timestamp,source,event_type,
                   severity,payload_json) VALUES(?,2,?,?,'fixture',?,'info',?)""",
                records(),
            )
            store.finish_session(active)
    return active, count, fixture_hash.hexdigest()


def _digest(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=True).encode()).hexdigest()


def _timed(call):
    wall, cpu = time.perf_counter(), time.process_time()
    value = call()
    return value, (time.perf_counter() - wall) * 1000, (time.process_time() - cpu) * 1000


def _measurement(samples):
    wall = sorted(sample[0] for sample in samples)
    cpu = sorted(sample[1] for sample in samples)
    return {"wall_p50_ms": round(statistics.median(wall), 3),
            "wall_p95_nearest_rank_ms": round(wall[math.ceil(0.95 * len(wall)) - 1], 3),
            "cpu_p50_ms": round(statistics.median(cpu), 3),
            "cpu_p95_nearest_rank_ms": round(cpu[math.ceil(0.95 * len(cpu)) - 1], 3)}


def run(rows: int = 50000, repeats: int = 3) -> Dict[str, Any]:
    if not 100 <= rows <= 100000 or not 1 <= repeats <= 7:
        raise ValueError("use 100–100000 rows and 1–7 repetitions")
    results = {}
    for case, stride in (("dense", 1), ("sparse", 8)):
        with tempfile.TemporaryDirectory(prefix="wirescope-baseline-benchmark-") as directory:
            path = Path(directory) / "fixture.wsdb"
            active, count, fixture_digest = _prepare(path, rows, stride)
            uri = path.resolve().as_uri() + "?mode=ro"
            db = sqlite3.connect(uri, uri=True)
            db.row_factory = sqlite3.Row
            try:
                legacy = ("SELECT event_type, payload_json FROM events WHERE session_id=? ORDER BY sequence",
                          (active,))
                stats = db.execute("SELECT COUNT(*),MIN(sequence),MAX(sequence) FROM events WHERE session_id=?",
                                   (active,)).fetchone()
                helper = getattr(baseline, "_snapshot_event_scan", None)
                actual = helper(db, active, *stats) if helper else legacy

                def plan(statement):
                    sql, arguments = statement
                    return [row[3] for row in db.execute("EXPLAIN QUERY PLAN " + sql, arguments)]

                def scan(statement):
                    digest = hashlib.sha256()
                    seen = 0
                    sql, arguments = statement
                    for row in db.execute(sql, arguments):
                        digest.update(json.dumps(tuple(row), ensure_ascii=True).encode("ascii") + b"\n")
                        seen += 1
                    if seen != count:
                        raise RuntimeError("SQL scan returned wrong session count")
                    return digest.hexdigest()

                reference_digest = scan(legacy)
                if scan(actual) != reference_digest:
                    raise RuntimeError("SQL plan changed source-order evidence")
                samples = []
                for _ in range(repeats):
                    value, wall, cpu = _timed(lambda: scan(actual))
                    if value != reference_digest:
                        raise RuntimeError("unstable SQL scan")
                    samples.append((wall, cpu))
                scan_receipt = _measurement(samples)
                scan_receipt.update(legacy_plan=plan(legacy), selected_plan=plan(actual), source_order_sha256=reference_digest)
            finally:
                db.close()
            # Full snapshot includes read-only checks, file fingerprints, strict
            # JSON validation and all metrics/sets; exclude nothing from digest.
            reference = baseline.session_snapshot(str(path))
            if reference["metrics"]["event_count"] != count:
                raise RuntimeError("snapshot included wrong recording")
            snapshot_digest = _digest(reference)
            samples = []
            for _ in range(repeats):
                value, wall, cpu = _timed(lambda: baseline.session_snapshot(str(path)))
                if _digest(value) != snapshot_digest:
                    raise RuntimeError("unstable baseline snapshot")
                samples.append((wall, cpu))
            results[case] = {"fixture_rows_sha256": fixture_digest, "active_rows": count,
                             "database_bytes": path.stat().st_size, "scan": scan_receipt,
                             "snapshot": {**_measurement(samples), "sha256": snapshot_digest,
                                          "artifact_fingerprint": reference["fingerprint"]}}
    return {"schema_version": 1, "rows_per_database": rows, "repeats": repeats,
            "python": platform.python_version(), "sqlite": sqlite3.sqlite_version,
            "system": platform.system(), "machine": platform.machine(), "cases": results}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rows", type=int, default=50000)
    parser.add_argument("--repeats", type=int, default=3)
    args = parser.parse_args()
    print(json.dumps(run(args.rows, args.repeats), indent=2))
