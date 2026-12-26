"""Offline paired benchmark of a query over a list of observed domains.

Run: python3 -m benchmarks.benchmark_query_domains --repeats 5
Compares complete execute_query results. Disabling only the candidate's
query-local string-list preparation selects the pre-change scan. Real
deadlines apply in every timed sample; an extra frozen-clock pass checks
byte-for-byte parity of the full JSON, including elapsed_ms. No real traffic.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import platform
import sqlite3
import statistics
import tempfile
import time
from contextlib import nullcontext
from pathlib import Path
from unittest.mock import patch

from wirescope import query
from wirescope.session import SessionStore

STAMP = "2026-03-01T00:00:00Z"


def _prepare(path, count):
    with SessionStore(str(path)) as db:
        sid = "synthetic-bench"
        db.connection.execute(
            """INSERT INTO sessions(id,title,source,status,started_at,wirescope_version,
               host_json,config_json,summary_json) VALUES(?,?,?,'completed',?,'0.0','{}','{}','{}')""",
            (sid, "Synthetic domain query", "fixture", STAMP))
        db.connection.executemany(
            """INSERT INTO events(event_id,schema_version,session_id,timestamp,source,
               event_type,severity,payload_json) VALUES(?,2,?,?,'fixture','synthetic','info',?)""",
            ((f"event-{i}", sid, STAMP, json.dumps({"domain": f"host-{i%256}.invalid", "pad":"x"*64}))
             for i in range(count)))
        db.commit()


def _digest(obj):
    return hashlib.sha256(json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode()).hexdigest()


def run(rows=20001, repeats=5, *, baseline_execute=None):
    if not 256 <= rows <= 50001 or not 1 <= repeats <= 9:
        raise ValueError("rows must be 256..50001; repeats 1..9")
    results = {}
    with tempfile.TemporaryDirectory(prefix="wirescope-membership-") as directory:
        for size in (64, rows):
            path = Path(directory) / f"domains-{size}.wsdb"
            _prepare(path, size)
            original_db = hashlib.sha256(path.read_bytes()).hexdigest()
            with SessionStore(str(path), read_only=True) as db:
                cases = {"small-table": list(range(32))} if size == 64 else {
                    "sparse-long-list": list(range(256,351)) + [17],
                    "dense-long-list": list(range(96)),
                    "short-list-control": [4, 17, 103],
                }
                for name, ids in cases.items():
                    expr = "events where payload.domain in (" + ",".join(
                        json.dumps(f"host-{i}.invalid") for i in ids) + ") order by sequence limit 25"
                    accepted = set(ids)
                    expected = [n+1 for n in range(min(size, query.MAX_QUERY_SCAN)) if n%256 in accepted]
                    sample = {"baseline": [], "candidate": []}
                    real_hash = exact_hash = None
                    for pair in range(repeats+2):
                        fixed = pair == 0
                        for kind in (("baseline","candidate") if pair%2 == 0 else ("candidate","baseline")):
                            old = (patch.object(query, "_compile_string_sets", lambda *_: None)
                                   if kind == "baseline" and baseline_execute is None else nullcontext())
                            clock = patch.object(query.time, "monotonic", lambda:0.0) if fixed else nullcontext()
                            with old, clock:
                                wall, cpu = time.perf_counter(), time.process_time()
                                execute = baseline_execute if kind == "baseline" and baseline_execute else query.execute_query
                                report = execute(db, expr, max_seconds=30)
                                elapsed = [round((time.process_time()-cpu)*1000,3),
                                           round((time.perf_counter()-wall)*1000,3)]
                            if (report["scanned"] != min(size,query.MAX_QUERY_SCAN)
                                or report["matched"] != len(expected)
                                or [r["sequence"] for r in report["results"]] != expected[:25]):
                                raise AssertionError("independent oracle mismatch")
                            if fixed:
                                digest = _digest(report)
                                exact_hash = exact_hash or digest
                                if digest != exact_hash:
                                    raise AssertionError("full JSON differs at fixed clock")
                            del report["elapsed_ms"]
                            digest = _digest(report)
                            real_hash = real_hash or digest
                            if digest != real_hash:
                                raise AssertionError("query result changed")
                            if pair >= 2:
                                sample[kind].append(elapsed)
                    results[name] = {"rows":size, "scanned": min(size,query.MAX_QUERY_SCAN),
                        "literals":len(ids), "matched": len(expected), "fixture_bytes":path.stat().st_size,
                        "fixture_sha256":original_db, "full_fixed_clock_sha256":exact_hash,
                        "result_sha256_except_elapsed_ms":real_hash, "samples_cpu_wall_ms":sample,
                        "median_cpu_wall_ms": {k:[round(statistics.median(col),3) for col in zip(*v)]
                                               for k,v in sample.items()}}
            if hashlib.sha256(path.read_bytes()).hexdigest() != original_db:
                raise AssertionError("source DB bytes changed")
    return {"python":platform.python_version(),"sqlite":sqlite3.sqlite_version,"repeats":repeats,
            "baseline": "external original" if baseline_execute else "uncompiled membership",
            "source_db_bytes_unchanged":True,"cases":results}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rows", type=int, default=20001)
    parser.add_argument("--repeats", type=int, default=5)
    args = parser.parse_args()
    print(json.dumps(run(args.rows,args.repeats),indent=2))
