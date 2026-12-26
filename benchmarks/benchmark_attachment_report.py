"""Paired offline benchmark for bounded attachment projection in a private report.

Run: python3 -m benchmarks.benchmark_attachment_report
Measures the complete private report data builder, not HTML/JS rendering.
Both paths use the same synthetic schema-v3 SQLite file, with zero traffic.
"""
from __future__ import annotations

import argparse
import gc
import hashlib
import json
import platform
import sqlite3
import statistics
import tempfile
import time
import uuid
from pathlib import Path
from unittest.mock import patch

from wirescope import session_report
from wirescope.session import SessionStore


def _digest(obj):
    return hashlib.sha256(json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _prepare(path, count):
    with SessionStore(str(path)) as store, \
            patch("wirescope.session.utc_now", return_value="2026-03-01T00:00:00Z"), \
            patch("wirescope.session.uuid.uuid4", return_value=uuid.UUID(int=7)):
        sid = store.start_session(title="Synthetic attachment references", source="fixture")
        store.connection.execute("UPDATE sessions SET host_json='{}'")
        # Two time buckets and reverse input order exercise the ID tie-breaker.
        store.connection.executemany(
            """INSERT INTO attachments(id,session_id,attachment_type,mime_type,display_name,uri,
               availability,privacy_mode,pinned,added_at,provenance_json)
               VALUES(?,?,'reference','text/plain','Synthetic',?,'external','private',?,?,?)""",
            ((f"id-{n:07}", sid, f"urn://example.invalid/{n}", n % 2, f"2026-03-01T00:00:0{n % 2}Z",
              json.dumps({"ordinal": n, "padding": "x" * 256})) for n in reversed(range(count))),
        )
        store.finish_session(sid)


def _legacy(store):
    return store.attachments()[:session_report.SESSION_REPORT_LIMITS["attachments"]]


def run(large=40000, repeats=5):
    if not 10001 <= large <= 100000 or not 1 <= repeats <= 9:
        raise ValueError("use 10,001–100,000 rows and 1–9 repetitions")
    result = {}
    for case, rows in (("sparse", 250), ("over_limit", large)):
        with tempfile.TemporaryDirectory(prefix="ws-report-bench-") as directory:
            path = Path(directory) / "fixture.wsdb"
            _prepare(path, rows)
            before = hashlib.sha256(path.read_bytes()).digest()
            reference = None
            samples = {"baseline": [], "candidate": []}
            readers = {"baseline": _legacy, "candidate": session_report._report_attachments}
            for repeat in range(1 + repeats):
                # First pair warms both code paths. Alternate first mover afterwards.
                for name in (("baseline", "candidate") if repeat % 2 == 0 else ("candidate", "baseline")):
                    gc.collect()
                    with patch.object(session_report, "_report_attachments", readers[name]):
                        wall = time.perf_counter()
                        cpu = time.process_time()
                        report = session_report.build_session_report_data(str(path))
                        elapsed_cpu = (time.process_time() - cpu) * 1000
                        elapsed_wall = (time.perf_counter() - wall) * 1000
                    if report["summary"]["path"] != str(path) or report["summary"]["counts"]["attachments"] != rows:
                        raise AssertionError("incorrect report summary")
                    if len(report["attachments"]) != min(rows, session_report.SESSION_REPORT_LIMITS["attachments"]):
                        raise AssertionError("incorrect report slice")
                    # Verified exact temp path above; normalize only that generated value.
                    report["summary"]["path"] = "fixture.wsdb"
                    digest = _digest(report)
                    del report
                    if reference is None:
                        reference = digest
                    if digest != reference:
                        raise AssertionError("report data changed")
                    if repeat:
                        samples[name].append((round(elapsed_cpu, 3), round(elapsed_wall, 3)))
            if hashlib.sha256(path.read_bytes()).digest() != before:
                raise AssertionError("benchmark changed its source DB")
            result[case] = {"total": rows, "report_sha256_except_temp_path": reference,
                            "db_bytes_unchanged": True, "samples_cpu_wall_ms": samples,
                            "medians_cpu_wall_ms": {name: [statistics.median(c) for c in zip(*values)]
                                                    for name, values in samples.items()}}
    return {"schema_version": 1, "python": platform.python_version(), "sqlite": sqlite3.sqlite_version,
            "platform": platform.system(), "scope": "private full report data preparation; not HTML rendering",
            "repeats": repeats, "cases": result}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--large", type=int, default=40000)
    parser.add_argument("--repeats", type=int, default=5)
    options = parser.parse_args()
    print(json.dumps(run(options.large, options.repeats), indent=2))
