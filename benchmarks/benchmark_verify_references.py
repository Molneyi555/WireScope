"""Offline, paired end-to-end session verification benchmark using a trusted baseline module."""
from __future__ import annotations

import argparse
import gc
import hashlib
import importlib.util
import json
import platform
import sqlite3
import statistics
import sys
import tempfile
import time
import tracemalloc
from pathlib import Path
from unittest.mock import patch

from wirescope import session


def event_id(n):
    return f"evt_{n:032x}"


def prepare(path, n, dense):
    with session.SessionStore(str(path)) as store:
        # In particular, do not persist a real machine name in a synthetic fixture.
        with patch.object(session.platform, "node", return_value="fixture"):
            sid = store.start_session(source="synthetic")
        store.connection.executemany(
            """INSERT INTO events(event_id,schema_version,session_id,timestamp,source,event_type,severity,payload_json)
               VALUES(?,2,?,'2026-01-01T00:00:00Z','fixture','fixture.sample','info','{}')""",
            ((event_id(i), sid) for i in range(n)),
        )
        references = [event_id(i) for i in range(n)] if dense else [event_id(0), event_id(n - 1)]
        for start in range(0, len(references), 500):
            store.add_finding(
                session_id=sid, rule_id=f"sample-{start}", pack_id="fixture", pack_version="1",
                title="fixture", category="quality", severity="info", confidence=None,
                evidence=[{"event_ids": references[start:start + 500]}], limitations=[],
                explanation="fixture", recommendation="fixture",
            )
        store.finish_session(sid)


def db_digest(path):
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def run(original, repeats):
    spec = importlib.util.spec_from_file_location("wirescope._benchmark_original_session", original)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    readers = {"before": module.verify_session, "after": session.verify_session}
    cases = []
    for n, dense in ((10000, False), (100000, False), (10000, True)):
        with tempfile.TemporaryDirectory(prefix="ws-verify-bench-") as directory:
            path = Path(directory) / "fixture.wsdb"
            prepare(path, n, dense)
            original_db = db_digest(path)
            states = {p.name: db_digest(p) for p in path.parent.iterdir()}
            ref_report = None
            samples = {k: [] for k in readers}
            peaks = {}
            for i in range(repeats + 2):
                measure_peak = i == repeats + 1
                for name in (("after", "before") if i % 2 else ("before", "after")):
                    gc.collect()
                    if measure_peak:
                        tracemalloc.start()
                    wall = time.perf_counter()
                    cpu = time.process_time()
                    result = readers[name](str(path))
                    cpu_ms = round(1000 * (time.process_time() - cpu), 3)
                    wall_ms = round(1000 * (time.perf_counter() - wall), 3)
                    if measure_peak:
                        peaks[name] = tracemalloc.get_traced_memory()[1]
                        tracemalloc.stop()
                    elif i > 0:
                        samples[name].append([cpu_ms, wall_ms])
                    if result["counts"]["events"] != n or not result["passed"]:
                        raise AssertionError(result)
                    if ref_report is None:
                        ref_report = result
                    if ref_report != result:
                        raise AssertionError("complete verification reports differ")
            if {p.name: db_digest(p) for p in path.parent.iterdir()} != states:
                raise AssertionError("source DB or companion set changed")
            cases.append({"events": n, "unique_references": n if dense else 2, "db_sha256": original_db,
                          "reports_exact": True, "source_byte_identical": True,
                          "samples_cpu_wall_ms": samples, "median_cpu_wall_ms":
                          {k: [statistics.median(c) for c in zip(*v)] for k, v in samples.items()},
                          "peak_python_bytes_separate_run": peaks})
    return {"schema": 1, "python": platform.python_version(), "sqlite": sqlite3.sqlite_version,
            "platform": platform.system(), "scope": "complete verify_session, synthetic only",
            "baseline_module_sha256": db_digest(original), "cases": cases}


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--baseline-session", required=True, type=Path,
                   help="trusted, unchanged wirescope/session.py from the base revision")
    p.add_argument("--repeats", type=int, default=3, choices=range(1, 10))
    args = p.parse_args()
    print(json.dumps(run(args.baseline_session, args.repeats), indent=2))
