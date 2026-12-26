"""Offline filtered/nested-sort benchmark. An optional reference callable enables paired A/B runs."""
from __future__ import annotations

import hashlib
import json
import platform
import statistics
import tempfile
import time
from pathlib import Path
from unittest.mock import patch

from wirescope.query import execute_query
from wirescope.session import SessionStore


def run(rows=20000, repeats=5, reference=None):
    if not 200 <= rows <= 50000 or not 1 <= repeats <= 12:
        raise ValueError("use 200–50000 rows and 1–12 repetitions")
    cases = {
        "rare_sort": ('events where severity = "warning" order by payload.rank desc limit 20', False),
        "rare_page": ('events where severity = "warning" order by payload.rank desc limit 20', True),
        "dense_sort": ('events where source = "fixture" order by payload.rank desc limit 20', False),
        "unstructured_control": ('events where severity = "warning" order by sequence desc limit 20', False),
    }
    options = [("candidate", execute_query)]
    if reference is not None:
        options.insert(0, ("reference", reference))

    def digest(path):
        with path.open("rb") as f:
            h = hashlib.sha256()
            for chunk in iter(lambda: f.read(1024 * 1024), b""):
                h.update(chunk)
            return h.hexdigest()

    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "sort.wsdb"
        with SessionStore(str(path)) as db, patch("wirescope.session.platform.node", return_value="fixture"):
            sid = db.start_session(title="Synthetic sort", source="fixture")
            padding = list(range(96))
            payloads = [json.dumps({"rank": rank, "measurements": padding}) for rank in range(31)]
            db.connection.executemany(
                """INSERT INTO events(event_id,schema_version,session_id,timestamp,source,
                event_type,severity,payload_json) VALUES(?,2,?,'2026-03-01T00:00:00Z',
                'fixture','fixture',?,?)""",
                ((str(i), sid, "warning" if i % 100 == 0 else "info", payloads[i % 31]) for i in range(rows)))
            db.commit()
        before = digest(path)
        result = {}
        with SessionStore(str(path), read_only=True) as db:
            for name, (expression, paging) in cases.items():
                samples = {impl: [] for impl, _ in options}
                expected = None
                for rep in range(repeats + 1):
                    for impl, fn in options if rep % 2 == 0 else reversed(options):
                        start = time.perf_counter()
                        report = fn(db, expression, page=paging, max_seconds=30)
                        elapsed = (time.perf_counter() - start) * 1000
                        report.pop("elapsed_ms")
                        if (report["scanned"] != rows or
                                report["matched"] != (rows if name == "dense_sort" else (rows + 99) // 100)):
                            raise AssertionError("incorrect scan/selection")
                        if expected is not None and report != expected:
                            raise AssertionError("nonidentical output: " + name)
                        expected = report
                        if rep:
                            samples[impl].append(round(elapsed, 3))
                result[name] = {
                    "p50_ms": {impl: statistics.median(values) for impl, values in samples.items()},
                    "raw_ms": samples, "matched": expected["matched"],
                    "result_sha256": hashlib.sha256(json.dumps(expected, sort_keys=True).encode()).hexdigest(),
                }
                if paging and reference:
                    token = expected["pagination"]["next_cursor"]
                    if token:
                        a = execute_query(db, expression, page=True, cursor=token, max_seconds=30)
                        b = reference(db, expression, page=True, cursor=token, max_seconds=30)
                        a.pop("elapsed_ms")
                        b.pop("elapsed_ms")
                        if a != b:
                            raise AssertionError("continuation mismatch")
        if digest(path) != before:
            raise AssertionError("fixture changed")
        return {"rows": rows, "paired": reference is not None, "repeats": repeats, "cases": result,
                "fixture_sha256_unchanged": before, "python": platform.python_version(),
                "machine": platform.machine()}


if __name__ == "__main__":
    print(json.dumps(run(), indent=2))
