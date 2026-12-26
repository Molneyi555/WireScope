"""Paired offline WHERE scalar AND nested-filter benchmark (trusted baseline query.py)."""
import argparse
import hashlib
import importlib.util
import json
import platform
import statistics
import sys
import tempfile
import time
from pathlib import Path
from unittest.mock import patch

from wirescope import query
from wirescope.session import SessionStore


def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def run(original, rows=20000, repeats=5):
    if not 2000 <= rows <= 50000 or not 1 <= repeats <= 12:
        raise ValueError("use 2000..50000 rows and 1..12 repetitions")
    spec = importlib.util.spec_from_file_location("wirescope._paired_queries", original)
    old = importlib.util.module_from_spec(spec)
    with patch.dict(sys.modules, {spec.name: old}):
        spec.loader.exec_module(old)
    cases = (
        ("rare", 'severity = "warning" and payload.rank >= 0', False),
        ("rare_page", 'severity = "warning" and payload.rank >= 0', True),
        ("dense", 'source = "fixture" and payload.rank >= 0', False),
        ("reversed_control", 'payload.rank >= 0 and severity = "warning"', False),
        ("metadata_control", 'severity = "warning"', False),
    )
    with tempfile.TemporaryDirectory() as temp:
        path = Path(temp) / "fixture.wsdb"
        with SessionStore(str(path)) as db, patch("wirescope.session.platform.node", return_value="fixture"):
            sid = db.start_session(title="Synthetic guarded filters", source="fixture")
            padding = list(range(96))
            payloads = [json.dumps({"rank": i, "samples": padding}) for i in range(31)]
            db.connection.executemany(
                """INSERT INTO events(event_id,schema_version,session_id,timestamp,source,event_type,
                severity,payload_json) VALUES(?,2,?,'2026-03-01T00:00:00Z','fixture','fixture',?,?)""",
                ((str(i), sid, "warning" if i % 100 == 0 else "info", payloads[i % 31]) for i in range(rows)))
            db.commit()
        before = digest(path)
        result = {}
        with SessionStore(str(path), read_only=True) as db:
            for name, clause, page in cases:
                text = "events where " + clause + " order by sequence desc limit 10"
                options = (("base", old.execute_query), ("new", query.execute_query))
                timings = {key: [] for key, _ in options}
                expected = None
                for rep in range(repeats + 1):
                    for key, fn in options if rep % 2 == 0 else reversed(options):
                        start = time.perf_counter()
                        report = fn(db, text, page=page, max_seconds=30)
                        elapsed = (time.perf_counter() - start) * 1000
                        report.pop("elapsed_ms")
                        if report["scanned"] != rows or report["matched"] != (rows if name == "dense" else (rows + 99) // 100):
                            raise AssertionError("incorrect scan/selection")
                        if expected is not None and report != expected:
                            raise AssertionError("result differs: " + name)
                        expected = report
                        if rep:
                            timings[key].append(round(elapsed, 3))
                result[name] = {"p50_ms": {k: statistics.median(v) for k, v in timings.items()},
                                "all_ms": timings, "scanned": report["scanned"], "matched": report["matched"]}
                if page:
                    token = report["pagination"]["next_cursor"]
                    if not token:
                        raise AssertionError("missing continuation")
                    next_pages = [fn(db, text, cursor=token, max_seconds=30) for _, fn in options]
                    for item in next_pages:
                        item.pop("elapsed_ms")
                    if next_pages[0] != next_pages[1]:
                        raise AssertionError("continuation mismatch")
        if digest(path) != before:
            raise AssertionError("fixture changed")
        return {"rows": rows, "repeats": repeats, "cases": result, "fixture_sha256_unchanged": before,
                "reference_sha256": digest(Path(original)), "python": platform.python_version(),
                "machine": platform.machine(), "comparison": "full response except elapsed_ms; includes cursor + continuation"}


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("trusted_baseline_query_py")
    cli.add_argument("--rows", type=int, default=20000)
    cli.add_argument("--repeats", type=int, default=5)
    opts = cli.parse_args()
    print(json.dumps(run(opts.trusted_baseline_query_py, opts.rows, opts.repeats), indent=2))
