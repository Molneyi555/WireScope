"""Offline deterministic HAR-to-session performance benchmark.

Run python3 -m benchmarks.benchmark_har_ingest. Timing covers public
import_recording, including validation, correlation, commit and summary.
Tracemalloc samples are separate and exclude native SQLite heap/RSS.
"""
from __future__ import annotations

import argparse
import cProfile
import hashlib
import itertools
import json
import math
import platform
import pstats
import statistics
import tempfile
import time
import tracemalloc
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Iterable
from unittest.mock import patch

from wirescope.session import SessionStore, import_recording

SECRET = "SYNTHETIC-SECRET-NOT-TO-BE-IMPORTED"
FIXED_TIME = "2026-03-01T00:00:00Z"


def make_fixture(path: Path, count: int) -> None:
    def rows() -> Iterable[Dict[str, Any]]:
        for i in range(count):
            stamp = datetime(2026, 3, 1, tzinfo=timezone.utc) + timedelta(milliseconds=(count - i) * 50)
            yield {
                "pageref": "synthetic-page",
                "startedDateTime": stamp.isoformat(),
                "time": 20 + i % 200,
                "request": {"method": "GET",
                            "url": f"https://host-{i%10}.example.invalid/{i}.js?token={SECRET}&n={i}",
                            "httpVersion": "HTTP/2"},
                "response": {"status": 404 if i % 13 == 0 else 200, "httpVersion": "HTTP/2",
                             "bodySize": 1024 + i % 8192, "headersSize": 256,
                             "content": {"mimeType": "application/javascript"}},
                "serverIPAddress": f"192.0.2.{1 + i % 10}",
                "connection": str(i % 30),
                "timings": {"dns": 1, "connect": 2, "ssl": 1, "wait": 10, "receive": 6},
            }
    with path.open("w", encoding="utf-8") as stream:
        stream.write('{"log":{"version":"1.2","pages":[{"id":"synthetic-page","pageTimings":{"onLoad":900}}],"entries":[')
        for i, row in enumerate(rows()):
            if i:
                stream.write(",")
            stream.write(json.dumps(row, separators=(",", ":")))
        stream.write("]}}")


def _import(source: Path, destination: Path) -> Dict[str, Any]:
    counter = itertools.count(1)
    # Stable synthetic identifiers for exact database-content comparison.
    with patch("wirescope.session.uuid.uuid4", new=lambda: uuid.UUID(int=next(counter))), \
            patch("wirescope.session.platform.node", new=lambda: "synthetic"), \
            patch("wirescope.session.utc_now", new=lambda: FIXED_TIME):
        return import_recording(str(source), str(destination), title="Synthetic HAR benchmark")


def _digest(db_path: Path, report: Dict[str, Any], count: int) -> str:
    if report["imported_events"] != count or report["status"] != "complete":
        raise RuntimeError("invalid imported count")
    result = hashlib.sha256()
    with SessionStore(str(db_path), read_only=True) as db:
        source_positions = set()
        for row in db.connection.execute("SELECT * FROM events ORDER BY sequence"):
            raw = row["payload_json"]
            if SECRET in raw:
                raise RuntimeError("synthetic secret survived redaction")
            request = json.loads(raw)["request"]
            index = row["source_index"]
            if index != request["source_index"] or f"/{index-1}.js" not in request["url"]:
                raise RuntimeError("source evidence changed")
            source_positions.add(index)
            result.update(json.dumps(dict(row), ensure_ascii=True, sort_keys=True).encode())
        if source_positions != set(range(1, count + 1)):
            raise RuntimeError("incomplete or duplicate source positions")
        for table in ("entities", "relations"):
            for row in db.connection.execute(f"SELECT * FROM {table} ORDER BY id"):
                encoded = json.dumps(dict(row), ensure_ascii=True, sort_keys=True)
                if SECRET in encoded:
                    raise RuntimeError("synthetic secret survived database projection")
                result.update(encoded.encode())
    result.update(json.dumps(report["har_timing"], sort_keys=True).encode())
    result.update(json.dumps(report["summary"]["counts"], sort_keys=True).encode())
    result.update(json.dumps(report["correlation"], sort_keys=True).encode())
    return result.hexdigest()


def run(count: int, repeats: int = 3, profile: bool = False) -> Dict[str, Any]:
    if not 10 <= count <= 20000 or not 1 <= repeats <= 9:
        raise ValueError("use 10–20000 requests and 1–9 repetitions")
    with tempfile.TemporaryDirectory(prefix="wirescope-har-benchmark-") as root:
        folder = Path(root)
        source = folder / "fixture.har"
        make_fixture(source, count)

        def sample(label: str) -> tuple[float, str]:
            destination = folder / f"{label}.wsdb"
            started = time.perf_counter()
            report = _import(source, destination)
            elapsed = (time.perf_counter() - started) * 1000
            return elapsed, _digest(destination, report, count)

        _, expected_digest = sample("warm")
        timings = []
        for i in range(repeats):
            elapsed, digest = sample(f"timed-{i}")
            if digest != expected_digest:
                raise RuntimeError("nondeterministic import output")
            timings.append(elapsed)

        traced_path = folder / "traced.wsdb"
        tracemalloc.start()
        try:
            traced_result = _import(source, traced_path)
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        if _digest(traced_path, traced_result, count) != expected_digest:
            raise RuntimeError("traced output differs")
        if profile:
            profiler = cProfile.Profile()
            profiled_path = folder / "profile.wsdb"
            profiler.enable()
            profiled_result = _import(source, profiled_path)
            profiler.disable()
            if _digest(profiled_path, profiled_result, count) != expected_digest:
                raise RuntimeError("profiled output differs")
            import sys
            pstats.Stats(profiler, stream=sys.stderr).sort_stats("cumulative").print_stats(30)
        timings.sort()
        return {
            "schema_version": 1, "requests": count, "har_bytes": source.stat().st_size,
            "repeats": repeats, "python": platform.python_version(), "system": platform.system(),
            "machine": platform.machine(), "p50_ms": round(statistics.median(timings), 3),
            "p95_nearest_rank_ms": round(timings[math.ceil(0.95 * repeats) - 1], 3),
            "peak_traced_python_bytes": peak, "semantic_digest_sha256": expected_digest,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--requests", type=int, default=1000)
    parser.add_argument("--repeats", type=int, default=3)
    parser.add_argument("--profile", action="store_true")
    args = parser.parse_args()
    print(json.dumps(run(args.requests, args.repeats, args.profile), indent=2))
