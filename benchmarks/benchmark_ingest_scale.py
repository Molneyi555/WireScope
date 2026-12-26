"""Bounded offline JSONL ingest benchmark in fresh Python processes.

Default: 100,000 accepted synthetic events (97% generic telemetry, 3%
DNS/socket/request triplets), two deliberately rejected lines and one blank
line. Import timing covers public import_recording through commit/summary.
Peak RSS is sampled immediately after import, before the correctness digest;
it includes Python, native SQLite and interpreter overhead, not just Python
allocations. Nothing reads live traffic, existing profiles or real records.
"""
from __future__ import annotations

import argparse
import cProfile
import hashlib
import itertools
import json
import math
import multiprocessing
import platform
import pstats
import resource
import sqlite3
import statistics
import sys
import tempfile
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Optional
from unittest.mock import patch

from wirescope.session import import_recording

FIXED_CLOCK = "2026-03-01T00:00:00Z"


def write_fixture(path: Path, count: int) -> str:
    """Write a deterministic stream with documented synthetic endpoints."""
    start = datetime(2026, 3, 1, tzinfo=timezone.utc)
    digest = hashlib.sha256()
    with path.open("wb") as stream:
        def line(value: bytes) -> None:
            stream.write(value)
            digest.update(value)

        line(b'{"type":"fixture","type":"duplicate"}\n\n')
        for index in range(count):
            stamp = (start + timedelta(seconds=index * 2)).isoformat()
            group, slot = divmod(index, 100)
            bucket = group % 64
            ip = f"192.0.2.{1 + bucket}"
            domain = f"fixture-{bucket}.example.invalid"
            if slot == 0:
                event = {"type": "dns_packet", "domain": domain, "query_type": "A",
                         "answers": [ip], "transaction_id": f"fixture-{index}"}
            elif slot == 1:
                event = {
                    "type": "connection_open",
                    "connection": {"process": "FixtureBrowser", "pid": 42, "user": "", "fd": str(group),
                                   "family": "IPv4", "protocol": "TCP",
                                   "local": {"host": "198.51.100.10", "port": str(40000 + bucket)},
                                   "remote": {"host": ip, "port": "443"}, "state": "ESTABLISHED"},
                }
            elif slot == 2:
                event = {"type": "imported_request", "id": f"request-{index}", "source_index": index,
                         "url": f"https://{domain}/synthetic", "domain": domain, "method": "GET",
                         "remote_ip": ip, "status": 200}
            else:
                event = {"type": "fixture.telemetry", "index": index,
                         "metric": index % 101, "value": index % 17, "label": "synthetic"}
            event["timestamp"] = stamp
            line(json.dumps(event, sort_keys=True, separators=(",", ":")).encode("ascii") + b"\n")
        line(b'[]\n')
    return digest.hexdigest()


def _rss_bytes() -> int:
    value = int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
    return value if sys.platform == "darwin" else value * 1024


def _import(source: Path, destination: Path) -> Dict[str, Any]:
    counter = itertools.count(1)
    # Stabilize random IDs and ingest-time metadata without recording any real
    # hostname. No MagicMock call accumulation in performance measurements.
    with patch("wirescope.session.uuid.uuid4", new=lambda: uuid.UUID(int=next(counter))), \
            patch("wirescope.session.utc_now", new=lambda: FIXED_CLOCK), \
            patch("wirescope.session.platform.node", new=lambda: "synthetic"):
        return import_recording(str(source), str(destination), title="Synthetic scale benchmark",
                                importer_format="jsonl")


def _digest_graph(path: Path, result: Dict[str, Any], count: int,
                  input_sha: str, input_bytes: int) -> Dict[str, Any]:
    if (result["imported_events"], result["malformed_lines"], result["total_event_lines"],
            result["status"]) != (count, 2, count + 2, "partial"):
        raise RuntimeError("incorrect validation/import counts")
    if [error["line"] for error in result["errors"]] != [1, count + 3]:
        raise RuntimeError("incorrect rejected source lines")
    if (result["artifact"]["sha256"], result["artifact"]["size_bytes"]) != (input_sha, input_bytes):
        raise RuntimeError("artifact provenance differs from fixture")
    db = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)
    try:
        if db.execute("PRAGMA quick_check").fetchone()[0] != "ok":
            raise RuntimeError("SQLite quick_check failed")
        if db.execute("PRAGMA foreign_key_check").fetchone() is not None:
            raise RuntimeError("SQLite foreign key violation")
        digests = {}
        counts = {}
        for table, order in (("events", "sequence"), ("entities", "id"), ("relations", "id")):
            digest = hashlib.sha256()
            rows = 0
            cursor = db.execute(f"SELECT * FROM {table} ORDER BY {order}")
            columns = [field[0] for field in cursor.description]
            index_column = columns.index("source_index") if table == "events" else None
            try:
                for row in cursor:
                    if index_column is not None and row[index_column] != rows + 3:
                        raise RuntimeError("missing, duplicated or reordered source evidence")
                    digest.update(json.dumps(row, ensure_ascii=True, separators=(",", ":")).encode("ascii") + b"\n")
                    rows += 1
            finally:
                cursor.close()
            digests[table] = digest.hexdigest()
            counts[table] = rows
        if counts["events"] != count:
            raise RuntimeError("stored event count mismatch")
        if any(result["summary"]["counts"][key] != total for key, total in counts.items()):
            raise RuntimeError("summary count differs from stored graph")
        return {"sha256": digests, "counts": counts, "integrity_check": "ok",
                "correlation": result["correlation"], "errors": result["errors"]}
    finally:
        db.close()


def _worker(sender: Any, source: str, destination: str, count: int,
            input_sha: str, profile: bool) -> None:
    try:
        profiler = cProfile.Profile() if profile else None
        before_peak = _rss_bytes()
        if profiler is not None:
            profiler.enable()
        started = time.perf_counter()
        result = _import(Path(source), Path(destination))
        elapsed = (time.perf_counter() - started) * 1000
        if profiler is not None:
            profiler.disable()
        peak = _rss_bytes()
        # Correctness checks are streaming and outside both timing and RSS sample.
        semantic = _digest_graph(Path(destination), result, count, input_sha, Path(source).stat().st_size)
        if profiler is not None:
            stats = pstats.Stats(profiler)
            rows = sorted(stats.stats.items(), key=lambda item: item[1][3], reverse=True)[:20]
            profile_rows = [{"module": Path(key[0]).name, "line": key[1], "function": key[2],
                             "calls": value[1], "self_seconds": round(value[2], 6),
                             "cumulative_seconds": round(value[3], 6)}
                            for key, value in rows]
        else:
            profile_rows = None
        sender.send({"elapsed_ms": round(elapsed, 3), "peak_rss_bytes": peak,
                     "startup_peak_rss_bytes": before_peak, "database_bytes": Path(destination).stat().st_size,
                     "semantic": semantic, "profile": profile_rows})
    except Exception as exc:
        sender.send({"error": f"{type(exc).__name__}: {exc}"})
    finally:
        sender.close()


def _sample(source: Path, destination: Path, count: int, input_sha: str,
            *, profile: bool = False) -> Dict[str, Any]:
    context = multiprocessing.get_context("spawn")
    receive, send = context.Pipe(duplex=False)
    process = context.Process(target=_worker, args=(send, str(source), str(destination), count, input_sha, profile))
    process.start()
    send.close()
    try:
        if not receive.poll(180):
            raise RuntimeError("benchmark exceeded the 180-second sample limit")
        result = receive.recv()
    finally:
        receive.close()
        process.join(timeout=3)
        if process.is_alive():
            process.terminate()
            process.join()
    if process.exitcode != 0:
        raise RuntimeError(f"benchmark worker exited with status {process.exitcode}")
    if "error" in result:
        raise RuntimeError(result["error"])
    return result


def run(count: int = 100000, repeats: int = 3, profile_count: Optional[int] = 10000) -> Dict[str, Any]:
    if not 100 <= count <= 100000 or not 1 <= repeats <= 5:
        raise ValueError("use 100–100000 events and 1–5 repetitions")
    if profile_count is not None and not 100 <= profile_count <= 10000:
        raise ValueError("profile_count must be 100–10000 or disabled")
    with tempfile.TemporaryDirectory(prefix="wirescope-ingest-scale-") as directory:
        root = Path(directory)
        source = root / "synthetic.jsonl"
        input_sha = write_fixture(source, count)
        measures = []
        semantic = None
        for i in range(repeats):
            # One fresh DB/worker at a time; remove completed temporary DB promptly.
            destination = root / f"case-{i}.wsdb"
            receipt = _sample(source, destination, count, input_sha)
            if semantic is not None and semantic != receipt["semantic"]:
                raise RuntimeError("non-deterministic imported graph/diagnostics")
            semantic = receipt.pop("semantic")
            receipt.pop("profile")
            measures.append(receipt)
            destination.unlink()
        profile_data = None
        if profile_count is not None:
            profile_source = root / "profile.jsonl"
            sha = write_fixture(profile_source, profile_count)
            profiled = _sample(profile_source, root / "profile.wsdb", profile_count, sha, profile=True)
            profile_data = {"events": profile_count, "input_sha256": sha,
                            "profiled_ms": profiled["elapsed_ms"], "hot_paths": profiled["profile"]}
        times = sorted(row["elapsed_ms"] for row in measures)
        return {
            "schema_version": 1, "events": count, "fixture_sha256": input_sha,
            "fixture_bytes": source.stat().st_size, "repeats": repeats,
            "python": platform.python_version(), "system": platform.system(), "machine": platform.machine(),
            "p50_ms": round(statistics.median(times), 3),
            "p95_nearest_rank_ms": round(times[math.ceil(0.95 * repeats) - 1], 3),
            "peak_rss_bytes_max": max(row["peak_rss_bytes"] for row in measures),
            "samples": measures, "semantic": semantic, "profile": profile_data,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--events", type=int, default=100000)
    parser.add_argument("--repeats", type=int, default=3)
    parser.add_argument("--profile-count", type=int, default=10000,
                        help="smaller separate cProfile workload; 0 disables profiling")
    args = parser.parse_args()
    print(json.dumps(run(args.events, args.repeats, args.profile_count or None), indent=2))
