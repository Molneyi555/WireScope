"""Offline bounded semantic-time query benchmark on synthetic clock contracts.

Creates 50,001 events by default (one scan-limit sentinel). Measures query-only
wall time, including clock projection, window/WHERE evaluation and keyset
continuation. Includes full report digests (excluding elapsed_ms) and independent
expected sequence/coverage checks. No system observation or live IO.
"""
from __future__ import annotations

import argparse
import cProfile
import hashlib
import json
import math
import platform
import pstats
import statistics
import tempfile
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from unittest.mock import patch

from wirescope.query import MAX_QUERY_SCAN, execute_query
from wirescope.session import SessionStore

BASE = datetime(2026, 3, 1, tzinfo=timezone.utc)
LOWER = "2026-03-01T00:02:00Z"
UPPER = "2026-03-01T00:18:00Z"
LOWER_CANONICAL = "2026-03-01T00:02:00.000000+00:00"
UPPER_CANONICAL = "2026-03-01T00:18:00.000000+00:00"


def _event(index: int) -> Tuple[str, str, Optional[str], Dict[str, Any], Optional[str]]:
    # Many distinct source instants, some equivalent offset representations,
    # and a separate storage timestamp for observations without wall time.
    instant = BASE + timedelta(seconds=(index * 17) % 1800, microseconds=(index % 7) * 1234)
    canonical = instant.isoformat(timespec="microseconds")
    offset = instant.astimezone(timezone(timedelta(hours=3 if index % 2 else -4))).isoformat()
    stored = (BASE + timedelta(days=100, seconds=index)).isoformat()
    source = "fixture"
    original = None
    payload: Dict[str, Any] = {"index": index, "pad": "synthetic" * 7}
    variant = index % 10
    if variant == 0:
        stored = offset
    elif variant == 1:
        source, original = "import", offset
        payload["clock"] = {"normalization": "source-timezone"}
    elif variant == 2:
        source = "qlog"
        payload["clock"] = {"timestamp_is_event_time": True, "wall_time_utc": offset,
                            "storage_timestamp_basis": "source-wall-clock-estimate"}
    elif variant == 3:
        source = "qlog"
        payload["clock"] = {"timestamp_is_event_time": False, "wall_time_utc": None,
                            "storage_timestamp_basis": "ingest-time-index-only"}
        canonical = None
    elif variant == 4:
        payload["clock"] = {"timestamp_is_event_time": True, "wall_time_utc": "2026-03-01T00:00:00+00:99"}
        canonical = None
    elif variant == 5:
        source = "browser.har"
        payload["request"] = {"started_at": offset, "offset_ms": float(index)}
    elif variant == 6:
        source = "browser.har"
        payload["request"] = {"started_at": offset, "offset_ms": None}
        canonical = None
    elif variant == 7:
        stored = "2026-03-01T00:00:00"  # No explicit zone, not source wall time.
        canonical = None
    elif variant == 8:
        source, original = "import", offset  # legacy source-aware original
    else:
        source, original = "import", "1234.5"
        canonical = None
    return source, stored, original, payload, canonical


def _prepare(path: str, rows: int) -> Tuple[List[Tuple[int, Optional[str]]], str]:
    expected = []
    digest = hashlib.sha256()
    with SessionStore(path) as db:
        with patch("wirescope.session.uuid.uuid4", new=lambda: uuid.UUID(int=42)), \
                patch("wirescope.session.platform.node", new=lambda: "synthetic"):
            sid = db.start_session(title="Synthetic clock benchmark", source="fixture")

        def records():
            for i in range(rows):
                source, stamp, original, payload, observed = _event(i)
                record = (f"event-{i:06}", sid, stamp, source, original,
                          "warning" if i % 4 == 0 else "info", json.dumps(payload, sort_keys=True))
                digest.update(json.dumps(record, ensure_ascii=True).encode("ascii") + b"\n")
                if i < MAX_QUERY_SCAN:
                    expected.append((i + 1, observed))
                yield record

        db.connection.executemany(
            """INSERT INTO events(event_id,schema_version,session_id,timestamp,source,original_timestamp,
               event_type,severity,payload_json) VALUES(?,2,?,?,?,?,'fixture.event',?,?)""",
            records(),
        )
        db.commit()
    return expected, digest.hexdigest()


def _ordered(values: List[Tuple[int, Optional[str]]], *, reverse: bool = False) -> List[int]:
    present = [v for v in values if v[1] is not None]
    present.sort(key=lambda v: v[1], reverse=reverse)
    return [i for i, _ in present] + [i for i, stamp in values if stamp is None]


def _digest(report: Dict[str, Any]) -> str:
    fields = {k: v for k, v in report.items() if k != "elapsed_ms"}
    return hashlib.sha256(json.dumps(fields, sort_keys=True, ensure_ascii=True).encode()).hexdigest()


def run(rows: int = 50001, repeats: int = 3, profile: bool = False) -> Dict[str, Any]:
    if not 100 <= rows <= 50001 or not 1 <= repeats <= 7:
        raise ValueError("use 100–50001 rows and 1–7 repetitions")
    with tempfile.TemporaryDirectory(prefix="wirescope-clock-query-") as directory:
        path = str(Path(directory) / "fixture.db")
        expected, fixture_digest = _prepare(path, rows)
        known = sum(stamp is not None for _, stamp in expected)
        between = [(i, s) for i, s in expected if s is not None and LOWER_CANONICAL <= s < UPPER_CANONICAL]
        closed = [(i, s) for i, s in expected if s is not None and LOWER_CANONICAL <= s <= UPPER_CANONICAL]
        # Include equivalent offsets, invalid literals and null. This forces
        # exact instant equality without using the storage clock.
        membership = [stamp for _, stamp in expected if stamp is not None][:5]
        equal_offset = datetime.fromisoformat(membership[0]).astimezone(timezone(timedelta(hours=3))).isoformat()
        literals = ", ".join(json.dumps(value) for value in [*membership, equal_offset, "bad", None])
        members = [(i, stamp) for i, stamp in expected if stamp is None or stamp in membership]
        predicates = f'where timestamp >= "{LOWER}" and event_time_utc < "{UPPER}"'
        cases = {
            "temporal_range": (f"events {predicates} order by timestamp desc limit 25",
                               _ordered(between, reverse=True), 0, False),
            "temporal_membership": (f"events where timestamp in ({literals}) order by event_time_utc asc limit 25",
                                    _ordered(members), 0, False),
            "time_window": (f'events since "{LOWER}" until "{UPPER}" order by timestamp desc limit 25',
                            _ordered(closed, reverse=True), len(expected) - known, False),
            "paged_continuation": (f"events {predicates} order by timestamp desc limit 25",
                                   _ordered(between, reverse=True), 0, True),
        }
        measures = {}
        with SessionStore(path, read_only=True) as db:
            for name, (expression, sequence, excluded, paging) in cases.items():
                cursor = None
                if paging:
                    first = execute_query(db, expression, page=True, max_seconds=30)
                    if [row["sequence"] for row in first["results"]] != sequence[:25]:
                        raise RuntimeError("incorrect first page")
                    cursor = first["pagination"]["next_cursor"]
                    if cursor is None:
                        raise RuntimeError("expected continuation")
                expected_ids = sequence[25:50] if paging else sequence[:25]

                def sample() -> Tuple[float, str]:
                    start = time.perf_counter()
                    report = execute_query(db, expression, page=paging, cursor=cursor, max_seconds=30)
                    elapsed = (time.perf_counter() - start) * 1000
                    coverage = report["event_time"]
                    if ([row["sequence"] for row in report["results"]] != expected_ids
                            or report["matched"] != len(sequence) or report["scanned"] != len(expected)
                            or coverage["coverage_scope"] != "scanned-events"
                            or coverage["checked"] != len(expected) or coverage["known"] != known
                            or coverage["excluded_unknown_by_window"] != excluded):
                        raise RuntimeError(f"incorrect result/coverage: {name}")
                    if paging and (report["pagination"]["previous_matches"] != 25
                                   or report["pagination"]["scan_complete"] != (rows <= MAX_QUERY_SCAN)):
                        raise RuntimeError("incorrect continuation scope")
                    return elapsed, _digest(report)

                _, digest = sample()
                times = []
                for _ in range(repeats):
                    elapsed, observed = sample()
                    if observed != digest:
                        raise RuntimeError("non-deterministic query report")
                    times.append(elapsed)
                times.sort()
                entry = {"p50_ms": round(statistics.median(times), 3),
                         "p95_nearest_rank_ms": round(times[math.ceil(0.95 * repeats) - 1], 3),
                         "matched": len(sequence), "report_sha256": digest}
                if profile and name in ("temporal_range", "temporal_membership"):
                    profiler = cProfile.Profile()
                    profiler.enable()
                    _, profiled_digest = sample()
                    profiler.disable()
                    if profiled_digest != digest:
                        raise RuntimeError("profiled result differs")
                    hot = sorted(pstats.Stats(profiler).stats.items(), key=lambda item: item[1][3], reverse=True)[:15]
                    entry["profile"] = [{"module": Path(key[0]).name, "function": key[2],
                                         "calls": value[1], "self_seconds": round(value[2], 6),
                                         "cumulative_seconds": round(value[3], 6)}
                                        for key, value in hot]
                measures[name] = entry
    return {"schema_version": 1, "rows": rows, "scanned": min(rows, MAX_QUERY_SCAN), "known_times": known,
            "fixture_sha256": fixture_digest, "repeats": repeats, "python": platform.python_version(),
            "system": platform.system(), "machine": platform.machine(), "queries": measures}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rows", type=int, default=50001)
    parser.add_argument("--repeats", type=int, default=3)
    parser.add_argument("--profile", action="store_true")
    args = parser.parse_args()
    print(json.dumps(run(args.rows, args.repeats, args.profile), indent=2))
