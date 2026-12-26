"""Offline-only synthetic JSONL ingest and correlation benchmark.
Run python3 -m benchmarks.benchmark_ingest --events 10002 --repeats 5
Creates no real captures or configuration and never opens a network connection.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import platform
import shutil
import sqlite3
import statistics
import tempfile
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from wirescope.session import SessionStore, correlate_session, ingest_session


def write_fixture(path: Path, count: int) -> None:
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    with path.open("w", encoding="utf-8") as stream:
        for i in range(count):
            day_index, slot = divmod(i, 3)
            bucket = day_index % 64
            ip = f"192.0.2.{bucket + 1}"
            domain = f"node-{bucket}.example.test"
            stamp = (start + timedelta(seconds=day_index * 3 + slot)).isoformat()
            event = {"timestamp": stamp}
            if slot == 0:
                event.update(type="dns_packet", domain=domain, answers=[ip], transaction_id=str(i))
            elif slot == 1:
                event.update(type="connection_open", connection={
                    "process": "FixtureBrowser", "pid": 42, "user": "",
                    "fd": f"{day_index}", "family": "IPv4", "protocol": "TCP",
                    "local": {"host": "198.51.100.10", "port": 40000 + bucket},
                    "remote": {"host": ip, "port": 443}, "state": "ESTABLISHED",
                })
            else:
                event.update(type="imported_request", id=str(i), url=f"https://{domain}/synthetic",
                             remote_ip=ip, method="GET", status=200)
            stream.write(json.dumps(event, sort_keys=True) + "\n")


def digest_graph(path: Path) -> dict:
    """Canonical offline graph digest normalizes random event IDs to source positions."""
    conn = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)
    try:
        assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert not conn.execute("PRAGMA foreign_key_check").fetchall()
        canonical = {}
        ids = dict(conn.execute("SELECT event_id,source_index FROM events"))

        def stable(value):
            if isinstance(value, dict):
                return {k: stable(v) for k, v in value.items()}
            if isinstance(value, list):
                # v3 DNS evidence lists are ordered by generated event UUID;
                # normalize their ordering after replacing those UUIDs.
                normalized = [stable(item) for item in value]
                if all(isinstance(item, str) and item.startswith("fixture_event:") for item in normalized):
                    return sorted(normalized)
                return normalized
            if isinstance(value, str) and value in ids:
                return f"fixture_event:{ids[value]}"
            return value

        counts = {}
        for table, select in (
            ("events", """source_index,event_type,entity_id,correlation_id,timestamp,payload_json"""),
            ("entities", "id,entity_type,entity_key,label,first_seen,last_seen,attributes_json"),
            ("relations", "source_id,relation_type,target_id,first_seen,last_seen,rule_id,confidence,confidence_basis,evidence_json"),
        ):
            rows = []
            for row in conn.execute(f"SELECT {select} FROM {table}"):
                row = [*row[:-1], stable(json.loads(row[-1]))]
                # explicit-source-id links use wall clock, not source time
                if table == "relations" and row[5] == "correlate-v3-explicit-source-id":
                    row[3:5] = ["wall_clock", "wall_clock"]
                rows.append(json.dumps(row, sort_keys=True, separators=(",", ":")))
            counts[table] = len(rows)
            canonical[table] = hashlib.sha256("\n".join(sorted(rows)).encode()).hexdigest()
        return {"counts": counts, "sha256": canonical, "integrity_check": "ok"}
    finally:
        conn.close()


def run(count: int, repeats: int) -> dict:
    if not 100 <= count <= 100_000 or not 1 <= repeats <= 12:
        raise ValueError("use 100–100000 events, 1–12 repetitions")
    with tempfile.TemporaryDirectory(prefix="wirescope-ingest-bench-") as directory:
        root = Path(directory)
        source = root / "synthetic.jsonl"
        write_fixture(source, count)
        template = root / "empty.wsdb"
        # Stabilize the session/artifact-derived IDs across benchmark runs only.
        with SessionStore(str(template)) as store:
            with patch("wirescope.session.uuid.uuid4", return_value=uuid.UUID(int=42)):
                sid = store.start_session(title="Synthetic ingestion benchmark", source="fixture")
            store.finish_session(sid)
        elapsed_ingest = []
        elapsed_rebuild = []
        digest = status = None
        for index in range(repeats + 1):
            db = root / f"case-{index}.wsdb"
            shutil.copyfile(template, db)
            start = time.perf_counter()
            result = ingest_session(str(db), str(source), importer_format="jsonl")
            ingest_time = time.perf_counter() - start
            if result["imported_events"] != count or result["status"] != "complete":
                raise RuntimeError("unexpected record count or incomplete import")
            measurement = digest_graph(db)
            start = time.perf_counter()
            rebuilt = correlate_session(str(db))
            rebuild_time = time.perf_counter() - start
            if digest_graph(db) != measurement:
                raise RuntimeError("rebuild changed canonical graph")
            if digest is not None and digest != measurement:
                raise RuntimeError("non-deterministic canonical graph")
            digest = measurement
            status = rebuilt
            if index:
                elapsed_ingest.append(ingest_time)
                elapsed_rebuild.append(rebuild_time)
            db.unlink()
        return {
            "events": count, "source_bytes": source.stat().st_size,
            "python": platform.python_version(), "system": platform.system(),
            "machine": platform.machine(), "warmups": 1, "repeats": repeats,
            "ingest_seconds": elapsed_ingest, "ingest_median": statistics.median(elapsed_ingest),
            "correlate_seconds": elapsed_rebuild, "correlate_median": statistics.median(elapsed_rebuild),
            "graph": digest, "correlation_result": status,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--events", type=int, default=10002)
    parser.add_argument("--repeats", type=int, default=5)
    args = parser.parse_args()
    print(json.dumps(run(args.events, args.repeats), indent=2))
