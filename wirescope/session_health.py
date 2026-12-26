from __future__ import annotations

import os
import sqlite3
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from . import __version__
from .session import (
    _publish_import_database,
    _require_new_import_destination,
    _sqlite_content_fingerprint,
    _sqlite_content_state,
    SESSION_SCHEMA_VERSION,
    SessionError,
    SessionStore,
    migrate_session,
    verify_session,
)


SESSION_HEALTH_SCHEMA_VERSION = 1
SESSION_OPTIMIZATION_SCHEMA_VERSION = 1
SESSION_COMPACTION_SCHEMA_VERSION = 1

OPTIMIZATION_INDEXES: Dict[str, str] = {
    "artifacts_type_idx": "CREATE INDEX artifacts_type_idx ON artifacts(session_id, source_type, imported_at)",
    "entities_label_idx": "CREATE INDEX entities_label_idx ON entities(session_id, label, last_seen)",
    "findings_status_idx": "CREATE INDEX findings_status_idx ON findings(session_id, status, severity, timestamp)",
    "relations_type_time_idx": "CREATE INDEX relations_type_time_idx ON relations(session_id, relation_type, last_seen)",
}

_COVERAGE: Tuple[Tuple[str, str, Tuple[str, ...], str], ...] = (
    (
        "process",
        "Process ownership",
        ("process",),
        "Record with the native socket sensor; PCAP alone cannot provide process ownership.",
    ),
    (
        "dns",
        "DNS observations",
        ("domain",),
        "Record the DNS sensor or ingest NetLog, Zeek JSON, Suricata EVE, or WireScope JSONL DNS observations.",
    ),
    (
        "route",
        "Route and interface snapshots",
        ("interface", "route"),
        "Record a system session so the native route and interface sensors can capture snapshots.",
    ),
    (
        "tunnel",
        "Tunnel/VPN state",
        ("tunnel", "vpn"),
        "Record a system session while the VPN/tunnel is active.",
    ),
    (
        "browser",
        "Browser request timing",
        ("request",),
        "Record through Chrome DevTools or ingest HAR/Chromium NetLog.",
    ),
    (
        "tls",
        "TLS/ALPN observations",
        ("tls",),
        "Use the TLS probe, Chrome DevTools, HAR/NetLog, Zeek JSON, Suricata EVE, or another importer that declares TLS visibility.",
    ),
    (
        "quic",
        "QUIC observations",
        ("quic",),
        "Ingest Chromium NetLog or QLOG, or record browser evidence that exposes QUIC events.",
    ),
)


def _action(identifier: str, description: str, argv: List[str]) -> Dict[str, Any]:
    return {"id": identifier, "description": description, "argv": argv}


def _typed_event_count(
    store: SessionStore,
    session_id: str,
    exact: Tuple[str, ...],
    prefixes: Tuple[str, ...],
    contains: Tuple[str, ...],
) -> int:
    clauses: List[str] = []
    values: List[str] = [session_id]
    if exact:
        clauses.append("event_type IN (%s)" % ",".join("?" for _item in exact))
        values.extend(exact)
    for prefix in prefixes:
        clauses.append("event_type LIKE ?")
        values.append(f"{prefix}%")
    for token in contains:
        clauses.append("event_type LIKE ?")
        values.append(f"%{token}%")
    if not clauses:
        return 0
    return int(
        store.connection.execute(
            f"SELECT COUNT(*) FROM events WHERE session_id=? AND ({' OR '.join(clauses)})",
            tuple(values),
        ).fetchone()[0]
    )


def optimization_status(path: str) -> Dict[str, Any]:
    with SessionStore(path, read_only=True) as store:
        existing = {
            str(row[0])
            for row in store.connection.execute(
                "SELECT name FROM sqlite_schema WHERE type='index' AND name NOT LIKE 'sqlite_%'"
            )
        }
        statistics = store.connection.execute(
            "SELECT 1 FROM sqlite_schema WHERE type='table' AND name='sqlite_stat1'"
        ).fetchone() is not None
        missing = sorted(name for name in OPTIMIZATION_INDEXES if name not in existing)
        return {
            "schema_version": SESSION_OPTIMIZATION_SCHEMA_VERSION,
            "kind": "wirescope-session-optimization",
            "path": str(Path(path)),
            "session_schema_version": store.schema_version,
            "apply": False,
            "missing_indexes": missing,
            "statistics_present": statistics,
            "recommended": bool(missing or not statistics),
        }


def optimize_session(path: str, *, apply: bool = False) -> Dict[str, Any]:
    """Preview or apply fixed, data-preserving SQLite query optimizations."""

    preview = optimization_status(path)
    if not apply:
        return preview
    if preview["session_schema_version"] != SESSION_SCHEMA_VERSION:
        raise SessionError(
            f"session optimize requires schema {SESSION_SCHEMA_VERSION}; migrate the source first"
        )
    before = os.lstat(path).st_size
    with SessionStore(path) as store:
        recording = store.connection.execute(
            "SELECT id FROM sessions WHERE status IN ('recording', 'interrupted') LIMIT 1"
        ).fetchone()
        if recording is not None:
            raise SessionError("cannot optimize a recording or interrupted session; finish or recover it first")
        store.connection.execute("BEGIN IMMEDIATE")
        try:
            for name in preview["missing_indexes"]:
                statement = OPTIMIZATION_INDEXES.get(name)
                if statement is None:
                    raise SessionError(f"unknown optimization index: {name}")
                store.connection.execute(statement)
            store.connection.execute("ANALYZE")
            store.connection.execute("PRAGMA optimize")
            store.connection.commit()
        except Exception:
            store.connection.rollback()
            raise
    result = optimization_status(path)
    result.update(
        {
            "apply": True,
            "created_indexes": preview["missing_indexes"],
            "recommended": False,
            "database_bytes_before": before,
            "database_bytes_after": os.lstat(path).st_size,
        }
    )
    return result


def compact_session(source: str, destination: str) -> Dict[str, Any]:
    """Create a verified, compact copy without mutating the source database."""

    source_path = Path(os.path.abspath(str(Path(source).expanduser())))
    destination_path = Path(os.path.abspath(str(Path(destination).expanduser())))
    if source_path == destination_path:
        raise SessionError("compaction destination must differ from the source")
    # SQLite can create/remove these names automatically. Even a currently
    # nonexistent source companion is not a suitable derivative destination.
    if destination_path.name.lower().endswith(("-wal", "-shm", "-journal")):
        raise SessionError("compaction output must not use a SQLite companion filename")
    _require_new_import_destination(destination_path)
    destination_path.parent.mkdir(parents=True, exist_ok=True)
    source_identity = os.lstat(source_path)
    with tempfile.TemporaryDirectory(prefix=".wirescope-compact-", dir=destination_path.parent) as stage:
        temporary = Path(stage) / "candidate.wsdb"
        migration = migrate_session(str(source_path), str(temporary))
        with SessionStore(str(temporary)) as store:
            unfinished = int(
                store.connection.execute(
                    "SELECT COUNT(*) FROM sessions WHERE status IN ('recording', 'interrupted')"
                ).fetchone()[0]
            )
            if unfinished:
                raise SessionError("cannot compact a recording or interrupted session; finish or recover it first")
            store.connection.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            store.connection.execute("PRAGMA journal_mode=DELETE")
            # Newer SQLite engines count VACUUM's internal temporary database
            # as an attachment. Grant one slot only on the private copy and
            # only for this fixed statement; ordinary connections keep zero.
            setlimit = getattr(store.connection, "setlimit", None)
            category = getattr(sqlite3, "SQLITE_LIMIT_ATTACHED", 7)
            previous = setlimit(category, 1) if setlimit is not None else None
            try:
                store.connection.execute("VACUUM")
            finally:
                if setlimit is not None and previous is not None:
                    setlimit(category, previous)
            store.connection.execute("ANALYZE")
            store.connection.execute("PRAGMA optimize")
            store.commit()
        verification = verify_session(str(temporary))
        if not verification["passed"]:
            raise SessionError("compacted session failed verification")
        # migrate_session verified its input during backup; compaction may take
        # longer. Revalidate durable content and identity immediately before
        # publication, rather than reporting an unchecked source_unchanged.
        content = _sqlite_content_state(source_path)
        current = os.lstat(source_path)
        if ((current.st_dev, current.st_ino) != (source_identity.st_dev, source_identity.st_ino)
                or _sqlite_content_fingerprint(content) != migration["source_snapshot_sha256"]):
            raise SessionError("source changed during compaction; no derivative published")
        source_bytes = content["database"][1]
        destination_bytes = temporary.stat().st_size
        # Shared no-replace publisher verifies a closed private DELETE-mode
        # candidate, fsyncs, and rechecks destination identity and companions.
        _publish_import_database(temporary, destination_path, None)
        return {
            "schema_version": SESSION_COMPACTION_SCHEMA_VERSION,
            "kind": "wirescope-session-compaction",
            "source": str(source_path),
            "destination": str(destination_path),
            "source_unchanged": True,
            "source_bytes": source_bytes,
            "destination_bytes": destination_bytes,
            "saved_bytes": max(0, source_bytes - destination_bytes),
            "verification": verification,
            "migration": migration,
        }


def diagnose_session(path: str, *, session_id: Optional[str] = None) -> Dict[str, Any]:
    """Return an evidence-aware investigation readiness report without mutating the session."""

    verification = verify_session(path)
    checks: List[Dict[str, Any]] = []
    actions: List[Dict[str, Any]] = []

    def add_check(identifier: str, title: str, status: str, detail: str) -> None:
        checks.append({"id": identifier, "title": title, "status": status, "detail": detail})

    add_check(
        "integrity",
        "Session integrity",
        "pass" if verification["passed"] else "error",
        "All verification checks passed."
        if verification["passed"]
        else "One or more schema, evidence, permission, or hash-chain checks failed.",
    )
    if not verification["passed"]:
        actions.append(_action("verify", "Inspect failed integrity checks.", ["wirescope", "session", "verify", path, "--json"]))

        return {
            "schema_version": SESSION_HEALTH_SCHEMA_VERSION,
            "kind": "wirescope-session-health",
            "wirescope_version": __version__,
            "path": str(Path(path)),
            "session_id": None,
            "state": "error",
            "checks": checks,
            "coverage": [],
            "actions": actions,
            "verification": {
                "passed": False,
                "failed_checks": [item["name"] for item in verification["checks"] if not item["passed"]],
            },
        }

    with SessionStore(path, read_only=True) as store:
        active = store._require_session_id(session_id)
        session = store.connection.execute("SELECT status FROM sessions WHERE id=?", (active,)).fetchone()
        if session is None:
            raise SessionError(f"session not found: {active}")
        if store.schema_version < SESSION_SCHEMA_VERSION:
            add_check(
                "schema",
                "Writable session schema",
                "action-required",
                f"Schema {store.schema_version} is read-only; current schema is {SESSION_SCHEMA_VERSION}.",
            )
            actions.append(
                _action(
                    "migrate",
                    "Create a writable schema-v3 derivative.",
                    ["wirescope", "session", "migrate", path, "-o", f"{path}.v3.wsdb"],
                )
            )
        else:
            add_check("schema", "Writable session schema", "pass", "Schema v3 is current and writable.")

        status = str(session["status"] or "unknown")
        if status == "interrupted":
            add_check("lifecycle", "Recording lifecycle", "action-required", "The recording ended without a clean checkpoint.")
            actions.append(
                _action(
                    "recover",
                    "Create a verified recovery derivative.",
                    ["wirescope", "session", "recover", path, "-o", f"{path}.recovered.wsdb"],
                )
            )
        else:
            add_check("lifecycle", "Recording lifecycle", "pass", f"Recording status is {status}.")

        event_count = int(
            store.connection.execute("SELECT COUNT(*) FROM events WHERE session_id=?", (active,)).fetchone()[0]
        )
        entity_count = int(
            store.connection.execute("SELECT COUNT(*) FROM entities WHERE session_id=?", (active,)).fetchone()[0]
        )
        relation_count = int(
            store.connection.execute("SELECT COUNT(*) FROM relations WHERE session_id=?", (active,)).fetchone()[0]
        )
        finding_count = int(
            store.connection.execute("SELECT COUNT(*) FROM findings WHERE session_id=?", (active,)).fetchone()[0]
        )
        add_check(
            "events",
            "Recorded evidence",
            "pass" if event_count else "action-required",
            f"{event_count} events are available." if event_count else "The selected recording contains no events.",
        )
        if not event_count:
            actions.append(_action("record", "Capture a new system session.", ["wirescope", "session", "record", "-o", "investigation.wsdb"]))
        if entity_count > 1 and relation_count == 0 and store.schema_version == SESSION_SCHEMA_VERSION:
            add_check("correlation", "Cross-sensor correlation", "action-required", "Entities exist but no relations were derived.")
            actions.append(_action("correlate", "Build deterministic cross-sensor relations.", ["wirescope", "session", "correlate", path]))
        else:
            add_check("correlation", "Cross-sensor correlation", "pass", f"{relation_count} relations connect {entity_count} entities.")
        if finding_count == 0 and event_count and store.schema_version == SESSION_SCHEMA_VERSION:
            add_check("rules", "Deterministic analysis", "advisory", "No findings are stored; rule packs may not have been run.")
            actions.append(_action("analyze", "Run the default reviewed core rules.", ["wirescope", "session", "analyze", path]))
        else:
            add_check("rules", "Deterministic analysis", "pass", f"{finding_count} findings are stored.")

        coverage = []
        for identifier, title, entity_types, remediation in _COVERAGE:
            placeholders = ",".join("?" for _item in entity_types)
            entity_matches = int(
                store.connection.execute(
                    f"SELECT COUNT(*) FROM entities WHERE session_id=? AND entity_type IN ({placeholders})",
                    (active, *entity_types),
                ).fetchone()[0]
            )
            if identifier == "process":
                event_matches = _typed_event_count(store, active, (), (), ("process",))
            elif identifier == "dns":
                event_matches = _typed_event_count(store, active, (), ("dns.", "network.dns"), ())
            elif identifier == "route":
                event_matches = _typed_event_count(store, active, (), ("network.routes", "network.interfaces"), ())
            elif identifier == "tunnel":
                event_matches = _typed_event_count(store, active, (), ("network.vpn", "network.tunnel"), ())
            elif identifier == "browser":
                event_matches = _typed_event_count(
                    store,
                    active,
                    ("http.request", "http.response", "proxy.request"),
                    ("browser.",),
                    (),
                )
            elif identifier == "tls":
                event_matches = _typed_event_count(store, active, (), ("tls.", "network.tls"), ())
            elif identifier == "quic":
                event_matches = _typed_event_count(store, active, (), ("network.quic",), ())
            else:
                event_matches = 0
            observed = entity_matches > 0 or event_matches > 0
            coverage.append(
                {
                    "id": identifier,
                    "title": title,
                    "status": "observed" if observed else "not-observed",
                    "observations": entity_matches + event_matches,
                    "remediation": None if observed else remediation,
                }
            )

    optimization = optimization_status(path)
    if optimization["session_schema_version"] < SESSION_SCHEMA_VERSION:
        add_check("optimization", "Large-session indexes", "advisory", "Optimization is available only on a migrated copy.")
    elif optimization["recommended"]:
        add_check(
            "optimization",
            "Large-session indexes",
            "advisory",
            f"{len(optimization['missing_indexes'])} optional indexes or planner statistics are missing.",
        )
        actions.append(_action("optimize", "Preview safe query optimizations.", ["wirescope", "session", "optimize", path]))
    else:
        add_check("optimization", "Large-session indexes", "pass", "Recommended indexes and planner statistics are present.")

    statuses = {item["status"] for item in checks}
    if "error" in statuses:
        state = "error"
    elif "action-required" in statuses:
        state = "action-required"
    elif "advisory" in statuses:
        state = "ready-with-advisories"
    else:
        state = "ready"
    return {
        "schema_version": SESSION_HEALTH_SCHEMA_VERSION,
        "kind": "wirescope-session-health",
        "wirescope_version": __version__,
        "path": str(Path(path)),
        "session_id": active,
        "state": state,
        "checks": checks,
        "coverage": coverage,
        "actions": actions,
        "verification": {
            "passed": verification["passed"],
            "failed_checks": [item["name"] for item in verification["checks"] if not item["passed"]],
        },
    }
