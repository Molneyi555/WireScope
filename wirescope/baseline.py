from __future__ import annotations

import hashlib
import html
import json
import math
import os
import stat
import statistics
from collections import Counter
from datetime import datetime, timezone
from fractions import Fraction
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from .policy_json import encoded_policy_size
from .artifacts import atomic_write_text
from .session import SessionError, SessionStore, _hash_file


BASELINE_SCHEMA_VERSION = 2
LEGACY_BASELINE_SCHEMA_VERSION = 1
COMPARISON_SCHEMA_VERSION = 2
TREND_RESULT_SCHEMA_VERSION = 2
DEFAULT_RELATIVE_THRESHOLD = 0.10
DEFAULT_MAD_MULTIPLIER = 3.0
MAX_BASELINE_BYTES = 8 * 1024 * 1024
MAX_BASELINE_SAMPLES = 1000
MAX_SNAPSHOT_EVENTS = 2_000_000
MAX_SNAPSHOT_ROWS = 2_500_000
MAX_SESSION_RECORDINGS = 10_000
MAX_SNAPSHOT_JSON_BYTES = 256 * 1024 * 1024
MAX_SET_VALUES = 100_000
MAX_RULE_PACK_VERSIONS = 1000
MAX_SAMPLE_ANNOTATIONS = 32
MAX_ANNOTATION_KEY_CHARS = 64
MAX_ANNOTATION_VALUE_CHARS = 256
BASELINE_METRIC_NAMES = {
    "session_duration_ms",
    "event_count",
    "request_count",
    "transfer_bytes",
    "failure_count",
    "connection_churn",
    "listener_count",
    "finding_count",
    "critical_finding_count",
    "error_finding_count",
    "request_duration_p90_ms",
    "ttfb_p90_ms",
}
LEGACY_BASELINE_SET_NAMES = {
    "domains",
    "protocols",
    "ports",
    "resolvers",
    "routes",
    "tunnels",
    "interfaces",
    "relation_types",
    "relations",
}
BASELINE_SET_NAMES = LEGACY_BASELINE_SET_NAMES | {
    "topology",
    "dns_answers",
    "tls_alpn",
    "finding_ids",
}


class BaselineError(ValueError):
    """Raised when a baseline or comparison contract is invalid."""


def _plain_cohort_name(value: str) -> bool:
    return all(character.isalnum() or character in "._- " for character in value)


def _normalize_annotations(value: Optional[Dict[str, str]]) -> Dict[str, str]:
    if value is None:
        return {}
    if not isinstance(value, dict) or len(value) > MAX_SAMPLE_ANNOTATIONS:
        raise BaselineError(f"sample annotations must be an object with at most {MAX_SAMPLE_ANNOTATIONS} entries")
    result: Dict[str, str] = {}
    for key, item in value.items():
        if (
            not isinstance(key, str)
            or not key
            or len(key) > MAX_ANNOTATION_KEY_CHARS
            or not all(character.isalnum() or character in "._-" for character in key)
        ):
            raise BaselineError("annotation keys must be bounded plain identifiers")
        if not isinstance(item, str) or not item or len(item) > MAX_ANNOTATION_VALUE_CHARS:
            raise BaselineError("annotation values must be bounded non-empty strings")
        result[key] = item
    return {key: result[key] for key in sorted(result)}


def _validate_transfer_contract(value: Dict[str, Any]) -> None:
    if "transfer_evidence_version" in value and (
        type(value["transfer_evidence_version"]) is not int or value["transfer_evidence_version"] != 1
    ):
        raise BaselineError("unsupported transfer evidence version")


def _uses_decimal_stats(value: Dict[str, Any]) -> bool:
    # Absence denotes the original binary-float algorithm; no implicit upgrade.
    if "baseline_math_version" not in value:
        return False
    version = value["baseline_math_version"]
    if type(version) is not int or version != 1:
        raise BaselineError("unsupported baseline math version")
    return True


def _validate_snapshot(value: Any) -> Dict[str, Any]:
    required = {
        "fingerprint",
        "schema_version",
        "session_id",
        "capability_profile",
        "capability_signature",
        "rule_pack_versions",
        "metrics",
        "sets",
    }
    if not isinstance(value, dict) or not required.issubset(value):
        raise BaselineError("cohort sample snapshot has an invalid shape")
    unknown = set(value) - required - {"importer_versions", "observed_at", "annotations", "transfer_evidence_version", "baseline_math_version"}
    if unknown:
        raise BaselineError("cohort sample snapshot has unknown fields")
    _validate_transfer_contract(value)
    _uses_decimal_stats(value)
    fingerprint = value["fingerprint"]
    signature = value["capability_signature"]
    if not isinstance(fingerprint, str) or len(fingerprint) != 64 or any(
        character not in "0123456789abcdef" for character in fingerprint
    ):
        raise BaselineError("cohort snapshot fingerprint is invalid")
    if not isinstance(signature, str) or len(signature) != 64 or any(
        character not in "0123456789abcdef" for character in signature
    ):
        raise BaselineError("cohort snapshot capability signature is invalid")
    if not isinstance(value["capability_profile"], dict):
        raise BaselineError("cohort snapshot capability profile must be an object")
    if hashlib.sha256(_canonical(value["capability_profile"]).encode()).hexdigest() != signature:
        raise BaselineError("cohort snapshot capability signature does not match its content")
    if (not isinstance(value["schema_version"], int) or isinstance(value["schema_version"], bool)
            or value["schema_version"] < 1):
        raise BaselineError("cohort snapshot schema version is invalid")
    if not isinstance(value["session_id"], str) or not value["session_id"]:
        raise BaselineError("cohort snapshot session id is invalid")
    if "observed_at" in value and (
        not isinstance(value["observed_at"], str) or _timestamp_ms(value["observed_at"]) is None
    ):
        raise BaselineError("cohort snapshot observed_at timestamp is invalid")
    _normalize_annotations(value.get("annotations"))
    if not isinstance(value["metrics"], dict) or not isinstance(value["sets"], dict):
        raise BaselineError("cohort snapshot metrics or sets are invalid")
    if set(value["metrics"]) - BASELINE_METRIC_NAMES:
        raise BaselineError("cohort snapshot includes unknown metrics")
    for item in value["metrics"].values():
        number = _numeric(item)
        if item is not None and (number is None or number < 0):
            raise BaselineError("cohort snapshot metrics must be finite non-negative numbers or null")
    if set(value["sets"]) - BASELINE_SET_NAMES:
        raise BaselineError("cohort snapshot includes unknown sets")
    for collection in value["sets"].values():
        if (not isinstance(collection, list) or len(collection) > MAX_SET_VALUES
                or not all(isinstance(item, str) for item in collection)):
            raise BaselineError("cohort snapshot sets must contain bounded string arrays")
    for collection in (value["rule_pack_versions"], value.get("importer_versions", [])):
        if (not isinstance(collection, list) or len(collection) > MAX_RULE_PACK_VERSIONS
                or not all(isinstance(item, str) and item.count("@") == 1
                           and all(item.split("@", 1)) for item in collection)
                or len(set(collection)) != len(collection)):
            raise BaselineError("cohort snapshot compatibility versions are invalid")
    return value


def _reject_duplicate_pairs(pairs: Sequence[Tuple[str, Any]]) -> Dict[str, Any]:
    result: Dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise BaselineError(f"baseline JSON contains duplicate field: {key}")
        result[key] = value
    return result


def _reject_json_constant(value: str) -> Any:
    raise BaselineError(f"invalid numeric constant: {value}")


def _strict_stored_json(raw: Any, label: str) -> Any:
    if not isinstance(raw, str):
        raise BaselineError(f"{label} is not stored as JSON text")
    try:
        value = json.loads(
            raw,
            object_pairs_hook=_reject_duplicate_pairs,
            parse_constant=_reject_json_constant,
        )
    except json.JSONDecodeError as exc:
        raise BaselineError(f"{label} contains invalid JSON: {exc.msg}") from exc
    except RecursionError as exc:
        raise BaselineError(f"{label} JSON nesting is too deep") from exc
    pending = [value]
    while pending:
        item = pending.pop()
        if isinstance(item, float) and not math.isfinite(item):
            raise BaselineError(f"{label} contains a non-finite JSON number")
        if isinstance(item, dict):
            pending.extend(item.values())
        elif isinstance(item, list):
            pending.extend(item)
    return value


def _strict_stored_object(raw: Any, label: str) -> Dict[str, Any]:
    value = _strict_stored_json(raw, label)
    if not isinstance(value, dict):
        raise BaselineError(f"{label} must contain a JSON object")
    return value


def _canonical(value: Any) -> str:
    try:
        rendered = json.dumps(
            value,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        )
        rendered.encode("utf-8")
        return rendered
    except (TypeError, ValueError, RecursionError, UnicodeEncodeError) as exc:
        raise BaselineError(f"value is not canonical finite UTF-8 JSON: {exc}") from exc


def _file_fingerprint(path: Path) -> str:
    try:
        return _hash_file(path)[0]
    except (OSError, SessionError) as exc:
        raise BaselineError(f"cannot fingerprint session: {path}: {exc}") from exc


def _require_stable_session_file(path: Path) -> None:
    """Reject a live or structurally unsafe SQLite source.

    A hash of the main database does not identify committed frames that still
    live in a WAL.  Baselines therefore require a closed/checkpointed artifact
    and recheck this invariant around the read transaction.
    """

    for suffix in ("-wal", "-shm", "-journal"):
        sidecar = Path(f"{path}{suffix}")
        try:
            info = os.lstat(sidecar)
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise BaselineError(f"cannot inspect SQLite sidecar: {sidecar}: {exc}") from exc
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            raise BaselineError(f"invalid SQLite sidecar: {sidecar}")
        if suffix in ("-wal", "-journal") and info.st_size:
            raise BaselineError(
                f"session has an active SQLite {suffix[1:]} sidecar; close/checkpoint it first: {path}"
            )


def _timestamp_ms(value: Any) -> Optional[float]:
    if not isinstance(value, str) or not value:
        return None
    try:
        normalized = value[:-1] + "+00:00" if value.endswith("Z") else value
        parsed = datetime.fromisoformat(normalized)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.timestamp() * 1000
    except (ValueError, OverflowError, OSError):
        return None


def _numeric(value: Any) -> Optional[float]:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        number = float(value)
    except (OverflowError, ValueError):
        return None
    if not math.isfinite(number):
        return None
    return number


def _bounded_add(values: Set[str], value: Any, category: str) -> None:
    values.add(str(value))
    if len(values) > MAX_SET_VALUES:
        raise BaselineError(f"session {category} exceeds the {MAX_SET_VALUES}-value baseline limit")


def _percentile(values: Sequence[float], percentile: float) -> float:
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    index = (len(ordered) - 1) * percentile
    lower = math.floor(index)
    upper = math.ceil(index)
    if lower == upper:
        return ordered[lower]
    fraction = index - lower
    return ordered[lower] + (ordered[upper] - ordered[lower]) * fraction


def _exact_quantile_sorted(ordered: Sequence[Any], numerator: int, denominator: int) -> Fraction:
    # Type-7 linear interpolation. Convert only the two order statistics:
    # a request snapshot can contain millions of timings.
    lower, remainder = divmod((len(ordered) - 1) * numerator, denominator)
    endpoint = ordered[lower]
    first = endpoint if isinstance(endpoint, Fraction) else Fraction(str(endpoint))
    if not remainder:
        return first
    endpoint = ordered[lower + 1]
    second = endpoint if isinstance(endpoint, Fraction) else Fraction(str(endpoint))
    return first + (second - first) * Fraction(remainder, denominator)


def _decimal_metric_stats(values: Sequence[float], total_samples: int) -> Dict[str, Any]:
    # The cohort is bounded to 1000 samples. Keep the unrounded median for MAD.
    ordered = [Fraction(str(item)) for item in sorted(values)]
    median = _exact_quantile_sorted(ordered, 1, 2)
    deviations = sorted(abs(item - median) for item in ordered)
    exact = {"minimum": ordered[0], "maximum": ordered[-1], "median": median,
             "p90": _exact_quantile_sorted(ordered, 9, 10),
             "mad": _exact_quantile_sorted(deviations, 1, 2)}
    # Six decimal places, ties to even in decimal space, then JSON number.
    return {**{key: float(round(number, 6)) for key, number in exact.items()},
            "sample_count": len(ordered), "missing_count": total_samples - len(ordered)}


def _metric_stats(values: Sequence[float], total_samples: int) -> Dict[str, Any]:
    ordered = sorted(float(item) for item in values)
    median = statistics.median(ordered)
    absolute_deviations = [abs(item - median) for item in ordered]
    return {
        "median": round(float(median), 6),
        "p90": round(float(_percentile(ordered, 0.90)), 6),
        "mad": round(float(statistics.median(absolute_deviations)), 6),
        "sample_count": len(ordered),
        "missing_count": total_samples - len(ordered),
        "minimum": round(min(ordered), 6),
        "maximum": round(max(ordered), 6),
    }


def _request_payload(event_type: str, payload: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    request = payload.get("request")
    if isinstance(request, dict):
        return request
    if event_type.startswith("browser.Network"):
        params = payload.get("params")
        if isinstance(params, dict) and isinstance(params.get("request"), dict):
            return params["request"]
    return None


def _snapshot_event_scan(
    connection: Any, active: str, event_count: int,
    first_sequence: Any, last_sequence: Any,
) -> Tuple[str, Tuple[Any, ...]]:
    """Use a bounded rowid range for dense recordings, otherwise the index plan.

    The default session/time index can require a temporary sort of full event
    payloads to restore sequence order. A genuine INTEGER PRIMARY KEY alias
    already has that order. Only force its range scan if the min/max span
    contains at most 1.5 times the number of active events; this prevents
    accidentally scanning a huge sparse/multi-session database.
    """
    default = ("SELECT event_type, payload_json FROM events WHERE session_id=? ORDER BY sequence", (active,))
    if event_count <= 0 or type(first_sequence) is not int or type(last_sequence) is not int:
        return default
    span = last_sequence - first_sequence + 1
    if not event_count <= span <= event_count + event_count // 2:
        return default
    # Old/readable schemas may differ. Verify the SQLite rowid alias rather
    # than assuming a column named sequence is a unique INTEGER PRIMARY KEY.
    # An INTEGER PRIMARY KEY DESC or WITHOUT ROWID table has a separate pk index.
    primary = [row for row in connection.execute("PRAGMA table_info(events)") if row[5]]
    if (len(primary) != 1 or primary[0][1] != "sequence"
            or str(primary[0][2]).upper() != "INTEGER"
            or any(row[3] == "pk" for row in connection.execute("PRAGMA index_list(events)"))):
        return default
    return (
        "SELECT event_type, payload_json FROM events NOT INDEXED "
        "WHERE session_id=? AND sequence BETWEEN ? AND ? ORDER BY sequence",
        (active, first_sequence, last_sequence),
    )


def session_snapshot(path: str, *, annotations: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    return _session_snapshot(path, annotations=annotations, decimal_stats=True)


def _session_snapshot(
    path: str, *, annotations: Optional[Dict[str, str]] = None, decimal_stats: bool
) -> Dict[str, Any]:
    source = Path(path)
    _require_stable_session_file(source)
    with SessionStore(str(source), read_only=True) as store:
        store.connection.execute("BEGIN")
        _require_stable_session_file(source)
        fingerprint = _file_fingerprint(source)
        session_count = int(store.connection.execute("SELECT COUNT(*) FROM sessions").fetchone()[0])
        if session_count == 0:
            raise BaselineError(f"session has no recordings: {path}")
        if session_count > MAX_SESSION_RECORDINGS:
            raise BaselineError(
                f"session contains more than {MAX_SESSION_RECORDINGS} recordings"
            )
        session_rows = store.connection.execute("SELECT * FROM sessions ORDER BY id").fetchall()
        timestamped_rows = []
        for row in session_rows:
            started_ms = _timestamp_ms(row["started_at"])
            if started_ms is None:
                raise BaselineError(f"session has an invalid start timestamp: {path}")
            timestamped_rows.append((started_ms, str(row["id"]), row))
        session_row = max(timestamped_rows, key=lambda item: (item[0], item[1]))[2]
        session = {
            **{key: session_row[key] for key in session_row.keys() if key not in ("host_json", "config_json", "summary_json")},
            "host": _strict_stored_object(session_row["host_json"], "session host metadata"),
            "config": _strict_stored_object(session_row["config_json"], "session configuration"),
            "summary": _strict_stored_object(session_row["summary_json"], "session summary"),
        }
        active = str(session["id"])
        started = _timestamp_ms(session.get("started_at"))
        ended = _timestamp_ms(session.get("ended_at"))
        if started is not None and ended is not None and ended < started:
            raise BaselineError(f"session has an end timestamp before its start: {path}")
        duration_ms = ended - started if started is not None and ended is not None else None

        counted_tables = ["entities", "relations", "findings"]
        if store.schema_version >= 2:
            counted_tables.append("artifacts")
        row_counts = {
            table: int(
                store.connection.execute(
                    f'SELECT COUNT(*) FROM "{table}" WHERE session_id=?', (active,)
                ).fetchone()[0]
            )
            for table in counted_tables
        }
        event_stats = store.connection.execute(
            "SELECT COUNT(*), MIN(sequence), MAX(sequence) FROM events WHERE session_id=?", (active,)
        ).fetchone()
        event_count = int(event_stats[0])
        row_counts["events"] = event_count
        if event_count > MAX_SNAPSHOT_EVENTS:
            raise BaselineError(f"session exceeds the {MAX_SNAPSHOT_EVENTS}-event baseline limit")
        if sum(row_counts.values()) > MAX_SNAPSHOT_ROWS:
            raise BaselineError(f"session exceeds the {MAX_SNAPSHOT_ROWS}-row baseline limit")
        json_columns = [
            ("events", "payload_json"),
            ("entities", "attributes_json"),
            ("relations", "evidence_json"),
            ("findings", "evidence_json"),
        ]
        if store.schema_version >= 2:
            json_columns.append(("findings", "limitations_json"))
        json_bytes = sum(
            int(
                store.connection.execute(
                    f'SELECT COALESCE(SUM(LENGTH(CAST("{column}" AS BLOB))), 0) FROM "{table}" WHERE session_id=?',
                    (active,),
                ).fetchone()[0]
            )
            for table, column in json_columns
        )
        json_bytes += sum(
            int(
                store.connection.execute(
                    f'SELECT COALESCE(LENGTH(CAST("{column}" AS BLOB)), 0) FROM sessions WHERE id=?',
                    (active,),
                ).fetchone()[0]
            )
            for column in ("host_json", "config_json", "summary_json")
        )
        if json_bytes > MAX_SNAPSHOT_JSON_BYTES:
            raise BaselineError(
                f"session JSON evidence exceeds the {MAX_SNAPSHOT_JSON_BYTES}-byte baseline limit"
            )

        request_count = 0
        transfer_total = 0
        duration_values: List[float] = []
        ttfb_values: List[float] = []
        failures = 0
        transfer_observed = 0
        generic_transfer_rows = 0
        failure_observed = 0
        protocols: Set[str] = set()
        ports: Set[str] = set()
        resolvers: Set[str] = set()
        routes: Set[str] = set()
        tunnels: Set[str] = set()
        interfaces: Set[str] = set()
        churn = 0
        event_sql, event_args = _snapshot_event_scan(
            store.connection, active, event_count, event_stats[1], event_stats[2]
        )
        for row in store.connection.execute(event_sql, event_args):
            event_type = str(row["event_type"])
            payload = _strict_stored_object(row["payload_json"], "event payload")
            if event_type in ("connection.opened", "connection.closed"):
                churn += 1
                connection = payload.get("connection") if isinstance(payload, dict) else None
                if isinstance(connection, dict):
                    remote = connection.get("remote")
                    if isinstance(remote, dict) and remote.get("port") not in (None, ""):
                        _bounded_add(ports, remote["port"], "ports")
                    connection_path = str(connection.get("path") or "")
                    if any(token in connection_path.lower() for token in ("vpn", "tun", "utun")):
                        _bounded_add(tunnels, connection_path, "tunnels")
            if event_type.startswith("network.dns") and isinstance(payload, dict):
                value = payload.get("value")
                for resolver in value if isinstance(value, list) else []:
                    if isinstance(resolver, dict):
                        nameservers = resolver.get("nameservers", [])
                        for server in nameservers if isinstance(nameservers, list) else []:
                            _bounded_add(resolvers, server, "resolvers")
            if event_type.startswith("network.routes") and isinstance(payload, dict):
                value = payload.get("value")
                for route in value if isinstance(value, list) else []:
                    if isinstance(route, dict):
                        _bounded_add(
                            routes,
                            "|".join(
                                str(route.get(key) or "")
                                for key in ("destination", "gateway", "interface")
                            ),
                            "routes",
                        )
            if event_type.startswith("network.interfaces") and isinstance(payload, dict):
                value = payload.get("value")
                for interface in value if isinstance(value, list) else []:
                    if isinstance(interface, dict):
                        name = interface.get("name") or interface.get("interface") or interface.get("device")
                        if name:
                            _bounded_add(interfaces, name, "interfaces")
            request = _request_payload(event_type, payload)
            if request is None:
                continue
            request_count += 1
            # The display field may be a partial subtotal or a compatibility zero.
            # Explicit null evidence is different from a measured zero-byte response.
            if "har_transfer_basis" in request or "har_reported_transfer_bytes" in request:
                transfer = (_numeric(request.get("har_reported_transfer_bytes"))
                            if request.get("har_transfer_basis") in ("chromium-transfer-size", "har-components")
                            else None)
            elif "cdp_reported_transfer_bytes" in request or "cdp_state" in request:
                transfer = _numeric(request.get("cdp_reported_transfer_bytes"))
            else:
                transfer = _numeric(request.get("transfer_bytes"))
                generic_transfer_rows += 1
            if transfer is not None:
                if transfer < 0:
                    raise BaselineError("request transfer_bytes must not be negative")
                # Snapshot statistics use binary64. Do not silently round a
                # large integer across a byte-budget boundary or sum fractions.
                if transfer.is_integer() and transfer <= 2**53 - 1:
                    transfer_total += int(transfer)
                    transfer_observed += 1
            request_duration = _numeric(request.get("duration_ms"))
            if request_duration is not None:
                if request_duration < 0:
                    raise BaselineError("request duration_ms must not be negative")
                duration_values.append(request_duration)
            timing = request.get("timing")
            if isinstance(timing, dict):
                ttfb = _numeric(timing.get("ttfb_ms"))
                if ttfb is not None:
                    if ttfb < 0:
                        raise BaselineError("request ttfb_ms must not be negative")
                    ttfb_values.append(ttfb)
            status = _numeric(request.get("status"))
            failed_value = request.get("failed")
            if isinstance(failed_value, bool) or status is not None:
                failure_observed += 1
                failures += int(failed_value is True or (status is not None and status >= 400))
            protocol = request.get("protocol")
            if protocol:
                _bounded_add(protocols, protocol, "protocols")
            remote_port = request.get("remote_port")
            if remote_port not in (None, ""):
                _bounded_add(ports, remote_port, "ports")

        domains: Set[str] = set()
        for row in store.connection.execute(
            "SELECT entity_key FROM entities WHERE session_id=? AND entity_type='domain' ORDER BY entity_key",
            (active,),
        ):
            _bounded_add(domains, row[0], "domains")
        listener_count = 0
        for row in store.connection.execute(
            "SELECT attributes_json FROM entities WHERE session_id=? AND entity_type='connection'",
            (active,),
        ):
            attributes = _strict_stored_object(row[0], "entity attributes")
            if str(attributes.get("state") or "").upper() in ("LISTEN", "LISTENING"):
                listener_count += 1
        finding_counts = Counter(
            str(row[0])
            for row in store.connection.execute(
                "SELECT severity FROM findings WHERE session_id=? ORDER BY severity", (active,)
            )
        )
        if store.schema_version >= 2:
            finding_ids = {
                f"{row['pack_id'] or 'unknown'}@{row['pack_version'] or 'unknown'}:{row['rule_id']}"
                for row in store.connection.execute(
                    "SELECT pack_id, pack_version, rule_id FROM findings WHERE session_id=? ORDER BY rule_id",
                    (active,),
                )
            }
        else:
            finding_ids = {
                str(row[0])
                for row in store.connection.execute(
                    "SELECT rule_id FROM findings WHERE session_id=? ORDER BY rule_id", (active,)
                )
            }
        relation_values = []
        for row in store.connection.execute(
            "SELECT relation_type, source_id, target_id FROM relations WHERE session_id=? ORDER BY relation_type, source_id, target_id",
            (active,),
        ):
            relation_values.append(
                (
                    str(row["relation_type"]),
                    str(row["source_id"]),
                    str(row["target_id"]),
                )
            )
            if len(relation_values) > MAX_SET_VALUES:
                raise BaselineError(
                    f"session relations exceeds the {MAX_SET_VALUES}-value baseline limit"
                )
        relation_types = {item[0] for item in relation_values}
        dns_answers = {
            f"{row['domain']}|{row['address']}"
            for row in store.connection.execute(
                """SELECT d.entity_key AS domain, i.entity_key AS address
                   FROM relations r JOIN entities d ON d.id=r.source_id JOIN entities i ON i.id=r.target_id
                   WHERE r.session_id=? AND r.relation_type='DNS_RESOLVED_TO_IP'
                     AND d.entity_type='domain' AND i.entity_type='ip'
                   ORDER BY d.entity_key, i.entity_key""",
                (active,),
            )
        }
        tls_alpn: Set[str] = set()
        for row in store.connection.execute(
            "SELECT attributes_json FROM entities WHERE session_id=? AND entity_type='tls'",
            (active,),
        ):
            attributes = _strict_stored_object(row[0], "TLS entity attributes")
            value = "|".join(
                str(attributes.get(key) or "") for key in ("protocol", "cipher", "alpn", "negotiatedProtocol")
            )
            if value.strip("|"):
                _bounded_add(tls_alpn, value, "tls_alpn")
        importer_versions = set()
        if store.schema_version >= 2:
            for row in store.connection.execute(
                "SELECT source_type, metadata_json FROM artifacts WHERE session_id=? ORDER BY id", (active,)
            ):
                metadata = _strict_stored_object(row["metadata_json"], "artifact metadata")
                raw_importer = metadata.get("importer")
                importer: Dict[str, Any] = raw_importer if isinstance(raw_importer, dict) else {}
                identifier = str(importer.get("id") or row["source_type"])
                version = str(importer.get("version") or "legacy")
                importer_versions.add(f"{identifier}@{version}")
        applied_row = store.connection.execute(
            "SELECT value_json FROM metadata WHERE key=?",
            (f"rule_pack_versions:{active}",),
        ).fetchone()
        if applied_row is not None:
            applied_versions = _strict_stored_json(
                applied_row["value_json"], "rule-pack analysis metadata"
            )
            if (
                not isinstance(applied_versions, list)
                or len(applied_versions) > MAX_RULE_PACK_VERSIONS
                or not all(
                    isinstance(item, str)
                    and item.count("@") == 1
                    and all(item_part for item_part in item.split("@", 1))
                    for item in applied_versions
                )
                or len(applied_versions) != len(set(applied_versions))
            ):
                raise BaselineError("rule-pack analysis metadata must be a unique string array")
            pack_versions = sorted(applied_versions)
        elif store.schema_version >= 2:
            pack_versions = sorted(
                {
                    f"{row[0]}@{row[1]}"
                    for row in store.connection.execute(
                        """SELECT pack_id, pack_version FROM findings
                           WHERE session_id=? AND pack_id IS NOT NULL AND pack_id <> ''
                             AND pack_version IS NOT NULL AND pack_version <> ''
                           ORDER BY pack_id, pack_version""",
                        (active,),
                    )
                }
            )
        else:
            pack_versions = []
        config = session.get("config")
        if not isinstance(config, dict):
            raise BaselineError("session config must be a JSON object")
        capabilities = config.get("capabilities", {})
        if not isinstance(capabilities, dict):
            raise BaselineError("session capabilities must be a JSON object")
        capability_signature = hashlib.sha256(_canonical(capabilities).encode()).hexdigest()
        finding_count = int(
            store.connection.execute("SELECT COUNT(*) FROM findings WHERE session_id=?", (active,)).fetchone()[0]
        )
        # Old HAR imports may only carry the display field. Their response size
        # provenance cannot be reconstructed from a normalized subtotal.
        legacy_har_size = generic_transfer_rows and any(
            item.partition("@")[0] == "har" for item in importer_versions
        )
        def request_p90(values: Sequence[float]) -> Optional[float]:
            if not request_count or len(values) != request_count:
                return None
            if decimal_stats:
                return float(_exact_quantile_sorted(sorted(values), 9, 10))
            return _percentile(values, 0.90)

        metrics: Dict[str, Optional[float]] = {
            "session_duration_ms": round(duration_ms, 6) if duration_ms is not None else None,
            "event_count": float(event_count),
            "request_count": float(request_count),
            "transfer_bytes": (float(transfer_total) if transfer_observed == request_count
                               and transfer_total <= 2**53 - 1 and not legacy_har_size else None),
            "failure_count": float(failures) if failure_observed == request_count else (0.0 if request_count == 0 else None),
            "connection_churn": float(churn),
            "listener_count": float(listener_count),
            "finding_count": float(finding_count),
            "critical_finding_count": float(finding_counts.get("critical", 0)),
            "error_finding_count": float(finding_counts.get("error", 0)),
            "request_duration_p90_ms": request_p90(duration_values),
            "ttfb_p90_ms": request_p90(ttfb_values),
        }
        snapshot = {
            "fingerprint": fingerprint,
            "transfer_evidence_version": 1,
            "observed_at": str(session["started_at"]),
            "schema_version": store.schema_version,
            "session_id": session["id"],
            "capability_profile": capabilities,
            "capability_signature": capability_signature,
            "rule_pack_versions": pack_versions,
            "importer_versions": sorted(importer_versions),
            "metrics": metrics,
            "sets": {
                "domains": sorted(domains),
                "protocols": sorted(protocols),
                "ports": sorted(ports),
                "resolvers": sorted(resolvers),
                "routes": sorted(routes),
                "tunnels": sorted(tunnels),
                "interfaces": sorted(interfaces),
                "relation_types": sorted(relation_types),
                "relations": ["|".join(item) for item in relation_values],
                "topology": ["|".join(item) for item in relation_values],
                "dns_answers": sorted(dns_answers),
                "tls_alpn": sorted(tls_alpn),
                "finding_ids": sorted(finding_ids),
            },
        }
        if decimal_stats:
            snapshot["baseline_math_version"] = 1
        normalized_annotations = _normalize_annotations(annotations)
        if normalized_annotations:
            snapshot["annotations"] = normalized_annotations
    _require_stable_session_file(source)
    fingerprint_after = _file_fingerprint(source)
    _require_stable_session_file(source)
    if fingerprint_after != fingerprint:
        raise BaselineError(f"session changed while its baseline snapshot was being read: {path}")
    return snapshot


def _set_stats(snapshots: Sequence[Dict[str, Any]], name: str) -> Dict[str, Any]:
    # Only one sample's set and the accumulated frequency map are held at a
    # time. Repeated values in an individual sample still count once.
    frequency: Counter[str] = Counter()
    for snapshot in snapshots:
        frequency.update(set(snapshot["sets"].get(name, [])))
        if len(frequency) > MAX_SET_VALUES:
            raise BaselineError(f"baseline {name} exceeds the {MAX_SET_VALUES}-value aggregate limit")
    ordered = sorted(frequency)
    return {
        "observed": ordered,
        "stable": [item for item in ordered if frequency[item] == len(snapshots)],
        "frequency": {key: frequency[key] for key in ordered},
    }


def _aggregate_snapshots(
    snapshots: Sequence[Dict[str, Any]],
    *,
    absolute_budgets: Optional[Dict[str, float]] = None,
) -> Dict[str, Any]:
    snapshots = sorted(snapshots, key=lambda item: item["fingerprint"])
    for snapshot in snapshots:
        _validate_snapshot(snapshot)
    math_profiles = {_uses_decimal_stats(snapshot) for snapshot in snapshots}
    if len(math_profiles) != 1:
        raise BaselineError("baseline sessions must use the same baseline math version")
    decimal_stats = True in math_profiles
    stats_for = _decimal_metric_stats if decimal_stats else _metric_stats
    fingerprints = [item["fingerprint"] for item in snapshots]
    if len(set(fingerprints)) != len(fingerprints):
        raise BaselineError("baseline inputs must be distinct session artifacts")
    capability_signatures = {item["capability_signature"] for item in snapshots}
    if len(capability_signatures) != 1:
        raise BaselineError("baseline sessions must use the same capability profile")
    schema_profiles = {item["schema_version"] for item in snapshots}
    if len(schema_profiles) != 1:
        raise BaselineError("baseline sessions must use the same session schema version")
    rule_profiles = {_canonical(item["rule_pack_versions"]) for item in snapshots}
    if len(rule_profiles) != 1:
        raise BaselineError("baseline sessions must use the same rule-pack versions")
    importer_profiles = {_canonical(item.get("importer_versions", [])) for item in snapshots}
    if len(importer_profiles) != 1:
        raise BaselineError("baseline sessions must use the same importer versions")
    metric_names = sorted({key for snapshot in snapshots for key in snapshot["metrics"]})
    metrics: Dict[str, Any] = {}
    for name in metric_names:
        values = [
            value
            for snapshot in snapshots
            for value in [snapshot["metrics"].get(name)]
            if value is not None
        ]
        metrics[name] = (
            stats_for(values, len(snapshots))
            if values
            else {
                "median": None,
                "p90": None,
                "mad": None,
                "sample_count": 0,
                "missing_count": len(snapshots),
                "minimum": None,
                "maximum": None,
            }
        )
    unknown_budgets = set(absolute_budgets or {}) - set(metric_names)
    if unknown_budgets:
        raise BaselineError(f"absolute budgets reference unknown metrics: {', '.join(sorted(unknown_budgets))}")
    capability_profiles = {
        snapshot["capability_signature"]: snapshot["capability_profile"] for snapshot in snapshots
    }
    baseline = {
        "schema_version": LEGACY_BASELINE_SCHEMA_VERSION,
        "kind": "wirescope-baseline",
        "mode": "single-run" if len(snapshots) == 1 else "statistical",
        "sample_count": len(snapshots),
        "source_fingerprints": fingerprints,
        "session_schema_versions": sorted(schema_profiles),
        "rule_pack_versions": sorted(
            {version for snapshot in snapshots for version in snapshot["rule_pack_versions"]}
        ),
        "importer_versions": sorted(
            {version for snapshot in snapshots for version in snapshot.get("importer_versions", [])}
        ),
        "capability_profiles": [
            {"signature": signature, "profile": capability_profiles[signature]}
            for signature in sorted(capability_profiles)
        ],
        "metrics": metrics,
        "sets": {
            name: _set_stats(snapshots, name)
            for name in sorted({key for snapshot in snapshots for key in snapshot["sets"]})
        },
        "absolute_budgets": {
            key: float(value) for key, value in sorted((absolute_budgets or {}).items())
        },
        "comparison_defaults": {
            "relative_threshold": DEFAULT_RELATIVE_THRESHOLD,
            "mad_multiplier": DEFAULT_MAD_MULTIPLIER,
        },
    }
    if decimal_stats:
        baseline["baseline_math_version"] = 1
    if all(snapshot.get("transfer_evidence_version") == 1 for snapshot in snapshots):
        baseline["transfer_evidence_version"] = 1
    validate_baseline(baseline)
    return baseline


def build_baseline(
    sessions: Sequence[str],
    output: Optional[str] = None,
    *,
    allow_single: bool = False,
    absolute_budgets: Optional[Dict[str, float]] = None,
    annotations: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    if isinstance(sessions, (str, bytes)) or not isinstance(sessions, Sequence) or not all(
        isinstance(item, str) and item for item in sessions
    ):
        raise BaselineError("baseline sessions must be an array of non-empty paths")
    if not sessions:
        raise BaselineError("baseline build requires at least one session")
    if len(sessions) > MAX_BASELINE_SAMPLES:
        raise BaselineError(f"baseline supports at most {MAX_BASELINE_SAMPLES} sessions")
    if len(sessions) < 3 and not (allow_single and len(sessions) == 1):
        raise BaselineError("statistical baseline requires at least three sessions; use --single-run for one sample")
    if allow_single and len(sessions) != 1:
        raise BaselineError("--single-run is valid only with exactly one session")
    if allow_single and not absolute_budgets:
        raise BaselineError("single-run baseline requires at least one absolute budget")
    if not allow_single and absolute_budgets:
        raise BaselineError("absolute budgets are supported only for a single-run baseline")
    if absolute_budgets is not None and not isinstance(absolute_budgets, dict):
        raise BaselineError("absolute budgets must be an object")
    for name, limit in (absolute_budgets or {}).items():
        if not isinstance(name, str) or not name:
            raise BaselineError("absolute budget metric names must be non-empty strings")
        if _numeric(limit) is None or float(limit) < 0:
            raise BaselineError(f"absolute budget for {name} must be a finite non-negative number")
    snapshots = sorted(
        (session_snapshot(path, annotations=annotations) for path in sessions),
        key=lambda item: item["fingerprint"],
    )
    baseline = _aggregate_snapshots(snapshots, absolute_budgets=absolute_budgets)
    result = {
        **baseline,
        "schema_version": BASELINE_SCHEMA_VERSION,
        "default_cohort": "default",
        "cohorts": {"default": {"baseline": baseline, "sample_snapshots": snapshots}},
    }
    validate_baseline(result)
    if output:
        atomic_write_text(output, json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True) + "\n")
    return result


def build_cohort_baseline(
    cohorts: Dict[str, Sequence[str]],
    output: Optional[str] = None,
    *,
    allow_single: bool = False,
    absolute_budgets: Optional[Dict[str, float]] = None,
    annotations: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    if not isinstance(cohorts, dict) or not cohorts:
        raise BaselineError("baseline build requires at least one cohort")
    built: Dict[str, Dict[str, Any]] = {}
    for name in sorted(cohorts):
        if not isinstance(name, str) or not name or not _plain_cohort_name(name):
            raise BaselineError("baseline cohort names must be non-empty plain text")
        artifact = build_baseline(
            cohorts[name],
            allow_single=allow_single,
            absolute_budgets=absolute_budgets,
            annotations=annotations,
        )
        built[name] = artifact["cohorts"]["default"]
    default_cohort = "default" if "default" in built else sorted(built)[0]
    root = built[default_cohort]["baseline"]
    result = {
        **root,
        "schema_version": BASELINE_SCHEMA_VERSION,
        "default_cohort": default_cohort,
        "cohorts": built,
    }
    validate_baseline(result)
    if output:
        atomic_write_text(output, json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True) + "\n")
    return result


def update_baseline(
    baseline: Dict[str, Any],
    additions: Dict[str, Sequence[str]],
    output: Optional[str] = None,
    *,
    annotations: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    baseline = validate_baseline(baseline)
    if baseline["schema_version"] != BASELINE_SCHEMA_VERSION:
        raise BaselineError("baseline update requires schema v2 with retained cohort snapshots")
    if not isinstance(additions, dict) or not additions:
        raise BaselineError("baseline update requires at least one cohort addition")
    cohorts = json.loads(json.dumps(baseline["cohorts"], ensure_ascii=False, allow_nan=False))
    for name, paths in additions.items():
        if name not in cohorts:
            raise BaselineError(f"baseline update references unknown cohort: {name}")
        if isinstance(paths, (str, bytes)) or not isinstance(paths, Sequence) or not paths:
            raise BaselineError(f"baseline update cohort {name!r} requires session paths")
        old = cohorts[name]
        snapshots = list(old["sample_snapshots"]) + [
            _session_snapshot(path, annotations=annotations, decimal_stats=_uses_decimal_stats(old["baseline"]))
            for path in paths
        ]
        if len(snapshots) > MAX_BASELINE_SAMPLES:
            raise BaselineError(f"baseline supports at most {MAX_BASELINE_SAMPLES} samples per cohort")
        budgets = old["baseline"].get("absolute_budgets") or None
        if len(snapshots) != 1 and budgets:
            raise BaselineError("a single-run cohort cannot be updated into a statistical cohort with absolute budgets")
        aggregate = _aggregate_snapshots(snapshots, absolute_budgets=budgets)
        if aggregate["mode"] == "statistical" and aggregate["sample_count"] < 3:
            raise BaselineError("updated statistical cohorts require at least three samples")
        cohorts[name] = {
            "baseline": aggregate,
            "sample_snapshots": sorted(snapshots, key=lambda item: item["fingerprint"]),
        }
    default_cohort = baseline["default_cohort"]
    root = cohorts[default_cohort]["baseline"]
    result = {
        **root,
        "schema_version": BASELINE_SCHEMA_VERSION,
        "default_cohort": default_cohort,
        "cohorts": cohorts,
    }
    validate_baseline(result)
    if output:
        atomic_write_text(output, json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True) + "\n")
    return result


def baseline_trend(
    baseline: Dict[str, Any],
    *,
    cohort: Optional[str] = None,
    metrics: Optional[Sequence[str]] = None,
    segment_by: Optional[str] = None,
) -> Dict[str, Any]:
    """Return ordered per-sample metric series and deterministic direction summaries."""

    validated = validate_baseline(baseline)
    if validated["schema_version"] != BASELINE_SCHEMA_VERSION:
        raise BaselineError("baseline trend requires schema v2 with retained cohort snapshots")
    cohorts = validated["cohorts"]
    if cohort is None:
        if len(cohorts) != 1:
            raise BaselineError("baseline contains multiple cohorts; select one with --cohort")
        cohort = next(iter(cohorts))
    if cohort not in cohorts:
        raise BaselineError(f"baseline does not contain cohort: {cohort}")
    requested = list(metrics or sorted(BASELINE_METRIC_NAMES))
    if segment_by is not None and (
        not segment_by
        or len(segment_by) > MAX_ANNOTATION_KEY_CHARS
        or not all(character.isalnum() or character in "._-" for character in segment_by)
    ):
        raise BaselineError("trend segment key must be a bounded plain identifier")
    if not requested or len(requested) > len(BASELINE_METRIC_NAMES):
        raise BaselineError("baseline trend metrics must be a bounded non-empty list")
    if len(requested) != len(set(requested)) or any(name not in BASELINE_METRIC_NAMES for name in requested):
        unknown = sorted(set(requested) - BASELINE_METRIC_NAMES)
        raise BaselineError(
            "baseline trend contains duplicate or unknown metrics"
            + (f": {', '.join(unknown)}" if unknown else "")
        )
    snapshots = list(cohorts[cohort]["sample_snapshots"])
    has_observation_times = all(_timestamp_ms(item.get("observed_at")) is not None for item in snapshots)
    if has_observation_times:
        snapshots.sort(
            key=lambda item: (_timestamp_ms(item.get("observed_at")) or 0.0, item["fingerprint"])
        )
    else:
        snapshots.sort(key=lambda item: item["fingerprint"])
    series = []
    for name in requested:
        points = [
            {
                "sample": index + 1,
                "fingerprint": snapshot["fingerprint"],
                "session_id": snapshot["session_id"],
                "observed_at": snapshot.get("observed_at"),
                "annotations": snapshot.get("annotations", {}),
                "value": (None if name == "transfer_bytes" and "transfer_evidence_version" not in snapshot
                          else snapshot["metrics"].get(name)),
            }
            for index, snapshot in enumerate(snapshots)
        ]
        values = [float(point["value"]) for point in points if point["value"] is not None]
        first = values[0] if values else None
        last = values[-1] if values else None
        delta = last - first if first is not None and last is not None else None
        if delta is None:
            direction = "unknown"
        elif math.isclose(delta, 0.0, rel_tol=1e-12, abs_tol=1e-12):
            direction = "flat"
        elif delta > 0:
            direction = "up"
        else:
            direction = "down"
        item: Dict[str, Any] = {
                "metric": name,
                "points": points,
                "observed": len(values),
                "missing": len(points) - len(values),
                "first": first,
                "last": last,
                "delta": delta,
                "direction": direction,
            }
        if segment_by:
            grouped: Dict[str, List[Dict[str, Any]]] = {}
            for point in points:
                label = str(point["annotations"].get(segment_by, "(unannotated)"))
                grouped.setdefault(label, []).append(point)
            item["segments"] = []
            for label in sorted(grouped):
                segment_values = [
                    float(point["value"]) for point in grouped[label] if point["value"] is not None
                ]
                segment_first = segment_values[0] if segment_values else None
                segment_last = segment_values[-1] if segment_values else None
                item["segments"].append(
                    {
                        "value": label,
                        "samples": len(grouped[label]),
                        "observed": len(segment_values),
                        "first": segment_first,
                        "last": segment_last,
                        "delta": (
                            segment_last - segment_first
                            if segment_first is not None and segment_last is not None
                            else None
                        ),
                    }
                )
        series.append(item)
    return {
        "schema_version": TREND_RESULT_SCHEMA_VERSION,
        "kind": "wirescope-baseline-trend",
        "baseline_schema_version": BASELINE_SCHEMA_VERSION,
        "cohort": cohort,
        "sample_order": "observed_at,fingerprint" if has_observation_times else "fingerprint-legacy-fallback",
        "samples": len(snapshots),
        "segment_by": segment_by,
        "series": series,
    }


def _select_cohort(baseline: Dict[str, Any], cohort: Optional[str]) -> Tuple[Dict[str, Any], str]:
    if baseline["schema_version"] == LEGACY_BASELINE_SCHEMA_VERSION:
        if cohort not in (None, "default"):
            raise BaselineError("legacy baselines contain only the default cohort")
        return baseline, "default"
    cohorts = baseline["cohorts"]
    if cohort is None:
        if len(cohorts) != 1:
            raise BaselineError("baseline contains multiple cohorts; select one with --cohort")
        cohort = next(iter(cohorts))
    if cohort not in cohorts:
        raise BaselineError(f"baseline does not contain cohort: {cohort}")
    return cohorts[cohort]["baseline"], cohort


def validate_baseline(value: Any) -> Dict[str, Any]:
    if not isinstance(value, dict):
        raise BaselineError("baseline must be a JSON object")
    try:
        encoded_size = encoded_policy_size(value)
    except (TypeError, ValueError, RecursionError, UnicodeEncodeError) as exc:
        raise BaselineError(f"baseline must contain finite JSON data: {exc}") from exc
    if encoded_size > MAX_BASELINE_BYTES:
        raise BaselineError(f"baseline exceeds {MAX_BASELINE_BYTES} bytes")
    schema_version = value.get("schema_version")
    if (
        not isinstance(schema_version, int)
        or isinstance(schema_version, bool)
        or schema_version not in {LEGACY_BASELINE_SCHEMA_VERSION, BASELINE_SCHEMA_VERSION}
    ):
        raise BaselineError("unsupported baseline schema or kind")
    if schema_version == BASELINE_SCHEMA_VERSION:
        cohorts = value.get("cohorts")
        default_cohort = value.get("default_cohort")
        if not isinstance(default_cohort, str) or not default_cohort:
            raise BaselineError("baseline v2 default_cohort must be a non-empty string")
        if not isinstance(cohorts, dict) or not cohorts or len(cohorts) > MAX_BASELINE_SAMPLES:
            raise BaselineError("baseline v2 cohorts must be a bounded non-empty object")
        if default_cohort not in cohorts:
            raise BaselineError("baseline v2 default_cohort is not present in cohorts")
        root_projection = {
            key: item for key, item in value.items() if key not in {"default_cohort", "cohorts"}
        }
        root_projection["schema_version"] = LEGACY_BASELINE_SCHEMA_VERSION
        validate_baseline(root_projection)
        for name, cohort in cohorts.items():
            if not isinstance(name, str) or not name or len(name) > 128 or not _plain_cohort_name(name):
                raise BaselineError("baseline cohort names must be bounded plain text")
            if not isinstance(cohort, dict) or set(cohort) != {"baseline", "sample_snapshots"}:
                raise BaselineError(f"baseline cohort {name!r} has an invalid shape")
            cohort_baseline = validate_baseline(cohort["baseline"])
            if cohort_baseline["schema_version"] != LEGACY_BASELINE_SCHEMA_VERSION:
                raise BaselineError("nested baseline cohorts must use the v1 aggregate contract")
            snapshots = cohort["sample_snapshots"]
            if not isinstance(snapshots, list) or len(snapshots) != cohort_baseline["sample_count"]:
                raise BaselineError(f"baseline cohort {name!r} has invalid sample snapshots")
            snapshot_fingerprints = []
            for snapshot in snapshots:
                _validate_snapshot(snapshot)
                snapshot_fingerprints.append(snapshot["fingerprint"])
            if sorted(snapshot_fingerprints) != cohort_baseline["source_fingerprints"]:
                raise BaselineError(f"baseline cohort {name!r} snapshots do not match its aggregate")
            # A structurally plausible aggregate can nevertheless contradict
            # its retained samples (and turn a regression into a false pass).
            # Recompute the derived statistics and compatibility profiles.
            # Budgets and comparison defaults are explicit policy, not derived
            # evidence, and are validated separately.
            expected = _aggregate_snapshots(snapshots, absolute_budgets=cohort_baseline["absolute_budgets"])
            actual = {key: item for key, item in cohort_baseline.items()
                      if key not in {"absolute_budgets", "comparison_defaults"}}
            derived = {key: item for key, item in expected.items()
                       if key not in {"absolute_budgets", "comparison_defaults"}}
            # Older v2 documents may omit the then-optional importer list and
            # use the legacy set projection. Do not ignore a nonempty importer
            # profile or any mismatching set they actually report.
            actual.setdefault("importer_versions", [])
            if set(actual["sets"]) == LEGACY_BASELINE_SET_NAMES:
                derived["sets"] = {key: item for key, item in derived["sets"].items()
                                   if key in LEGACY_BASELINE_SET_NAMES}
            if actual != derived:
                raise BaselineError(f"baseline cohort {name!r} aggregates disagree with retained samples")
        default_projection = cohorts[default_cohort]["baseline"]
        if _canonical(root_projection) != _canonical(default_projection):
            raise BaselineError("baseline v2 root projection must match its default cohort")
        return value
    required = {
        "schema_version",
        "kind",
        "mode",
        "sample_count",
        "source_fingerprints",
        "session_schema_versions",
        "rule_pack_versions",
        "capability_profiles",
        "metrics",
        "sets",
        "absolute_budgets",
        "comparison_defaults",
    }
    missing = required - set(value)
    unknown = set(value) - required - {"importer_versions", "transfer_evidence_version", "baseline_math_version"}
    _uses_decimal_stats(value)
    _validate_transfer_contract(value)
    if missing:
        raise BaselineError(f"baseline is missing fields: {', '.join(sorted(missing))}")
    if unknown:
        raise BaselineError(f"baseline has unknown fields: {', '.join(sorted(unknown))}")
    if (
        not isinstance(value["schema_version"], int)
        or isinstance(value["schema_version"], bool)
        or value["schema_version"] != LEGACY_BASELINE_SCHEMA_VERSION
        or value["kind"] != "wirescope-baseline"
    ):
        raise BaselineError("unsupported baseline schema or kind")
    if value["mode"] not in ("statistical", "single-run"):
        raise BaselineError("baseline mode must be statistical or single-run")
    sample_count = value["sample_count"]
    if not isinstance(sample_count, int) or isinstance(sample_count, bool) or not 1 <= sample_count <= MAX_BASELINE_SAMPLES:
        raise BaselineError(f"baseline sample_count must be between 1 and {MAX_BASELINE_SAMPLES}")
    if value["mode"] == "statistical" and sample_count < 3:
        raise BaselineError("statistical baseline requires at least three samples")
    if value["mode"] == "single-run" and sample_count != 1:
        raise BaselineError("single-run baseline must contain exactly one sample")
    fingerprints = value["source_fingerprints"]
    if (
        not isinstance(fingerprints, list)
        or len(fingerprints) != sample_count
        or not all(isinstance(item, str) and len(item) == 64 and all(char in "0123456789abcdef" for char in item) for item in fingerprints)
        or len(set(fingerprints)) != len(fingerprints)
        or fingerprints != sorted(fingerprints)
    ):
        raise BaselineError("baseline source_fingerprints must contain one unique lowercase SHA-256 per sample")
    schemas = value["session_schema_versions"]
    if not isinstance(schemas, list) or len(schemas) != 1 or not all(isinstance(item, int) and not isinstance(item, bool) and item >= 1 for item in schemas):
        raise BaselineError("baseline must contain exactly one positive session schema version")
    packs = value["rule_pack_versions"]
    if (
        not isinstance(packs, list)
        or len(packs) > MAX_RULE_PACK_VERSIONS
        or not all(
            isinstance(item, str)
            and item.count("@") == 1
            and all(part for part in item.split("@", 1))
            for item in packs
        )
        or len(packs) != len(set(packs))
        or packs != sorted(packs)
    ):
        raise BaselineError("baseline rule_pack_versions must be a unique string array")
    importers = value.get("importer_versions", [])
    if (
        not isinstance(importers, list)
        or len(importers) > MAX_RULE_PACK_VERSIONS
        or not all(
            isinstance(item, str)
            and item.count("@") == 1
            and all(part for part in item.split("@", 1))
            for item in importers
        )
        or len(importers) != len(set(importers))
        or importers != sorted(importers)
    ):
        raise BaselineError("baseline importer_versions must be a unique string array")
    capability_profiles = value["capability_profiles"]
    if not isinstance(capability_profiles, list) or len(capability_profiles) != 1:
        raise BaselineError("baseline must contain exactly one capability profile")
    capability = capability_profiles[0]
    if (
        not isinstance(capability, dict)
        or set(capability) != {"signature", "profile"}
        or not isinstance(capability.get("profile"), dict)
        or not isinstance(capability.get("signature"), str)
        or len(capability["signature"]) != 64
        or any(char not in "0123456789abcdef" for char in capability["signature"])
    ):
        raise BaselineError("baseline capability profile is invalid")
    expected_signature = hashlib.sha256(_canonical(capability["profile"]).encode()).hexdigest()
    if capability["signature"] != expected_signature:
        raise BaselineError("baseline capability profile signature does not match its content")
    if not isinstance(value["metrics"], dict) or set(value["metrics"]) != BASELINE_METRIC_NAMES:
        raise BaselineError("baseline metrics do not match schema version 1")
    if not isinstance(value["sets"], dict) or set(value["sets"]) not in (
        LEGACY_BASELINE_SET_NAMES,
        BASELINE_SET_NAMES,
    ):
        raise BaselineError("baseline sets do not match a supported aggregate contract")
    stat_fields = {"median", "p90", "mad", "sample_count", "missing_count", "minimum", "maximum"}
    for name, stats in value["metrics"].items():
        if not isinstance(name, str) or not name or not isinstance(stats, dict) or set(stats) != stat_fields:
            raise BaselineError(f"baseline metric {name!r} has an invalid shape")
        present = stats["sample_count"]
        missing_count = stats["missing_count"]
        if (
            not isinstance(present, int)
            or isinstance(present, bool)
            or not isinstance(missing_count, int)
            or isinstance(missing_count, bool)
            or present < 0
            or missing_count < 0
            or present + missing_count != sample_count
        ):
            raise BaselineError(f"baseline metric {name} has invalid sample coverage")
        numeric_fields = ("median", "p90", "mad", "minimum", "maximum")
        if present == 0:
            if any(stats[field] is not None for field in numeric_fields):
                raise BaselineError(f"baseline metric {name} has values without samples")
        else:
            median = _numeric(stats["median"])
            p90 = _numeric(stats["p90"])
            mad = _numeric(stats["mad"])
            minimum = _numeric(stats["minimum"])
            maximum = _numeric(stats["maximum"])
            if median is None or p90 is None or mad is None or minimum is None or maximum is None:
                raise BaselineError(f"baseline metric {name} must contain finite statistics")
            if minimum < 0 or mad < 0:
                raise BaselineError(f"baseline metric {name} contains negative statistics")
            if not minimum <= median <= p90 <= maximum:
                raise BaselineError(f"baseline metric {name} statistics are not ordered")
    set_fields = {"observed", "stable", "frequency"}
    for name, stats in value["sets"].items():
        if not isinstance(name, str) or not name or not isinstance(stats, dict) or set(stats) != set_fields:
            raise BaselineError(f"baseline set {name!r} has an invalid shape")
        observed = stats["observed"]
        stable = stats["stable"]
        frequency = stats["frequency"]
        if (
            not isinstance(observed, list)
            or len(observed) > MAX_SET_VALUES
            or not all(isinstance(item, str) for item in observed)
            or len(observed) != len(set(observed))
            or observed != sorted(observed)
            or not isinstance(stable, list)
            or not all(isinstance(item, str) for item in stable)
            or len(stable) != len(set(stable))
            or stable != sorted(stable)
            or not set(stable).issubset(observed)
            or not isinstance(frequency, dict)
            or set(frequency) != set(observed)
            or not all(isinstance(count, int) and not isinstance(count, bool) and 1 <= count <= sample_count for count in frequency.values())
            or set(stable) != {item for item, count in frequency.items() if count == sample_count}
        ):
            raise BaselineError(f"baseline set {name} has invalid values or frequencies")
    if not isinstance(value["absolute_budgets"], dict) or not all(
        isinstance(metric, str)
        and metric in value["metrics"]
        and _numeric(limit) is not None
        and float(limit) >= 0
        for metric, limit in value["absolute_budgets"].items()
    ):
        raise BaselineError("baseline absolute_budgets must contain non-negative numbers")
    if value["mode"] == "single-run" and not value["absolute_budgets"]:
        raise BaselineError("single-run baseline must contain absolute budgets")
    if value["mode"] == "statistical" and value["absolute_budgets"]:
        raise BaselineError("statistical baselines must not contain ignored absolute budgets")
    defaults = value["comparison_defaults"]
    if not isinstance(defaults, dict) or set(defaults) != {"relative_threshold", "mad_multiplier"}:
        raise BaselineError("baseline comparison_defaults has an invalid shape")
    if any(_numeric(defaults[key]) is None or float(defaults[key]) < 0 for key in defaults):
        raise BaselineError("baseline comparison defaults must be finite non-negative numbers")
    return value


def load_baseline(path: str) -> Dict[str, Any]:
    source = Path(path)
    try:
        size = source.stat().st_size
    except FileNotFoundError as exc:
        raise BaselineError(f"baseline does not exist: {path}") from exc
    except OSError as exc:
        raise BaselineError(f"cannot inspect baseline: {path}: {exc}") from exc
    if size > MAX_BASELINE_BYTES:
        raise BaselineError(f"baseline exceeds {MAX_BASELINE_BYTES} bytes")
    try:
        value = json.loads(
            source.read_text(encoding="utf-8"),
            object_pairs_hook=_reject_duplicate_pairs,
            parse_constant=_reject_json_constant,
        )
    except json.JSONDecodeError as exc:
        raise BaselineError(f"invalid baseline JSON at line {exc.lineno}: {exc.msg}") from exc
    except RecursionError as exc:
        raise BaselineError("baseline JSON nesting is too deep") from exc
    except OSError as exc:
        raise BaselineError(f"cannot read baseline: {path}: {exc}") from exc
    return validate_baseline(value)


def compare_baseline(
    baseline: Dict[str, Any],
    session: str,
    *,
    cohort: Optional[str] = None,
    relative_threshold: Optional[float] = None,
    mad_multiplier: Optional[float] = None,
) -> Dict[str, Any]:
    container = validate_baseline(baseline)
    baseline, cohort_name = _select_cohort(container, cohort)
    current = _session_snapshot(session, decimal_stats=_uses_decimal_stats(baseline))
    defaults = baseline["comparison_defaults"]
    try:
        relative = float(defaults["relative_threshold"] if relative_threshold is None else relative_threshold)
        mad_factor = float(defaults["mad_multiplier"] if mad_multiplier is None else mad_multiplier)
    except (TypeError, ValueError) as exc:
        raise BaselineError("comparison thresholds must be numeric") from exc
    if not math.isfinite(relative) or not math.isfinite(mad_factor) or relative < 0 or mad_factor < 0:
        raise BaselineError("comparison thresholds must be finite and non-negative")
    # Policy is defined over the decimal values represented in JSON, not the
    # result of individual IEEE-754 operations on those numbers.
    relative_ratio = Fraction(str(relative))
    mad_ratio = Fraction(str(mad_factor))
    known_capabilities = {item["signature"] for item in baseline["capability_profiles"]}
    capability_compatible = current["capability_signature"] in known_capabilities
    schema_compatible = current["schema_version"] in baseline["session_schema_versions"]
    rule_packs_compatible = current["rule_pack_versions"] == baseline["rule_pack_versions"]
    importers_compatible = current.get("importer_versions", []) == baseline.get("importer_versions", [])
    compatible = capability_compatible and schema_compatible and rule_packs_compatible and importers_compatible
    metric_results = []
    metric_names = (
        sorted(baseline["absolute_budgets"])
        if baseline["mode"] == "single-run"
        else sorted(baseline["metrics"])
    )
    for name in metric_names:
        stats = baseline["metrics"][name]
        actual = current["metrics"].get(name)
        if not compatible:
            metric_results.append({"metric": name, "status": "unknown", "actual": actual,
                                   "reason": "measurement contexts are incompatible; see compatibility"})
            continue
        if name == "transfer_bytes" and baseline["mode"] == "statistical" and "transfer_evidence_version" not in baseline:
            metric_results.append({"metric": name, "status": "unknown", "actual": actual,
                                   "reason": "archive lacks transfer coverage provenance; rebuild from source sessions"})
            continue
        median = stats.get("median")
        p90 = stats.get("p90")
        mad = stats.get("mad")
        if baseline["mode"] == "single-run":
            limit = baseline["absolute_budgets"].get(name)
            if actual is None or limit is None:
                metric_results.append(
                    {
                        "metric": name,
                        "status": "unknown",
                        "actual": actual,
                        "reason": (
                            "metric is missing from the current session"
                            if actual is None
                            else "single-run baselines require an explicit absolute budget for this metric"
                        ),
                    }
                )
            else:
                regression = float(actual) > float(limit)
                metric_results.append(
                    {
                        "metric": name,
                        "status": "regression" if regression else "stable",
                        "actual": actual,
                        "absolute_limit": float(limit),
                        "formula": "actual <= absolute_limit",
                    }
                )
            continue
        if int(stats.get("sample_count", 0)) != int(baseline["sample_count"]):
            metric_results.append(
                {
                    "metric": name,
                    "status": "unknown",
                    "actual": actual,
                    "reason": "metric coverage is incomplete across baseline samples",
                    "baseline": stats,
                }
            )
            continue
        if actual is None or median is None or p90 is None or mad is None:
            metric_results.append(
                {
                    "metric": name,
                    "status": "unknown",
                    "actual": actual,
                    "reason": "metric is missing from the baseline or current session",
                }
            )
            continue
        center = Fraction(str(median))
        variability_limit = max(Fraction(str(p90)), center + mad_ratio * Fraction(str(mad)))
        relative_limit = center * (1 + relative_ratio)
        try:
            # Keep JSON's numeric report fields while rejecting unrepresentable
            # results; never decide a strict inequality using the rounded value.
            variability_upper = float(variability_limit)
            relative_upper = float(relative_limit)
        except OverflowError as exc:
            raise BaselineError("comparison thresholds overflow the supported numeric range") from exc
        regression = Fraction(str(actual)) > max(variability_limit, relative_limit)
        metric_results.append(
            {
                "metric": name,
                "status": "regression" if regression else "stable",
                "actual": actual,
                "baseline": stats,
                "variability_upper": variability_upper,
                "relative_upper": relative_upper,
                "relative_threshold": relative,
                "mad_multiplier": mad_factor,
                "formula": "actual > max(p90, median + mad_multiplier*MAD) AND actual > median*(1+relative_threshold)",
            }
        )
    set_changes = {}
    for name in sorted(baseline["sets"]):
        expected = set(baseline["sets"][name].get("observed", []))
        stable = set(baseline["sets"][name].get("stable", []))
        actual = set(current["sets"].get(name, []))
        set_changes[name] = {
            "new": sorted(actual - expected),
            "missing_stable": sorted(stable - actual),
            "unchanged": sorted(actual & expected),
            "policy_effect": "change-only",
        }
    regressions = [item for item in metric_results if item["status"] == "regression"]
    unknown = [item for item in metric_results if item["status"] == "unknown"]
    if not compatible:
        state = "incompatible"
    elif regressions:
        state = "regression"
    elif unknown:
        state = "unknown"
    else:
        state = "pass"
    return {
        "schema_version": COMPARISON_SCHEMA_VERSION,
        "kind": "wirescope-baseline-comparison",
        "state": state,
        "passed": state == "pass",
        "baseline": {
            "cohort": cohort_name,
            "mode": baseline["mode"],
            "sample_count": baseline["sample_count"],
            "source_fingerprints": baseline["source_fingerprints"],
        },
        "current": {
            "fingerprint": current["fingerprint"],
            "session_id": current["session_id"],
            "schema_version": current["schema_version"],
        },
        "capability": {
            "compatible": capability_compatible,
            "current_signature": current["capability_signature"],
            "baseline_signatures": sorted(known_capabilities),
        },
        "compatibility": {
            "compatible": compatible,
            "capabilities": capability_compatible,
            "session_schema": schema_compatible,
            "rule_packs": rule_packs_compatible,
            "importers": importers_compatible,
            "current_rule_packs": current["rule_pack_versions"],
            "baseline_rule_packs": baseline["rule_pack_versions"],
            "current_importers": current.get("importer_versions", []),
            "baseline_importers": baseline.get("importer_versions", []),
        },
        "metrics": metric_results,
        "changes": set_changes,
        "summary": {
            "regressions": len(regressions),
            "unknown_metrics": len(unknown),
            "new_domains": len(set_changes.get("domains", {}).get("new", [])),
            "new_routes": len(set_changes.get("routes", {}).get("new", [])),
        },
    }


def compare_sessions(before: str, after: str, *, max_changes: int = MAX_SET_VALUES) -> Dict[str, Any]:
    if not isinstance(max_changes, int) or isinstance(max_changes, bool) or not 1 <= max_changes <= MAX_SET_VALUES:
        raise BaselineError(f"session diff max_changes must be between 1 and {MAX_SET_VALUES}")
    before_snapshot = session_snapshot(before)
    after_snapshot = session_snapshot(after)
    compatibility = {
        "session_schema": before_snapshot["schema_version"] == after_snapshot["schema_version"],
        "capabilities": before_snapshot["capability_signature"] == after_snapshot["capability_signature"],
        "rule_packs": before_snapshot["rule_pack_versions"] == after_snapshot["rule_pack_versions"],
        "importers": before_snapshot.get("importer_versions", []) == after_snapshot.get("importer_versions", []),
    }
    compatibility["compatible"] = all(compatibility.values())
    metrics = {}
    for name in sorted(set(before_snapshot["metrics"]) | set(after_snapshot["metrics"])):
        first = before_snapshot["metrics"].get(name)
        second = after_snapshot["metrics"].get(name)
        comparable = compatibility["compatible"] and first is not None and second is not None
        metrics[name] = {
            "before": first,
            "after": second,
            "delta": second - first if comparable else None,
            "status": "known" if comparable else "unknown",
        }
    changes = {}
    total_changes = 0
    returned_changes = 0
    for name in sorted(set(before_snapshot["sets"]) | set(after_snapshot["sets"])):
        first = set(before_snapshot["sets"].get(name, []))
        second = set(after_snapshot["sets"].get(name, []))
        added = sorted(second - first)
        removed = sorted(first - second)
        total_changes += len(added) + len(removed)
        remaining = max(0, max_changes - returned_changes)
        returned_added = added[:remaining]
        remaining -= len(returned_added)
        returned_removed = removed[:remaining]
        returned_changes += len(returned_added) + len(returned_removed)
        changes[name] = {
            "added": returned_added,
            "removed": returned_removed,
            "added_count": len(added),
            "removed_count": len(removed),
            "truncated": len(returned_added) != len(added) or len(returned_removed) != len(removed),
        }
    changed_metrics = sum(
        item["status"] == "known" and item["delta"] is not None and not math.isclose(item["delta"], 0.0)
        for item in metrics.values()
    )
    return {
        "schema_version": COMPARISON_SCHEMA_VERSION,
        "kind": "wirescope-session-comparison",
        "before": {"fingerprint": before_snapshot["fingerprint"], "session_id": before_snapshot["session_id"]},
        "after": {"fingerprint": after_snapshot["fingerprint"], "session_id": after_snapshot["session_id"]},
        "metrics": metrics,
        "changes": changes,
        "compatibility": compatibility,
        "summary": {
            "changed_metrics": changed_metrics,
            "set_changes": total_changes,
            "returned_changes": returned_changes,
        },
        "limits": {"max_changes": max_changes},
        "truncated": returned_changes < total_changes,
        "explanation": (
            "Metric deltas and set additions/removals are computed from bounded session snapshots; "
            "incompatible contexts retain raw values and observed set differences but yield no metric deltas."
        ),
    }


def write_comparison_report(result: Dict[str, Any], output: str) -> None:
    destination = Path(output)
    if destination.suffix.lower() == ".html":
        payload = json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True)
        report_title = (
            "WireScope Session Comparison"
            if result.get("kind") == "wirescope-session-comparison"
            else "WireScope Baseline Comparison"
        )
        document = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>{html.escape(report_title)}</title>
<style>body{{font:15px system-ui;margin:2rem;max-width:1100px}}pre{{white-space:pre-wrap;background:#111;color:#eee;padding:1rem;border-radius:8px}}</style>
</head><body><h1>{html.escape(report_title)}</h1><p>State: <strong>{html.escape(str(result.get('state', 'comparison')))}</strong></p>
<pre>{html.escape(payload)}</pre></body></html>"""
        atomic_write_text(destination, document)
    else:
        atomic_write_text(destination, json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True) + "\n")
