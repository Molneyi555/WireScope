from __future__ import annotations

import ipaddress
import re
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple, Union

from .models import utc_now


WATCH_SCHEMA_VERSION = 2
MAX_WATCH_EVENTS = 500
MAX_WATCH_CONNECTIONS = 500
MAX_VALUES_PER_EVENT = 32


def _text_choices(values: Sequence[str], field_name: str) -> Tuple[str, ...]:
    if len(values) > 32:
        raise ValueError(f"{field_name} permits at most 32 values")
    normalized = []
    for value in values:
        if not isinstance(value, str) or not value.strip() or len(value) > 255 or any(ord(c) < 32 or ord(c) == 127 for c in value):
            raise ValueError(f"invalid {field_name} filter")
        normalized.append(value.strip().casefold())
    return tuple(dict.fromkeys(normalized))


def _number_choices(values: Sequence[int], field_name: str, minimum: int, maximum: int) -> Tuple[int, ...]:
    if len(values) > 32:
        raise ValueError(f"{field_name} permits at most 32 values")
    if any(type(value) is not int or not minimum <= value <= maximum for value in values):
        raise ValueError(f"invalid {field_name} filter")
    return tuple(dict.fromkeys(values))


Address = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]
Network = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]


def _host_value(value: str) -> Union[Address, Network, str]:
    # Only literal comparisons: no resolver or external network access.
    if "%" in value:
        raise ValueError("IPv6 zone is not a host filter; use the address without a zone")
    if "/" in value:
        try:
            return ipaddress.ip_network(value, strict=True)
        except ValueError:
            raise ValueError("invalid host CIDR filter; use a network address") from None
    if value.startswith("[") != value.endswith("]"):
        raise ValueError("invalid bracketed host filter")
    literal = value[1:-1] if value.startswith("[") else value
    try:
        return ipaddress.ip_address(literal)
    except ValueError:
        pass
    host = value.rstrip(".")
    if not host or len(host) > 253 or not all(
        re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
        for label in host.split(".")
    ) or re.fullmatch(r"[0-9.]+", host):
        raise ValueError("invalid host filter; use a literal IP, CIDR, or observed hostname")
    return host


@dataclass(frozen=True)
class WatchFilters:
    """AND between fields, OR between repeated values within a field."""
    processes: Tuple[str, ...] = ()
    hosts: Tuple[str, ...] = ()
    protocols: Tuple[str, ...] = ()
    remote_ports: Tuple[int, ...] = ()
    local_ports: Tuple[int, ...] = ()
    pids: Tuple[int, ...] = ()
    states: Tuple[str, ...] = ()
    paths: Tuple[str, ...] = ()
    families: Tuple[str, ...] = ()
    _host_values: Tuple[Union[Address, Network, str], ...] = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        for name in ("processes", "hosts", "protocols", "states", "paths", "families"):
            object.__setattr__(self, name, _text_choices(getattr(self, name), name))
        for name, minimum, maximum in (
            ("remote_ports", 1, 65535), ("local_ports", 1, 65535), ("pids", 1, 2147483647)
        ):
            object.__setattr__(self, name, _number_choices(getattr(self, name), name, minimum, maximum))
        for name, allowed in (
            ("protocols", {"tcp", "udp"}), ("families", {"ipv4", "ipv6"}),
            ("paths", {"direct", "loopback", "local-network", "vpn-default"})
        ):
            if not set(getattr(self, name)).issubset(allowed):
                raise ValueError(f"invalid {name} filter")
        object.__setattr__(self, "_host_values", tuple(_host_value(value) for value in self.hosts))

    def to_dict(self) -> Dict[str, Any]:
        return {key: list(value) for key, value in vars(self).items() if not key.startswith("_")}

    def matches(self, entry: Dict[str, Any]) -> bool:
        for values, key in (
            (self.processes, "process"), (self.protocols, "protocol"), (self.states, "state"),
            (self.paths, "path"), (self.families, "family")
        ):
            if values and str(entry.get(key, "")).casefold() not in values:
                return False
        for numbers, key in (
            (self.remote_ports, "remote_port"), (self.local_ports, "local_port"), (self.pids, "pid")
        ):
            if numbers and str(entry.get(key, "")) not in tuple(str(number) for number in numbers):
                return False
        if not self._host_values:
            return True
        host = str(entry.get("remote_host", "")).casefold()
        if not host:
            return False
        try:
            address: Optional[Address] = ipaddress.ip_address(host.split("%", 1)[0].removeprefix("[").removesuffix("]"))
        except ValueError:
            address = None
        for value in self._host_values:
            if isinstance(value, str):
                if address is None and host.rstrip(".") == value:
                    return True
            elif isinstance(value, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
                if address is not None and address.version == value.version and address in value:
                    return True
            elif address is not None and address == value:
                return True
        return False


@dataclass
class WatchSnapshot:
    entries: Dict[str, Dict[str, Any]]
    status: str
    still_visible: Set[str] = field(default_factory=set)
    truncated: bool = False
    partial_reason: Optional[str] = None


def _endpoint_text(endpoint: Any) -> str:
    if endpoint is None:
        return ""
    display = getattr(endpoint, "display", None)
    if callable(display):
        return str(display())
    host = str(getattr(endpoint, "host", ""))
    port = str(getattr(endpoint, "port", ""))
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def connection_watch_entry(connection: Any) -> Dict[str, Any]:
    remote = getattr(connection, "remote", None)
    local = getattr(connection, "local", None)
    process = str(getattr(connection, "process", "Unknown"))
    pid = int(getattr(connection, "pid", 0) or 0)
    protocol = str(getattr(connection, "protocol", ""))
    target = _endpoint_text(remote or local)
    state = str(getattr(connection, "state", ""))
    path = str(getattr(connection, "path", ""))
    fd = str(getattr(connection, "fd", ""))
    family = str(getattr(connection, "family", ""))
    identity = getattr(connection, "key", None)
    key = str(identity()) if callable(identity) else "|".join(
        (process, str(pid), fd, protocol, _endpoint_text(local), _endpoint_text(remote))
    )
    return {
        "key": key,
        "process": process,
        "pid": pid,
        "fd": fd,
        "family": family,
        "protocol": protocol,
        "target": target,
        "state": state,
        "path": path,
        "remote": remote is not None,
        "label": f"{process} → {target or 'local'}",
    }


def _capture_snapshot(
    adapter: Any,
    terms: Sequence[str],
    filters: WatchFilters,
    *,
    remote_only: bool,
    max_connections: int,
    previous_keys: Set[str],
) -> WatchSnapshot:
    normalized_terms = tuple(value.strip().casefold() for value in terms if value.strip())
    entries: Dict[str, Dict[str, Any]] = {}
    still_visible: Set[str] = set()
    truncated = False
    partial_reason = None
    try:
        sensor = getattr(adapter, "watch_connections", None)
        if callable(sensor):
            connections, partial_reason = sensor()
        else:
            connections = adapter.connections()
        for connection in connections:
            entry = connection_watch_entry(connection)
            if entry["key"] in previous_keys:
                still_visible.add(entry["key"])
            if remote_only and not entry["remote"]:
                continue
            # Keep the original free-text haystack unchanged. Typed filters use
            # dedicated fields rather than accidentally matching PID or labels.
            haystack = " ".join(str(value) for key, value in entry.items() if key != "key").casefold()
            if normalized_terms and not any(term in haystack for term in normalized_terms):
                continue
            for name in ("local", "remote"):
                endpoint = getattr(connection, name, None)
                entry[f"{name}_host"] = str(getattr(endpoint, "host", "") or "")
                entry[f"{name}_port"] = str(getattr(endpoint, "port", "") or "")
            if not filters.matches(entry):
                continue
            if entry["key"] in entries:
                if entries[entry["key"]] != entry:
                    partial_reason = "duplicate-key"
                continue
            if len(entries) >= max_connections:
                truncated = True
                break
            entries[entry["key"]] = entry
    except Exception:
        # External command errors can contain private stdout or host addresses.
        return WatchSnapshot({}, "unavailable")
    if truncated or partial_reason:
        return WatchSnapshot(entries, "partial", still_visible, truncated, partial_reason)
    return WatchSnapshot(entries, "visible", still_visible)


def collect_watch_snapshot(
    adapter: Any,
    matches: Sequence[str] = (),
    *,
    filters: Optional[WatchFilters] = None,
    remote_only: bool = True,
    max_connections: int = MAX_WATCH_CONNECTIONS,
) -> Tuple[Dict[str, Dict[str, Any]], Optional[str], bool]:
    """Compatibility wrapper: third field is true when visibility is partial."""
    snapshot = _capture_snapshot(
        adapter, matches, filters or WatchFilters(), remote_only=remote_only,
        max_connections=max(1, min(MAX_WATCH_CONNECTIONS, int(max_connections))),
        previous_keys=set(),
    )
    return snapshot.entries, (
        "Connection sensor is unavailable" if snapshot.status == "unavailable" else None
    ), snapshot.status == "partial"


def _event(code: str, severity: str, title: str, detail: str, observed: Any = None) -> Dict[str, Any]:
    value: Dict[str, Any] = {
        "schema_version": WATCH_SCHEMA_VERSION,
        "kind": "wirescope-watch-event",
        "timestamp": utc_now(),
        "code": code,
        "severity": severity,
        "title": title,
        "detail": detail,
    }
    if observed is not None:
        value["observed"] = observed
    return value


def diff_watch_snapshots(
    previous: Dict[str, Dict[str, Any]],
    current: Dict[str, Dict[str, Any]],
    *, still_visible: Sequence[str] = (),
) -> List[Dict[str, Any]]:
    events: List[Dict[str, Any]] = []
    opened = [current[key] for key in sorted(set(current) - set(previous))]
    missing = set(previous) - set(current)
    left_filter = [previous[key] for key in sorted(missing & set(still_visible))]
    closed = [previous[key] for key in sorted(missing - set(still_visible))]
    changed: List[Dict[str, Any]] = []
    for key in sorted(set(previous) & set(current)):
        before = previous[key]
        after = current[key]
        fields = [
            field
            for field in ("process", "target", "protocol", "state", "path")
            if before.get(field) != after.get(field)
        ]
        if fields:
            changed.append({"before": before, "after": after, "changed_fields": fields})
    if opened:
        visible = opened[:MAX_VALUES_PER_EVENT]
        events.append(_event(
            "watch-match-opened",
            "notice",
            "Watched connection appeared",
            ", ".join(item["label"] for item in visible),
            {"connections": visible, "count": len(opened), "truncated": len(opened) > len(visible)},
        ))
    if closed:
        visible = closed[:MAX_VALUES_PER_EVENT]
        events.append(_event(
            "watch-match-closed",
            "info",
            "Watched connection no longer observed",
            ", ".join(item["label"] for item in visible),
            {"connections": visible, "count": len(closed), "truncated": len(closed) > len(visible)},
        ))
    if left_filter:
        visible = left_filter[:MAX_VALUES_PER_EVENT]
        events.append(_event(
            "watch-match-left-filter", "info",
            "Watched connection no longer matches the filter",
            ", ".join(item["label"] for item in visible),
            {"connections": visible, "count": len(left_filter), "truncated": len(left_filter) > len(visible)},
        ))
    if changed:
        visible = changed[:MAX_VALUES_PER_EVENT]
        details: List[str] = []
        for item in visible:
            before = item["before"]
            after = item["after"]
            transitions = [
                f"{field} {before.get(field) or '—'} → {after.get(field) or '—'}"
                for field in item["changed_fields"]
            ]
            details.append(f"{after['label']} ({', '.join(transitions)})")
        events.append(_event(
            "watch-match-changed",
            "notice",
            "Watched connection changed",
            ", ".join(details),
            {"changes": visible, "count": len(changed), "truncated": len(changed) > len(visible)},
        ))
    return events


def run_watch(
    adapter: Any,
    *,
    matches: Sequence[str] = (),
    filters: Optional[WatchFilters] = None,
    duration: float = 60.0,
    interval: float = 1.0,
    remote_only: bool = True,
    max_events: int = MAX_WATCH_EVENTS,
    max_connections: int = MAX_WATCH_CONNECTIONS,
    on_event: Optional[Callable[[Dict[str, Any]], None]] = None,
    max_snapshots: Optional[int] = None,
    sleep: Callable[[float], None] = time.sleep,
    monotonic: Callable[[], float] = time.monotonic,
    timestamp: Callable[[], str] = utc_now,
) -> Dict[str, Any]:
    duration = max(0.0, min(86_400.0, float(duration)))
    interval = max(0.25, min(10.0, float(interval)))
    maximum_events = max(1, min(MAX_WATCH_EVENTS, int(max_events)))
    maximum_connections = max(1, min(MAX_WATCH_CONNECTIONS, int(max_connections)))
    terms = tuple(dict.fromkeys(value.strip() for value in matches if value.strip()))
    selected = filters or WatchFilters()
    started_at = timestamp()
    current = _capture_snapshot(
        adapter, terms, selected, remote_only=remote_only,
        max_connections=maximum_connections, previous_keys=set()
    )
    baseline = current
    connection_limit_reached = current.truncated
    events: List[Dict[str, Any]] = []
    dropped_events = 0
    snapshots = 1
    unavailable_snapshots = int(current.status == "unavailable")
    incomplete_snapshots = int(current.status == "partial")
    totals: Dict[str, int] = {
        "watch-match-opened": 0, "watch-match-closed": 0,
        "watch-match-changed": 0, "watch-match-left-filter": 0,
        "watch-sensor-unavailable": 0,
    }

    def emit(value: Dict[str, Any]) -> None:
        nonlocal dropped_events
        value["timestamp"] = timestamp()
        code = value["code"]
        if code in totals:
            totals[code] += int(value.get("observed", {}).get("count", 1))
        if len(events) >= maximum_events:
            dropped_events += 1
            return
        events.append(value)
        if on_event:
            on_event(value)

    def emit_visibility(snap: WatchSnapshot, previous: Optional[WatchSnapshot]) -> None:
        previous_status = previous.status if previous is not None else None
        if previous_status == "unavailable" and snap.status != "unavailable":
            emit(_event(
                "watch-sensor-restored", "info", "Connection sensor resumed",
                "Socket metadata is visible again; this sample starts a new observation baseline."
            ))
        elif previous_status == "partial" and snap.status == "visible":
            emit(_event(
                "watch-visibility-restored", "info", "Connection visibility resumed",
                "Snapshot is no longer incomplete; this sample starts a new observation baseline."
            ))
        if snap.status == "unavailable" and previous_status != "unavailable":
            emit(_event(
                "watch-sensor-unavailable", "warning", "Connection sensor is unavailable",
                "No current socket snapshot is available. Changes across the gap are not inferred."
            ))
        if snap.truncated and (previous is None or not previous.truncated):
            emit(_event(
                "watch-connection-limit-reached", "warning", "Connection result limit reached",
                f"At least {maximum_connections + 1} matching connections were visible; "
                f"the snapshot keeps {maximum_connections}.",
                {"max_connections": maximum_connections, "current_matches_is_lower_bound": True},
            ))
        if snap.partial_reason and (previous is None or previous.partial_reason != snap.partial_reason):
            emit(_event(
                "watch-snapshot-incomplete", "warning", "Connection snapshot is incomplete",
                "Some socket or route metadata was unavailable or ambiguous. Changes are not inferred.",
                {"reason": snap.partial_reason},
            ))

    emit_visibility(current, None)
    deadline = monotonic() + duration
    while duration > 0 and monotonic() < deadline and (max_snapshots is None or snapshots < max_snapshots):
        sleep(min(interval, max(0.0, deadline - monotonic())))
        next_snapshot = _capture_snapshot(
            adapter, terms, selected, remote_only=remote_only, max_connections=maximum_connections,
            previous_keys=set(current.entries)
        )
        unavailable_snapshots += int(next_snapshot.status == "unavailable")
        incomplete_snapshots += int(next_snapshot.status == "partial")
        connection_limit_reached = connection_limit_reached or next_snapshot.truncated
        emit_visibility(next_snapshot, current)
        if current.status == next_snapshot.status == "visible":
            for value in diff_watch_snapshots(current.entries, next_snapshot.entries,
                                              still_visible=tuple(next_snapshot.still_visible)):
                emit(value)
        current = next_snapshot
        snapshots += 1

    return {
        "schema_version": WATCH_SCHEMA_VERSION,
        "kind": "wirescope-watch-report",
        "started_at": started_at,
        "ended_at": timestamp(),
        "scope": {
            "matches": list(terms),
            "filters": selected.to_dict(),
            "remote_only": remote_only,
            "duration_seconds": duration,
            "interval_seconds": interval,
            "max_connections": maximum_connections,
            "passive_only": True,
        },
        "baseline": list(baseline.entries.values()),
        "baseline_status": baseline.status,
        "current": list(current.entries.values()),
        "summary": {
            "snapshots": snapshots,
            "valid_snapshots": snapshots - unavailable_snapshots,
            "complete_snapshots": snapshots - unavailable_snapshots - incomplete_snapshots,
            "unavailable_snapshots": unavailable_snapshots,
            "incomplete_snapshots": incomplete_snapshots,
            "events": len(events),
            "opened": totals["watch-match-opened"],
            "closed": totals["watch-match-closed"],
            "changed": totals["watch-match-changed"],
            "left_filter": totals["watch-match-left-filter"],
            "current_matches": None if current.status == "unavailable" else len(current.entries),
            "current_status": current.status,
            "current_matches_is_lower_bound": current.truncated,
            "sensor_errors": totals["watch-sensor-unavailable"],
            "dropped_events": dropped_events,
        },
        "events": events,
        "truncated": dropped_events > 0 or connection_limit_reached,
        "truncation": {
            "event_limit_reached": dropped_events > 0,
            "connection_limit_reached": connection_limit_reached,
        },
        "limitations": [
            "This passive watcher observes bounded local socket metadata only; no payload or DNS lookup.",
            "Only adjacent snapshots with no detected visibility gaps are compared; gaps start a new baseline.",
            "Appeared/disappeared refer to observed matching socket rows, not confirmed opens/closes.",
            "Short-lived connections and changes in OS visibility may not be detected; process names may be truncated.",
            "Route categories are inferred, not proof of actual per-flow routing; domains are rarely available.",
            "A matching connection is evidence of activity, not proof of intent or ownership beyond the visible socket row.",
        ],
    }
