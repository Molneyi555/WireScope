from __future__ import annotations

import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple

from .evidence import route_classification
from .models import utc_now


GUARD_SCHEMA_VERSION = 1
MAX_GUARD_EVENTS = 500
MAX_VALUES_PER_EVENT = 32


def _endpoint_key(connection: Any) -> Optional[str]:
    remote = getattr(connection, "remote", None)
    if remote is None:
        return None
    return "|".join(
        str(value or "")
        for value in (
            getattr(connection, "process", ""),
            getattr(connection, "pid", ""),
            getattr(connection, "protocol", ""),
            getattr(remote, "host", ""),
            getattr(remote, "port", ""),
        )
    )


def _endpoint_label(connection: Any) -> str:
    remote = getattr(connection, "remote", None)
    target = f"{getattr(remote, 'host', '?')}:{getattr(remote, 'port', '')}" if remote else "local"
    return f"{getattr(connection, 'process', 'Unknown')} → {target}"


def _collect(adapter: Any, process: Optional[str]) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    errors: List[Dict[str, Any]] = []

    def sensor(name: str, call: Callable[[], Any], fallback: Any) -> Any:
        try:
            return call()
        except Exception as exc:
            errors.append({"sensor": name, "message": str(exc)[:512]})
            return fallback

    connections = sensor("connections", adapter.connections, [])
    if process:
        needle = process.casefold()
        connections = [item for item in connections if needle in str(getattr(item, "process", "")).casefold()]
    interfaces = sensor("interfaces", adapter.interfaces, [])
    routes = sensor("routes", adapter.routes, [])
    resolvers = sensor("dns", adapter.dns_resolvers, [])
    vpn = sensor("vpn", adapter.vpn_status, {"active": False, "full_tunnel_likely": False})

    remote: Dict[str, Dict[str, Any]] = {}
    applications: Set[str] = set()
    for item in connections:
        key = _endpoint_key(item)
        if key is None:
            continue
        remote[key] = {
            "key": key,
            "label": _endpoint_label(item),
            "process": str(getattr(item, "process", "Unknown")),
            "endpoint": f"{getattr(item.remote, 'host', '?')}:{getattr(item.remote, 'port', '')}",
            "classification": route_classification(item, vpn if isinstance(vpn, dict) else {}),
        }
        applications.add(str(getattr(item, "process", "Unknown")))

    listeners = {
        f"{getattr(item, 'process', 'Unknown')}:{getattr(getattr(item, 'local', None), 'port', '')}": {
            "process": str(getattr(item, "process", "Unknown")),
            "port": str(getattr(getattr(item, "local", None), "port", "")),
        }
        for item in connections
        if str(getattr(item, "state", "")).upper() == "LISTEN"
        and str(getattr(getattr(item, "local", None), "host", "")) in {"*", "0.0.0.0", "::"}
    }
    dns = tuple(
        sorted(
            str(server)
            for resolver in resolvers
            if isinstance(resolver, dict)
            for server in resolver.get("nameservers", [])
        )
    )
    route_values = tuple(
        sorted(
            "|".join(str(item.get(key, "")) for key in ("destination", "gateway", "interface", "flags"))
            for item in routes
            if isinstance(item, dict)
        )
    )
    vpn_value = vpn if isinstance(vpn, dict) else {}
    vpn_signature = (
        bool(vpn_value.get("active")),
        bool(vpn_value.get("full_tunnel_likely")),
        tuple(sorted(str(item.get("name", "")) for item in vpn_value.get("interfaces", []) if isinstance(item, dict))),
    )
    direct = {
        item["key"]: item
        for item in remote.values()
        if item.get("classification") == "direct"
    }
    return {
        "remote": remote,
        "applications": applications,
        "listeners": listeners,
        "dns": dns,
        "routes": route_values,
        "vpn": vpn_signature,
        "direct": direct,
        "status": {
            "vpn_active": vpn_signature[0],
            "full_tunnel_likely": vpn_signature[1],
            "remote_connections": len(remote),
        },
    }, errors


def _event(code: str, severity: str, title: str, detail: str, observed: Any = None) -> Dict[str, Any]:
    result: Dict[str, Any] = {
        "schema_version": GUARD_SCHEMA_VERSION,
        "kind": "wirescope-guard-event",
        "timestamp": utc_now(),
        "code": code,
        "severity": severity,
        "title": title,
        "detail": detail,
        "visibility_limitations": [
            "encrypted_payloads_not_visible",
            "process_ownership_is_limited_to_visible_socket_rows",
        ],
    }
    if observed is not None:
        result["observed"] = observed
    return result


def _diff_events(previous: Dict[str, Any], current: Dict[str, Any]) -> List[Dict[str, Any]]:
    events: List[Dict[str, Any]] = []
    new_apps = sorted(current["applications"] - previous["applications"])
    if new_apps:
        events.append(_event(
            "new-application",
            "notice",
            "New application activity observed",
            ", ".join(new_apps[:MAX_VALUES_PER_EVENT]),
            {"applications": new_apps[:MAX_VALUES_PER_EVENT], "count": len(new_apps)},
        ))

    previous_remote = previous["remote"]
    current_remote = current["remote"]
    new_endpoints = [current_remote[key] for key in sorted(set(current_remote) - set(previous_remote))]
    if new_endpoints:
        events.append(_event(
            "new-remote-endpoint",
            "notice",
            "New remote connection observed",
            ", ".join(item["label"] for item in new_endpoints[:MAX_VALUES_PER_EVENT]),
            {"connections": new_endpoints[:MAX_VALUES_PER_EVENT], "count": len(new_endpoints)},
        ))

    new_listeners = [current["listeners"][key] for key in sorted(set(current["listeners"]) - set(previous["listeners"]))]
    if new_listeners:
        events.append(_event(
            "new-public-listener",
            "warning",
            "New public listener observed",
            ", ".join(f"{item['process']}:{item['port']}" for item in new_listeners[:MAX_VALUES_PER_EVENT]),
            {"listeners": new_listeners[:MAX_VALUES_PER_EVENT], "count": len(new_listeners)},
        ))

    if current["dns"] != previous["dns"]:
        events.append(_event(
            "dns-changed",
            "warning",
            "DNS configuration changed",
            f"{', '.join(current['dns']) or 'no resolver visible'}",
            {"before": list(previous["dns"]), "after": list(current["dns"])},
        ))
    if current["routes"] != previous["routes"]:
        events.append(_event(
            "route-changed",
            "warning",
            "Routing table changed",
            f"{len(current['routes'])} visible routes after the change",
            {"before": list(previous["routes"]), "after": list(current["routes"])},
        ))
    if current["vpn"] != previous["vpn"]:
        events.append(_event(
            "vpn-state-changed",
            "notice",
            "VPN state changed",
            f"active={current['vpn'][0]}, full_tunnel_likely={current['vpn'][1]}",
            {"before": previous["vpn"], "after": current["vpn"]},
        ))

    if current["status"]["vpn_active"] and current["status"]["full_tunnel_likely"]:
        new_direct = [current["direct"][key] for key in sorted(set(current["direct"]) - set(previous["direct"]))]
        if new_direct:
            events.append(_event(
                "vpn-direct-path",
                "warning",
                "Direct remote path observed while full-tunnel VPN is likely",
                ", ".join(item["label"] for item in new_direct[:MAX_VALUES_PER_EVENT]),
                {"connections": new_direct[:MAX_VALUES_PER_EVENT], "count": len(new_direct)},
            ))
    return events


def run_guard(
    adapter: Any,
    *,
    duration: float = 60.0,
    interval: float = 1.0,
    process: Optional[str] = None,
    max_events: int = MAX_GUARD_EVENTS,
    on_event: Optional[Callable[[Dict[str, Any]], None]] = None,
) -> Dict[str, Any]:
    duration = max(0.0, min(86_400.0, float(duration)))
    interval = max(0.25, min(10.0, float(interval)))
    max_events = max(1, min(MAX_GUARD_EVENTS, int(max_events)))
    started_at = utc_now()
    baseline, errors = _collect(adapter, process)
    events: List[Dict[str, Any]] = []

    def emit(value: Dict[str, Any]) -> None:
        if len(events) >= max_events:
            return
        events.append(value)
        if on_event:
            on_event(value)

    for error in errors:
        emit(_event("sensor-unavailable", "warning", "Protection sensor is unavailable", error["message"], error))

    snapshots = 1
    deadline = time.monotonic() + duration
    previous = baseline
    while duration > 0 and time.monotonic() < deadline:
        time.sleep(min(interval, max(0.0, deadline - time.monotonic())))
        current, errors = _collect(adapter, process)
        for value in _diff_events(previous, current):
            emit(value)
        for error in errors:
            emit(_event("sensor-unavailable", "warning", "Protection sensor is unavailable", error["message"], error))
        previous = current
        snapshots += 1

    by_severity: Dict[str, int] = {}
    for value in events:
        severity = str(value.get("severity", "notice"))
        by_severity[severity] = by_severity.get(severity, 0) + 1
    return {
        "schema_version": GUARD_SCHEMA_VERSION,
        "kind": "wirescope-guard-report",
        "started_at": started_at,
        "ended_at": utc_now(),
        "scope": {
            "process": process,
            "duration_seconds": duration,
            "interval_seconds": interval,
            "passive_only": True,
            "blocks_traffic": False,
        },
        "baseline": {
            "remote_connections": baseline["status"]["remote_connections"],
            "applications": sorted(baseline["applications"]),
            "public_listeners": sorted(baseline["listeners"]),
            "dns": list(baseline["dns"]),
            "routes": list(baseline["routes"]),
            "vpn": baseline["vpn"],
        },
        "summary": {
            "snapshots": snapshots,
            "events": len(events),
            "by_severity": by_severity,
            "attention": sum(by_severity.get(item, 0) for item in ("warning", "error", "critical")),
        },
        "events": events,
        "limitations": [
            "This mode observes local metadata and does not decrypt HTTPS or inspect payloads.",
            "It does not prove malicious intent and does not change firewall or routing state.",
            "Short-lived connections may disappear before the next bounded snapshot.",
        ],
    }
