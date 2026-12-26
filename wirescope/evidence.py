from __future__ import annotations

import hashlib
import ipaddress
from collections import Counter
from datetime import datetime
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple


DIAGNOSTIC_RESULT_SCHEMA_VERSION = 1
ACTIVITY_STORY_SCHEMA_VERSION = 1


def _stable_id(prefix: str, *parts: object) -> str:
    canonical = "\x1f".join(str(part or "") for part in parts)
    digest = hashlib.sha256(canonical.encode("utf-8", errors="replace")).hexdigest()[:24]
    return f"{prefix}_{digest}"


def endpoint_scope(host: str) -> str:
    value = str(host or "").split("%", 1)[0].strip("[]").lower()
    if value in ("", "*", "localhost"):
        return "local"
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return "remote"
    if address.is_loopback or address.is_link_local or address.is_private or address.is_multicast:
        return "local"
    return "remote"


def route_classification(connection: Any, vpn: Optional[Mapping[str, Any]] = None) -> str:
    remote = getattr(connection, "remote", None)
    state = str(getattr(connection, "state", "") or "").upper()
    if remote is None or state == "LISTEN":
        return "local"
    if endpoint_scope(getattr(remote, "host", "")) == "local":
        return "local"
    path = str(getattr(connection, "path", "") or "").lower()
    if path in ("loopback", "local", "local-network"):
        return "local"
    if path.startswith(("vpn", "utun", "ppp", "ipsec")):
        return "vpn"
    if path.startswith(("tunnel", "tun", "tap", "wg")):
        return "tunnel"
    if path in ("direct", "default"):
        return "direct"
    if vpn and vpn.get("full_tunnel_likely") is True:
        return "vpn"
    return "unknown"


def enrich_connection(connection: Any, vpn: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
    raw = connection.to_dict()
    remote = getattr(connection, "remote", None)
    local = getattr(connection, "local", None)
    classification = route_classification(connection, vpn)
    connection_id = _stable_id(
        "con",
        getattr(connection, "pid", 0),
        getattr(connection, "fd", ""),
        getattr(connection, "protocol", ""),
        getattr(local, "host", ""),
        getattr(local, "port", ""),
        getattr(remote, "host", ""),
        getattr(remote, "port", ""),
    )
    app_id = _stable_id("app", getattr(connection, "process", ""), getattr(connection, "pid", 0))
    endpoint_id = None
    if remote is not None:
        endpoint_id = _stable_id("end", remote.host, remote.port, getattr(connection, "protocol", ""))
    raw.update(
        {
            "connection_id": connection_id,
            "app_id": app_id,
            "endpoint_id": endpoint_id,
            "classification": classification,
            "is_remote": remote is not None and endpoint_scope(remote.host) == "remote",
            "domain": None,
            "confidence": 1.0 if classification == "local" else 0.8 if classification in ("vpn", "tunnel") else 0.65,
            "evidence_ids": [connection_id],
            "visibility_limitations": ["domain_not_observed"] if remote is not None else [],
        }
    )
    return raw


def connection_groups(
    connections: Sequence[Any],
    vpn: Optional[Mapping[str, Any]] = None,
    *,
    enriched_connections: Optional[Sequence[Dict[str, Any]]] = None,
) -> List[Dict[str, Any]]:
    groups: Dict[Tuple[str, str, str, str], Dict[str, Any]] = {}
    enriched_values = list(enriched_connections) if enriched_connections is not None else [
        enrich_connection(connection, vpn) for connection in connections
    ]
    if len(enriched_values) != len(connections):
        raise ValueError("enriched_connections must match connections length")
    for enriched in enriched_values:
        remote = enriched.get("remote") or {}
        key = (
            enriched["app_id"],
            str(remote.get("host") or "local"),
            str(remote.get("port") or ""),
            enriched["classification"],
        )
        group = groups.get(key)
        if group is None:
            group = {
                "id": _stable_id("grp", *key),
                "app_id": enriched["app_id"],
                "application": enriched.get("process") or "Unknown",
                "pid": enriched.get("pid") or 0,
                "domain": enriched.get("domain"),
                "endpoint": remote or None,
                "classification": enriched["classification"],
                "protocols": [],
                "states": [],
                "connection_ids": [],
                "connection_count": 0,
                "first_seen": None,
                "last_seen": None,
                "confidence": enriched["confidence"],
                "visibility_limitations": list(enriched["visibility_limitations"]),
            }
            groups[key] = group
        group["connection_count"] += 1
        group["connection_ids"].append(enriched["connection_id"])
        group["protocols"].append(enriched.get("protocol") or "unknown")
        if enriched.get("state"):
            group["states"].append(enriched["state"])
    result = []
    for group in groups.values():
        group["connection_ids"] = sorted(set(group["connection_ids"]))
        group["protocols"] = sorted(set(group["protocols"]))
        group["states"] = sorted(set(group["states"]))
        result.append(group)
    return sorted(result, key=lambda item: (-item["connection_count"], item["application"].lower(), item["id"]))


def _event_category(event_type: str) -> str:
    value = event_type.lower()
    if "dns" in value:
        return "dns"
    if any(token in value for token in ("route", "vpn", "interface", "tunnel")):
        return "path"
    if any(token in value for token in ("tls", "http", "browser", "quic", "request")):
        return "request"
    if any(token in value for token in ("socket", "connection")):
        return "connection"
    if any(token in value for token in ("finding", "error", "warning")):
        return "issue"
    return "activity"


def _event_subject(event: Mapping[str, Any]) -> str:
    raw_payload = event.get("payload")
    payload = raw_payload if isinstance(raw_payload, Mapping) else {}
    raw_connection = payload.get("connection")
    connection = raw_connection if isinstance(raw_connection, Mapping) else {}
    category = _event_category(str(event.get("event_type") or ""))
    if category == "connection":
        return str(
            payload.get("process")
            or connection.get("process")
            or event.get("source")
            or "network connections"
        )
    if category == "path":
        return str(payload.get("target") or event.get("source") or "network path")
    return str(
        event.get("correlation_id")
        or event.get("entity_id")
        or payload.get("process")
        or payload.get("target")
        or event.get("source")
        or "network"
    )


def _instant(value: object) -> Optional[datetime]:
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None


def build_activity_stories(events: Iterable[Mapping[str, Any]], window_seconds: float = 10.0) -> List[Dict[str, Any]]:
    ordered = sorted(events, key=lambda item: (str(item.get("timestamp") or ""), str(item.get("event_id") or "")))
    groups: List[List[Mapping[str, Any]]] = []
    active_groups: Dict[Tuple[str, str], int] = {}
    for event in ordered:
        category = _event_category(str(event.get("event_type") or ""))
        subject = _event_subject(event)
        key = (category, subject)
        group_index = active_groups.get(key)
        if group_index is not None:
            previous = groups[group_index][-1]
            previous_time = _instant(previous.get("timestamp"))
            current_time = _instant(event.get("timestamp"))
            close = previous_time is None or current_time is None or abs((current_time - previous_time).total_seconds()) <= window_seconds
            if close:
                groups[group_index].append(event)
                continue
        groups.append([event])
        active_groups[key] = len(groups) - 1

    stories: List[Dict[str, Any]] = []
    for group in groups:
        first, last = group[0], group[-1]
        category = _event_category(str(first.get("event_type") or ""))
        subject = _event_subject(first)
        severities = [str(item.get("severity") or "info").lower() for item in group]
        severity = next((level for level in ("critical", "error", "warning") if level in severities), "info")
        event_ids = [str(item.get("event_id") or "") for item in group if item.get("event_id")]
        stories.append(
            {
                "schema_version": ACTIVITY_STORY_SCHEMA_VERSION,
                "id": _stable_id("story", category, subject, first.get("timestamp"), event_ids[0] if event_ids else ""),
                "category": category,
                "subject": subject,
                "started_at": first.get("timestamp"),
                "ended_at": last.get("timestamp"),
                "severity": severity,
                "event_count": len(group),
                "event_ids": event_ids,
                "evidence_path": event_ids,
                "event_types": sorted({str(item.get("event_type") or "unknown") for item in group}),
                "sources": sorted({str(item.get("source") or "unknown") for item in group}),
                "confidence": max((float(confidence) for item in group if isinstance(confidence := item.get("confidence"), (int, float))), default=None),
                "limitations": [] if event_ids else ["event_ids_unavailable"],
                "before": None,
                "after": None,
            }
        )
    return stories


def diagnostic_result(
    *,
    scenario: str,
    status: str,
    answer: str,
    confidence: Optional[float],
    evidence: Sequence[Mapping[str, Any]],
    limitations: Sequence[str] = (),
    required_probe: Optional[Mapping[str, Any]] = None,
    remediation: Optional[str] = None,
) -> Dict[str, Any]:
    return {
        "schema_version": DIAGNOSTIC_RESULT_SCHEMA_VERSION,
        "kind": "wirescope-diagnostic-result",
        "scenario": scenario,
        "status": status,
        "answer": answer,
        "confidence": confidence,
        "evidence": list(evidence),
        "visibility_limitations": list(limitations),
        "required_probe": dict(required_probe) if required_probe else None,
        "remediation": remediation,
        "raw_references": sorted(
            {
                str(reference)
                for item in evidence
                for reference in item.get("evidence_ids", [])
                if reference
            }
        ),
    }


def connection_summary(groups: Sequence[Mapping[str, Any]]) -> Dict[str, Any]:
    return {
        "groups": len(groups),
        "applications": len({item.get("app_id") for item in groups}),
        "by_classification": dict(Counter(str(item.get("classification") or "unknown") for item in groups)),
    }
