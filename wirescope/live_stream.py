from __future__ import annotations

import json
import hashlib
import sys
import time
import uuid
from collections import Counter
from typing import Any, Dict, Optional, TextIO

from . import __version__
from .evidence import build_activity_stories, connection_groups, enrich_connection
from .models import utc_now
from .tui import LiveEvent, LiveMonitor, diagnostic_health


LIVE_STREAM_SCHEMA_VERSION = 1
DEFAULT_MAX_CONNECTIONS = 500
DEFAULT_MAX_EVENTS = 500
DEFAULT_MAX_FRAME_BYTES = 1_048_576


class LiveStreamWriter:
    def __init__(self, output: TextIO, max_frame_bytes: int) -> None:
        self.output = output
        self.max_frame_bytes = max_frame_bytes
        self.sequence = 0

    def emit(self, kind: str, payload: Dict[str, Any]) -> None:
        self.sequence += 1
        record = {
            "schema_version": LIVE_STREAM_SCHEMA_VERSION,
            "kind": kind,
            "sequence": self.sequence,
            "timestamp": utc_now(),
            **payload,
        }
        encoded = _encoded(record)
        if len(encoded) > self.max_frame_bytes:
            record = _shrink_record(record, self.max_frame_bytes)
            encoded = _encoded(record)
        if len(encoded) > self.max_frame_bytes:
            raise ValueError("live stream record exceeds max-frame-bytes after truncation")
        self.output.write(encoded.decode("utf-8") + "\n")
        self.output.flush()


def _encoded(record: Dict[str, Any]) -> bytes:
    return json.dumps(record, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _shrink_record(record: Dict[str, Any], max_frame_bytes: int) -> Dict[str, Any]:
    value = dict(record)
    value["truncated"] = True
    if value.get("kind") == "snapshot":
        for key in (
            "connections",
            "connection_groups",
            "activity_stories",
            "routes",
            "interfaces",
            "dns",
            "command_diagnostics",
            "parser_diagnostics",
        ):
            rows = value.get(key)
            while isinstance(rows, list) and rows and len(_encoded(value)) > max_frame_bytes:
                rows = rows[: max(0, len(rows) // 2)]
                value[key] = rows
    elif value.get("kind") == "event":
        event = value.get("event")
        if isinstance(event, dict):
            event = dict(event)
            payload = event.get("payload")
            if isinstance(payload, dict):
                event["payload"] = {
                    "summary": str(payload.get("summary") or "")[:512],
                    "process": str(payload.get("process") or "")[:256],
                    "target": str(payload.get("target") or "")[:512],
                    "truncated": True,
                }
            value["event"] = event
    if len(_encoded(value)) > max_frame_bytes:
        return {
            "schema_version": value["schema_version"],
            "kind": value["kind"],
            "sequence": value["sequence"],
            "timestamp": value["timestamp"],
            "truncated": True,
            "error_code": "frame_size_limit",
        }
    return value


def _event_envelope(event: LiveEvent, live_session_id: str) -> Dict[str, Any]:
    entity_id = None
    if event.process:
        entity_id = "app_" + hashlib.sha256(event.process.encode("utf-8", errors="replace")).hexdigest()[:24]
    return {
        "schema_version": 2,
        "event_id": event.event_id,
        "session_id": live_session_id,
        "timestamp": event.timestamp,
        "source": event.source,
        "event_type": event.event_type,
        "severity": event.severity,
        "confidence": None,
        "entity_id": entity_id,
        "correlation_id": None,
        "artifact_id": None,
        "payload": {
            "kind": event.kind,
            "process": event.process,
            "target": event.target,
            "summary": event.summary,
            "details": event.details,
        },
    }


def _passive_status(state: LiveMonitor) -> str:
    active_interfaces = [item for item in state.interfaces if item.status == "active" and not item.is_vpn]
    default_routes = [item for item in state.routes if item.get("destination") == "default"]
    has_dns = any(item.get("nameservers") for item in state.resolvers if isinstance(item, dict))
    if not active_interfaces and not default_routes:
        return "offline"
    if not default_routes or not has_dns:
        return "limited"
    return "connected"


def snapshot_record(state: LiveMonitor, max_connections: int, max_events: int) -> Dict[str, Any]:
    connections = state.filtered_connections()
    visible = connections[:max_connections]
    rates = {
        "rx_bytes_per_second": sum(float(item.get("rx", 0.0)) for item in state.rates.values()),
        "tx_bytes_per_second": sum(float(item.get("tx", 0.0)) for item in state.rates.values()),
        "by_interface": state.rates,
    }
    remote = [item for item in connections if item.remote is not None]
    warnings = []
    if state.error:
        warnings.append({"code": "collector_failed", "message": state.error})
    if state.health_error:
        warnings.append({"code": "health_unavailable", "message": state.health_error})
    for warning in state.vpn.get("warnings", []) if isinstance(state.vpn, dict) else []:
        warnings.append({"code": "vpn_warning", "message": str(warning)[:512]})
    vpn = state.vpn if isinstance(state.vpn, dict) else {}
    enriched = [enrich_connection(item, vpn) for item in visible]
    groups = connection_groups(visible, vpn, enriched_connections=enriched)
    story_events = [_event_envelope(item, "ses_live_current") for item in list(state.events)[-max_events:]]
    return {
        "status": _passive_status(state),
        "last_updated": state.last_updated,
        "collection_ms": round(state.collection_ms, 3),
        "connections": enriched,
        "connection_groups": groups,
        "activity_stories": build_activity_stories(story_events),
        "change_set": {
            "opened": state.opened_total,
            "closed": state.closed_total,
            "recent_event_ids": [item["event_id"] for item in story_events[-50:]],
        },
        "connection_summary": {
            "visible": len(visible),
            "total": len(connections),
            "remote": len(remote),
            "applications": len({item.process for item in remote}),
            "by_protocol": dict(Counter(item.protocol for item in remote)),
            "opened": state.opened_total,
            "closed": state.closed_total,
        },
        "rates": rates,
        "history": {
            "rx_bytes_per_second": list(state.history_rx)[-60:],
            "tx_bytes_per_second": list(state.history_tx)[-60:],
        },
        "interfaces": [item.to_dict() for item in state.interfaces[:128]],
        "routes": state.routes[:500],
        "dns": state.resolvers[:64],
        "vpn": state.vpn,
        "proxy": state.proxy,
        "capabilities": state.capabilities,
        "health": diagnostic_health(state.capabilities, state.command_health, state.parser_health),
        "command_diagnostics": state.command_health[:100],
        "parser_diagnostics": state.parser_health[:100],
        "warnings": warnings,
        "limits": {
            "max_connections": max_connections,
            "max_events": max_events,
            "history_points": 60,
        },
        "truncated": len(connections) > len(visible) or len(state.events) > max_events,
    }


def stream_live(
    adapter: Any,
    *,
    interval: float = 1.5,
    process: Optional[str] = None,
    duration: float = 0.0,
    max_connections: int = DEFAULT_MAX_CONNECTIONS,
    max_events: int = DEFAULT_MAX_EVENTS,
    max_frame_bytes: int = DEFAULT_MAX_FRAME_BYTES,
    heartbeat_seconds: float = 10.0,
    output: Optional[TextIO] = None,
    max_snapshots: Optional[int] = None,
) -> None:
    output = output or sys.stdout
    interval = max(0.25, min(10.0, float(interval)))
    max_connections = max(1, min(10_000, int(max_connections)))
    max_events = max(1, min(10_000, int(max_events)))
    max_frame_bytes = max(16_384, min(16_777_216, int(max_frame_bytes)))
    writer = LiveStreamWriter(output, max_frame_bytes)
    state = LiveMonitor(adapter=adapter, process_filter=process)
    state.events = state.events.__class__(maxlen=max_events)
    live_session_id = f"ses_live_{uuid.uuid4().hex}"
    started = time.monotonic()
    last_heartbeat = started
    emitted_events = set()
    snapshots = 0
    reason = "completed"
    try:
        writer.emit(
            "hello",
            {
                "engine_version": __version__,
                "live_session_id": live_session_id,
                "interval_seconds": interval,
                "limits": {
                    "max_connections": max_connections,
                    "max_events": max_events,
                    "max_frame_bytes": max_frame_bytes,
                },
            },
        )
        while True:
            cycle_started = time.monotonic()
            state.refresh(force_static=snapshots == 0)
            if state.error:
                writer.emit(
                    "sensor_error",
                    {
                        "code": "collector_failed",
                        "sensor": "live",
                        "recoverable": True,
                        "message": state.error,
                    },
                )
            for event in reversed(list(state.events)):
                if event.event_id in emitted_events:
                    continue
                writer.emit("event", {"event": _event_envelope(event, live_session_id)})
                emitted_events.add(event.event_id)
            if len(emitted_events) > max_events * 2:
                retained = {item.event_id for item in state.events}
                emitted_events.intersection_update(retained)
            writer.emit("snapshot", snapshot_record(state, max_connections, max_events))
            snapshots += 1
            now = time.monotonic()
            if now - last_heartbeat >= heartbeat_seconds:
                writer.emit("heartbeat", {"uptime_seconds": round(now - started, 3)})
                last_heartbeat = now
            if max_snapshots is not None and snapshots >= max_snapshots:
                break
            if duration > 0 and now - started >= duration:
                break
            time.sleep(max(0.0, interval - (time.monotonic() - cycle_started)))
    except KeyboardInterrupt:
        reason = "interrupted"
    except BrokenPipeError:
        raise
    finally:
        try:
            writer.emit("end", {"reason": reason, "snapshots": snapshots})
        except (BrokenPipeError, ValueError):
            pass
