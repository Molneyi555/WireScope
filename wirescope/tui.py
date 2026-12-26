from __future__ import annotations

import curses
import copy
import hashlib
import json
import os
import shutil
import shlex
import socket
import sys
import time
import uuid
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Deque, Dict, Iterable, List, Optional, Set, Tuple

from . import __version__
from .artifacts import atomic_write_text
from .macos import MacOSAdapter
from .models import Connection, Interface, utc_now
from .report import prepare_share_safe_report, report_sharing_metadata
from .watchlist import (
    add_watch_terms,
    canonical_watch_term,
    enabled_watch_terms,
    load_watchlist,
    mutate_watchlist,
    set_watch_terms_enabled,
)


TABS = ("Overview", "Connections", "Processes", "Interfaces", "DNS", "VPN", "Routes", "Graph", "Waterfall", "Timeline", "Problems")
SPARKS = "▁▂▃▄▅▆▇█"

TUI_ACTION_KEYS = {
    "pause": ord("p"),
    "refresh": ord("r"),
    "filter": ord("/"),
    "focus": ord("f"),
    "watch": ord("w"),
    "watched-only": ord("o"),
    "marker": ord("m"),
    "export-private": ord("e"),
    "export-share-safe": ord("E"),
    "reload-watchlist": ord("L"),
    "save-watchlist": ord("P"),
    "help": ord("?"),
    "quit": ord("q"),
}

TUI_ACTION_ALIASES = {
    "pause": ("pause", "resume", "пауза", "продолжить"),
    "refresh": ("refresh", "обновить"),
    "filter": ("filter", "search", "фильтр", "поиск"),
    "focus": ("focus", "фокус"),
    "watch": ("watch", "следить", "наблюдать"),
    "watched-only": ("watched only", "watch only", "только наблюдаемые"),
    "marker": ("marker", "mark", "метка"),
    "export-private": ("private export", "export private", "приватный экспорт"),
    "export-share-safe": ("share safe", "safe export", "безопасный экспорт"),
    "reload-watchlist": ("reload watchlist", "загрузить watchlist", "обновить watchlist"),
    "save-watchlist": ("save watchlist", "сохранить watchlist"),
    "help": ("help", "помощь"),
    "quit": ("quit", "exit", "выход"),
}


# Keep palette actions routed through the same keyboard handlers.
for _action, _key, _aliases in (
    ("reset-filters", "F", ("reset filters", "clear filter", "сбросить фильтры")),
    ("sort", "s", ("sort", "сортировка")),
    ("details", "d", ("details", "подробности")),
    ("closed", "x", ("closed sockets", "закрытые соединения")),
    ("attention", "a", ("attention", "важные события")),
    ("selection", "v", ("selection", "выделение")),
    ("watch-process", "W", ("watch process", "наблюдать приложение")),
    ("reverse-dns", "n", ("reverse dns", "обратный dns")),
    ("inspect-route", "g", ("inspect route", "проверить маршрут")),
):
    TUI_ACTION_KEYS[_action] = ord(_key)
    TUI_ACTION_ALIASES[_action] = _aliases

for _index, (_tab, _ru) in enumerate(zip(TABS, (
    "обзор", "соединения", "процессы", "интерфейсы", "днс", "впн",
    "маршруты", "граф", "водопад", "история", "проблемы",
))):
    _action = "tab-" + _tab.lower()
    TUI_ACTION_KEYS[_action] = ord(str(_index + 1) if _index < 9 else "0" if _index == 9 else "!")
    TUI_ACTION_ALIASES[_action] = (_tab.lower(), "open " + _tab.lower(), _ru)


FILTER_FIELDS = frozenset(("process", "pid", "protocol", "local", "remote", "state", "path",
                           "port", "type", "severity", "source", "target", "kind"))


def parse_live_filter(query: str) -> List[Tuple[str, str, bool]]:
    """AND terms, optional field prefixes and negation; no regex or execution."""
    terms = []
    for token in shlex.split(query):
        negative = token.startswith("-") and len(token) > 1
        token = token[1:] if negative else token
        field, separator, value = token.partition(":")
        if separator and field.casefold() in FILTER_FIELDS:
            if not value:
                raise ValueError(f"Missing value for {field}:")
            terms.append((field.casefold(), value.casefold(), negative))
        else:
            terms.append(("", token.casefold(), negative))
    return terms


def matches_live_filter(terms: List[Tuple[str, str, bool]], fields: Dict[str, Any], text: str) -> bool:
    for field, value, negative in terms:
        candidate = str(fields.get(field, "")).casefold() if field else text.casefold()
        matched = value == candidate if field == "pid" else value in candidate
        if field == "port":
            matched = value in candidate.split()
        if matched == negative:
            return False
    return True


def resolve_tui_action(value: str) -> Optional[int]:
    query = " ".join(value.split()).casefold()
    if not query:
        return None
    exact = [action for action, aliases in TUI_ACTION_ALIASES.items() if query == action or query in aliases]
    if len(exact) == 1:
        return TUI_ACTION_KEYS[exact[0]]
    partial = [
        action
        for action, aliases in TUI_ACTION_ALIASES.items()
        if query in action or any(query in alias for alias in aliases)
    ]
    return TUI_ACTION_KEYS[partial[0]] if len(partial) == 1 else None


def harden_tui_share_safe(value: Any) -> Any:
    """Remove terminal-only identifiers not covered by generic report redaction."""

    if isinstance(value, list):
        return [harden_tui_share_safe(item) for item in value]
    if not isinstance(value, dict):
        return value
    hardened: Dict[str, Any] = {}
    for key, item in value.items():
        normalized = str(key).casefold()
        if normalized in {"pid", "fd", "user", "username", "account"}:
            hardened[key] = "[REDACTED IDENTIFIER]"
        elif normalized in {"path", "source_path"}:
            hardened[key] = "[REDACTED PATH]"
        elif normalized in {"selected_terms", "watch_terms"}:
            hardened[key] = []
        elif normalized in {"focus", "filter"}:
            hardened[key] = None
        else:
            hardened[key] = harden_tui_share_safe(item)
    return hardened


def fit(value: str, width: int) -> str:
    if width <= 0:
        return ""
    if width == 1:
        return value[:1]
    return value if len(value) <= width else value[: width - 1] + "…"


def format_bytes(value: float) -> str:
    units = ("B", "KiB", "MiB", "GiB", "TiB")
    amount = float(value)
    for unit in units:
        if abs(amount) < 1024 or unit == units[-1]:
            return f"{amount:.1f}{unit}" if unit != "B" else f"{int(amount)}B"
        amount /= 1024
    return f"{value}B"


def format_rate(value: float) -> str:
    return f"{format_bytes(value)}/s"


def sparkline(values: Iterable[float], width: int = 24) -> str:
    items = list(values)[-width:]
    if not items:
        return "—"
    peak = max(items)
    if peak <= 0:
        return SPARKS[0] * len(items)
    return "".join(SPARKS[min(len(SPARKS) - 1, int((value / peak) * (len(SPARKS) - 1)))] for value in items)


def connection_target(connection: Connection) -> str:
    return connection.remote.display() if connection.remote else connection.local.display()


def event_time_label(timestamp: str) -> str:
    if "T" in timestamp and len(timestamp) >= 19:
        return timestamp[11:19]
    return fit(timestamp, 12)


def stable_fingerprint(value: Any) -> str:
    """Return a deterministic fingerprint for JSON-like sensor state."""

    serialized = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(serialized.encode("utf-8", errors="replace")).hexdigest()


def network_state_summary(name: str, value: Any) -> str:
    """Build a compact, non-interpretive description of a native sensor snapshot."""

    if name == "routes":
        routes = value if isinstance(value, list) else []
        defaults = [item for item in routes if isinstance(item, dict) and item.get("destination") == "default"]
        if defaults:
            route = defaults[0]
            return f"{len(routes)} routes; default via {route.get('interface', '?')} → {route.get('gateway', '?')}"
        return f"{len(routes)} routes; no IPv4 default observed"
    if name == "dns":
        resolvers = value if isinstance(value, list) else []
        servers = {
            str(server)
            for resolver in resolvers
            if isinstance(resolver, dict)
            for server in resolver.get("nameservers", [])
        }
        return f"{len(resolvers)} resolvers; {', '.join(sorted(servers)) if servers else 'no nameservers exposed'}"
    if name == "vpn":
        vpn = value if isinstance(value, dict) else {}
        interfaces = [
            str(item.get("name"))
            for item in vpn.get("interfaces", [])
            if isinstance(item, dict) and item.get("name")
        ]
        status = "active" if vpn.get("active") else "not detected"
        return f"VPN {status}; interfaces {', '.join(interfaces) if interfaces else '—'}"
    if name == "proxy":
        proxy = value if isinstance(value, dict) else {}
        enabled = sorted(
            key[:-6]
            for key, setting in proxy.items()
            if key.endswith("Enable") and setting not in (0, "0", False, None, "")
        )
        return f"proxy {'enabled: ' + ', '.join(enabled) if enabled else 'not enabled'}"
    return fit(str(value), 120)


def capability_rows(report: Any) -> List[Dict[str, Any]]:
    """Normalize current and legacy adapter capability reports for the TUI."""

    if not isinstance(report, dict):
        return []
    raw = report.get("capabilities", report)
    if not isinstance(raw, dict):
        return []
    rows: List[Dict[str, Any]] = []
    for name, status in raw.items():
        if not isinstance(status, dict) or "available" not in status:
            continue
        rows.append(
            {
                "name": str(name),
                "available": bool(status.get("available")),
                "requires_root": bool(status.get("requires_root")),
                "description": str(status.get("description") or ""),
                "missing_tools": [str(item) for item in status.get("missing_tools", [])],
            }
        )
    return sorted(rows, key=lambda item: (not item["available"], item["name"]))


def diagnostic_health(
    capabilities: Any, command_diagnostics: Any, parser_diagnostics: Any
) -> Dict[str, int]:
    rows = capability_rows(capabilities)
    commands = command_diagnostics if isinstance(command_diagnostics, list) else []
    parsers = parser_diagnostics if isinstance(parser_diagnostics, list) else []
    return {
        "capabilities_available": sum(bool(item["available"]) for item in rows),
        "capabilities_total": len(rows),
        "command_failures": sum(item.get("ok") is False for item in commands if isinstance(item, dict)),
        "command_warnings": sum(bool(item.get("warning_kind")) for item in commands if isinstance(item, dict)),
        "parser_warnings": sum(bool(item.get("warnings")) for item in parsers if isinstance(item, dict)),
        "parser_low_confidence": sum(
            str(item.get("confidence", "")).lower() in ("low", "unknown")
            for item in parsers
            if isinstance(item, dict)
        ),
    }


def problem_rows(state: "LiveMonitor") -> List[Dict[str, str]]:
    """Return bounded, evidence-only limitations and attention signals for the TUI."""

    rows: List[Dict[str, str]] = []
    seen: Set[Tuple[str, str]] = set()

    def add(severity: str, source: str, title: str, detail: str) -> None:
        key = (source, title)
        if key in seen or len(rows) >= 100:
            return
        seen.add(key)
        rows.append(
            {
                "severity": severity,
                "source": source[:40],
                "title": title[:160],
                "detail": detail[:512],
            }
        )

    if state.error:
        add("error", "collector", "Live collection failed", state.error)
    if state.health_error:
        add("warning", "capabilities", "Capability health is unavailable", state.health_error)
    for item in capability_rows(state.capabilities):
        if not item["available"]:
            missing = ", ".join(item["missing_tools"]) or item["description"] or "sensor unavailable"
            qualifier = " (requires elevated privilege)" if item["requires_root"] else ""
            add("limitation", "capability", f"{item['name']} unavailable{qualifier}", missing)
    for item in state.command_health if isinstance(state.command_health, list) else []:
        if not isinstance(item, dict):
            continue
        if item.get("ok") is False or item.get("warning_kind"):
            name = str(item.get("name") or item.get("command") or "native command")
            detail = str(item.get("message") or item.get("detail") or item.get("warning_kind") or "command warning")
            add("warning", "native-command", f"{name} reported a collection warning", detail)
    for item in state.parser_health if isinstance(state.parser_health, list) else []:
        if not isinstance(item, dict):
            continue
        warnings = item.get("warnings") if isinstance(item.get("warnings"), list) else []
        confidence = str(item.get("confidence") or "").lower()
        if warnings or confidence in ("low", "unknown"):
            name = str(item.get("parser") or item.get("name") or "native parser")
            detail = "; ".join(
                str(value.get("message") or value.get("code") or value)
                if isinstance(value, dict)
                else str(value)
                for value in warnings[:4]
            ) or f"confidence: {confidence or 'unknown'}"
            add("warning", "parser", f"{name} evidence may be incomplete", detail)
    for warning in state.vpn.get("warnings", []) if isinstance(state.vpn, dict) else []:
        add("warning", "vpn", "VPN configuration needs attention", str(warning))
    for event in state.events:
        if event.severity in ("warning", "error", "critical"):
            add(event.severity, event.source, event.summary or event.event_type, event.target)
    order = {"critical": 0, "error": 1, "warning": 2, "limitation": 3, "notice": 4}
    return sorted(rows, key=lambda item: (order.get(item["severity"], 9), item["source"], item["title"]))


@dataclass
class LiveEvent:
    timestamp: str
    kind: str
    process: str
    target: str
    event_type: str = "connection.changed"
    source: str = "system.connections"
    severity: str = "info"
    summary: str = ""
    details: Dict[str, Any] = field(default_factory=dict)
    event_id: str = field(default_factory=lambda: f"evt_{uuid.uuid4().hex}")

    def search_text(self) -> str:
        return " ".join(
            (
                self.timestamp,
                self.kind,
                self.process,
                self.target,
                self.event_type,
                self.source,
                self.severity,
                self.summary,
            )
        ).lower()


@dataclass
class LiveMonitor:
    adapter: MacOSAdapter
    process_filter: Optional[str] = None
    tab: int = 0
    selection: int = 0
    scroll: int = 0
    query: str = ""
    sort_mode: str = "process"
    focus_term: str = ""
    attention_only: bool = False
    watched_only: bool = False
    paused: bool = False
    show_help: bool = False
    show_detail: bool = False
    show_closed: bool = False
    connections: List[Connection] = field(default_factory=list)
    interfaces: List[Interface] = field(default_factory=list)
    routes: List[Dict[str, str]] = field(default_factory=list)
    resolvers: List[Dict[str, Any]] = field(default_factory=list)
    vpn: Dict[str, Any] = field(default_factory=dict)
    proxy: Dict[str, Any] = field(default_factory=dict)
    counters: Dict[str, Dict[str, int]] = field(default_factory=dict)
    rates: Dict[str, Dict[str, float]] = field(default_factory=dict)
    history_rx: Deque[float] = field(default_factory=lambda: deque(maxlen=60))
    history_tx: Deque[float] = field(default_factory=lambda: deque(maxlen=60))
    events: Deque[LiveEvent] = field(default_factory=lambda: deque(maxlen=500))
    network_fingerprints: Dict[str, str] = field(default_factory=dict)
    network_values: Dict[str, Any] = field(default_factory=dict)
    capabilities: Dict[str, Any] = field(default_factory=dict)
    command_health: List[Dict[str, Any]] = field(default_factory=list)
    parser_health: List[Dict[str, Any]] = field(default_factory=list)
    health_error: str = ""
    marker_count: int = 0
    opened_total: int = 0
    closed_total: int = 0
    refresh_count: int = 0
    last_refresh: float = 0.0
    last_counter_time: float = 0.0
    last_updated: str = "—"
    collection_ms: float = 0.0
    error: str = ""
    notice: str = ""
    resolved_names: Dict[str, str] = field(default_factory=dict)
    route_details: Dict[str, Dict[str, str]] = field(default_factory=dict)
    selected_terms: Set[str] = field(default_factory=set)
    watch_terms: Set[str] = field(default_factory=set)
    loaded_watch_terms: Set[str] = field(default_factory=set)
    watchlist_sync_enabled: bool = False

    def add_event(self, event: LiveEvent) -> None:
        self.events.appendleft(event)

    def observe_network_state(self, name: str, value: Any, timestamp: Optional[str] = None) -> bool:
        """Record the initial snapshot or a changed network state.

        Returns True when an event was added, which keeps this helper easy to
        test independently from curses and native commands.
        """

        fingerprint = stable_fingerprint(value)
        previous_fingerprint = self.network_fingerprints.get(name)
        if previous_fingerprint == fingerprint:
            return False
        current_value = copy.deepcopy(value)
        previous_value = copy.deepcopy(self.network_values.get(name))
        event_suffix = "snapshot" if previous_fingerprint is None else "changed"
        summary = network_state_summary(name, current_value)
        self.add_event(
            LiveEvent(
                timestamp=timestamp or utc_now(),
                kind="●" if previous_fingerprint is None else "~",
                process=name.upper(),
                target=summary,
                event_type=f"network.{name}.{event_suffix}",
                source=f"system.{name}",
                severity="info" if previous_fingerprint is None else "notice",
                summary=summary,
                details={
                    "previous": previous_value,
                    "current": current_value,
                    "previous_fingerprint": previous_fingerprint,
                    "fingerprint": fingerprint,
                },
            )
        )
        self.network_fingerprints[name] = fingerprint
        self.network_values[name] = current_value
        return True

    def refresh_health(self) -> None:
        """Read optional structured health APIs without requiring new adapters."""

        try:
            capabilities = getattr(self.adapter, "capabilities", None)
            commands = getattr(self.adapter, "command_diagnostics", None)
            parsers = getattr(self.adapter, "parser_diagnostics", None)
            self.capabilities = capabilities() if callable(capabilities) else {}
            self.command_health = commands() if callable(commands) else []
            self.parser_health = parsers() if callable(parsers) else []
            if not isinstance(self.capabilities, dict):
                self.capabilities = {}
            if not isinstance(self.command_health, list):
                self.command_health = []
            if not isinstance(self.parser_health, list):
                self.parser_health = []
            self.health_error = ""
        except Exception as exc:
            # Health is advisory: a third-party/older adapter must not take
            # down the live dashboard merely because this API is absent or bad.
            self.health_error = str(exc)[:160]

    def filtered_events(self) -> List[LiveEvent]:
        values = list(self.events)
        if self.watched_only:
            values = [
                item for item in values
                if bool(item.details.get("watch_match"))
                or self.matches_watch(item.process, item.target, item.event_type, item.summary)
            ]
        if self.focus_term:
            focus = self.focus_term.lower()
            values = [item for item in values if focus in item.search_text()]
        if self.attention_only:
            values = [
                item
                for item in values
                if item.severity in ("notice", "warning", "error", "critical")
                or (item.event_type.startswith("network.") and item.event_type.endswith(".changed"))
            ]
        if self.query:
            terms = parse_live_filter(self.query)
            values = [item for item in values if matches_live_filter(terms, {
                "process": item.process, "target": item.target, "type": item.event_type,
                "severity": item.severity, "source": item.source, "kind": item.kind,
            }, item.search_text())]
        return values

    def selected_event(self) -> Optional[LiveEvent]:
        values = self.filtered_events()
        if not values:
            return None
        self.selection = max(0, min(self.selection, len(values) - 1))
        return values[self.selection]

    def add_marker(self, message: str = "User marker") -> LiveEvent:
        message = message.strip() or "User marker"
        self.marker_count += 1
        event = LiveEvent(
            timestamp=utc_now(),
            kind="◆",
            process="USER",
            target=message,
            event_type="user.marker",
            source="user",
            severity="notice",
            summary=message,
            details={"message": message, "marker_number": self.marker_count},
        )
        self.add_event(event)
        self.notice = f"Marker #{self.marker_count}: {message}"
        return event

    def refresh(self, force_static: bool = False) -> None:
        if self.paused:
            return
        started = time.monotonic()
        try:
            previous = {item.key(): item for item in self.connections}
            current_values = self.adapter.connections()
            if self.process_filter:
                current_values = [item for item in current_values if self.process_filter.lower() in item.process.lower()]
            current = {item.key(): item for item in current_values}
            now_label = utc_now()
            if self.refresh_count > 0:
                for key in current.keys() - previous.keys():
                    item = current[key]
                    target = connection_target(item)
                    watched = self.matches_watch(item.process, target)
                    self.add_event(
                        LiveEvent(
                            now_label,
                            "+",
                            item.process,
                            target,
                            event_type="connection.opened",
                            severity="notice" if watched else "info",
                            summary=f"{item.process} opened {target}",
                            details={**item.to_dict(), "watch_match": watched},
                        )
                    )
                    self.opened_total += 1
                for key in previous.keys() - current.keys():
                    item = previous[key]
                    target = connection_target(item)
                    watched = self.matches_watch(item.process, target)
                    self.add_event(
                        LiveEvent(
                            now_label,
                            "−",
                            item.process,
                            target,
                            event_type="connection.closed",
                            severity="notice" if watched else "info",
                            summary=f"{item.process} closed {target}",
                            details={**item.to_dict(), "watch_match": watched},
                        )
                    )
                    self.closed_total += 1
            self.connections = list(current.values())

            new_counters = self.adapter.interface_counters()
            counter_time = time.monotonic()
            if self.counters and self.last_counter_time and new_counters:
                elapsed = max(0.001, counter_time - self.last_counter_time)
                rates: Dict[str, Dict[str, float]] = {}
                for name, values in new_counters.items():
                    old = self.counters.get(name, {})
                    rates[name] = {
                        "rx": max(0.0, (values.get("rx_bytes", 0) - old.get("rx_bytes", values.get("rx_bytes", 0))) / elapsed),
                        "tx": max(0.0, (values.get("tx_bytes", 0) - old.get("tx_bytes", values.get("tx_bytes", 0))) / elapsed),
                    }
                self.rates = rates
                self.history_rx.append(sum(value["rx"] for value in rates.values()))
                self.history_tx.append(sum(value["tx"] for value in rates.values()))
            self.counters = new_counters
            self.last_counter_time = counter_time

            if force_static or self.refresh_count % 3 == 0:
                self.interfaces = self.adapter.interfaces()
                self.routes = self.adapter.routes()
                self.resolvers = self.adapter.dns_resolvers()
                self.vpn = self.adapter.vpn_status()
                self.proxy = self.adapter.proxy_config()
                self.observe_network_state("routes", self.routes, now_label)
                self.observe_network_state("dns", self.resolvers, now_label)
                self.observe_network_state("vpn", self.vpn, now_label)
                self.observe_network_state("proxy", self.proxy, now_label)
                self.refresh_health()
            self.refresh_count += 1
            self.last_updated = time.strftime("%H:%M:%S")
            self.last_refresh = time.monotonic()
            self.collection_ms = (self.last_refresh - started) * 1000
            self.error = ""
        except Exception as exc:  # keep the UI usable when one native sensor fails
            self.error = str(exc)[:200]
            self.last_refresh = time.monotonic()

    def filtered_connections(self) -> List[Connection]:
        values = self.connections if self.show_closed else [item for item in self.connections if item.state != "CLOSED"]
        if self.watched_only:
            values = [
                item for item in values
                if self.matches_watch(item.process, connection_target(item), item.path, item.protocol, item.state)
            ]
        if self.focus_term:
            focus = self.focus_term.lower()
            values = [
                item
                for item in values
                if focus
                in " ".join(
                    (
                        item.process,
                        str(item.pid),
                        item.remote.display() if item.remote else item.local.display(),
                        item.path,
                    )
                ).lower()
            ]
        if self.query:
            terms = parse_live_filter(self.query)
            def matches(item: Connection) -> bool:
                fields = {
                    "process": item.process, "pid": item.pid, "protocol": item.protocol,
                    "local": item.local.display(), "remote": item.remote.display() if item.remote else "",
                    "state": item.state, "path": item.path,
                    "port": f"{item.local.port} {item.remote.port if item.remote else ''}",
                }
                return matches_live_filter(terms, fields, " ".join(str(value) for value in fields.values()))
            values = [item for item in values if matches(item)]
        if self.sort_mode == "remote":
            return sorted(values, key=lambda item: (connection_target(item), item.process, item.pid))
        if self.sort_mode == "state":
            return sorted(values, key=lambda item: (item.state, item.process, item.pid))
        if self.sort_mode == "pid":
            return sorted(values, key=lambda item: (item.pid, item.process, connection_target(item)))
        return sorted(values, key=lambda item: (item.process.lower(), item.pid, connection_target(item)))

    def selected_connection(self) -> Optional[Connection]:
        values = self.filtered_connections()
        if not values:
            return None
        self.selection = max(0, min(self.selection, len(values) - 1))
        return values[self.selection]

    def export(self, *, share_safe: bool = False) -> str:
        timestamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        suffix = "-share-safe" if share_safe else ""
        path = Path(f"wirescope-live-{timestamp}{suffix}.json")
        report = {
            "timestamp": utc_now(),
            "connections": [item.to_dict() for item in self.connections],
            "interfaces": [item.to_dict() for item in self.interfaces],
            "routes": self.routes,
            "dns": self.resolvers,
            "vpn": self.vpn,
            "proxy": self.proxy,
            "interface_counters": self.counters,
            "events": [event.__dict__ for event in self.events],
            "capabilities": self.capabilities,
            "command_diagnostics": self.command_health,
            "parser_diagnostics": self.parser_health,
            "view_state": {
                "focus": self.focus_term or None,
                "attention_only": self.attention_only,
                "watched_only": self.watched_only,
                "filter": self.query or None,
                "selected_terms": sorted(self.selected_terms),
                "watch_terms": sorted(self.watch_terms),
            },
        }
        if share_safe:
            report = harden_tui_share_safe(prepare_share_safe_report(report))
            report["sharing_safety"]["redactions"]["process_identifiers"] = True
            report["sharing_safety"]["redactions"]["terminal_view_terms"] = True
        else:
            report["sharing_safety"] = report_sharing_metadata(False)
        atomic_write_text(path, json.dumps(report, ensure_ascii=False, indent=2))
        mode = "share-safe (review before sharing)" if share_safe else "private"
        self.notice = f"Exported {mode} snapshot: {path}"
        return str(path)

    def resolve_selected(self) -> None:
        item = self.selected_connection()
        if item is None or item.remote is None:
            self.notice = "Selected row has no remote endpoint"
            return
        host = item.remote.host.split("%", 1)[0]
        try:
            name = socket.gethostbyaddr(host)[0]
            self.resolved_names[host] = name
            self.notice = f"{host} → {name}"
        except OSError as exc:
            self.notice = f"No reverse DNS name for {host}: {exc}"

    def inspect_selected_route(self) -> None:
        item = self.selected_connection()
        if item is None or item.remote is None:
            self.notice = "Selected row has no remote endpoint"
            return
        host = item.remote.host.split("%", 1)[0]
        try:
            self.route_details[host] = self.adapter.route_for(host)
            route = self.route_details[host]
            self.notice = f"Route to {host}: {route.get('interface', '?')} → {route.get('gateway', '?')}"
        except Exception as exc:
            self.notice = f"Route lookup failed: {exc}"

    def toggle_linked_selection(self) -> None:
        value: Optional[str] = None
        if self.tab in (1, 7):
            item = self.selected_connection()
            if item is not None:
                value = f"{item.process}|{connection_target(item)}"
        elif self.tab in (8, 9):
            event = self.selected_event()
            if event is not None:
                value = f"{event.process}|{event.target}"
        if value is None:
            self.notice = "Linked selection is available in Connections, Graph, Waterfall, and Timeline"
            return
        if value in self.selected_terms:
            self.selected_terms.remove(value)
        elif len(self.selected_terms) < 20:
            self.selected_terms.add(value)
        else:
            self.notice = "Linked multi-selection is bounded to 20 items"
            return
        self.notice = f"Linked selection: {len(self.selected_terms)} item(s)"

    def toggle_focus_on_selection(self) -> None:
        value = ""
        if self.tab in (1, 7):
            item = self.selected_connection()
            if item is not None:
                value = item.process or connection_target(item)
        elif self.tab in (8, 9):
            event = self.selected_event()
            if event is not None:
                value = event.process if event.process not in ("", "USER") else event.target
        if not value:
            self.notice = "Focus is available for Connections, Graph, Waterfall, and Timeline selections"
            return
        self.focus_term = "" if self.focus_term.lower() == value.lower() else value
        self.query = ""
        self.selection = 0
        self.scroll = 0
        self.notice = f"Focus: {self.focus_term}" if self.focus_term else "Focus cleared"

    def matches_watch(self, *values: str) -> bool:
        haystack = " ".join(values).casefold()
        return any(term.casefold() in haystack for term in self.watch_terms)

    def load_saved_watch_terms(self) -> bool:
        try:
            document, warnings = load_watchlist()
            self.watch_terms = set(enabled_watch_terms(document))
            self.loaded_watch_terms = set(self.watch_terms)
            self.watchlist_sync_enabled = True
            detail = f"; {warnings[0]}" if warnings else ""
            self.notice = f"Shared Watchlist loaded: {len(self.watch_terms)} active{detail}"
            return True
        except (OSError, ValueError) as exc:
            self.notice = f"Watchlist sync failed: {exc}"
            return False

    def persist_watch_terms(self) -> bool:
        try:
            current = {canonical_watch_term(term): term for term in self.watch_terms}
            baseline = {canonical_watch_term(term): term for term in self.loaded_watch_terms}
            enabled = [current[key] for key in current.keys() - baseline.keys()]
            disabled = [baseline[key] for key in baseline.keys() - current.keys()]

            def apply_delta(document: Dict[str, Any]) -> Dict[str, Any]:
                document, _updated = set_watch_terms_enabled(document, disabled, False)
                document, updated = set_watch_terms_enabled(document, enabled, True)
                updated_keys = {canonical_watch_term(term) for term in updated}
                missing = [term for term in enabled if canonical_watch_term(term) not in updated_keys]
                document, _added, _duplicates = add_watch_terms(document, missing)
                return document

            _document, warnings = mutate_watchlist(apply_delta)
            self.loaded_watch_terms = set(self.watch_terms)
            self.watchlist_sync_enabled = True
            detail = f"; {warnings[0]}" if warnings else ""
            self.notice = f"Shared Watchlist saved: {len(self.watch_terms)} active{detail}"
            return True
        except (OSError, ValueError) as exc:
            self.notice = f"Watchlist sync failed: {exc}"
            return False

    def watched_connection_count(self) -> int:
        return sum(
            self.matches_watch(item.process, connection_target(item), item.path, item.protocol, item.state)
            for item in self.connections
        )

    def toggle_watch_on_selection(self, prefer_process: bool = False) -> None:
        value = ""
        if self.tab in (1, 7):
            item = self.selected_connection()
            if item is not None:
                value = item.process if prefer_process or item.remote is None else item.remote.host
        elif self.tab in (8, 9):
            event = self.selected_event()
            if event is not None:
                value = event.process if prefer_process and event.process not in ("", "USER") else event.target
        if not value:
            self.notice = "Watch is available for Connections, Graph, Waterfall, and Timeline selections"
            return
        existing = next((term for term in self.watch_terms if term.casefold() == value.casefold()), None)
        if existing is not None:
            self.watch_terms.remove(existing)
            self.notice = f"Watch removed: {value}"
        elif len(self.watch_terms) < 32:
            self.watch_terms.add(value)
            self.notice = f"Watching: {value}"
        else:
            self.notice = "The shared Watchlist is bounded to 32 terms"
            return
        if self.watchlist_sync_enabled:
            self.persist_watch_terms()


# Backward-compatible public name used by existing TUI integrations. Both the
# curses UI and native JSON stream instantiate this one shared collector.
LiveState = LiveMonitor


def safe_add(window: Any, y: int, x: int, text: str, attr: int = 0) -> None:
    height, width = window.getmaxyx()
    if y < 0 or y >= height or x < 0 or x >= width:
        return
    try:
        window.addnstr(y, x, text, max(0, width - x - 1), attr)
    except curses.error:
        pass


def color(index: int) -> int:
    try:
        return curses.color_pair(index)
    except curses.error:
        return 0


def tab_shortcut(index: int) -> str:
    if index < 9:
        return str(index + 1)
    if index == 9:
        return "0"
    return "!"


def tab_at_x(x: int, width: int = 10_000) -> Optional[int]:
    cursor = 1
    for index, tab in enumerate(TABS):
        label = f" {tab_shortcut(index)}:{tab} "
        if cursor <= x < min(width, cursor + len(label)):
            return index
        cursor += len(label) + 1
    return None


def draw_header(screen: Any, state: LiveState) -> int:
    height, width = screen.getmaxyx()
    title = f" WireScope {__version__} "
    status = "PAUSED" if state.paused else f"LIVE {state.last_updated}"
    safe_add(screen, 0, 0, title, curses.A_BOLD | color(1))
    safe_add(screen, 0, max(len(title) + 1, width - len(status) - 2), status, curses.A_BOLD | color(3 if state.paused else 2))
    x = 1
    for index, tab in enumerate(TABS):
        label = f" {tab_shortcut(index)}:{tab} "
        attr = curses.A_REVERSE | curses.A_BOLD if index == state.tab else color(5)
        if x + len(label) < width:
            safe_add(screen, 2, x, label, attr)
        x += len(label) + 1
    safe_add(screen, 3, 0, "─" * max(0, width - 1), color(5))
    return 4


def draw_status(screen: Any, state: LiveState) -> None:
    height, width = screen.getmaxyx()
    message = state.error or state.notice
    if not message:
        scope = []
        if state.focus_term:
            scope.append(f"focus={state.focus_term!r}")
        if state.attention_only:
            scope.append("attention-only")
        if state.watched_only:
            scope.append("watched-only")
        if state.watch_terms:
            scope.append(f"watch={len(state.watch_terms)}/{state.watched_connection_count()} matches")
        prefix = " · ".join(scope)
        shortcuts = "q quit  ←/→ tabs  ↑/↓ select  w watch  o watched-only  : actions  / filter  ? help"
        message = f"{prefix}  {shortcuts}" if prefix else shortcuts
    attr = color(4) | curses.A_BOLD if state.error else color(5)
    safe_add(screen, height - 1, 0, fit(" " + message, width - 1), attr)


def draw_overview(screen: Any, state: LiveState, top: int) -> None:
    height, width = screen.getmaxyx()
    remote = [item for item in state.connections if item.remote]
    listening = [item for item in state.connections if item.state == "LISTEN"]
    tcp = sum(item.protocol == "TCP" for item in remote)
    udp = sum(item.protocol == "UDP" for item in remote)
    vpn_active = bool(state.vpn.get("active"))
    stats = [
        ("CONNECTIONS", str(len(state.connections)), 1),
        ("REMOTE", str(len(remote)), 2),
        ("LISTEN", str(len(listening)), 3),
        ("TCP", str(tcp), 1),
        ("UDP/QUIC", str(udp), 1),
        ("VPN", "ACTIVE" if vpn_active else "OFF", 2 if vpn_active else 4),
    ]
    card_width = max(14, (width - 2) // max(1, min(len(stats), 6)))
    for index, (label, value, pair) in enumerate(stats):
        x = 1 + index * card_width
        if x >= width - 5:
            break
        safe_add(screen, top, x, label, color(5))
        safe_add(screen, top + 1, x, value, curses.A_BOLD | color(pair))

    rx = sum(item.get("rx", 0.0) for item in state.rates.values())
    tx = sum(item.get("tx", 0.0) for item in state.rates.values())
    safe_add(screen, top + 3, 1, "TRAFFIC", curses.A_BOLD | color(1))
    safe_add(screen, top + 4, 1, f"↓ {format_rate(rx):>12}  {sparkline(state.history_rx, max(8, min(30, width // 4)))}", color(2))
    safe_add(screen, top + 5, 1, f"↑ {format_rate(tx):>12}  {sparkline(state.history_tx, max(8, min(30, width // 4)))}", color(3))
    safe_add(screen, top + 6, 1, f"Opened {state.opened_total} · Closed {state.closed_total} · collection {state.collection_ms:.0f}ms", color(5))

    split = max(35, width // 2)
    process_counts = Counter(item.process for item in remote)
    safe_add(screen, top + 3, split, "TOP PROCESSES", curses.A_BOLD | color(1))
    for index, (name, count) in enumerate(process_counts.most_common(max(3, min(8, height - top - 11)))):
        safe_add(screen, top + 4 + index, split, f"{fit(name, 22):22} {count:>5} connections")

    event_top = top + 9
    health = diagnostic_health(state.capabilities, state.command_health, state.parser_health)
    available = health["capabilities_available"]
    total = health["capabilities_total"]
    health_text = (
        f"SENSORS {available}/{total}  command failures {health['command_failures']}  "
        f"warnings {health['command_warnings']}  parser low-confidence {health['parser_low_confidence']}"
        if total
        else "SENSORS health API unavailable (legacy adapter)"
    )
    safe_add(screen, event_top, 1, health_text, color(3) if health["command_failures"] else color(5))
    event_top += 2
    split_events = width >= 104
    event_width = max(20, (width // 2) - 3) if split_events else max(20, width - 3)
    safe_add(screen, event_top, 1, "RECENT TIMELINE EVENTS", curses.A_BOLD | color(1))
    visible_rows = max(1, height - event_top - 3)
    for index, event in enumerate(list(state.events)[:visible_rows]):
        pair = 2 if event.kind == "+" else (4 if event.kind == "−" else 3 if event.severity == "notice" else 5)
        label = f"{event_time_label(event.timestamp)} {event.kind} {fit(event.event_type, 24)} {event.summary or event.target}"
        safe_add(screen, event_top + 1 + index, 1, fit(label, event_width), color(pair))
    if not state.events:
        safe_add(screen, event_top + 1, 1, "Waiting for changes…", color(5))

    if split_events:
        health_x = width // 2 + 1
        safe_add(screen, event_top, health_x, "CAPABILITY HEALTH", curses.A_BOLD | color(1))
        rows = capability_rows(state.capabilities)
        for index, item in enumerate(rows[:visible_rows]):
            marker = "OK" if item["available"] else "MISS"
            root = " root" if item["requires_root"] else ""
            line = f"{marker:4} {item['name']}{root}"
            safe_add(screen, event_top + 1 + index, health_x, line, color(2 if item["available"] else 4))
        if state.health_error:
            safe_add(screen, event_top + 1, health_x, "Health: " + state.health_error, color(4))


def draw_connections(screen: Any, state: LiveState, top: int) -> None:
    height, width = screen.getmaxyx()
    values = state.filtered_connections()
    available = max(1, height - top - 3 - (10 if state.show_detail else 0))
    state.selection = max(0, min(state.selection, max(0, len(values) - 1)))
    if state.selection < state.scroll:
        state.scroll = state.selection
    elif state.selection >= state.scroll + available:
        state.scroll = state.selection - available + 1
    query = f" filter={state.query!r}" if state.query else ""
    safe_add(screen, top, 1, f"{len(values)}/{len(state.connections)} sockets · sort={state.sort_mode} · closed={'shown' if state.show_closed else 'hidden'}{query}", color(5))
    remote_width = max(20, width - 70)
    safe_add(screen, top + 1, 1, f"{'PROCESS':16} {'PID':>7} {'PROTO':5} {'REMOTE':{remote_width}} {'STATE':13} PATH", curses.A_BOLD)
    for row, item in enumerate(values[state.scroll : state.scroll + available]):
        absolute = state.scroll + row
        target = item.remote.display() if item.remote else item.local.display()
        text = f"{fit(item.process, 16):16} {item.pid:>7} {item.protocol:5} {fit(target, remote_width):{remote_width}} {fit(item.state or '—', 13):13} {item.path}"
        attr = curses.A_REVERSE if absolute == state.selection else 0
        if state.matches_watch(item.process, target, item.path, item.protocol, item.state):
            attr |= curses.A_BOLD | color(3)
        elif item.state == "CLOSED":
            attr |= color(4)
        elif item.remote:
            attr |= color(2)
        safe_add(screen, top + 2 + row, 1, text, attr)
    if not values:
        safe_add(screen, top + 3, 2, "No matching connections", color(3))
    if state.show_detail:
        item = state.selected_connection()
        detail_top = height - 11
        safe_add(screen, detail_top, 0, "─" * max(0, width - 1), color(5))
        safe_add(screen, detail_top + 1, 1, "CONNECTION DETAILS", curses.A_BOLD | color(1))
        if item:
            details = [
                f"Process: {item.process}  PID: {item.pid}  User: {item.user}  FD: {item.fd}",
                f"Protocol: {item.protocol}/{item.family}  State: {item.state or '—'}  Path: {item.path}",
                f"Local: {item.local.display()}",
                f"Remote: {item.remote.display() if item.remote else '—'}",
            ]
            if item.remote:
                host = item.remote.host.split("%", 1)[0]
                details.append(f"Reverse DNS: {state.resolved_names.get(host, 'press n to resolve')}")
                route = state.route_details.get(host)
                details.append(
                    f"Effective route: {route.get('interface', '?')} → {route.get('gateway', '?')} (MTU {route.get('mtu', '?')})"
                    if route
                    else "Effective route: press g to inspect"
                )
            for offset, line in enumerate(details):
                safe_add(screen, detail_top + 2 + offset, 2, line)


def process_rows(connections: Iterable[Connection]) -> List[Dict[str, Any]]:
    rows: Dict[Tuple[str, int], Dict[str, Any]] = {}
    for item in connections:
        key = (item.process, item.pid)
        row = rows.setdefault(key, {"process": item.process, "pid": item.pid, "total": 0, "remote": 0, "tcp": 0, "udp": 0, "listen": 0, "targets": set()})
        row["total"] += 1
        row["remote"] += int(item.remote is not None)
        row["tcp"] += int(item.protocol == "TCP")
        row["udp"] += int(item.protocol == "UDP")
        row["listen"] += int(item.state == "LISTEN")
        if item.remote:
            row["targets"].add(item.remote.host)
    return sorted(rows.values(), key=lambda row: (-row["remote"], -row["total"], row["process"].lower()))


def draw_processes(screen: Any, state: LiveState, top: int) -> None:
    height, width = screen.getmaxyx()
    rows = process_rows(state.filtered_connections())
    safe_add(screen, top, 1, f"{len(rows)} processes owning network sockets", color(5))
    safe_add(screen, top + 1, 1, f"{'PROCESS':22} {'PID':>7} {'ALL':>6} {'REMOTE':>7} {'TCP':>6} {'UDP':>6} {'LISTEN':>7} UNIQUE TARGETS", curses.A_BOLD)
    for index, row in enumerate(rows[: max(1, height - top - 3)]):
        text = f"{fit(row['process'], 22):22} {row['pid']:>7} {row['total']:>6} {row['remote']:>7} {row['tcp']:>6} {row['udp']:>6} {row['listen']:>7} {len(row['targets']):>14}"
        safe_add(screen, top + 2 + index, 1, text, color(2) if row["remote"] else 0)


def draw_interfaces(screen: Any, state: LiveState, top: int) -> None:
    height, width = screen.getmaxyx()
    safe_add(screen, top, 1, f"{'NAME':10} {'STATUS':10} {'MTU':>6} {'RX RATE':>13} {'TX RATE':>13} {'RX TOTAL':>12} {'TX TOTAL':>12} ADDRESSES", curses.A_BOLD)
    for index, item in enumerate(state.interfaces[: max(1, height - top - 2)]):
        rate = state.rates.get(item.name, {})
        totals = state.counters.get(item.name, {})
        addresses = ", ".join(item.ipv4 + item.ipv6)
        status = item.status if item.status != "unknown" else ("up" if "UP" in item.flags else "down")
        text = (
            f"{item.name:10} {status:10} {item.mtu or 0:>6} "
            f"{format_rate(rate.get('rx', 0)):>13} {format_rate(rate.get('tx', 0)):>13} "
            f"{format_bytes(totals.get('rx_bytes', 0)):>12} {format_bytes(totals.get('tx_bytes', 0)):>12} {addresses}"
        )
        attr = color(3) if item.is_vpn else (color(2) if status in ("active", "up") else color(5))
        safe_add(screen, top + 1 + index, 1, text, attr)


def draw_dns(screen: Any, state: LiveState, top: int) -> None:
    row = top
    safe_add(screen, row, 1, "SYSTEM RESOLVERS", curses.A_BOLD | color(1))
    row += 1
    if not state.resolvers:
        safe_add(screen, row, 2, "macOS did not expose resolver configuration", color(3))
        row += 1
    for resolver in state.resolvers:
        servers = ", ".join(resolver.get("nameservers", [])) or "scoped/system resolver"
        interface = resolver.get("if_index", "")
        safe_add(screen, row, 2, f"#{resolver.get('id', '?'):>2}  {servers}  {interface}")
        row += 1
        domains = resolver.get("search_domains", [])
        if domains:
            safe_add(screen, row, 6, "search: " + ", ".join(domains), color(5))
            row += 1
    row += 1
    safe_add(screen, row, 1, "SYSTEM PROXY", curses.A_BOLD | color(1))
    row += 1
    if not state.proxy:
        safe_add(screen, row, 2, "No system proxy configured", color(5))
    else:
        for key, value in state.proxy.items():
            safe_add(screen, row, 2, f"{key}: {value}")
            row += 1


def draw_vpn(screen: Any, state: LiveState, top: int) -> None:
    active = bool(state.vpn.get("active"))
    full = bool(state.vpn.get("full_tunnel_likely"))
    safe_add(screen, top, 1, f"VPN {'ACTIVE' if active else 'NOT DETECTED'}", curses.A_BOLD | color(2 if active else 4))
    safe_add(screen, top + 1, 1, f"Full tunnel likely: {'yes' if full else 'no / split tunnel'}")
    row = top + 3
    safe_add(screen, row, 1, f"{'INTERFACE':12} {'MTU':>7} ADDRESSES", curses.A_BOLD)
    row += 1
    for item in state.vpn.get("interfaces", []):
        addresses = ", ".join(item.get("ipv4", []) + item.get("ipv6", [])) or "—"
        safe_add(screen, row, 1, f"{item.get('name', ''):12} {item.get('mtu') or 0:>7} {addresses}", color(3))
        row += 1
    row += 1
    safe_add(screen, row, 1, "DEFAULT ROUTES", curses.A_BOLD)
    row += 1
    for route in state.vpn.get("default_routes", []):
        safe_add(screen, row, 2, f"{route.get('gateway')} via {route.get('interface')} ({route.get('flags')})")
        row += 1
    for warning in state.vpn.get("warnings", []):
        safe_add(screen, row + 1, 1, "⚠ " + warning, color(3) | curses.A_BOLD)
        row += 1


def draw_routes(screen: Any, state: LiveState, top: int) -> None:
    height, width = screen.getmaxyx()
    safe_add(screen, top, 1, f"{len(state.routes)} IPv4 routes", color(5))
    safe_add(screen, top + 1, 1, f"{'DESTINATION':24} {'GATEWAY':30} {'INTERFACE':12} FLAGS", curses.A_BOLD)
    for index, route in enumerate(state.routes[: max(1, height - top - 3)]):
        text = f"{fit(route.get('destination', ''), 24):24} {fit(route.get('gateway', ''), 30):30} {route.get('interface', ''):12} {route.get('flags', '')}"
        attr = color(3) if route.get("interface", "").startswith(("utun", "tun", "ppp", "wg")) else 0
        safe_add(screen, top + 2 + index, 1, text, attr)


def draw_graph(screen: Any, state: LiveState, top: int) -> None:
    height, width = screen.getmaxyx()
    values = state.filtered_connections()
    available = max(1, height - top - 5)
    state.selection = max(0, min(state.selection, max(0, len(values) - 1)))
    if state.selection < state.scroll:
        state.scroll = state.selection
    elif state.selection >= state.scroll + available:
        state.scroll = state.selection - available + 1
    safe_add(
        screen,
        top,
        1,
        f"LIVE CORRELATION GRAPH · {len(values)} process→endpoint edges · {len(state.selected_terms)} selected",
        curses.A_BOLD | color(1),
    )
    safe_add(
        screen,
        top + 1,
        1,
        "Confidence: observed socket ownership · press v for linked multi-select",
        color(5),
    )
    for row, item in enumerate(values[state.scroll : state.scroll + available]):
        absolute = state.scroll + row
        target = connection_target(item)
        signature = f"{item.process}|{target}"
        marker = "◆" if signature in state.selected_terms else "○"
        relation = "LISTENS_ON" if item.state == "LISTEN" else "CONNECTS_TO"
        label = f"{marker} {fit(item.process, 20):20} ─{relation}/{item.protocol}→ {fit(target, max(12, width - 58))}"
        attr = curses.A_REVERSE if absolute == state.selection else 0
        attr |= color(3 if signature in state.selected_terms else 2 if item.remote else 5)
        safe_add(screen, top + 3 + row, 1, label, attr)
    if not values:
        safe_add(screen, top + 3, 2, "No socket evidence is available for the current filter", color(3))


def draw_waterfall(screen: Any, state: LiveState, top: int) -> None:
    height, width = screen.getmaxyx()
    values = state.filtered_events()
    available = max(1, height - top - 6)
    state.selection = max(0, min(state.selection, max(0, len(values) - 1)))
    if state.selection < state.scroll:
        state.scroll = state.selection
    elif state.selection >= state.scroll + available:
        state.scroll = state.selection - available + 1
    safe_add(screen, top, 1, "CORRELATED WATERFALL · live sensor chronology", curses.A_BOLD | color(1))
    safe_add(
        screen,
        top + 1,
        1,
        "Browser request timing unavailable; ingest HAR/NetLog for request phases.",
        color(3),
    )
    lane_width = max(8, width - 55)
    visible = values[state.scroll : state.scroll + available]
    for row, event in enumerate(visible):
        absolute = state.scroll + row
        signature = f"{event.process}|{event.target}"
        marker = "◆" if signature in state.selected_terms else "│"
        offset = min(lane_width - 1, row * max(1, lane_width // max(1, len(visible))))
        lane = " " * offset + ("━━━━" if event.kind in ("+", "−") else "●")
        label_width = max(12, min(32, width // 3))
        label = f"{event_time_label(event.timestamp)} {marker} {fit(event.event_type, label_width):{label_width}} {fit(lane, lane_width)}"
        attr = curses.A_REVERSE if absolute == state.selection else 0
        attr |= color(3 if signature in state.selected_terms else 2 if event.kind == "+" else 4 if event.kind == "−" else 5)
        safe_add(screen, top + 3 + row, 1, label, attr)
    if not values:
        safe_add(screen, top + 3, 2, "No sensor events yet; waterfall remains unevaluable", color(3))


def draw_timeline(screen: Any, state: LiveState, top: int) -> None:
    height, width = screen.getmaxyx()
    values = state.filtered_events()
    detail_visible = state.show_detail and height >= 18
    detail_height = 9 if detail_visible else 0
    available = max(1, height - top - 3 - detail_height)
    state.selection = max(0, min(state.selection, max(0, len(values) - 1)))
    if state.selection < state.scroll:
        state.scroll = state.selection
    elif state.selection >= state.scroll + available:
        state.scroll = state.selection - available + 1

    query = f" · filter={state.query!r}" if state.query else ""
    safe_add(
        screen,
        top,
        1,
        f"{len(values)}/{len(state.events)} events · newest first · markers {state.marker_count}{query}",
        color(5),
    )
    if width >= 92:
        type_width = min(30, max(20, width // 4))
        source_width = min(22, max(14, width // 6))
        summary_width = max(12, width - type_width - source_width - 19)
        safe_add(
            screen,
            top + 1,
            1,
            f"{'TIME':8} {'K':1} {'TYPE':{type_width}} {'SOURCE':{source_width}} SUMMARY",
            curses.A_BOLD,
        )
    else:
        type_width = min(25, max(16, width // 3))
        source_width = 0
        summary_width = max(10, width - type_width - 14)
        safe_add(screen, top + 1, 1, f"{'TIME':8} {'K':1} {'TYPE':{type_width}} SUMMARY", curses.A_BOLD)

    for row, event in enumerate(values[state.scroll : state.scroll + available]):
        absolute = state.scroll + row
        summary = event.summary or event.target
        if source_width:
            text = (
                f"{event_time_label(event.timestamp):8} {event.kind:1} "
                f"{fit(event.event_type, type_width):{type_width}} "
                f"{fit(event.source, source_width):{source_width}} {fit(summary, summary_width)}"
            )
        else:
            text = (
                f"{event_time_label(event.timestamp):8} {event.kind:1} "
                f"{fit(event.event_type, type_width):{type_width}} {fit(summary, summary_width)}"
            )
        signature = f"{event.process}|{event.target}"
        attr = curses.A_REVERSE if absolute == state.selection else 0
        if signature in state.selected_terms:
            attr |= curses.A_BOLD | color(3)
        if state.matches_watch(event.process, event.target, event.event_type):
            attr |= curses.A_BOLD | color(1)
        if event.kind == "+":
            attr |= color(2)
        elif event.kind == "−" or event.severity in ("error", "critical"):
            attr |= color(4)
        elif event.severity in ("notice", "warning"):
            attr |= color(3)
        else:
            attr |= color(5)
        safe_add(screen, top + 2 + row, 1, text, attr)
    if not values:
        safe_add(screen, top + 3, 2, "No matching timeline events", color(3))

    if detail_visible:
        event = state.selected_event()
        detail_top = height - 10
        safe_add(screen, detail_top, 0, "─" * max(0, width - 1), color(5))
        safe_add(screen, detail_top + 1, 1, "EVENT DETAILS", curses.A_BOLD | color(1))
        if event:
            safe_add(
                screen,
                detail_top + 2,
                2,
                f"{event.timestamp}  {event.event_type}  source={event.source}  severity={event.severity}",
            )
            safe_add(screen, detail_top + 3, 2, event.summary or event.target)
            detail_json = json.dumps(event.details, ensure_ascii=False, indent=2, sort_keys=True, default=str)
            for offset, line in enumerate(detail_json.splitlines()[:5]):
                safe_add(screen, detail_top + 4 + offset, 2, line, color(5))
    elif state.show_detail:
        safe_add(screen, height - 2, 1, "Event details need at least 18 terminal rows", color(3))


def draw_problems(screen: Any, state: LiveState, top: int) -> None:
    height, width = screen.getmaxyx()
    rows = problem_rows(state)
    detail_visible = state.show_detail and height >= 18 and bool(rows)
    detail_height = 7 if detail_visible else 0
    available = max(1, height - top - 4 - detail_height)
    state.selection = max(0, min(state.selection, max(0, len(rows) - 1)))
    if state.selection < state.scroll:
        state.scroll = state.selection
    elif state.selection >= state.scroll + available:
        state.scroll = state.selection - available + 1

    errors = sum(item["severity"] in ("critical", "error") for item in rows)
    warnings = sum(item["severity"] == "warning" for item in rows)
    limitations = sum(item["severity"] == "limitation" for item in rows)
    title = f"PROBLEMS · {errors} errors · {warnings} warnings · {limitations} visibility limits"
    safe_add(screen, top, 1, title, curses.A_BOLD | color(4 if errors else 3 if warnings else 2))
    safe_add(
        screen,
        top + 1,
        1,
        "Evidence-only: unavailable sensors and direct warnings are shown; absence is not a guarantee.",
        color(5),
    )
    if not rows:
        safe_add(screen, top + 3, 2, "No current collection problems were observed.", curses.A_BOLD | color(2))
        safe_add(screen, top + 4, 2, "Press r to refresh capabilities or ? for all shortcuts.", color(5))
        return

    severity_width = 10
    source_width = min(22, max(12, width // 6))
    title_width = max(18, width - severity_width - source_width - 6)
    safe_add(
        screen,
        top + 2,
        1,
        f"{'LEVEL':{severity_width}} {'SOURCE':{source_width}} ISSUE",
        curses.A_BOLD,
    )
    for offset, item in enumerate(rows[state.scroll : state.scroll + available]):
        absolute = state.scroll + offset
        text = (
            f"{item['severity'].upper():{severity_width}} "
            f"{fit(item['source'], source_width):{source_width}} {fit(item['title'], title_width)}"
        )
        pair = 4 if item["severity"] in ("critical", "error") else 3 if item["severity"] == "warning" else 5
        attr = color(pair) | (curses.A_REVERSE if absolute == state.selection else 0)
        safe_add(screen, top + 3 + offset, 1, text, attr)

    if detail_visible:
        item = rows[state.selection]
        detail_top = height - 8
        safe_add(screen, detail_top, 0, "─" * max(0, width - 1), color(5))
        safe_add(screen, detail_top + 1, 1, "PROBLEM DETAILS", curses.A_BOLD | color(1))
        safe_add(screen, detail_top + 2, 2, f"{item['severity'].upper()} · {item['source']} · {item['title']}")
        detail_width = max(10, width - 4)
        detail = item["detail"] or "No additional detail was supplied by the sensor."
        for offset in range(3):
            chunk = detail[offset * detail_width : (offset + 1) * detail_width]
            if chunk:
                safe_add(screen, detail_top + 3 + offset, 2, chunk, color(5))


def draw_help(screen: Any) -> None:
    height, width = screen.getmaxyx()
    box_width = max(24, min(72, width - 4))
    lines = [
        "WireScope keyboard",
        "",
        "1–9 / 0 / ! / ← →  switch tabs (! opens Problems)",
        "↑ ↓ / j k / PgUp   select and scroll",
        "mouse / wheel       select tabs and scroll rows",
        "/                  filter sockets/processes/timeline",
        '                   process:Browser port:443 -state:LISTEN',
        "F                  reset filters, keep history",
        "f                  focus selection across linked views",
        "w / W              watch destination / application",
        "o                  show only Watchlist matches",
        "L / P              reload / save shared Watchlist",
        ":                  searchable EN/RU action palette",
        "a                  show only attention timeline events",
        "m                  add timestamped user marker",
        "v                  toggle linked multi-selection",
        "s                  cycle sort mode",
        "x                  show/hide CLOSED sockets",
        "d / Enter          selected connection/event details",
        "n                  reverse-DNS selected remote",
        "g                  inspect selected effective route",
        "p / Space          pause/resume refresh",
        "r                  refresh now",
        "e / E              private / share-safe export",
        "c                  clear filter, counters, and timeline",
        "q / Esc            close help or quit",
        "?                  toggle this help",
    ]
    visible_count = max(3, height - 4)
    if len(lines) > visible_count:
        lines = lines[: visible_count - 1] + ["… enlarge the terminal for every shortcut"]
    box_height = min(height - 2, len(lines) + 2)
    top = max(1, (height - box_height) // 2)
    left = max(1, (width - box_width) // 2)
    try:
        window = screen.derwin(box_height, box_width, top, left)
        window.erase()
        window.box()
        for index, line in enumerate(lines):
            safe_add(window, index + 1, 2, fit(line, box_width - 4), curses.A_BOLD | color(1) if index == 0 else 0)
        window.refresh()
    except curses.error:
        pass


def prompt_filter(screen: Any, state: LiveState) -> None:
    height, width = screen.getmaxyx()
    prompt = "Filter: "
    safe_add(screen, height - 2, 0, fit("AND terms: process:Browser port:443 -state:LISTEN; empty = clear", width - 1), color(5))
    curses.echo()
    try:
        curses.curs_set(1)
    except curses.error:
        pass
    screen.timeout(-1)
    safe_add(screen, height - 1, 0, " " * max(0, width - 1))
    safe_add(screen, height - 1, 0, prompt, curses.A_BOLD)
    try:
        value = screen.getstr(height - 1, len(prompt), max(1, width - len(prompt) - 2))
        query = value.decode("utf-8", errors="replace").strip()
        try:
            parse_live_filter(query)
        except ValueError as exc:
            state.notice = f"Invalid filter: {exc}; previous filter kept"
            return
        state.query = query
        state.selection = 0
        state.scroll = 0
    except curses.error:
        pass
    finally:
        curses.noecho()
        try:
            curses.curs_set(0)
        except curses.error:
            pass
        screen.timeout(100)


def prompt_action(screen: Any, state: LiveState) -> Optional[int]:
    height, width = screen.getmaxyx()
    prompt = "Action / Действие: "
    hints = [
        "Tabs: " + ", ".join(tab.lower() for tab in TABS),
        "Actions: " + ", ".join(action for action in TUI_ACTION_KEYS if not action.startswith("tab-")),
        "Русский: обзор, соединения, процессы, история, проблемы, сбросить фильтры",
    ]
    for row, hint in enumerate(hints):
        safe_add(screen, height - 4 + row, 0, fit(hint, width - 1), color(5))
    curses.echo()
    try:
        curses.curs_set(1)
    except curses.error:
        pass
    screen.timeout(-1)
    safe_add(screen, height - 1, 0, " " * max(0, width - 1))
    safe_add(screen, height - 1, 0, prompt, curses.A_BOLD)
    try:
        value = screen.getstr(height - 1, len(prompt), max(1, width - len(prompt) - 2))
        query = value.decode("utf-8", errors="replace").strip()
        key = resolve_tui_action(query)
        if key is None:
            state.notice = f"No unique action for {query!r}; try connections, проблемы, sort, details, or reset filters"
        return key
    except curses.error:
        return None
    finally:
        curses.noecho()
        try:
            curses.curs_set(0)
        except curses.error:
            pass
        screen.timeout(100)


def prompt_marker(screen: Any, state: LiveState) -> None:
    height, width = screen.getmaxyx()
    prompt = "Marker: "
    curses.echo()
    try:
        curses.curs_set(1)
    except curses.error:
        pass
    screen.timeout(-1)
    safe_add(screen, height - 1, 0, " " * max(0, width - 1))
    safe_add(screen, height - 1, 0, prompt, curses.A_BOLD)
    try:
        value = screen.getstr(height - 1, len(prompt), max(1, width - len(prompt) - 2))
        state.add_marker(value.decode("utf-8", errors="replace"))
        state.selection = 0
        state.scroll = 0
    except curses.error:
        pass
    finally:
        curses.noecho()
        try:
            curses.curs_set(0)
        except curses.error:
            pass
        screen.timeout(100)


def draw(screen: Any, state: LiveState) -> None:
    screen.erase()
    height, width = screen.getmaxyx()
    if height < 12 or width < 60:
        safe_add(screen, 0, 0, "WireScope needs a terminal of at least 60×12", color(3) | curses.A_BOLD)
        safe_add(screen, 1, 0, f"Current size: {width}×{height}")
        screen.refresh()
        return
    top = draw_header(screen, state)
    if state.tab == 0:
        draw_overview(screen, state, top)
    elif state.tab == 1:
        draw_connections(screen, state, top)
    elif state.tab == 2:
        draw_processes(screen, state, top)
    elif state.tab == 3:
        draw_interfaces(screen, state, top)
    elif state.tab == 4:
        draw_dns(screen, state, top)
    elif state.tab == 5:
        draw_vpn(screen, state, top)
    elif state.tab == 6:
        draw_routes(screen, state, top)
    elif state.tab == 7:
        draw_graph(screen, state, top)
    elif state.tab == 8:
        draw_waterfall(screen, state, top)
    elif state.tab == 9:
        draw_timeline(screen, state, top)
    else:
        draw_problems(screen, state, top)
    draw_status(screen, state)
    if state.show_help:
        draw_help(screen)
    screen.refresh()


def handle_mouse_input(screen: Any, state: LiveState) -> None:
    try:
        _mouse_id, x, y, _z, button_state = curses.getmouse()
    except curses.error:
        return
    wheel_up = getattr(curses, "BUTTON4_PRESSED", 0)
    wheel_down = getattr(curses, "BUTTON5_PRESSED", 0)
    if wheel_up and button_state & wheel_up:
        state.selection = max(0, state.selection - 3)
        return
    if wheel_down and button_state & wheel_down:
        state.selection += 3
        return
    clicked = getattr(curses, "BUTTON1_CLICKED", 0) | getattr(curses, "BUTTON1_PRESSED", 0)
    double_clicked = getattr(curses, "BUTTON1_DOUBLE_CLICKED", 0)
    if not button_state & (clicked | double_clicked):
        return
    if y == 2:
        tab = tab_at_x(x, screen.getmaxyx()[1])
        if tab is not None:
            state.tab = tab
            state.selection = 0
            state.scroll = 0
            state.show_detail = False
        return
    row_starts = {1: 6, 7: 7, 8: 7, 9: 6, 10: 7}
    row_start = row_starts.get(state.tab)
    if row_start is not None and y >= row_start:
        state.selection = max(0, state.scroll + y - row_start)
        if double_clicked and button_state & double_clicked:
            state.show_detail = True


def run_curses(screen: Any, adapter: MacOSAdapter, interval: float, process: Optional[str]) -> None:
    try:
        curses.curs_set(0)
    except curses.error:
        pass
    curses.noecho()
    curses.cbreak()
    screen.keypad(True)
    screen.timeout(100)
    try:
        curses.mousemask(curses.ALL_MOUSE_EVENTS)
        curses.mouseinterval(180)
    except curses.error:
        pass
    if curses.has_colors():
        curses.start_color()
        try:
            curses.use_default_colors()
        except curses.error:
            pass
        background = -1
        try:
            curses.init_pair(1, curses.COLOR_CYAN, background)
            curses.init_pair(2, curses.COLOR_GREEN, background)
            curses.init_pair(3, curses.COLOR_YELLOW, background)
            curses.init_pair(4, curses.COLOR_RED, background)
            curses.init_pair(5, curses.COLOR_BLUE, background)
        except curses.error:
            curses.init_pair(1, curses.COLOR_CYAN, curses.COLOR_BLACK)
            curses.init_pair(2, curses.COLOR_GREEN, curses.COLOR_BLACK)
            curses.init_pair(3, curses.COLOR_YELLOW, curses.COLOR_BLACK)
            curses.init_pair(4, curses.COLOR_RED, curses.COLOR_BLACK)
            curses.init_pair(5, curses.COLOR_BLUE, curses.COLOR_BLACK)
    state = LiveState(adapter=adapter, process_filter=process)
    state.load_saved_watch_terms()
    state.refresh(force_static=True)
    sort_modes = ("process", "remote", "state", "pid")
    needs_redraw = True
    while True:
        if not state.paused and time.monotonic() - state.last_refresh >= interval:
            state.refresh()
            needs_redraw = True
        if needs_redraw:
            draw(screen, state)
            needs_redraw = False
        try:
            key = screen.getch()
        except KeyboardInterrupt:
            break
        if key == -1:
            continue
        state.notice = ""
        needs_redraw = True
        if key == ord(":"):
            key = prompt_action(screen, state)
            if key is None:
                continue
        if state.show_help and key not in (ord("?"), ord("q"), 27):
            continue
        if key in (ord("q"), 27):
            if state.show_help:
                state.show_help = False
            else:
                break
        elif key == ord("?"):
            state.show_help = not state.show_help
        elif key == curses.KEY_MOUSE:
            handle_mouse_input(screen, state)
        elif key in (curses.KEY_RIGHT, ord("l"), ord("]"), 9):
            state.tab = (state.tab + 1) % len(TABS)
            state.selection = 0
            state.scroll = 0
            state.show_detail = False
        elif key in (curses.KEY_LEFT, ord("h"), ord("["), getattr(curses, "KEY_BTAB", -999)):
            state.tab = (state.tab - 1) % len(TABS)
            state.selection = 0
            state.scroll = 0
            state.show_detail = False
        elif ord("1") <= key <= ord("9") and key - ord("1") < len(TABS):
            state.tab = key - ord("1")
            state.selection = 0
            state.scroll = 0
            state.show_detail = False
        elif key == ord("0") and len(TABS) >= 10:
            state.tab = 9
            state.selection = 0
            state.scroll = 0
            state.show_detail = False
        elif key == ord("!") and len(TABS) >= 11:
            state.tab = 10
            state.selection = 0
            state.scroll = 0
            state.show_detail = False
        elif key in (curses.KEY_DOWN, ord("j")):
            state.selection += 1
        elif key in (curses.KEY_UP, ord("k")):
            state.selection = max(0, state.selection - 1)
        elif key == curses.KEY_NPAGE:
            state.selection += max(5, screen.getmaxyx()[0] - 10)
        elif key == curses.KEY_PPAGE:
            state.selection = max(0, state.selection - max(5, screen.getmaxyx()[0] - 10))
        elif key == ord("/"):
            prompt_filter(screen, state)
        elif key == ord("F"):
            state.query = ""
            state.focus_term = ""
            state.attention_only = False
            state.watched_only = False
            state.selected_terms.clear()
            state.selection = state.scroll = 0
            state.notice = "Filters reset; timeline and counters preserved"
        elif key == ord("m"):
            prompt_marker(screen, state)
        elif key == ord("v"):
            state.toggle_linked_selection()
        elif key == ord("f"):
            state.toggle_focus_on_selection()
        elif key == ord("w"):
            state.toggle_watch_on_selection()
        elif key == ord("W"):
            state.toggle_watch_on_selection(prefer_process=True)
        elif key == ord("L"):
            state.load_saved_watch_terms()
        elif key == ord("P"):
            state.persist_watch_terms()
        elif key == ord("a"):
            state.attention_only = not state.attention_only
            state.selection = 0
            state.scroll = 0
            state.notice = "Attention-only events enabled" if state.attention_only else "All timeline events shown"
        elif key == ord("o"):
            state.watched_only = not state.watched_only
            state.selection = 0
            state.scroll = 0
            state.notice = "Watchlist matches only" if state.watched_only else "All visible activity shown"
        elif key == ord("s"):
            state.sort_mode = sort_modes[(sort_modes.index(state.sort_mode) + 1) % len(sort_modes)]
        elif key == ord("x"):
            state.show_closed = not state.show_closed
            state.selection = 0
            state.scroll = 0
        elif key in (ord("d"), 10, 13):
            state.show_detail = not state.show_detail
        elif key == ord("n"):
            if state.tab == 1:
                state.resolve_selected()
            else:
                state.notice = "Reverse DNS is available on the Connections tab"
        elif key == ord("g"):
            if state.tab == 1:
                state.inspect_selected_route()
            else:
                state.notice = "Effective route lookup is available on the Connections tab"
        elif key in (ord("p"), ord(" ")):
            state.paused = not state.paused
        elif key == ord("r"):
            was_paused = state.paused
            state.paused = False
            state.refresh(force_static=True)
            state.paused = was_paused
        elif key == ord("e"):
            try:
                state.export()
            except (OSError, TypeError, ValueError) as exc:
                state.error = str(exc)
        elif key == ord("E"):
            try:
                state.export(share_safe=True)
            except (OSError, TypeError, ValueError) as exc:
                state.error = str(exc)
        elif key == ord("c"):
            state.query = ""
            state.opened_total = 0
            state.closed_total = 0
            state.events.clear()
            state.network_fingerprints.clear()
            state.network_values.clear()
            state.marker_count = 0
            state.selected_terms.clear()
            state.focus_term = ""
            state.attention_only = False
            state.watched_only = False
            state.selection = 0
            state.scroll = 0


def plain_snapshot(adapter: MacOSAdapter, process: Optional[str] = None) -> str:
    width, _height = shutil.get_terminal_size((120, 34))
    connections = adapter.connections()
    if process:
        connections = [item for item in connections if process.lower() in item.process.lower()]
    remote = [item for item in connections if item.remote is not None]
    vpn = adapter.vpn_status()
    protocols = Counter(item.protocol for item in remote)
    lines = [
        f"WireScope {__version__} · network snapshot",
        "═" * width,
        f"Connections {len(connections)} · Remote {len(remote)} · TCP {protocols.get('TCP', 0)} · UDP/QUIC {protocols.get('UDP', 0)} · VPN {'ACTIVE' if vpn.get('active') else 'OFF'}",
        f"{'PROCESS':16} {'PID':>7} {'PROTO':5} {'REMOTE':34} {'STATE':13} PATH",
        "─" * width,
    ]
    for item in remote[:25]:
        target = item.remote.display() if item.remote else "—"
        lines.append(f"{fit(item.process, 16):16} {item.pid:>7} {item.protocol:5} {fit(target, 34):34} {fit(item.state or '—', 13):13} {item.path}")
    return "\n".join(line[:width] for line in lines)


def live(adapter: MacOSAdapter, interval: float, process: Optional[str] = None, plain: bool = False) -> None:
    if plain or not sys.stdin.isatty() or not sys.stdout.isatty():
        print(plain_snapshot(adapter, process=process))
        return
    try:
        curses.wrapper(run_curses, adapter, interval, process)
    except KeyboardInterrupt:
        pass
