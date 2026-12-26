from __future__ import annotations

import time
from collections import Counter
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from .models import Connection, utc_now
from .watchlist import enabled_watch_terms, load_watchlist


STATUS_SCHEMA_VERSION = 1
STATUS_METRICS = (
    "all",
    "network",
    "traffic",
    "connections",
    "applications",
    "vpn",
    "warnings",
    "watched",
)


def _sensor_error(sensor: str, exc: Exception) -> Dict[str, Any]:
    # Keep the status contract aggregate-only. Native command stderr can contain
    # local paths or addresses, so the compact status intentionally exposes only
    # a stable error category and points users to `wirescope doctor` for detail.
    return {
        "code": "sensor_unavailable",
        "sensor": sensor,
        "recoverable": True,
        "error_type": type(exc).__name__,
    }


def _read_sensor(
    callback: Callable[[], Any],
    sensor: str,
    fallback: Any,
    errors: List[Dict[str, Any]],
) -> Any:
    try:
        return callback()
    except Exception as exc:
        errors.append(_sensor_error(sensor, exc))
        return fallback


def _counter_value(values: Dict[str, Any], name: str) -> float:
    try:
        return max(0.0, float(values.get(name, 0.0)))
    except (TypeError, ValueError):
        return 0.0


def _watch_match(connection: Connection, terms: Sequence[str]) -> bool:
    remote = connection.remote.display() if connection.remote is not None else ""
    local = connection.local.display()
    haystack = " ".join(
        (
            connection.process,
            remote,
            local,
            connection.path,
            connection.protocol,
            connection.state,
        )
    ).casefold()
    return any(term.casefold() in haystack for term in terms)


class StatusCollector:
    """Collect a bounded, passive, aggregate-only status snapshot.

    The collector retains only the previous interface counters so it can derive
    rates. It never stores connection rows between snapshots and never performs
    an active network probe.
    """

    def __init__(
        self,
        adapter: Any,
        *,
        watchlist_loader: Callable[[], Tuple[Dict[str, Any], List[str]]] = load_watchlist,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        self.adapter = adapter
        self.watchlist_loader = watchlist_loader
        self.monotonic = monotonic
        self._previous_counters: Optional[Dict[str, Dict[str, int]]] = None
        self._previous_counter_time: Optional[float] = None
        self._priming_error: Optional[Dict[str, Any]] = None

    def prime_rates(self) -> None:
        """Read a first counter sample without collecting the heavier sensors."""

        try:
            counters = self.adapter.interface_counters()
            if isinstance(counters, dict) and counters:
                self._previous_counters = counters
                self._previous_counter_time = self.monotonic()
            else:
                self._previous_counters = None
                self._previous_counter_time = None
        except Exception as exc:
            self._priming_error = _sensor_error("interface_counters", exc)

    def collect(self) -> Dict[str, Any]:
        started = self.monotonic()
        sensor_errors: List[Dict[str, Any]] = []
        if self._priming_error is not None:
            sensor_errors.append(self._priming_error)
            self._priming_error = None

        connections = _read_sensor(self.adapter.connections, "connections", [], sensor_errors)
        interfaces = _read_sensor(self.adapter.interfaces, "interfaces", [], sensor_errors)
        routes = _read_sensor(self.adapter.routes, "routes", [], sensor_errors)
        resolvers = _read_sensor(self.adapter.dns_resolvers, "dns", [], sensor_errors)
        vpn = _read_sensor(
            self.adapter.vpn_status,
            "vpn",
            {"active": False, "warnings": []},
            sensor_errors,
        )
        counters = _read_sensor(
            self.adapter.interface_counters,
            "interface_counters",
            {},
            sensor_errors,
        )

        if not isinstance(connections, list):
            connections = []
        if not isinstance(interfaces, list):
            interfaces = []
        if not isinstance(routes, list):
            routes = []
        if not isinstance(resolvers, list):
            resolvers = []
        if not isinstance(vpn, dict):
            vpn = {"active": False, "warnings": []}
        if not isinstance(counters, dict):
            counters = {}

        remote = [item for item in connections if getattr(item, "remote", None) is not None]
        active_interfaces = [
            item.name
            for item in interfaces
            if getattr(item, "status", "unknown") == "active" and not getattr(item, "is_vpn", False)
        ]
        default_routes = [
            item
            for item in routes
            if isinstance(item, dict) and item.get("destination") == "default"
        ]
        dns_servers = {
            str(server)
            for resolver in resolvers
            if isinstance(resolver, dict)
            for server in resolver.get("nameservers", [])
        }

        warnings: List[Dict[str, Any]] = []
        if not active_interfaces and not default_routes:
            warnings.append({"code": "no_active_network", "severity": "error"})
        elif not default_routes:
            warnings.append({"code": "no_default_route", "severity": "warning"})
        if not dns_servers:
            warnings.append({"code": "dns_not_observed", "severity": "warning"})
        vpn_warnings = vpn.get("warnings", [])
        if isinstance(vpn_warnings, list):
            warnings.extend(
                {"code": "vpn_warning", "severity": "warning"}
                for _warning in vpn_warnings[:32]
            )
        warnings.extend(
            {"code": item["code"], "severity": "warning", "sensor": item["sensor"]}
            for item in sensor_errors
        )

        watch_terms: List[str] = []
        watchlist_warning_count = 0
        try:
            watchlist, watchlist_warnings = self.watchlist_loader()
            watch_terms = enabled_watch_terms(watchlist)
            watchlist_warning_count = len(watchlist_warnings)
            if watchlist_warnings:
                warnings.append({"code": "watchlist_needs_attention", "severity": "warning"})
        except (OSError, TypeError, ValueError):
            sensor_errors.append(
                {
                    "code": "sensor_unavailable",
                    "sensor": "watchlist",
                    "recoverable": True,
                    "error_type": "WatchlistError",
                }
            )
            warnings.append(
                {"code": "sensor_unavailable", "severity": "warning", "sensor": "watchlist"}
            )

        receive_rate, send_rate, rates_available = self._rates(counters)
        if not active_interfaces and not default_routes:
            status = "offline"
        elif sensor_errors:
            status = "partial"
        elif warnings:
            status = "attention"
        else:
            status = "connected"

        summary = {
            "status": status,
            "connections": len(connections),
            "remote_connections": len(remote),
            "applications": len({item.process for item in remote}),
            "active_interface_count": len(active_interfaces),
            "default_routes": len(default_routes),
            "dns_servers": len(dns_servers),
            "vpn_active": bool(vpn.get("active")),
            "warning_count": len(warnings),
            "watch_rules": len(watch_terms),
            "watch_matches": sum(_watch_match(item, watch_terms) for item in connections),
            "watchlist_warning_count": watchlist_warning_count,
            "rx_bytes_per_second": round(receive_rate, 3),
            "tx_bytes_per_second": round(send_rate, 3),
            "rates_available": rates_available,
            "by_protocol": dict(Counter(item.protocol for item in remote)),
            "collection_ms": round((self.monotonic() - started) * 1000, 3),
        }
        return {
            "schema_version": STATUS_SCHEMA_VERSION,
            "kind": "wirescope-status",
            "timestamp": utc_now(),
            "status": status,
            "summary": summary,
            "warnings": warnings[:100],
            "sensor_errors": sensor_errors[:32],
            "visibility": {
                "passive_only": True,
                "active_probes": False,
                "aggregate_only": True,
                "process_names_included": False,
                "endpoints_included": False,
                "encrypted_payloads": False,
            },
        }

    def _rates(self, counters: Dict[str, Dict[str, int]]) -> Tuple[float, float, bool]:
        now = self.monotonic()
        previous = self._previous_counters
        previous_time = self._previous_counter_time
        receive_rate = 0.0
        send_rate = 0.0
        matched = 0
        if previous and previous_time is not None and counters:
            elapsed = max(0.001, now - previous_time)
            for name, values in counters.items():
                old = previous.get(name)
                if old is None or not isinstance(values, dict) or not isinstance(old, dict):
                    continue
                receive_rate += max(
                    0.0,
                    _counter_value(values, "rx_bytes") - _counter_value(old, "rx_bytes"),
                ) / elapsed
                send_rate += max(
                    0.0,
                    _counter_value(values, "tx_bytes") - _counter_value(old, "tx_bytes"),
                ) / elapsed
                matched += 1
        if counters:
            self._previous_counters = counters
            self._previous_counter_time = now
        return receive_rate, send_rate, matched > 0


def format_rate(value: float) -> str:
    units = ("B/s", "KB/s", "MB/s", "GB/s", "TB/s")
    amount = max(0.0, float(value))
    unit = units[0]
    for unit in units:
        if amount < 1000.0 or unit == units[-1]:
            break
        amount /= 1000.0
    if amount >= 100 or unit == "B/s":
        return f"{amount:.0f} {unit}"
    if amount >= 10:
        return f"{amount:.1f} {unit}"
    return f"{amount:.2f} {unit}"


def _network_label(status: str, language: str) -> str:
    labels = {
        "en": {
            "connected": "ONLINE",
            "attention": "ATTENTION",
            "partial": "PARTIAL",
            "offline": "OFFLINE",
        },
        "ru": {
            "connected": "В СЕТИ",
            "attention": "ВНИМАНИЕ",
            "partial": "НЕПОЛНО",
            "offline": "НЕТ СЕТИ",
        },
    }
    return labels["ru" if language == "ru" else "en"].get(status, status.upper())


def format_status_metric(report: Dict[str, Any], metric: str = "all", language: str = "en") -> str:
    if metric not in STATUS_METRICS:
        raise ValueError(f"unsupported status metric: {metric}")
    summary = report.get("summary", {})
    status = _network_label(str(summary.get("status", "partial")), language)
    receive = format_rate(float(summary.get("rx_bytes_per_second", 0.0)))
    send = format_rate(float(summary.get("tx_bytes_per_second", 0.0)))
    if not summary.get("rates_available"):
        receive = send = "—"
    remote = int(summary.get("remote_connections", 0))
    applications = int(summary.get("applications", 0))
    warnings = int(summary.get("warning_count", 0))
    watch_matches = int(summary.get("watch_matches", 0))
    watch_rules = int(summary.get("watch_rules", 0))
    vpn = bool(summary.get("vpn_active"))

    if language == "ru":
        values = {
            "network": status,
            "traffic": f"↓ {receive}  ↑ {send}",
            "connections": f"{remote} внешних соединений",
            "applications": f"{applications} приложений",
            "vpn": "VPN ВКЛ" if vpn else "VPN ВЫКЛ",
            "warnings": f"⚠ {warnings}" if warnings else "✓ без предупреждений",
            "watched": f"{watch_matches} совпадений / {watch_rules} правил",
        }
        if metric == "all":
            return (
                f"WireScope · {status} · {values['vpn']} · ↓ {receive} ↑ {send} · "
                f"{remote} внешн. · {applications} прил. · ⚠ {warnings} · "
                f"наблюдение {watch_matches}/{watch_rules}"
            )
        return values[metric]

    values = {
        "network": status,
        "traffic": f"↓ {receive}  ↑ {send}",
        "connections": f"{remote} remote connections",
        "applications": f"{applications} applications",
        "vpn": "VPN ON" if vpn else "VPN OFF",
        "warnings": f"⚠ {warnings}" if warnings else "✓ no warnings",
        "watched": f"{watch_matches} matches / {watch_rules} rules",
    }
    if metric == "all":
        return (
            f"WireScope · {status} · {values['vpn']} · ↓ {receive} ↑ {send} · "
            f"{remote} remote · {applications} apps · ⚠ {warnings} · watched {watch_matches}/{watch_rules}"
        )
    return values[metric]


def format_status_details(report: Dict[str, Any], language: str = "en") -> str:
    summary = report.get("summary", {})
    if language == "ru":
        return "\n".join(
            (
                "WireScope · быстрый пассивный статус",
                f"Сеть:          {format_status_metric(report, 'network', language)}",
                f"VPN:           {format_status_metric(report, 'vpn', language)}",
                f"Трафик:        {format_status_metric(report, 'traffic', language)}",
                f"Соединения:    {summary.get('remote_connections', 0)} внешних · {summary.get('connections', 0)} всего",
                f"Приложения:    {summary.get('applications', 0)}",
                f"Предупреждения:{summary.get('warning_count', 0):>5}",
                f"Наблюдение:    {summary.get('watch_matches', 0)} совпадений · {summary.get('watch_rules', 0)} активных правил",
                "Только локальные агрегаты: внешние проверки не запускались.",
            )
        )
    return "\n".join(
        (
            "WireScope · quick passive status",
            f"Network:       {format_status_metric(report, 'network', language)}",
            f"VPN:           {format_status_metric(report, 'vpn', language)}",
            f"Traffic:       {format_status_metric(report, 'traffic', language)}",
            f"Connections:   {summary.get('remote_connections', 0)} remote · {summary.get('connections', 0)} total",
            f"Applications:  {summary.get('applications', 0)}",
            f"Warnings:      {summary.get('warning_count', 0)}",
            f"Watchlist:     {summary.get('watch_matches', 0)} matches · {summary.get('watch_rules', 0)} enabled rules",
            "Local aggregates only: no external probes were run.",
        )
    )
