from __future__ import annotations

import time
from collections import Counter
from typing import Any, Callable, Dict, List

from .models import utc_now
from .quality import quality_report
from .redact import safe_error


def _sensor(call: Callable[[], Any], name: str, errors: List[Dict[str, Any]], fallback: Any) -> Any:
    try:
        return call()
    except Exception as exc:
        errors.append(
            {
                "code": "sensor_unavailable",
                "sensor": name,
                "recoverable": True,
                "message": safe_error(str(exc))[:512],
            }
        )
        return fallback


def build_network_check(
    adapter: Any,
    *,
    active: bool = False,
    host: str = "1.1.1.1",
    domain: str = "example.com",
    count: int = 5,
    network_quality_runtime: int = 20,
) -> Dict[str, Any]:
    started = time.monotonic()
    sensor_errors: List[Dict[str, Any]] = []
    connections = _sensor(adapter.connections, "connections", sensor_errors, [])
    interfaces = _sensor(adapter.interfaces, "interfaces", sensor_errors, [])
    routes = _sensor(adapter.routes, "routes", sensor_errors, [])
    resolvers = _sensor(adapter.dns_resolvers, "dns", sensor_errors, [])
    vpn = _sensor(adapter.vpn_status, "vpn", sensor_errors, {"active": False, "warnings": []})
    proxy = _sensor(adapter.proxy_config, "proxy", sensor_errors, {})

    remote = [item for item in connections if item.remote is not None]
    active_interfaces = [item for item in interfaces if item.status == "active" and not item.is_vpn]
    defaults = [item for item in routes if item.get("destination") == "default"]
    nameservers = sorted(
        {
            str(server)
            for resolver in resolvers
            if isinstance(resolver, dict)
            for server in resolver.get("nameservers", [])
        }
    )
    issues: List[Dict[str, Any]] = []
    unavailable = {item["sensor"] for item in sensor_errors}
    if not active_interfaces and not defaults and not unavailable.intersection({"interfaces", "routes"}):
        issues.append(
            {
                "code": "no_active_network",
                "severity": "error",
                "title": "No active network path was observed",
                "detail": "WireScope could not observe an active physical interface or a default route.",
                "recommendation": "Check Wi-Fi or Ethernet, then run the check again.",
            }
        )
    elif not defaults and "routes" not in unavailable:
        issues.append(
            {
                "code": "no_default_route",
                "severity": "warning",
                "title": "No default route was observed",
                "detail": "Local interfaces are present but no default IPv4 route was exposed.",
                "recommendation": "Inspect Routes and the current VPN configuration.",
            }
        )
    if not nameservers and "dns" not in unavailable:
        issues.append(
            {
                "code": "dns_not_observed",
                "severity": "warning",
                "title": "DNS configuration is not visible",
                "detail": "macOS did not expose a resolver nameserver to this process.",
                "recommendation": "Open DNS & VPN details or run an explicit DNS test.",
            }
        )
    for warning in vpn.get("warnings", []) if isinstance(vpn, dict) else []:
        issues.append(
            {
                "code": "vpn_warning",
                "severity": "warning",
                "title": "VPN configuration needs attention",
                "detail": str(warning)[:512],
                "recommendation": "Inspect the active tunnel and default routes.",
            }
        )
    for error in sensor_errors:
        issues.append(
            {
                "code": error["code"],
                "severity": "warning",
                "title": f"{error['sensor']} sensor is unavailable",
                "detail": error["message"],
                "recommendation": "Run wirescope doctor to inspect local capabilities.",
            }
        )

    active_results = None
    if active:
        probes = _sensor(
            lambda: quality_report(host, domain, count=max(1, min(20, count))),
            "active_quality", sensor_errors, {},
        )
        network_quality = _sensor(
            lambda: adapter.native_network_quality(max_runtime=max(5, min(60, network_quality_runtime))),
            "network_quality",
            sensor_errors,
            {"available": False, "error": "networkQuality is unavailable"},
        )
        active_results = {"quality": probes, "network_quality": network_quality}
        for error in sensor_errors:
            if error["sensor"] not in ("active_quality", "network_quality"):
                continue
            issues.append(
                {
                    "code": error["code"],
                    "severity": "warning",
                    "title": f"{error['sensor']} sensor is unavailable",
                    "detail": error["message"],
                    "recommendation": "Use the individual DNS, latency, TLS, and HTTP results instead.",
                }
            )
        # The score describes aggregate quality; it must not hide a failed
        # stage (e.g. DNS failure still scores 80/100).
        for stage in ("ping", "dns", "tls", "http"):
            result = probes.get(stage)
            if not isinstance(result, dict) or not isinstance(result.get("ok"), bool):
                issues.append({
                    "code": f"active_{stage}_unavailable",
                    "severity": "warning",
                    "title": f"The {stage.upper()} check did not return a usable result",
                    "detail": "This stage could not be evaluated.",
                    "recommendation": "Repeat the check and inspect local capabilities.",
                })
            elif not result["ok"]:
                issues.append({
                    "code": f"active_{stage}_failed",
                    "severity": "warning",
                    "title": f"The {stage.upper()} check failed",
                    "detail": safe_error(str(result.get("error") or "The selected test target did not pass."))[:512],
                    "recommendation": "Review this stage and repeat the check for the affected target.",
                })
        if probes and probes.get("score", 0) < 75:
            issues.append(
                {
                    "code": "active_quality_degraded",
                    "severity": "warning",
                    "title": "Active internet checks reported degraded quality",
                    "detail": f"The active network score was {probes.get('score', 0)}/100.",
                    "recommendation": "Review the failed DNS, latency, TLS, or HTTP stage.",
                }
            )

    if any(item["severity"] == "error" for item in issues):
        status = "error"
    elif issues:
        status = "advisory"
    elif not active:
        status = "visible"
    else:
        status = "healthy"
    return {
        "schema_version": 1,
        "kind": "wirescope-network-check",
        "timestamp": utc_now(),
        "active": active,
        "status": status,
        "summary": {
            "connections": len(connections),
            "remote_connections": len(remote),
            "applications": len({item.process for item in remote}),
            "active_interfaces": [item.name for item in active_interfaces],
            "default_routes": len(defaults),
            "dns_servers": len(nameservers),
            "vpn_active": bool(vpn.get("active")) if isinstance(vpn, dict) else False,
            "by_protocol": dict(Counter(item.protocol for item in remote)),
            "collection_ms": round((time.monotonic() - started) * 1000, 3),
        },
        "network": {
            "interfaces": [item.to_dict() for item in interfaces[:128]],
            "default_routes": defaults[:32],
            "dns_servers": nameservers[:32],
            "vpn": vpn,
            "proxy": proxy,
        },
        "issues": issues,
        "sensor_errors": sensor_errors,
        "active_results": active_results,
        "visibility": {
            "passive_only": not active,
            "process_ownership": "connections" not in unavailable,
            "encrypted_payloads": False,
        },
    }
