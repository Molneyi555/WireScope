from __future__ import annotations

import argparse
import asyncio
import difflib
import io
import json
import math
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import time
from collections import Counter
from contextlib import redirect_stderr
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence

from . import __version__
from .analyzer import analyze_recording, compare_recordings, export_har, export_requests_csv
from .artifacts import atomic_write_text
from .baseline import (
    BaselineError,
    baseline_trend,
    build_baseline,
    build_cohort_baseline,
    compare_baseline,
    compare_sessions,
    load_baseline,
    update_baseline,
    write_comparison_report,
)
from .budget import (BUDGET_RULES, bounded_summary_inputs, evaluate_budgets, load_budget_policy,
                     merge_budget_policy, parse_byte_size, summary_request_count)
from .capture import analyze_pcap, capture_packets, watch_dns
from .cdp import CDPError, launch_chrome, record_browser
from .config import default_user_path, new_session_path, get as config_get, load_config, write_default_config
from .diagnostics import (
    GUIDED_DIAGNOSTIC_SCENARIOS,
    diagnose,
    dns_compare,
    guided_diagnose,
    inspect_tls,
    trace_route,
    vpn_leak_report,
)
from .evidence import build_activity_stories
from .har import load_har
from .export_preview import export_preview, format_export_preview
from .findings_export import export_findings, findings_to_sarif, write_findings
from .guard import run_guard
from .guide import build_guide, format_guide
from .lifecycle import (
    create_support_bundle,
    export_session,
    merge_sessions,
    prune_session,
    session_tags,
    tag_session,
    verify_support_bundle,
)
from .macos import CommandError, MacOSAdapter
from .importers import list_importers, show_importer
from .manifest import (
    check_manifest,
    discover_manifest,
    init_manifest_template,
    list_manifest_templates,
    load_manifest,
    show_manifest_template,
    write_junit,
)
from .i18n import LocalizedArgumentParser, LocalizedHelpFormatter, current_language, language_from_argv, resolve_language, set_language, tr
from .live_stream import stream_live
from .models import Connection, utc_now
from .network_check import build_network_check
from .proxy import serve_proxy
from .quality import quality_report
from .record import record_connections
from .redact import RedactionRules
from .report import generate_comparison_html, generate_html_report, prepare_share_safe_comparison, prepare_share_safe_report, transfer_summary_text
from .query import query_session
from .rules import (
    analyze_session_with_rules,
    builtin_rule_packs,
    list_builtin_packs,
    list_rules,
    load_rule_pack,
    show_builtin_pack,
    show_rule,
)
from .session import (
    SessionError,
    SessionStore,
    correlate_session,
    import_recording,
    ingest_session,
    migrate_session,
    record_system_session,
    recover_session,
    retention_session,
    verify_session,
)
from .session_report import generate_session_html
from .session_health import compact_session, diagnose_session, optimize_session
from .status import STATUS_METRICS, StatusCollector, format_status_details, format_status_metric
from .tui import format_bytes, live
from .watch import WatchFilters, run_watch
from .watchlist import (
    add_watch_terms,
    default_watchlist_path,
    empty_watchlist,
    enabled_watch_terms,
    load_watchlist,
    merge_watchlists,
    mutate_watchlist,
    remove_watch_terms,
    set_watch_terms_enabled,
    write_watchlist,
)


COMMAND_NAMES = (
    "guide start demo status glance live watch watchlist wl guard check connections routes route interfaces neighbors dns dns-test dns-watch vpn leaks diagnose quality speed tls trace "
    "wifi bluetooth record session rules baseline manifest snapshot capture pcap proxy browser web har analyze report compare budget export doctor config completion"
)

ROOT_COMMANDS = tuple(dict.fromkeys(COMMAND_NAMES.split() + ["conns", "ifaces", "bt", "wl"]))


def json_print(value: Any) -> None:
    print(json.dumps(value, ensure_ascii=False, indent=2))


def _ru_plural(value: int, one: str, few: str, many: str) -> str:
    remainder_100 = abs(value) % 100
    if 11 <= remainder_100 <= 14:
        return many
    remainder_10 = remainder_100 % 10
    if remainder_10 == 1:
        return one
    if 2 <= remainder_10 <= 4:
        return few
    return many


def command_status(args: argparse.Namespace, adapter: MacOSAdapter) -> int:
    collector = StatusCollector(adapter)
    started = time.monotonic()
    sample_delay = args.interval if args.watch else args.sample
    if args.watch and args.duration > 0:
        sample_delay = min(sample_delay, args.duration)
    collector.prime_rates()
    if sample_delay > 0:
        time.sleep(sample_delay)

    inline = bool(
        args.watch
        and not args.json_stream
        and not args.json
        and not args.details
        and sys.stdout.isatty()
    )
    last_report: Optional[Dict[str, Any]] = None
    try:
        while True:
            last_report = collector.collect()
            if args.json_stream:
                print(json.dumps(last_report, ensure_ascii=False, separators=(",", ":")), flush=True)
            elif args.json:
                json_print(last_report)
            elif args.details:
                print(format_status_details(last_report, args.language), flush=True)
            else:
                line = format_status_metric(last_report, args.metric, args.language)
                if inline:
                    print(f"\r\033[2K{line}", end="", flush=True)
                else:
                    print(line, flush=True)

            if not args.watch:
                break
            elapsed = time.monotonic() - started
            if args.duration > 0 and elapsed >= args.duration:
                break
            delay = args.interval
            if args.duration > 0:
                delay = min(delay, max(0.0, args.duration - elapsed))
            if delay <= 0:
                break
            time.sleep(delay)
    finally:
        if inline:
            print()

    if args.check and last_report is not None and last_report.get("status") != "connected":
        return 1
    return 0


def redaction_rules_from_args(args: argparse.Namespace) -> Optional[RedactionRules]:
    keys = tuple(getattr(args, "redact_key", None) or ())
    headers = tuple(getattr(args, "redact_header", None) or ())
    paths = tuple(getattr(args, "redact_path", None) or ())
    if not (keys or headers or paths):
        return None
    return RedactionRules().extend(keys=keys, headers=headers, paths=paths)


def print_connections(connections: Iterable[Connection], limit: int) -> None:
    values = list(connections)
    print(f"{'PROCESS':16} {'PID':>7} {'PROTO':5} {'LOCAL':28} {'REMOTE':34} {'STATE':13} PATH")
    print("-" * 120)
    for item in values[:limit]:
        remote = item.remote.display() if item.remote else "—"
        print(
            f"{item.process[:16]:16} {item.pid:>7} {item.protocol:5} "
            f"{item.local.display()[:28]:28} {remote[:34]:34} {item.state[:13]:13} {item.path}"
        )
    if len(values) > limit:
        print(f"… {len(values) - limit} more; pass --limit to show more")


def print_nested(value: Any, prefix: str = "") -> None:
    if isinstance(value, dict):
        for key, item in value.items():
            print_nested(item, f"{prefix}.{key}" if prefix else str(key))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            print_nested(item, f"{prefix}[{index}]")
    elif value not in (None, "", [], {}):
        print(f"{prefix}: {value}")


def command_connections(args: argparse.Namespace, adapter: MacOSAdapter) -> None:
    connections = adapter.connections()
    if args.process:
        connections = [item for item in connections if args.process.lower() in item.process.lower()]
    if args.remote_only:
        connections = [item for item in connections if item.remote is not None]
    if args.state:
        connections = [item for item in connections if item.state.lower() == args.state.lower()]
    if args.json:
        total = len(connections)
        visible = connections[: args.limit]
        json_print(
            {
                "timestamp": utc_now(),
                "count": len(visible),
                "total_count": total,
                "truncated": total > len(visible),
                "connections": [item.to_dict() for item in visible],
            }
        )
    else:
        print_connections(connections, args.limit)


def command_routes(args: argparse.Namespace, adapter: MacOSAdapter) -> None:
    routes = adapter.routes()
    if args.default:
        routes = [route for route in routes if route["destination"] == "default"]
    if args.json:
        json_print(routes[: args.limit])
        return
    print(f"{'DESTINATION':22} {'GATEWAY':28} {'INTERFACE':12} FLAGS")
    print("-" * 80)
    for route in routes[: args.limit]:
        print(f"{route['destination'][:22]:22} {route['gateway'][:28]:28} {route['interface']:12} {route['flags']}")
    if len(routes) > args.limit:
        print(f"… {len(routes) - args.limit} more")


def command_dns(args: argparse.Namespace, adapter: MacOSAdapter) -> None:
    result: Dict[str, Any] = {"resolvers": adapter.dns_resolvers()}
    if args.resolve:
        result["lookup"] = {"domain": args.resolve, "addresses": adapter.resolve(args.resolve)}
    if args.json:
        json_print(result)
    else:
        print("DNS resolvers")
        if not result["resolvers"]:
            print("  macOS did not expose a resolver configuration")
        for resolver in result["resolvers"]:
            print(f"  #{resolver.get('id', '?')}: {', '.join(resolver.get('nameservers', [])) or 'scoped/system resolver'}")
            if resolver.get("if_index"):
                print(f"      interface: {resolver['if_index']}")
            if resolver.get("search_domains"):
                print(f"      search: {', '.join(resolver['search_domains'])}")
        if args.resolve:
            print(f"\n{args.resolve}")
            for family, address in result["lookup"]["addresses"]:
                print(f"  {family}: {address}")


def command_vpn(args: argparse.Namespace, adapter: MacOSAdapter) -> None:
    status = adapter.vpn_status()
    if args.json:
        json_print(status)
        return
    print(f"VPN: {'ACTIVE' if status['active'] else 'NOT DETECTED'}")
    print(f"Full tunnel likely: {'yes' if status['full_tunnel_likely'] else 'no'}")
    for interface in status["interfaces"]:
        addresses = interface["ipv4"] + interface["ipv6"]
        print(f"  {interface['name']}: MTU {interface['mtu'] or '?'} · {', '.join(addresses) or 'no address'}")
    for route in status["default_routes"]:
        print(f"  default → {route['gateway']} via {route['interface']}")
    for warning in status["warnings"]:
        print(f"WARNING: {warning}")


def command_interfaces(args: argparse.Namespace, adapter: MacOSAdapter) -> None:
    interfaces = adapter.interfaces()
    counters = adapter.interface_counters()
    result = []
    for item in interfaces:
        value = item.to_dict()
        value["counters"] = counters.get(item.name, {})
        result.append(value)
    if args.json:
        json_print(result)
        return
    print(f"{'NAME':10} {'STATUS':10} {'MTU':>7} {'RX':>12} {'TX':>12} ADDRESSES")
    print("-" * 100)
    for item in result:
        status = item["status"] if item["status"] != "unknown" else ("up" if "UP" in item["flags"] else "down")
        addresses = ", ".join(item["ipv4"] + item["ipv6"])
        values = item["counters"]
        print(
            f"{item['name']:10} {status:10} {item['mtu'] or 0:>7} "
            f"{format_bytes(values.get('rx_bytes', 0)):>12} {format_bytes(values.get('tx_bytes', 0)):>12} {addresses}"
        )


def command_route(args: argparse.Namespace, adapter: MacOSAdapter) -> None:
    result = adapter.route_for(args.target)
    if args.json:
        json_print(result)
    elif not result:
        print("No route information returned")
    else:
        for key, value in result.items():
            print(f"{key.replace('_', ' ').title():14}: {value}")


def command_tls(args: argparse.Namespace) -> None:
    result = inspect_tls(args.domain, port=args.port, timeout=args.timeout)
    if args.json:
        json_print(result)
        return
    print(f"TLS {args.domain}:{args.port}: {'OK' if result['ok'] else 'FAILED'}")
    if not result["ok"]:
        print(f"  {result.get('error', 'unknown error')}")
        return
    timings = result["timing_ms"]
    print(f"  Peer:       {result['peer']['address']}:{result['peer']['port']}")
    print(f"  Protocol:   {result['tls_version']} · {result.get('alpn') or 'no ALPN'}")
    cipher = result.get("cipher") or {}
    print(f"  Cipher:     {cipher.get('name', '—')} ({cipher.get('bits', '—')} bit)")
    print(f"  Timing:     DNS {timings['dns']:.1f}ms · TCP {timings['tcp']:.1f}ms · TLS {timings['tls']:.1f}ms")
    certificate = result["certificate"]
    print(f"  Subject:    {certificate['subject'].get('commonName', '—')}")
    print(f"  Issuer:     {certificate['issuer'].get('commonName', '—')}")
    print(f"  Expires:    {certificate.get('not_after') or '—'} ({certificate.get('days_remaining')} days)")
    print(f"  SAN count:  {len(certificate.get('subject_alt_names', []))}")


def command_trace(args: argparse.Namespace) -> None:
    result = trace_route(args.target, max_hops=args.max_hops, wait=args.wait)
    if args.json:
        json_print(result)
        return
    print(f"Traceroute to {args.target} · {result['duration_ms']:.0f}ms")
    if result.get("error"):
        print(f"  {result['error']}")
    for hop in result["hops"]:
        address = ", ".join(hop["addresses"]) or "*"
        samples = "  ".join(f"{value:.1f}ms" for value in hop["samples_ms"]) or "timeout"
        print(f"{hop['hop']:>2}  {address:40} {samples}")


def command_dns_test(args: argparse.Namespace) -> None:
    servers = [item.strip() for item in args.servers.split(",") if item.strip()]
    report = dns_compare(args.domain, servers, query_type=args.type, timeout=args.timeout)
    if args.json:
        json_print(report)
        return
    print(f"DNS comparison for {args.domain} {args.type} · fastest: {report.get('fastest') or 'none'}")
    for item in report["results"]:
        state = item.get("rcode_name") if item.get("ok") else "FAIL"
        answers = [str(record["value"]) for record in item.get("records", []) if record["section"] == "answer"]
        print(f"  {item['server']:39} {state:10} {item['duration_ms']:>8.2f}ms  {', '.join(answers) or item.get('error', 'no answer')}")
    if report["answers_differ"]:
        print("  NOTE: resolvers returned different answer sets (often normal with CDNs).")


def command_leaks(args: argparse.Namespace, adapter: MacOSAdapter) -> None:
    report = vpn_leak_report(adapter)
    if args.json:
        json_print(report)
        return
    print("VPN / DNS route leak audit")
    for item in report["dns_routes"]:
        print(f"  DNS {item['server']:39} via {item['interface']}")
    for item in report["ipv6_default_routes"]:
        print(f"  IPv6 default via {item.get('interface')} → {item.get('gateway')}")
    print()
    for finding in report["findings"]:
        marker = {"critical": "!!", "warning": "!", "ok": "✓", "info": "i"}.get(finding["severity"], "-")
        print(f"{marker} {finding['title']}: {finding['detail']}")
        if finding.get("recommendation"):
            print(f"   {finding['recommendation']}")


def command_diagnose(args: argparse.Namespace, adapter: MacOSAdapter) -> None:
    report = (
        guided_diagnose(adapter, args.scenario, active=args.active, host=args.host, domain=args.domain)
        if args.scenario
        else diagnose(adapter, active=args.active, host=args.host, domain=args.domain)
    )
    if args.output:
        destination = Path(args.output)
        destination.parent.mkdir(parents=True, exist_ok=True)
        atomic_write_text(destination, json.dumps(report, ensure_ascii=False, indent=2) + "\n")
    if args.json:
        json_print(report)
        return
    if args.scenario:
        answer = report["answer"]
        status = str(report["status"]).upper()
        if args.language == "ru":
            status = {
                "UNKNOWN": "НЕДОСТАТОЧНО ДАННЫХ",
                "ATTENTION": "ТРЕБУЕТ ВНИМАНИЯ",
                "HEALTHY": "НОРМАЛЬНО",
                "OBSERVED": "НАБЛЮДАЕТСЯ",
            }.get(status, status)
            answer = {
                ("slow-internet", "unknown"): "Пассивных данных недостаточно для измерения скорости или задержки интернета.",
                ("dns-problems", "unknown"): "Настройка DNS видна, но скорость ответа резолвера ещё не проверялась.",
                ("site-unavailable", "unknown"): "Пассивные данные не доказывают, доступен ли выбранный сайт.",
                ("vpn-bypass", "unknown"): "Данных недостаточно, чтобы безопасно оценить обход VPN.",
                ("app-network", "unknown"): "В текущем снимке не видно удалённой активности приложений.",
                ("connection-loss", "unknown"): "Текущий снимок не показывает потерю соединения; для прошлой проблемы нужна запись.",
            }.get((args.scenario, report["status"]), answer)
        print(f"WireScope · {status}\n{answer}")
        if report.get("confidence") is not None:
            label = "Уверенность" if args.language == "ru" else "Confidence"
            print(f"{label}: {round(float(report['confidence']) * 100)}%")
        if report.get("required_probe"):
            print(
                "\nДля надёжного ответа нужна явно запущенная активная проверка."
                if args.language == "ru"
                else "\nAn explicit active check is required before WireScope can answer safely."
            )
            print(f"  {report['required_probe']['command']}")
        if report.get("remediation"):
            label = "Следующее действие" if args.language == "ru" else "Next step"
            print(f"\n{label}: {report['remediation']}")
        if report.get("visibility_limitations"):
            label = "Ограничения видимости" if args.language == "ru" else "Visibility limitations"
            print(f"\n{label}: " + ", ".join(report["visibility_limitations"]))
        return
    print(f"WireScope diagnosis score: {report['score']}/100")
    summary = report["summary"]
    print(
        f"Connections {summary['connections']} · Interfaces {', '.join(summary['active_interfaces']) or 'none'} · "
        f"VPN {'active' if summary['vpn_active'] else 'off'} · collection {summary['collection_ms']:.0f}ms"
    )
    for finding in report["findings"]:
        marker = {"critical": "CRITICAL", "warning": "WARNING", "ok": "OK", "info": "INFO"}.get(finding["severity"], finding["severity"].upper())
        print(f"\n[{marker}] {finding['title']}\n  {finding['detail']}")
        if finding.get("recommendation"):
            print(f"  Recommendation: {finding['recommendation']}")
    if args.output:
        print(f"\nReport written to {args.output}")


def command_speed(args: argparse.Namespace, adapter: MacOSAdapter) -> None:
    report = adapter.native_network_quality(interface=args.interface, max_runtime=args.max_runtime)
    if args.json:
        json_print(report)
    else:
        print_nested(report)


def command_guard(args: argparse.Namespace, adapter: MacOSAdapter) -> None:
    def on_event(value: Dict[str, Any]) -> None:
        if args.json_stream:
            print(json.dumps(value, ensure_ascii=False, separators=(",", ":")), flush=True)
        else:
            print(f"[{value['severity'].upper()}] {value['title']}: {value['detail']}")

    report = run_guard(
        adapter,
        duration=args.duration,
        interval=args.interval,
        process=args.process,
        max_events=args.max_events,
        on_event=on_event,
    )
    if args.json:
        json_print(report)
    elif args.json_stream:
        print(json.dumps(report, ensure_ascii=False, separators=(",", ":")), flush=True)
    else:
        print(
            f"WireScope Guard · {report['summary']['snapshots']} snapshots · "
            f"{report['summary']['events']} events · {report['summary']['attention']} attention"
        )
        if not report["events"]:
            print("No protected-scope changes requiring attention were observed.")
        print("Protection is passive: no traffic was blocked and no firewall state was changed.")


def _watchlist_status(
    document: Dict[str, Any],
    *,
    action: str,
    warnings: Sequence[str] = (),
    changed: Sequence[str] = (),
    path: Optional[Path] = None,
) -> Dict[str, Any]:
    rules = list(document.get("rules", []))
    enabled = sum(bool(rule.get("enabled", True)) for rule in rules if isinstance(rule, dict))
    return {
        "schema_version": 1,
        "kind": "wirescope-watchlist-status",
        "action": action,
        "path": str(path or default_watchlist_path()),
        "summary": {"rules": len(rules), "enabled": enabled, "paused": len(rules) - enabled},
        "changed": list(changed),
        "warnings": list(warnings),
        "watchlist": document,
    }


def _print_watchlist_status(payload: Dict[str, Any], language: str, *, enabled_only: bool = False) -> None:
    summary = payload["summary"]
    if language == "ru":
        print(
            f"WireScope Watchlist · {summary['rules']} правил · "
            f"{summary['enabled']} активно · {summary['paused']} на паузе"
        )
    else:
        print(
            f"WireScope Watchlist · {summary['rules']} rules · "
            f"{summary['enabled']} enabled · {summary['paused']} paused"
        )
    rules = payload["watchlist"].get("rules", [])
    visible = [rule for rule in rules if rule.get("enabled", True) or not enabled_only]
    if not visible:
        print("Нет сохранённых активных правил." if language == "ru" else "No saved enabled rules.")
    for index, rule in enumerate(visible, 1):
        state = "активно" if rule.get("enabled", True) else "пауза"
        if language != "ru":
            state = "enabled" if rule.get("enabled", True) else "paused"
        print(f"  {index:>2}. [{state}] {rule['term']}")
    for warning in payload.get("warnings", []):
        print(f"  ! {warning}")


def command_watchlist(args: argparse.Namespace) -> int:
    action = args.watchlist_action or "list"
    destination = default_watchlist_path()
    if action == "path":
        if getattr(args, "json", False):
            json_print({"schema_version": 1, "kind": "wirescope-watchlist-path", "path": str(destination)})
        else:
            print(destination)
        return 0

    document, warnings = load_watchlist()
    changed: List[str] = []
    if action == "add":
        duplicates: List[str] = []

        def add_terms(current: Dict[str, Any]) -> Dict[str, Any]:
            updated, added, repeated = add_watch_terms(current, args.terms, enabled=not args.disabled)
            changed.extend(added)
            duplicates.extend(repeated)
            return updated

        document, warnings = mutate_watchlist(add_terms)
        warnings += [f"already present: {term}" for term in duplicates]
    elif action == "remove":
        def remove_terms(current: Dict[str, Any]) -> Dict[str, Any]:
            updated, removed = remove_watch_terms(current, args.terms)
            changed.extend(removed)
            return updated

        document, warnings = mutate_watchlist(remove_terms)
    elif action in ("enable", "disable"):
        def set_enabled(current: Dict[str, Any]) -> Dict[str, Any]:
            updated, terms = set_watch_terms_enabled(current, args.terms, action == "enable")
            changed.extend(terms)
            return updated

        document, warnings = mutate_watchlist(set_enabled)
    elif action == "clear":
        if not args.yes:
            raise ValueError("watchlist clear requires --yes")

        def clear_terms(current: Dict[str, Any]) -> Dict[str, Any]:
            changed.extend(str(rule["term"]) for rule in current.get("rules", []))
            return empty_watchlist()

        document, warnings = mutate_watchlist(clear_terms)
    elif action == "export":
        exported = write_watchlist(document, Path(args.output))
        payload = _watchlist_status(exported, action=action, warnings=warnings, path=Path(args.output))
        if args.json:
            json_print(payload)
        else:
            print(
                f"Приватный Watchlist экспортирован: {args.output}"
                if args.language == "ru"
                else f"Private watchlist exported: {args.output}"
            )
        return 0
    elif action == "import":
        incoming, import_warnings = load_watchlist(Path(args.file), repair_private=False)

        def import_terms(current: Dict[str, Any]) -> Dict[str, Any]:
            if args.replace:
                changed.extend(str(rule["term"]) for rule in incoming.get("rules", []))
                return incoming
            merged, added = merge_watchlists(current, incoming)
            changed.extend(added)
            return merged

        document, warnings = mutate_watchlist(import_terms)
        warnings += import_warnings

    payload = _watchlist_status(document, action=action, warnings=warnings, changed=changed)
    if getattr(args, "json", False):
        json_print(payload)
    else:
        _print_watchlist_status(
            payload,
            args.language,
            enabled_only=bool(getattr(args, "enabled_only", False)),
        )
    if action in ("remove", "enable", "disable") and not changed:
        return 1
    return 0


def command_watch(args: argparse.Namespace, adapter: Optional[MacOSAdapter]) -> int:
    matches = list(args.matches)
    filters = WatchFilters(
        processes=tuple(getattr(args, "watch_processes", [])),
        hosts=tuple(getattr(args, "watch_hosts", [])),
        protocols=tuple(getattr(args, "watch_protocols", [])),
        remote_ports=tuple(getattr(args, "watch_remote_ports", [])),
        local_ports=tuple(getattr(args, "watch_local_ports", [])),
        pids=tuple(getattr(args, "watch_pids", [])),
        states=tuple(getattr(args, "watch_states", [])),
        paths=tuple(getattr(args, "watch_paths", [])),
        families=tuple(getattr(args, "watch_families", [])),
    )
    demo = bool(getattr(args, "demo", False))
    watchlist_warnings: List[str] = []
    use_saved_watchlist = bool(getattr(args, "saved", False))
    if demo and use_saved_watchlist:
        raise ValueError("--demo cannot be combined with --saved")
    if use_saved_watchlist:
        watchlist, watchlist_warnings = load_watchlist()
        saved_terms = enabled_watch_terms(watchlist)
        if not saved_terms and not matches:
            raise ValueError("the shared watchlist has no enabled rules; add one with 'wirescope watchlist add TERM'")
        matches.extend(saved_terms)

    def on_event(value: Dict[str, Any]) -> None:
        if args.json:
            return
        if args.json_stream:
            print(json.dumps(value, ensure_ascii=False, separators=(",", ":")), flush=True)
        else:
            severity = str(value["severity"]).upper()
            title = str(value["title"])
            detail = str(value["detail"])
            if args.language == "ru":
                severity = {
                    "INFO": "ИНФО",
                    "NOTICE": "НАБЛЮДЕНИЕ",
                    "WARNING": "ПРЕДУПРЕЖДЕНИЕ",
                }.get(severity, severity)
                title = {
                    "watch-match-opened": "Совпавшее соединение появилось",
                    "watch-match-closed": "Совпавшее соединение больше не наблюдается",
                    "watch-match-left-filter": "Соединение больше не соответствует фильтру",
                    "watch-visibility-restored": "Полнота снимка восстановлена",
                    "watch-snapshot-incomplete": "Снимок соединений неполон",
                    "watch-match-changed": "Совпавшее соединение изменилось",
                    "watch-sensor-unavailable": "Датчик соединений недоступен",
                    "watch-sensor-restored": "Датчик соединений снова работает",
                    "watch-connection-limit-reached": "Достигнут лимит списка соединений",
                }.get(str(value.get("code")), title)
                if value.get("code") in ("watch-sensor-restored", "watch-visibility-restored"):
                    detail = "Метаданные снова видны; создана новая точка отсчёта."
                elif value.get("code") == "watch-sensor-unavailable":
                    detail = "Нет актуального снимка. Изменения за период потери видимости не вычисляются."
                elif value.get("code") == "watch-snapshot-incomplete":
                    detail = "Часть метаданных недоступна или неоднозначна; изменения не вычисляются."
                elif value.get("code") == "watch-connection-limit-reached":
                    maximum = int(value.get("observed", {}).get("max_connections", args.max_connections))
                    detail = f"Видно не менее {maximum + 1} совпавших соединений; в снимке сохранено {maximum}."
            print(f"[{severity}] {title}: {detail}", flush=True)

    if demo:
        if not (args.json or args.json_stream):
            print("Синтетическое демо (не реальный трафик)" if args.language == "ru" else "Synthetic demo (not real traffic)")
        from .watch_demo import replay_watch

        report = replay_watch(
            filters, matches, remote_only=not args.include_local,
            max_events=args.max_events, max_connections=args.max_connections, on_event=on_event
        )
    else:
        report = run_watch(
            adapter, matches=matches, filters=filters,
            duration=args.duration, interval=args.interval,
            remote_only=not args.include_local,
            max_events=args.max_events, max_connections=args.max_connections,
            on_event=on_event,
        )
        report["scope"]["synthetic"] = False
    report["scope"]["saved_watchlist"] = use_saved_watchlist
    if watchlist_warnings:
        report["watchlist_warnings"] = watchlist_warnings
    if args.output:
        atomic_write_text(args.output, json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True) + "\n")
    exit_code = 0 if report["summary"].get("current_status") != "unavailable" else 1
    if args.json:
        json_print(report)
        return exit_code
    if args.json_stream:
        print(json.dumps(report, ensure_ascii=False, separators=(",", ":")), flush=True)
        return exit_code
    summary = report["summary"]
    current_matches = summary["current_matches"]
    if current_matches is None:
        current_matches_text = "н/д" if args.language == "ru" else "unavailable"
    else:
        current_matches_text = f"{current_matches}+" if summary.get("current_matches_is_lower_bound") else str(current_matches)
    if summary["current_status"] == "partial" and not summary["current_matches_is_lower_bound"]:
        current_matches_text = f"{current_matches_text} (неполный снимок)" if args.language == "ru" else f"{current_matches_text} (partial)"
    if summary["incomplete_snapshots"] or summary["unavailable_snapshots"]:
        print("Неполные снимки и потеря видимости: изменения за пропуски не рассчитывались." if args.language == "ru"
              else "Incomplete snapshots or loss of visibility: changes across gaps were not inferred.")
    if args.language == "ru":
        snapshots = int(summary["snapshots"])
        events = int(summary["events"])
        print(
            f"WireScope Watch · {snapshots} {_ru_plural(snapshots, 'снимок', 'снимка', 'снимков')} · "
            f"{events} {_ru_plural(events, 'событие', 'события', 'событий')} · "
            f"{current_matches_text} {_ru_plural(current_matches or 0, 'совпадение', 'совпадения', 'совпадений')} сейчас"
        )
        if not report["events"]:
            print("Изменений совпадающих соединений не обнаружено.")
        print("Только пассивное наблюдение: трафик не блокировался, не перенаправлялся и не расшифровывался.")
    else:
        print(
            f"WireScope Watch · {summary['snapshots']} snapshots · {summary['events']} events · "
            f"{current_matches_text} current matches"
        )
        if not report["events"]:
            print("No matching connection changes were observed.")
        print("Passive only: no traffic was blocked, redirected, or decrypted.")
    current = report.get("current", [])
    if current:
        print("Текущие совпадения:" if args.language == "ru" else "Current matches:")
        for item in current[:12]:
            print(f"  {item['label']} · {item['protocol']} · {item['state'] or '—'}")
        if len(current) > 12 or summary.get("current_matches_is_lower_bound"):
            print(
                "  … полный ограниченный список доступен в JSON-отчёте"
                if args.language == "ru"
                else "  … see the JSON report for the complete bounded list"
            )
    if args.output:
        print(
            f"Private JSON saved to {args.output}"
            if args.language != "ru"
            else f"Приватный JSON сохранён: {args.output}"
        )
    return exit_code


def command_dns_watch(args: argparse.Namespace) -> None:
    summary = watch_dns(args.interface, args.duration, output=args.output)
    print("\nDNS watch summary")
    print(f"  Queries:   {summary['queries']}")
    print(f"  Responses: {summary['responses']}")
    print(f"  Servers:   {', '.join(summary['servers']) or 'none observed'}")
    if args.output:
        print(f"  Events:    {args.output}")
    print(f"  {summary['note']}")


def command_pcap(args: argparse.Namespace) -> None:
    report = analyze_pcap(args.file, packet_limit=args.limit)
    if args.json:
        json_print(report)
        return
    print(f"PCAP {args.file}: {report['packets']} packets · {format_bytes(report['file_bytes'])} file · {format_bytes(report['payload_bytes_observed'])} observed payload")
    print(f"Protocols: {report['protocols']}")
    print("\nTop conversations")
    for conversation, count in list(report["top_conversations"].items())[:15]:
        print(f"  {count:>8}  {conversation}")
    print("\nTop ports: " + ", ".join(f"{port}({count})" for port, count in list(report["top_ports"].items())[:15]))


def command_neighbors(args: argparse.Namespace, adapter: MacOSAdapter) -> None:
    values = adapter.neighbors()
    if not args.all:
        filtered = []
        for item in values:
            try:
                from ipaddress import ip_address

                address = item["address"].split("%", 1)[0]
                if ip_address(address).is_multicast or item["mac"] == "(incomplete)":
                    continue
            except ValueError:
                pass
            filtered.append(item)
        values = filtered
    if args.json:
        json_print(values)
        return
    print(f"{'FAMILY':7} {'ADDRESS':42} {'MAC':20} {'IFACE':8} STATE")
    print("-" * 105)
    for item in values:
        print(f"{item['family']:7} {item['address'][:42]:42} {item['mac'][:20]:20} {item['interface']:8} {item['state']}")


def command_quality(args: argparse.Namespace) -> None:
    report = quality_report(args.host, args.domain, count=args.count, url=args.url)
    if args.json:
        json_print(report)
        return
    print(f"Network score: {report['score']}/100")
    for key in ("ping", "dns", "tls", "http"):
        probe = report[key]
        state = "OK" if probe["ok"] else "FAIL"
        duration = f"{probe['duration_ms']:.1f} ms" if probe.get("duration_ms") is not None else "—"
        print(f"  {key.upper():5} {state:4} {duration:>10}  {probe['target']}")
        if probe.get("error"):
            print(f"        {probe['error']}")
        elif args.verbose:
            print(f"        {json.dumps(probe['details'], ensure_ascii=False)}")


def command_check(args: argparse.Namespace, adapter: MacOSAdapter) -> int:
    report = build_network_check(
        adapter,
        active=args.active,
        host=args.host,
        domain=args.domain,
        count=args.count,
        network_quality_runtime=args.max_runtime,
    )
    if args.output:
        atomic_write_text(args.output, json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True) + "\n")
    if args.json:
        json_print(report)
        return 0 if report["status"] != "error" else 1
    if report["status"] == "healthy":
        title = "Сеть выглядит исправной" if args.language == "ru" else "The network looks healthy"
    elif report["status"] == "visible":
        title = "Пассивный сетевой путь виден" if args.language == "ru" else "A passive network path is visible"
    elif report["status"] == "advisory":
        title = "Есть ограничения или рекомендации" if args.language == "ru" else "There are limitations or advisories"
    else:
        title = "Сеть требует внимания" if args.language == "ru" else "The network needs attention"
    summary = report["summary"]
    print(f"WireScope · {title}")
    if args.language == "ru":
        print(
            f"  Соединения {summary['connections']} · Приложения {summary['applications']} · "
            f"VPN {'активен' if summary['vpn_active'] else 'не обнаружен'} · DNS {summary['dns_servers']}"
        )
    else:
        print(
            f"  Connections {summary['connections']} · Applications {summary['applications']} · "
            f"VPN {'active' if summary['vpn_active'] else 'not detected'} · DNS {summary['dns_servers']}"
        )
    issue_ru = {
        "no_active_network": ("Активный путь в сеть не обнаружен", "WireScope не видит активный физический интерфейс или маршрут по умолчанию.", "Проверьте Wi‑Fi или Ethernet и повторите проверку."),
        "no_default_route": ("Маршрут по умолчанию не обнаружен", "Локальные интерфейсы есть, но маршрут IPv4 по умолчанию не виден.", "Проверьте маршруты и текущую конфигурацию VPN."),
        "dns_not_observed": ("Настройки DNS не видны", "macOS не предоставила этому процессу адрес DNS-сервера.", "Откройте сведения DNS/VPN или явно запустите DNS-проверку."),
        "vpn_warning": ("Конфигурация VPN требует внимания", None, "Проверьте активный туннель и маршруты по умолчанию."),
        "sensor_unavailable": ("Один из сенсоров недоступен", None, "Запустите wirescope doctor, чтобы проверить локальные возможности."),
        "active_quality_degraded": ("Активная проверка обнаружила ухудшение", None, "Посмотрите, на каком этапе возникла ошибка: DNS, задержка, TLS или HTTP."),
    }
    for issue in report["issues"]:
        title, detail, recommendation = issue["title"], issue["detail"], issue["recommendation"]
        if args.language == "ru" and issue["code"] in issue_ru:
            translated = issue_ru[issue["code"]]
            title, detail, recommendation = translated[0], translated[1] or detail, translated[2]
        severity = {"warning": "ВНИМАНИЕ", "error": "ОШИБКА", "info": "ИНФО"}.get(issue["severity"], issue["severity"].upper()) if args.language == "ru" else issue["severity"].upper()
        print(f"\n[{severity}] {title}\n  {detail}")
        print(f"  {recommendation}")
    if not args.active:
        print("\nАктивные внешние проверки не запускались. Добавьте --active при необходимости." if args.language == "ru" else "\nNo external probes were run. Add --active when needed.")
    if args.output:
        print(
            f"\nПриватный JSON сохранён: {args.output}"
            if args.language == "ru"
            else f"\nPrivate JSON saved to {args.output}"
        )
    return 0 if report["status"] != "error" else 1



def _print_har_timing(value: Dict[str, Any]) -> None:
    def ms(key: str) -> str:
        measurement = value.get(key)
        return f"{measurement:g}ms" if type(measurement) in (float, int) else "unavailable"
    print(f"HAR request span: {ms('request_span_ms')} ({value.get('timed_requests', '?')}/{value.get('requests', '?')} timed)"
          f" · Navigation onLoad: {ms('navigation_onload_ms')}")
    evidence = value.get("response_evidence")
    if isinstance(evidence, dict) and isinstance(evidence.get("cache"), dict):
        cache = evidence["cache"]
        if cache.get("hit_percent") is None:
            print(f"Cache hit rate unavailable ({cache.get('reported_hits', 0)} reported hits; {cache.get('unknown', 0)} unknown)")
        else:
            print(f"Cache hit rate {cache['hit_percent']:g}% (recorded markers)")


def _analysis_size_text(item: Dict[str, Any]) -> str:
    if item.get("har_transfer_basis") == "partial-components":
        return format_bytes(item.get("transfer_bytes", 0)) + " (partial)"
    if ("har_reported_transfer_bytes" in item and item.get("har_reported_transfer_bytes") is None
            or "cdp_reported_transfer_bytes" in item and item.get("cdp_reported_transfer_bytes") is None):
        return "—"
    return format_bytes(item.get("transfer_bytes", 0))


def command_har(args: argparse.Namespace) -> None:
    report = load_har(args.file, show_sensitive=args.show_sensitive)
    if args.json:
        json_print(report)
        return
    summary = report["summary"]
    print(
        f"Requests {summary['requests']} · Failed {summary['failed']} · Domains {summary['domains']} · "
        f"Transfer {transfer_summary_text(summary) if 'response_evidence' in summary.get('har_timing', {}) else format_bytes(summary['total_transfer_bytes'])}"
    )
    _print_har_timing(summary["har_timing"])
    print(f"Protocols: {summary['protocols']}")
    print(f"Methods:   {summary['methods']}")
    print(f"{'METHOD':7} {'STATUS':6} {'TIME':9} {'SIZE':10} URL")
    print("-" * 110)
    for item in report["requests"][: args.limit]:
        duration = item["duration_ms"]
        timing = f"{duration:.1f}ms" if duration is not None else "—"
        print(
            f"{item['method'][:7]:7} {item['status']:>6} {timing:>9} "
            f"{_analysis_size_text(item):>10} {item['url'][:70]}"
        )


def print_analysis(report: Dict[str, Any], limit: int = 25, sort: str = "slowest") -> None:
    summary = report.get("summary", {})
    print(f"WireScope analysis · {report.get('source_type', 'recording')}")
    if "requests" in summary:
        span = summary.get("page_span_ms")
        span_text = f"{span:.1f}ms" if span is not None else f"unavailable ({summary.get('timed_requests', 0)}/{summary['requests']} timed)"
        print(
            f"Requests {summary.get('requests', 0)} · Domains {summary.get('domains', 0)} · "
            f"Transfer {transfer_summary_text(summary) if 'cdp_request_evidence' in summary or 'response_evidence' in summary.get('har_timing', {}) else format_bytes(summary.get('transfer_bytes', 0))} · Span {span_text}"
        )
        har_cache = (summary.get("har_timing", {}).get("response_evidence", {}) or {}).get("cache")
        cache_text = ("unavailable" if har_cache.get("hit_percent") is None else f"{har_cache['hit_percent']:g}%") if isinstance(har_cache, dict) else f"{summary.get('cache_percent', 0)}%"
        print(
            f"Errors {summary.get('failed', 0) + summary.get('http_errors', 0)} · Cache {cache_text} · "
            f"Third-party {summary.get('third_party_percent', 0)}% · Trackers {summary.get('trackers', 0)}"
        )
    else:
        print(json.dumps(summary, ensure_ascii=False))
    if "har_timing" in summary:
        _print_har_timing(summary["har_timing"])
    scores = report.get("scores", {})
    if scores:
        print("Scores: " + " · ".join(f"{key} {value}/100" for key, value in scores.items()))
    print("\nFindings")
    for finding in report.get("findings", []):
        marker = {"critical": "CRITICAL", "warning": "WARNING", "info": "INFO", "ok": "OK"}.get(finding.get("severity"), "INFO")
        print(f"  [{marker}] {finding.get('title')}")
        if finding.get("recommendation"):
            print(f"           {finding['recommendation']}")
    requests = list(report.get("requests", []))
    if not requests:
        return
    if sort == "largest":
        requests.sort(key=lambda item: item.get("transfer_bytes", 0) or 0, reverse=True)
    elif sort == "errors":
        requests.sort(key=lambda item: (not (item.get("failed") or (item.get("status", 0) or 0) >= 400), -(item.get("status", 0) or 0)))
    elif sort == "start":
        requests.sort(key=lambda item: (item.get("offset_ms") is None, item.get("offset_ms") or 0))
    else:
        requests.sort(key=lambda item: item.get("duration_ms", 0) or 0, reverse=True)
    print(f"\nRequests · {sort}")
    print(f"{'METHOD':7} {'STATUS':>6} {'TIME':>10} {'SIZE':>10} {'TYPE':12} URL")
    print("-" * 120)
    for item in requests[:limit]:
        duration = item.get("duration_ms")
        timing = f"{duration:.1f}ms" if duration is not None else "—"
        size = _analysis_size_text(item)
        print(
            f"{str(item.get('method', '?'))[:7]:7} {int(item.get('status', 0) or 0):>6} "
            f"{timing:>10} {size:>10} "
            f"{str(item.get('resource_type', 'Other'))[:12]:12} {str(item.get('url', ''))[:70]}"
        )


def command_analyze(args: argparse.Namespace) -> None:
    report = analyze_recording(args.file, show_sensitive=args.show_sensitive)
    if args.json:
        json_print(report)
    else:
        print_analysis(report, limit=args.limit, sort=args.sort)


def default_report_path(source: str) -> str:
    path = Path(source)
    return str(path.with_name(path.stem + "-report.html"))


def command_report(args: argparse.Namespace) -> None:
    report = analyze_recording(args.file, show_sensitive=args.show_sensitive)
    output = args.output or default_report_path(args.file)
    generate_html_report(
        report,
        output,
        title=args.title,
        share_safe=args.share_safe,
        redaction_rules=redaction_rules_from_args(args),
    )
    print(f"Interactive HTML report written to {output} ({format_bytes(Path(output).stat().st_size)})")


def command_compare(args: argparse.Namespace) -> None:
    before_suffix = Path(args.before).suffix.lower()
    after_suffix = Path(args.after).suffix.lower()
    if before_suffix == ".wsbaseline" or (before_suffix == ".wsdb" and after_suffix == ".wsdb"):
        comparison = (
            compare_baseline(load_baseline(args.before), args.after)
            if before_suffix == ".wsbaseline"
            else compare_sessions(args.before, args.after)
        )
        if args.output:
            write_comparison_report(comparison, args.output)
            print(f"Comparison written to {args.output}")
        if args.json:
            json_print(comparison)
        elif not args.output:
            print(f"WireScope comparison · {comparison.get('state', comparison['kind'])}")
            metrics = comparison.get("metrics", [])
            if isinstance(metrics, dict):
                for metric, item in metrics.items():
                    print(f"  [{item['status'].upper()}] {metric}: {item.get('before')} → {item.get('after')}")
            else:
                for item in metrics:
                    print(f"  [{item['status'].upper()}] {item['metric']}: {item.get('actual', 'unknown')}")
        return
    comparison = compare_recordings(args.before, args.after)
    rules = redaction_rules_from_args(args)
    if args.share_safe:
        comparison = prepare_share_safe_comparison(comparison, rules)
    if args.output:
        if args.output.lower().endswith(".html"):
            generate_comparison_html(
                comparison,
                args.output,
                share_safe=args.share_safe,
                redaction_rules=rules,
            )
        else:
            atomic_write_text(args.output, json.dumps(comparison, ensure_ascii=False, indent=2) + "\n")
        print(f"Comparison written to {args.output}")
    if args.json:
        json_print(comparison)
        return
    before_label = comparison.get("before", "redacted") if args.share_safe else args.before
    after_label = comparison.get("after", "redacted") if args.share_safe else args.after
    print(f"WireScope comparison\n  before: {before_label}\n  after:  {after_label}")
    print(f"\n{'METRIC':24} {'BEFORE':>12} {'AFTER':>12} {'DELTA':>12} {'CHANGE':>10}")
    for key, value in comparison["deltas"].items():
        percent = f"{value['percent']:+.1f}%" if value["percent"] is not None else "—"
        old = "—" if value["before"] is None else str(value["before"])
        new = "—" if value["after"] is None else str(value["after"])
        delta = "unavailable" if value["delta"] is None else f"{value['delta']:+}"
        print(f"{key.replace('_', ' '):24} {old:>12} {new:>12} {delta:>12} {percent:>10}")
    requests = comparison.get("request_comparison")
    if isinstance(requests, dict):
        print("\nRequest-level HAR comparison")
        print(f"  Matched {requests['matched_pairs']} pairs; ambiguous "
              f"{requests['ambiguous_before']}/{requests['ambiguous_after']}; "
              f"only before/after {requests['only_before']}/{requests['only_after']}")
        print("  Observed phase changes, not proof of cause. Source entries are 1-based.")
        for pair in requests.get("pairs", [])[:10]:
            delta = pair["duration_ms"]["delta"]
            duration = "unavailable" if delta is None else f"{delta:+g}ms"
            phases = []
            for phase in pair.get("largest_observed_increase", []):
                change = pair["phase_ms"][phase]["delta"]
                if change is not None:
                    phases.append(f"{phase} {change:+g}ms")
            phase_text = ", ".join(phases) if phases else "no measured positive phase increase"
            print(f"  #{pair['before_source_index']} → #{pair['after_source_index']} · duration {duration} · {phase_text}")
        if requests.get("matched_pairs", 0) > 10:
            print("  Showing at most 10 pairs; use JSON or HTML for the bounded detailed report.")
    if comparison["score_deltas"]:
        print("\nScores")
        for key, value in comparison["score_deltas"].items():
            print(f"  {key:14} {value['before']:>3} → {value['after']:>3}  ({value['delta']:+})")


def format_budget_value(metric: str, value: Any) -> str:
    if metric == "transfer_bytes":
        return format_bytes(value)
    if metric in ("page_span_ms", "navigation_onload_ms"):
        return f"{value:g}ms"
    if metric.endswith("_percent"):
        return f"{value:g}%"
    if metric.endswith("_score"):
        return f"{value:g}/100"
    return f"{value:g}" if isinstance(value, (int, float)) else str(value)


def _validate_budget_destination(args: argparse.Namespace) -> None:
    if not args.output:
        return
    destination = Path(args.output)
    for input_path in (args.file, args.policy):
        if not input_path:
            continue
        source = Path(input_path)
        try:
            same_file = os.path.samefile(source, destination)
        except FileNotFoundError:
            same_file = False
        if same_file or source.resolve() == destination.resolve():
            raise ValueError("budget output cannot overwrite the recording or policy")


def command_budget(args: argparse.Namespace) -> None:
    minimized = getattr(args, "summary_json", False)
    if minimized and args.show_sensitive:
        raise ValueError("minimized budget summary cannot include sensitive values")
    _validate_budget_destination(args)
    if minimized:
        with bounded_summary_inputs(args.file, args.policy) as (recording, policy_path):
            declared_count = summary_request_count(recording)
            report = analyze_recording(recording, show_sensitive=False)
            if declared_count is not None and report["summary"].get("requests") != declared_count:
                raise ValueError("budget request count does not match the preflighted source")
            file_policy = load_budget_policy(policy_path) if policy_path else {}
    else:
        report = analyze_recording(args.file, show_sensitive=args.show_sensitive)
        file_policy = load_budget_policy(args.policy) if args.policy else {}
    overrides = {key: getattr(args, key) for key in BUDGET_RULES}
    policy = merge_budget_policy(file_policy, overrides)
    result = evaluate_budgets(report, policy)
    if minimized:
        # Project only the fixed, bounded policy results: no paths, URLs,
        # request identifiers, raw diagnostics or arbitrary report fields.
        result = {key: result[key] for key in
                  ("schema_version", "passed", "checked", "budgets", "metrics", "checks", "violations")}
        result["source_type"] = report["source_type"] if report.get("source_type") in {
            "har", "chrome-cdp", "proxy-jsonl", "connection-jsonl"
        } else "recording"
        result["mode"] = "minimized-budget-summary"
    else:
        result["source"] = args.file
        result["policy_source"] = args.policy
    if args.output:
        _validate_budget_destination(args)
        destination = Path(args.output)
        atomic_write_text(destination, json.dumps(result, ensure_ascii=False, indent=2) + "\n")
    if args.json or minimized:
        json_print(result)
    else:
        state = "PASS" if result["passed"] else "FAIL"
        print(f"WireScope budget · {state} · {result['checked']} checks · {args.file}")
        for item in result["checks"]:
            marker = "PASS" if item["passed"] else "FAIL"
            actual = format_budget_value(item["metric"], item["actual"])
            limit = format_budget_value(item["metric"], item["limit"])
            print(f"  [{marker}] {item['label']}: {actual} {item['operator']} {limit}")
        if args.output:
            print(f"JSON result written to {args.output}")
    if not result["passed"]:
        raise SystemExit(1)


def command_export(args: argparse.Namespace) -> None:
    source = Path(args.file)
    output = args.output
    if not output:
        destination = source.with_suffix("." + args.format)
        if source.suffix.casefold() == "." + args.format:
            destination = source.with_name(source.stem + "-export." + args.format)
        output = str(destination)
    destination = Path(output)
    try:
        same_file = os.path.samefile(source, destination)
    except FileNotFoundError:
        same_file = False
    if same_file or source.resolve() == destination.resolve():
        raise ValueError("export destination cannot overwrite the source recording")
    report = analyze_recording(args.file, show_sensitive=args.show_sensitive)
    if args.share_safe:
        report = prepare_share_safe_report(report, redaction_rules_from_args(args))
    if args.format == "csv":
        export_requests_csv(report, output)
    elif args.format == "har":
        export_har(report, output)
    elif args.format == "html":
        generate_html_report(
            report,
            output,
            share_safe=args.share_safe,
            redaction_rules=redaction_rules_from_args(args),
        )
    else:
        Path(output).parent.mkdir(parents=True, exist_ok=True)
        atomic_write_text(output, json.dumps(report, ensure_ascii=False, indent=2) + "\n")
    mode = "share-safe" if args.share_safe else "private"
    print(f"Exported {args.format.upper()} to {output} ({format_bytes(Path(output).stat().st_size)}) · {mode}")
    print("Human review is required before sharing.")


def command_web(args: argparse.Namespace) -> None:
    url = args.url if "://" in args.url else "https://" + args.url
    from urllib.parse import urlsplit

    host = urlsplit(url).hostname or "site"
    slug = re.sub(r"[^A-Za-z0-9._-]+", "-", host).strip("-") or "site"
    if args.duration <= 0:
        raise ValueError("duration must be positive")
    timestamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    directory = Path(args.output_dir) / f"{slug}-{timestamp}"
    directory.mkdir(parents=True, exist_ok=True)
    jsonl_path = directory / "network.jsonl"
    report_path = directory / "report.html"
    analysis_path = directory / "analysis.json"
    csv_path = directory / "requests.csv"
    har_path = directory / "requests.har"
    rules = redaction_rules_from_args(args)
    if args.share_safe and args.show_sensitive:
        print(
            "WARNING: network.jsonl remains a private sensitive recording; only derived HTML/JSON/CSV/HAR artifacts are share-safe.",
            file=sys.stderr,
        )
    print(f"Recording {url} for {args.duration:g}s…")
    chrome = launch_chrome(args.port, args.profile, "about:blank", headless=not args.show_browser)
    try:
        _target, summary = record_browser(
            "127.0.0.1",
            args.port,
            0,
            str(jsonl_path),
            args.duration,
            url,
            not args.use_cache,
            args.capture_bodies,
            args.max_body_bytes,
            args.show_sensitive,
            not args.quiet,
            args.idle,
            args.max_ws_frame_bytes,
            args.max_ws_message_bytes,
            args.max_cdp_event_bytes,
            rules,
        )
    finally:
        chrome.terminate()
        try:
            chrome.wait(timeout=3)
        except subprocess.TimeoutExpired:
            chrome.kill()
    report = analyze_recording(str(jsonl_path), show_sensitive=args.show_sensitive)
    export_report = prepare_share_safe_report(report, rules) if args.share_safe else report
    atomic_write_text(analysis_path, json.dumps(export_report, ensure_ascii=False, indent=2) + "\n")
    generate_html_report(report, str(report_path), title=f"WireScope · {url}", share_safe=args.share_safe, redaction_rules=rules)
    export_requests_csv(export_report, str(csv_path))
    export_har(export_report, str(har_path))
    print(
        f"\nDone · {summary['requests']} requests · score {report.get('scores', {}).get('overall', '—')}/100\n"
        f"  HTML:     {report_path}\n  Analysis: {analysis_path}\n  JSONL:    {jsonl_path}\n  CSV:      {csv_path}\n  HAR:      {har_path}"
    )
    if args.open_report:
        subprocess.run(["/usr/bin/open", str(report_path)], check=False)


def command_config(args: argparse.Namespace) -> None:
    config, loaded_path, error = load_config()
    if args.action == "path":
        print(loaded_path or default_user_path())
        return
    if args.action == "init":
        destination = Path.cwd() / ".wirescope.json" if args.local else default_user_path()
        write_default_config(destination, overwrite=args.force)
        print(f"WireScope configuration written to {destination}")
        return
    json_print({"path": str(loaded_path) if loaded_path else None, "error": error, "effective": config})


def command_completion(args: argparse.Namespace) -> None:
    commands = COMMAND_NAMES.split()
    if args.shell == "bash":
        print("# Add to ~/.bashrc: eval \"$(wirescope completion bash)\"")
        print(f"complete -W '{' '.join(commands)}' wirescope wscope")
    elif args.shell == "fish":
        print("# Save as ~/.config/fish/completions/wirescope.fish")
        for executable in ("wirescope", "wscope"):
            for command in commands:
                print(f"complete -c {executable} -f -a {command}")
    else:
        print("# Add to ~/.zshrc: eval \"$(wirescope completion zsh)\"")
        print("_wirescope() {")
        print(f"  _arguments '1:command:({' '.join(commands)})' '*::argument:->args'")
        print("}")
        print("compdef _wirescope wirescope wscope")


def command_guide(args: argparse.Namespace) -> None:
    report = build_guide(args.topic)
    if not report["tasks"]:
        known = [task["id"] for task in build_guide()["tasks"]]
        suggestion = difflib.get_close_matches(args.topic or "", known, n=1, cutoff=0.45)
        suffix = f"; did you mean {suggestion[0]!r}?" if suggestion else f"; choose from {', '.join(known)}"
        raise ValueError(f"no guide workflow matches {args.topic!r}{suffix}")
    if args.json:
        json_print(report)
    else:
        print(format_guide(report, args.language))


def _print_session_timeline(events: List[Dict[str, Any]]) -> None:
    print(f"{'SEQ':>6} {'TIME':24} {'SOURCE':18} {'TYPE':34} {'LEVEL':8} DETAILS")
    print("-" * 130)
    for event in events:
        payload = event.get("payload", {})
        detail = payload.get("message") if isinstance(payload, dict) else None
        if not detail and isinstance(payload, dict):
            connection = payload.get("connection")
            if isinstance(connection, dict):
                remote = connection.get("remote") or {}
                detail = f"{connection.get('process', '?')} → {remote.get('host', 'local')}:{remote.get('port', '')}"
        if not detail and isinstance(payload, dict):
            detail = payload.get("fingerprint") or payload.get("method") or ""
        clock = payload.get("clock") if isinstance(payload, dict) else None
        timestamp = ("event time unavailable" if isinstance(clock, dict)
                     and clock.get("timestamp_is_event_time") is False else str(event.get("timestamp", ""))[:24])
        print(
            f"{event.get('sequence', 0):>6} {timestamp:24} "
            f"{str(event.get('source', ''))[:18]:18} {str(event.get('event_type', ''))[:34]:34} "
            f"{str(event.get('severity', 'info'))[:8]:8} {str(detail or '')[:34]}"
        )


def _print_session_changes(result: Dict[str, Any]) -> None:
    summary = result["summary"]
    suffix = " · truncated" if result.get("truncated") else ""
    print(
        f"WireScope What Changed · {summary['changed_metrics']} metric changes · "
        f"{summary['set_changes']} network/evidence changes{suffix}"
    )
    for metric, item in result.get("metrics", {}).items():
        if item.get("delta") not in (None, 0, 0.0):
            print(f"  {metric}: {item.get('before')} → {item.get('after')} · Δ {item.get('delta')}")
    for name, item in result.get("changes", {}).items():
        if not item.get("added_count") and not item.get("removed_count"):
            continue
        added = item.get("added_count", 0)
        removed = item.get("removed_count", 0)
        print(f"  {name}: +{added} added · -{removed} removed")
        for value in item.get("added", [])[:5]:
            print(f"    + {value}")
        for value in item.get("removed", [])[:5]:
            print(f"    - {value}")


def _merge_sources_and_offsets(args: argparse.Namespace) -> tuple:
    sources = list(getattr(args, "sources", []) or []) + list(getattr(args, "source_files", []) or [])
    if len(sources) < 2:
        raise ValueError("session merge requires at least two source files")
    normalized_sources = {
        os.path.abspath(str(Path(source).expanduser()))
        for source in sources
    }
    offsets: Dict[str, float] = {}
    for value in getattr(args, "clock_offsets", []) or []:
        source, separator, raw_offset = value.rpartition("=")
        if not separator or not source or not raw_offset:
            raise ValueError(f"invalid clock offset {value!r}; expected SOURCE=MS")
        normalized = os.path.abspath(str(Path(source).expanduser()))
        if normalized not in normalized_sources:
            raise ValueError(f"clock offset source is not part of this merge: {source}")
        if normalized in offsets:
            raise ValueError(f"duplicate clock offset for source: {source}")
        try:
            offset = float(raw_offset)
        except ValueError as exc:
            raise ValueError(f"invalid clock offset milliseconds for {source}: {raw_offset}") from exc
        if not math.isfinite(offset):
            raise ValueError(f"clock offset must be finite for source: {source}")
        offsets[normalized] = offset
    return sources, offsets


def _session_export_format(output: str, requested: Optional[str]) -> str:
    if requested:
        return requested
    return {
        ".html": "html",
        ".jsonl": "jsonl",
        ".json": "json",
    }.get(Path(output).suffix.lower(), "json")


def _print_bundle_verification(result: Dict[str, Any]) -> None:
    print(f"WireScope Support Bundle · {'PASS' if result['passed'] else 'FAIL'} · {result['path']}")
    for item in result["checks"]:
        print(f"  [{'PASS' if item['passed'] else 'FAIL'}] {item['name']}: {item['detail']}")


def command_session(args: argparse.Namespace, adapter: MacOSAdapter) -> None:
    action = args.session_action
    if action == "record":
        if args.duration <= 0 or args.interval <= 0:
            raise ValueError("session duration and interval must be positive")
        args.output = args.output or new_session_path("wsdb")
        result = record_system_session(
            adapter,
            args.output,
            duration=args.duration,
            interval=args.interval,
            process=args.process,
            title=args.title,
            forensic_chain=args.forensic_chain,
        )
        recording = result["recording"]
        print(
            f"Session recorded → {args.output}\n"
            f"  {recording['snapshots']} snapshots · {recording['opened']} opened · "
            f"{recording['closed']} closed · {result['counts']['events']} timeline events"
        )
        return
    if action == "import":
        args.output = args.output or new_session_path("wsdb")
        result = import_recording(
            args.source,
            args.output,
            title=args.title,
            importer_format=args.format,
        )
        print(
            f"Imported {result['imported_events']} events → {args.output} · status {result['status']}"
            + (f" · skipped {result['malformed_lines']} malformed lines" if result["malformed_lines"] else "")
        )
        if "har_timing" in result:
            _print_har_timing(result["har_timing"])
        return
    if action == "ingest":
        result = ingest_session(
            args.file,
            args.source,
            allow_duplicate=args.allow_duplicate,
            session_id=args.session_id,
            importer_format=args.format,
        )
        print(
            f"Ingested {result['imported_events']} events from {args.source} → {args.file}"
            + (f" · skipped {result['malformed_lines']} malformed records" if result["malformed_lines"] else "")
        )
        if "har_timing" in result:
            _print_har_timing(result["har_timing"])
        return
    if action == "recover":
        result = recover_session(args.source, args.output, overwrite=args.overwrite)
        json_print(result) if args.json else print(
            f"Recovered {len(result['recovered'])} interrupted recording(s) → {args.output} · source unchanged"
        )
        return
    if action == "correlate":
        result = correlate_session(
            args.file,
            session_id=args.session_id,
            dns_window_seconds=args.dns_window,
            request_window_seconds=args.request_window,
        )
        json_print(result) if args.json else print(
            f"Correlation rebuilt · {result['relations_created']} relations · "
            f"{result['ambiguous_matches']} ambiguous candidates left unlinked"
        )
        return
    if action == "query":
        result = query_session(
            args.file,
            args.expression,
            max_seconds=args.max_seconds,
            max_result_bytes=args.max_bytes,
            page=args.page,
            cursor=args.cursor,
        )
        if args.json:
            json_print(result)
        else:
            print(f"WireScope Query · {len(result['results'])} rows" + (" · truncated" if result["truncated"] else ""))
            for row in result["results"]:
                print(json.dumps(row, ensure_ascii=False, sort_keys=True))
            if "pagination" in result:
                pagination = result["pagination"]
                print("Page · " + pagination["status"]
                      + (" · scan incomplete" if not pagination["scan_complete"] else ""))
                if pagination["next_cursor"] is not None:
                    print("Next cursor: " + pagination["next_cursor"])
        return
    if action == "diff":
        result = compare_sessions(args.before, args.after, max_changes=args.max_changes)
        if args.output:
            write_comparison_report(result, args.output)
        if args.json:
            json_print(result)
        else:
            suffix = " · truncated" if result["truncated"] else ""
            print(
                f"WireScope Session Diff · {result['summary']['changed_metrics']} metric changes · "
                f"{result['summary']['set_changes']} topology/evidence changes{suffix}"
            )
            for metric, item in result["metrics"].items():
                if item["delta"] not in (None, 0, 0.0):
                    print(f"  {metric}: {item['before']} → {item['after']} · Δ {item['delta']}")
            if args.output:
                print(f"Comparison written to {args.output}")
        if args.check:
            fail_on = set(args.fail_on or ["change"])
            failed = (
                ("change" in fail_on and bool(result["summary"]["changed_metrics"] or result["summary"]["set_changes"]))
                or ("incompatible" in fail_on and not result["compatibility"]["compatible"])
                or (
                    "new-findings" in fail_on
                    and result["changes"].get("finding_ids", {}).get("added_count", 0) > 0
                )
                or (
                    "new-domains" in fail_on
                    and result["changes"].get("domains", {}).get("added_count", 0) > 0
                )
            )
            if result["truncated"]:
                raise SystemExit(2)
            if failed:
                raise SystemExit(1)
        return
    if action == "changes":
        result = compare_sessions(args.before, args.after, max_changes=args.max_changes)
        if args.output:
            write_comparison_report(result, args.output)
        if args.json:
            json_print(result)
        else:
            _print_session_changes(result)
            if args.output:
                print(f"Comparison written to {args.output}")
        return
    if action == "findings":
        result = export_findings(
            args.file,
            session_id=args.session_id,
            minimum_severity=args.minimum_severity,
            statuses=args.status,
        )
        if args.output:
            write_findings(result, args.output, output_format=args.format, source_path=args.file)
        if args.format == "sarif":
            if not args.output:
                json_print(findings_to_sarif(result))
        elif args.format == "json":
            if not args.output:
                json_print(result)
        else:
            print(
                f"WireScope Findings · {result['counts']['selected']} selected · "
                f"{result['counts']['total']} total"
            )
            for item in result["findings"]:
                print(f"  [{str(item['severity']).upper()}] {item['title']} · {item['rule_id']}")
            if args.output:
                print(f"Findings written to {args.output}")
        if args.check:
            if result["truncated"]:
                raise SystemExit(2)
            if result["counts"]["selected"]:
                raise SystemExit(1)
        return
    if action == "compact":
        result = compact_session(args.source, args.output)
        if args.json:
            json_print(result)
        else:
            print(
                f"Compacted verified copy → {args.output} · source unchanged · "
                f"{result['source_bytes']} → {result['destination_bytes']} bytes"
            )
        return
    if action == "importers":
        value = list_importers() if args.importers_action == "list" else show_importer(args.importer)
        json_print(value)
        return
    if action == "retention":
        if args.retention_action == "show":
            with SessionStore(args.file, read_only=True) as store:
                value = store.retention_policy(session_id=args.session_id)
            if value is None:
                raise SessionError("recording has no retention policy")
        else:
            policy = None
            if args.retention_action == "set":
                policy = {
                    "schema_version": 1,
                    "max_age_days": args.max_age_days,
                    "max_unreferenced_events": args.max_events,
                    "max_attachment_references": args.max_attachments,
                }
            value = retention_session(
                args.file,
                policy=policy,
                apply=getattr(args, "apply", False),
                session_id=args.session_id,
            )
        if args.json:
            json_print(value)
        elif args.retention_action == "show":
            print(json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True))
        else:
            mode = "applied" if value["apply"] else "preview"
            print(
                f"Retention {mode} · {value['candidate_events']} events · "
                f"{value['candidate_attachments']} attachment references"
            )
        return
    if action in ("attach", "attachments", "detach"):
        read_only = action == "attachments"
        with SessionStore(args.file, read_only=read_only) as store:
            if action == "attach":
                value = store.add_attachment(
                    args.reference,
                    attachment_type=args.type,
                    mime_type=args.mime,
                    display_name=args.name,
                    privacy_mode=args.privacy,
                    event_id=args.event_id,
                    pinned=args.pinned,
                    session_id=args.session_id,
                    provenance={"registered_by": "wirescope-cli", "version": __version__},
                )
                store.commit()
            elif action == "detach":
                value = store.detach_attachment(args.attachment, session_id=args.session_id)
                store.commit()
            else:
                value = store.attachments(session_id=args.session_id)
        json_print(value) if args.json else print(json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True))
        return
    if action == "migrate":
        result = migrate_session(args.source, args.output, overwrite=args.overwrite)
        if args.json:
            json_print(result)
        else:
            print(
                f"Migrated schema {result['source_schema_version']} → "
                f"{result['destination_schema_version']} · {args.source} → {args.output}"
            )
            print(f"  Source unchanged · SHA-256 {result['source_sha256']}")
        return
    if action == "verify":
        result = verify_session(args.file)
        if args.json:
            json_print(result)
        else:
            print(f"WireScope Session Verify · {'PASS' if result['passed'] else 'FAIL'} · {args.file}")
            for item in result["checks"]:
                print(f"  [{'PASS' if item['passed'] else 'FAIL'}] {item['name']}: {item['detail']}")
        if not result["passed"]:
            raise SystemExit(1)
        return
    if action == "doctor":
        result = diagnose_session(args.file, session_id=args.session_id)
        if args.json:
            json_print(result)
        else:
            print(f"WireScope Session Doctor · {result['state'].upper()} · {args.file}")
            for item in result["checks"]:
                print(f"  [{item['status'].upper()}] {item['title']}: {item['detail']}")
            print("  Visibility")
            for item in result["coverage"]:
                suffix = f" — {item['remediation']}" if item["remediation"] else ""
                print(f"    [{item['status'].upper()}] {item['title']}{suffix}")
            if result["actions"]:
                print("  Next actions")
                for item in result["actions"]:
                    print(f"    {item['description']}\n      {' '.join(item['argv'])}")
        if result["state"] in ("error", "action-required"):
            raise SystemExit(1)
        return
    if action == "optimize":
        result = optimize_session(args.file, apply=args.apply)
        if args.json:
            json_print(result)
        elif args.apply:
            print(
                f"Session optimized · {len(result['created_indexes'])} indexes created · "
                f"{result['database_bytes_before']} → {result['database_bytes_after']} bytes"
            )
        else:
            print(
                f"Optimization preview · {len(result['missing_indexes'])} indexes missing · "
                f"planner statistics {'present' if result['statistics_present'] else 'missing'}"
            )
            print("  No changes written. Repeat with --apply after reviewing the result.")
        return
    if action == "analyze":
        packs = builtin_rule_packs(args.builtin_pack or ["core"])
        packs.extend(load_rule_pack(path) for path in args.pack)
        result = analyze_session_with_rules(args.file, packs, session_id=args.session_id)
        if args.json:
            json_print(result)
        else:
            print(f"WireScope Rules · {result['finding_count']} findings · {args.file}")
            for finding in result["findings"]:
                print(
                    f"  [{finding['severity']}] {finding['title']} · "
                    f"{finding['pack_id']}@{finding['pack_version']}:{finding['rule_id']}"
                )
        return
    if action in ("tag", "list-tags", "prune", "export") and not Path(args.file).is_file():
        raise SessionError(f"session does not exist: {args.file}")
    if action == "tag":
        result = tag_session(args.file, args.tags, session_id=args.session_id)
        if args.json:
            json_print(result)
        else:
            print(f"Tags for {result['session_id']}: {', '.join(result['tags'])}")
        return
    if action == "list-tags":
        result = session_tags(args.file, session_id=args.session_id)
        if args.json:
            json_print(result)
        else:
            print(f"Tags for {result['session_id']}: {', '.join(result['tags']) or '(none)'}")
        return
    if action == "merge":
        sources, offsets = _merge_sources_and_offsets(args)
        result = merge_sessions(sources, args.output, clock_offsets_ms=offsets)
        if args.json:
            json_print(result)
        else:
            print(
                f"Merged {result['sessions']} recordings and {result['events']} events "
                f"from {len(result['sources'])} files → {result['destination']}"
            )
            for source in result["sources"]:
                print(f"  {source['sha256']} · clock offset {source['clock_offset_ms']:g}ms")
        return
    if action == "prune":
        result = prune_session(
            args.file,
            before=args.before,
            apply=args.apply,
            session_id=args.session_id,
        )
        if args.json:
            json_print(result)
        elif args.apply:
            print(
                f"Prune applied · deleted {result['deleted_count']} events before {result['cutoff']} "
                f"· preserved {result['preserved_count']} evidence/marker events"
            )
        else:
            print(
                f"Prune dry-run · {result['candidate_count']} events eligible before {result['cutoff']} "
                f"· {result['preserved_count']} evidence/marker events preserved"
            )
            print("  No changes written. Review the result, then repeat with --apply.")
        return
    if action == "export":
        export_format = _session_export_format(args.output, args.format)
        result = export_session(
            args.file,
            args.output,
            export_format=export_format,
            private=args.private,
            redaction_rules=redaction_rules_from_args(args),
        )
        status = {
            "output": args.output,
            "format": export_format,
            "sharing_mode": "private" if args.private else "share-safe",
            "events": result.get("events", len(result.get("timeline", []))),
            "human_review_required": True,
        }
        if args.json:
            json_print(status)
        else:
            print(
                f"Session export → {args.output} · {export_format} · {status['sharing_mode']} "
                f"· {status['events']} events"
            )
            print("  Human review is required before sharing.")
        return
    if action == "bundle":
        if args.bundle_action == "create":
            if not Path(args.file).is_file():
                raise SessionError(f"session does not exist: {args.file}")
            result = create_support_bundle(
                args.file,
                args.output,
                include_raw_private=args.include_raw_private,
                redaction_rules=redaction_rules_from_args(args),
            )
            if args.json:
                json_print(result)
            else:
                print(
                    f"Support bundle → {result['output']} · {result['sharing_mode']} · "
                    f"{result['files']} files · verified"
                )
                print("  Human review is required before sharing.")
            return
        result = verify_support_bundle(args.file)
        json_print(result) if args.json else _print_bundle_verification(result)
        if not result["passed"]:
            raise SystemExit(1)
        return
    if action == "mark" and not Path(args.file).is_file():
        raise SessionError(f"session does not exist: {args.file}")
    read_only = action not in ("mark",)
    with SessionStore(args.file, read_only=read_only) as store:
        if action == "show":
            result = store.summary()
            if args.json:
                json_print(result)
            else:
                counts = result["counts"]
                print(f"WireScope Session · schema {result['schema_version']} · {args.file}")
                print(
                    f"  Events {counts['events']} · Entities {counts['entities']} · "
                    f"Relations {counts['relations']} · Findings {counts['findings']}"
                )
                for session in result["sessions"]:
                    print(
                        f"  {session['id']} · {session['status']} · {session['title']}\n"
                        f"    {session['started_at']} → {session.get('ended_at') or 'recording/interrupted'}"
                    )
                    saved = session.get("summary", {})
                    if isinstance(saved, dict):
                        if isinstance(saved.get("har_timing"), dict):
                            _print_har_timing(saved["har_timing"])
                        for ingest in saved.get("ingests", []) if isinstance(saved.get("ingests"), list) else []:
                            if isinstance(ingest, dict) and isinstance(ingest.get("har_timing"), dict):
                                print(f"    Artifact {ingest.get('artifact_id', '?')}: ", end="")
                                _print_har_timing(ingest["har_timing"])
                if result["entities_by_type"]:
                    print("  Entities: " + ", ".join(f"{key}={value}" for key, value in sorted(result["entities_by_type"].items())))
        elif action == "timeline":
            events = store.timeline(
                limit=args.limit,
                event_type=args.type,
                source=args.source,
                entity_id=args.entity,
                reverse=args.reverse,
            )
            value = build_activity_stories(events) if args.stories else events
            json_print(value) if args.json else _print_session_timeline(events)
        elif action == "entities":
            entities = store.entities(entity_type=args.type, query=args.query, limit=args.limit)
            if args.json:
                json_print(entities)
            else:
                print(f"{'TYPE':16} {'ID':30} {'LAST SEEN':24} LABEL")
                print("-" * 110)
                for entity in entities:
                    print(
                        f"{entity['entity_type'][:16]:16} {entity['id'][:30]:30} "
                        f"{entity['last_seen'][:24]:24} {entity['label'][:36]}"
                    )
        elif action == "explain":
            value = store.explain(args.entities[0]) if len(args.entities) == 1 else store.explain_many(args.entities)
            if args.json:
                json_print(value)
            elif len(args.entities) > 1:
                for item in value["results"]:
                    print(f"{item['entity']['entity_type'].title()}: {item['entity']['label']} · {len(item['relations'])} relations")
            else:
                entity = value["entity"]
                print(f"{entity['entity_type'].title()}: {entity['label']}\n  ID: {entity['id']}")
                if entity["attributes"]:
                    print("  Attributes")
                    for key, item in entity["attributes"].items():
                        if item not in (None, "", [], {}):
                            print(f"    {key}: {item}")
                print("  Relations")
                for relation in value["relations"]:
                    print(
                        f"    {relation['source']['label']} —{relation['relation']}→ "
                        f"{relation['target']['label']}"
                    )
                if value["findings"]:
                    print("  Findings")
                    for finding in value["findings"]:
                        confidence = finding.get("confidence")
                        suffix = f" · confidence {confidence:.0%}" if isinstance(confidence, float) else ""
                        print(f"    [{finding['severity']}] {finding['title']}{suffix}")
        elif action == "what":
            value = store.what(args.entities[0], event_limit=args.limit) if len(args.entities) == 1 else store.what_many(args.entities, event_limit=args.limit)
            if args.json:
                json_print(value)
            elif len(args.entities) > 1:
                for item in value["results"]:
                    print(f"WireScope What · {item['entity']['label']} · {len(item['events'])} events")
            else:
                print(f"WireScope What · {value['entity']['label']} · {len(value['events'])} events")
                _print_session_timeline(value["events"])
        elif action == "why":
            value = store.why(args.finding)
            if args.json:
                json_print(value)
            else:
                finding = value["finding"]
                print(f"WireScope Why · [{finding['severity']}] {finding['title']}")
                print(f"  {finding['explanation']}")
                print("  Evidence")
                for evidence in finding["evidence"]:
                    print(f"    {json.dumps(evidence, ensure_ascii=False, sort_keys=True)}")
                print("  Limitations")
                for limitation in finding["limitations"]:
                    print(f"    {limitation}")
        elif action == "who":
            value = store.who(
                args.entities[0],
                max_depth=args.max_depth,
                max_paths=args.max_paths,
                max_nodes=args.max_nodes,
            ) if len(args.entities) == 1 else store.who_many(
                args.entities, max_depth=args.max_depth, max_paths=args.max_paths, max_nodes=args.max_nodes
            )
            if args.json:
                json_print(value)
            elif len(args.entities) > 1:
                for entity_name, item in zip(args.entities, value["results"]):
                    print(f"WireScope Who · {entity_name} · {len(item['paths'])} communication paths")
            else:
                print(f"WireScope Who · {args.entities[0]} · {len(value['paths'])} communication paths")
                if not value["paths"]:
                    print("  No process or HTTP request is connected within the search depth.")
                for index, path in enumerate(value["paths"], 1):
                    actor = path["actor"]
                    target = path["target"]
                    print(
                        f"  {index}. {actor['label']} ({actor['entity_type']}) → "
                        f"{target['label']} ({target['entity_type']}) · {path['hops']} hops"
                    )
                    for relation in reversed(path["relations"]):
                        print(
                            f"     {relation['source']['label']} —{relation['relation']}→ "
                            f"{relation['target']['label']}"
                        )
                if value["truncated"]:
                    print("  Results were truncated by the bounded graph-search limits.")
        elif action == "graph":
            value = store.graph(
                args.entities,
                max_depth=args.max_depth,
                max_paths=args.max_paths,
                max_nodes=args.max_nodes,
                max_seconds=args.max_seconds,
            )
            if args.json:
                json_print(value)
            else:
                print(
                    f"WireScope Graph · {len(value['entities'])} entities · "
                    f"{len(value['relations'])} relations · {len(value['paths'])} selected paths"
                )
                for relation in value["relations"]:
                    print(
                        f"  {relation['source']['label']} —{relation['relation']}→ "
                        f"{relation['target']['label']} · {relation['confidence_band']}"
                    )
                if value["truncated"]:
                    print("  Results were truncated by the bounded graph-search limits.")
        elif action == "mark":
            sequence = store.add_marker(args.message)
            store.commit()
            print(f"Marker #{sequence} added to {args.file}")
        elif action == "report":
            output = args.output or str(Path(args.file).with_suffix(".html"))
            generate_session_html(
                args.file,
                output,
                title=args.title,
                share_safe=args.share_safe,
                redaction_rules=redaction_rules_from_args(args),
            )
            print(f"Interactive session report written to {output} ({format_bytes(Path(output).stat().st_size)})")


def command_rules(args: argparse.Namespace) -> None:
    if args.rules_action == "packs":
        value = list_builtin_packs() if args.packs_action == "list" else show_builtin_pack(args.pack_name)
        json_print(value)
        return
    packs = [load_rule_pack(path) for path in getattr(args, "pack", [])] or None
    if args.rules_action == "list":
        values = list_rules(packs)
        if args.json:
            json_print(values)
        else:
            print(f"WireScope Rules · {len(values)} rules")
            for item in values:
                print(
                    f"  {item['pack_id']}@{item['pack_version']}:{item['id']} · "
                    f"[{item['severity']}] {item['title']}"
                )
        return
    if args.rules_action == "show":
        value = show_rule(args.rule, packs)
        json_print(value)
        return
    pack = load_rule_pack(args.file)
    value = {
        "valid": True,
        "schema_version": pack["schema_version"],
        "id": pack["id"],
        "version": pack["version"],
        "rules": len(pack["rules"]),
    }
    if args.json:
        json_print(value)
    else:
        print(f"Valid rule pack · {pack['id']}@{pack['version']} · {len(pack['rules'])} rules")


def _metric_budgets(values: Sequence[str]) -> Dict[str, float]:
    budgets: Dict[str, float] = {}
    for value in values:
        if "=" not in value:
            raise BaselineError(f"absolute budget must use METRIC=VALUE: {value}")
        metric, raw_limit = value.split("=", 1)
        metric = metric.strip()
        if not metric:
            raise BaselineError("absolute budget metric must not be empty")
        try:
            limit = float(raw_limit)
        except ValueError as exc:
            raise BaselineError(f"absolute budget for {metric} must be numeric") from exc
        if limit < 0:
            raise BaselineError(f"absolute budget for {metric} must not be negative")
        budgets[metric] = limit
    return budgets


def _cohort_inputs(sessions: Sequence[str], values: Sequence[str]) -> Dict[str, List[str]]:
    cohorts: Dict[str, List[str]] = {}
    if sessions:
        cohorts["default"] = list(sessions)
    for value in values:
        if "=" not in value:
            raise BaselineError(f"cohort input must use NAME=SESSION: {value}")
        name, path = value.split("=", 1)
        name = name.strip()
        path = path.strip()
        if not name or not path:
            raise BaselineError("cohort name and session path must not be empty")
        cohorts.setdefault(name, []).append(path)
    if not cohorts:
        raise BaselineError("at least one positional or --cohort session is required")
    return cohorts


def _sample_annotations(values: Sequence[str]) -> Dict[str, str]:
    annotations: Dict[str, str] = {}
    for value in values:
        if "=" not in value:
            raise BaselineError(f"sample annotation must use KEY=VALUE: {value}")
        key, annotation = value.split("=", 1)
        key = key.strip()
        annotation = annotation.strip()
        if not key or not annotation:
            raise BaselineError("sample annotation key and value must not be empty")
        if key in annotations:
            raise BaselineError(f"duplicate sample annotation: {key}")
        annotations[key] = annotation
    return annotations


def command_baseline(args: argparse.Namespace) -> None:
    if args.baseline_action == "build":
        cohorts = _cohort_inputs(args.sessions, args.cohort)
        budgets = _metric_budgets(args.budget)
        annotations = _sample_annotations(args.annotation)
        result = (
            build_baseline(
                cohorts["default"],
                args.output,
                allow_single=args.single_run,
                absolute_budgets=budgets,
                annotations=annotations,
            )
            if set(cohorts) == {"default"}
            else build_cohort_baseline(
                cohorts,
                args.output,
                allow_single=args.single_run,
                absolute_budgets=budgets,
                annotations=annotations,
            )
        )
        if args.json:
            json_print(result)
        else:
            print(
                f"Baseline written to {args.output} · {result['mode']} · "
                f"{result['sample_count']} samples · {len(result['metrics'])} metrics"
            )
        return
    if args.baseline_action == "update":
        additions = _cohort_inputs(args.sessions, args.cohort)
        result = update_baseline(
            load_baseline(args.baseline),
            additions,
            args.output,
            annotations=_sample_annotations(args.annotation),
        )
        if args.json:
            json_print(result)
        else:
            print(
                f"Updated baseline written to {args.output} · source unchanged · "
                f"{len(result['cohorts'])} cohort(s)"
            )
        return
    if args.baseline_action == "trend":
        result = baseline_trend(
            load_baseline(args.baseline),
            cohort=args.cohort,
            metrics=args.metric,
            segment_by=args.segment_by,
        )
        if args.json:
            json_print(result)
        else:
            print(
                f"WireScope Baseline Trend · cohort {result['cohort']} · "
                f"{result['samples']} samples · order {result['sample_order']}"
            )
            for item in result["series"]:
                print(
                    f"  [{item['direction'].upper()}] {item['metric']}: "
                    f"{item['first']} → {item['last']} · Δ {item['delta']}"
                )
                for segment in item.get("segments", []):
                    print(
                        f"    {result['segment_by']}={segment['value']}: "
                        f"{segment['first']} → {segment['last']} · Δ {segment['delta']}"
                    )
        return
    result = compare_baseline(
        load_baseline(args.baseline),
        args.session,
        cohort=args.cohort,
        relative_threshold=args.relative_threshold,
        mad_multiplier=args.mad_multiplier,
    )
    if args.output:
        write_comparison_report(result, args.output)
    if args.json:
        json_print(result)
    else:
        print(
            f"WireScope Baseline · {result['state'].upper()} · "
            f"{result['summary']['regressions']} regressions · "
            f"{result['summary']['unknown_metrics']} unknown"
        )
        for item in result["metrics"]:
            print(f"  [{item['status'].upper()}] {item['metric']}: {item.get('actual', 'unknown')}")
        if args.output:
            print(f"Comparison report written to {args.output}")
    if args.baseline_action == "check":
        if result["state"] == "regression":
            raise SystemExit(1)
        if result["state"] in ("unknown", "incompatible"):
            raise SystemExit(2)


def command_manifest(args: argparse.Namespace) -> None:
    if args.manifest_action == "templates":
        if args.templates_action == "list":
            value = list_manifest_templates()
        elif args.templates_action == "show":
            value = show_manifest_template(args.template)
        else:
            value = init_manifest_template(
                args.template,
                args.output,
                profile_name=args.profile,
            )
        if args.json:
            json_print(value)
        elif args.templates_action == "init":
            print(f"Unapproved manifest initialized at {args.output} · explicit human review required")
        else:
            print(json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True))
        return
    if args.manifest_action == "discover":
        result = discover_manifest(args.source, args.output, profile=args.profile)
        if args.json:
            json_print(result)
        else:
            print(
                f"Manifest proposal written to {args.output} · profile {args.profile} · "
                "human approval still required"
            )
        return
    if args.manifest_action == "validate":
        manifest = load_manifest(args.file)
        result = {
            "valid": True,
            "schema_version": manifest["schema_version"],
            "mode": manifest["mode"],
            "approved": manifest["approved"],
            "profiles": sorted(manifest["profiles"]),
        }
        if args.json:
            json_print(result)
        else:
            print(
                f"Valid Network Manifest · {manifest['mode']} · "
                f"profiles {', '.join(sorted(manifest['profiles']))}"
            )
        return
    manifest = load_manifest(args.file)
    result = check_manifest(
        manifest,
        args.source,
        profile_name=args.profile,
        manifest_path=args.file,
    )
    if args.format == "junit":
        if not args.output:
            raise ValueError("--output is required for JUnit format")
        write_junit(result, args.output)
    elif args.output:
        atomic_write_text(args.output, json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True) + "\n")
    if args.format == "json":
        json_print(result)
    elif args.format == "human":
        print(
            f"WireScope Manifest · {'PASS' if result['passed'] else 'FAIL'} · "
            f"{result['summary']['checks']} checks · profile {args.profile}"
        )
        for item in result["checks"]:
            optional = " optional" if not item["required"] else ""
            print(f"  [{item['status'].upper()}]{optional} {item['id']}")
    if args.output:
        print(f"Manifest result written to {args.output}")
    if not result["passed"]:
        raise SystemExit(1)


def command_snapshot(args: argparse.Namespace, adapter: MacOSAdapter) -> None:
    connections = adapter.connections()
    report = {
        "timestamp": utc_now(),
        "version": __version__,
        "connections": [item.to_dict() for item in connections],
        "connection_summary": {
            "total": len(connections),
            "remote": sum(item.remote is not None for item in connections),
            "by_process": dict(Counter(item.process for item in connections).most_common()),
            "by_protocol": dict(Counter(item.protocol for item in connections)),
        },
        "interfaces": [item.to_dict() for item in adapter.interfaces()],
        "routes": adapter.routes(),
        "dns": adapter.dns_resolvers(),
        "vpn": adapter.vpn_status(),
        "proxy": adapter.proxy_config(),
        "interface_counters": adapter.interface_counters(),
    }
    if args.radios:
        report["wifi"] = adapter.wifi_info()
        report["bluetooth"] = adapter.bluetooth_info()
    if args.quality:
        report["quality"] = quality_report(args.host, args.domain, count=args.count)
    destination = Path(args.output)
    destination.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_text(destination, json.dumps(report, ensure_ascii=False, indent=2) + "\n")
    print(f"Snapshot written to {destination} ({format_bytes(destination.stat().st_size)})")


def command_doctor(args: argparse.Namespace, adapter: Optional[MacOSAdapter] = None) -> int:
    required_commands = (
        "/usr/sbin/lsof",
        "/usr/sbin/netstat",
        "/sbin/ifconfig",
        "/usr/sbin/scutil",
    )
    optional_commands = (
        ("/usr/sbin/tcpdump", "packet and DNS capture"),
        ("/usr/sbin/system_profiler", "Wi-Fi and Bluetooth inventory"),
        ("/usr/sbin/arp", "IPv4 neighbor table"),
        ("/usr/sbin/ndp", "IPv6 neighbor table"),
        ("/usr/sbin/traceroute", "route tracing"),
        ("/usr/bin/networkQuality", "capacity and responsiveness test"),
        ("/usr/bin/wdutil", "privileged deep Wi-Fi diagnostics"),
    )
    checks: List[Dict[str, Any]] = []
    checks.append({"name": "macOS", "ok": sys.platform == "darwin", "required": True, "detail": sys.platform})
    checks.append({"name": "Python >= 3.9", "ok": sys.version_info >= (3, 9), "required": True, "detail": sys.version.split()[0]})
    for command in required_commands:
        exists = Path(command).exists()
        checks.append({"name": command, "ok": exists, "required": True, "detail": "native sensor"})
    for command, purpose in optional_commands:
        exists = Path(command).exists()
        checks.append({"name": command, "ok": exists, "required": False, "detail": purpose})
    chrome_candidates = (
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        "/Applications/Chromium.app/Contents/MacOS/Chromium",
    )
    chrome = next((path for path in chrome_candidates if Path(path).exists()), None)
    checks.append({"name": "Chrome/Chromium", "ok": bool(chrome), "required": False, "detail": chrome or "needed only for browser/web commands"})
    config, config_path, config_error = load_config()
    checks.append({"name": "Configuration", "ok": config_error is None, "required": False, "detail": str(config_path or "defaults") if not config_error else config_error})
    checks.append({"name": "Packet-capture privilege", "ok": os.geteuid() == 0, "required": False, "detail": "root" if os.geteuid() == 0 else "run capture/dns-watch with sudo"})
    ok = all(item["ok"] for item in checks if item["required"])
    capability_matrix = (adapter or MacOSAdapter()).capabilities()
    result = {"version": __version__, "ok": ok, "checks": checks, "capabilities": capability_matrix}
    if args.json:
        json_print(result)
        return 0 if ok else 1
    print(f"WireScope {__version__} doctor")
    for item in checks:
        label = "OK" if item["ok"] else ("OPTIONAL" if not item["required"] else "MISSING")
        print(f"  {label:8} {item['name']:32} {item['detail']}")
    display_capabilities = capability_matrix.get("capabilities", capability_matrix) if isinstance(capability_matrix, dict) else {}
    if display_capabilities:
        print("\nCapabilities")
        for name, value in sorted(display_capabilities.items()):
            if isinstance(value, dict):
                available = bool(value.get("available", value.get("ok", False)))
                detail = value.get("detail") or value.get("reason") or value.get("provider") or ""
            else:
                available = bool(value)
                detail = ""
            print(f"  {'YES' if available else 'NO':8} {name:32} {detail}")
    print(f"\n{'Ready.' if ok else 'Required capabilities are missing.'}")
    return 0 if ok else 1


def add_redaction_flags(parser: argparse.ArgumentParser, *, share_safe: bool = False) -> None:
    if share_safe:
        parser.add_argument("--share-safe", action="store_true", help="apply strict second-pass sanitization for sharing")
    parser.add_argument("--redact-key", action="append", help="additional key glob to redact; repeatable")
    parser.add_argument("--redact-header", action="append", help="additional header glob to redact; repeatable")
    parser.add_argument("--redact-path", action="append", help="additional object/URL path glob to redact; repeatable")


def build_parser(config: Optional[Dict[str, Any]] = None) -> argparse.ArgumentParser:
    if config is None:
        config, _path, _error = load_config()
    parser = LocalizedArgumentParser(
        prog="wirescope",
        description=tr("Privacy-first terminal network observability"),
        formatter_class=LocalizedHelpFormatter,
        epilog=("""Быстрый старт:
  wirescope                         открыть интерактивную панель
  wirescope guide                   выбрать готовый сценарий по задаче
  wirescope demo                    создать офлайн-демо без сбора трафика
  wirescope status                  показать быстрый агрегированный статус
  wirescope status --watch          закрепить живую строку статуса в терминале
  wirescope watchlist add Safari   сохранить общее правило наблюдения
  wirescope watch --saved          следить по активным сохранённым правилам
  wirescope watch -m Safari         следить за видимыми соединениями приложения
  wirescope live --json-stream      запустить локальный JSONL-поток
  wirescope check                   безопасная пассивная проверка
  wirescope check --active          явные DNS/TLS/HTTP/speed-проверки
  wirescope --help                  показать все команды

Данные остаются на Mac, чувствительные поля скрываются по умолчанию.""" if current_language() == "ru" else """Quick start:
  wirescope                         open the interactive dashboard
  wirescope guide                   choose a task-first ready-made workflow
  wirescope demo                    create an offline report with invented data
  wirescope status                  show one aggregate network status line
  wirescope status --watch          keep a live status line in the terminal
  wirescope watchlist add Safari   save a shared watch rule
  wirescope watch --saved          follow enabled saved rules
  wirescope watch -m Safari         follow matching visible app connections
  wirescope live --json-stream      start the local JSONL stream
  wirescope check                   run a safe passive check
  wirescope check --active          run explicit DNS/TLS/HTTP/speed probes
  wirescope web https://example.com record and analyze a website
  wirescope --help                  list every specialized command

Data stays local and sensitive fields are redacted by default."""),
    )
    parser.add_argument("--version", action="version", version=f"WireScope {__version__}")
    parser.add_argument(
        "--language",
        choices=("auto", "en", "ru"),
        default="auto",
        help="interface language for human-readable output",
    )
    sub = parser.add_subparsers(dest="command")

    guide = sub.add_parser("guide", aliases=["start"], help="show task-first ready-to-run workflows")
    guide.add_argument("topic", nargs="?", help="filter by goal, such as vpn, share, capture, or ci")
    guide.add_argument("--json", action="store_true", help="output the versioned machine-readable workflow catalog")

    demo = sub.add_parser("demo", help="generate an offline synthetic example report")
    demo.add_argument("--format", choices=("html", "jsonl"), default="html",
                      help="interactive report or invented recording snapshot")
    demo.add_argument("--output", "-o", help="new file (never overwrites); default wirescope-demo.<format>")

    status = sub.add_parser(
        "status",
        aliases=["glance"],
        help="show a passive aggregate status line for terminals and menu-bar tools",
    )
    status.add_argument("--watch", action="store_true", help="keep the aggregate status live until stopped")
    status.add_argument("--interval", type=float, default=1.0, help="live refresh interval in seconds (0.25–10)")
    status.add_argument("--sample", type=float, default=0.2, help="counter sample time for one-shot traffic rates (0–2)")
    status.add_argument("--duration", type=float, default=0.0, help="stop live status after N seconds; 0 runs until stopped")
    status.add_argument("--metric", choices=STATUS_METRICS, default="all", help="print only one metric in human-readable mode")
    status.add_argument("--details", action="store_true", help="show a readable multi-line aggregate summary")
    status.add_argument("--check", action="store_true", help="exit with status 1 unless the passive state is fully connected")
    status_output = status.add_mutually_exclusive_group()
    status_output.add_argument("--json", action="store_true", help="output one versioned machine-readable status report")
    status_output.add_argument("--json-stream", action="store_true", help="output compact status reports as JSONL")

    watchlist = sub.add_parser(
        "watchlist",
        aliases=["wl"],
        help="manage the private watchlist shared by the app, CLI, and terminal dashboard",
    )
    watchlist.add_argument("--json", action="store_true", help="output machine-readable watchlist status")
    watchlist_actions = watchlist.add_subparsers(dest="watchlist_action")
    watchlist_list = watchlist_actions.add_parser("list", aliases=["show"], help="list saved watch rules")
    watchlist_list.add_argument("--enabled-only", action="store_true", help="hide paused rules")
    watchlist_list.add_argument(
        "--json", action="store_true", default=argparse.SUPPRESS,
        help="output machine-readable watchlist status",
    )
    watchlist_add = watchlist_actions.add_parser("add", help="add one or more exact watch terms")
    watchlist_add.add_argument("terms", nargs="+")
    watchlist_add.add_argument("--disabled", action="store_true", help="add the rules in a paused state")
    watchlist_add.add_argument(
        "--json", action="store_true", default=argparse.SUPPRESS,
        help="output machine-readable watchlist status",
    )
    for action_name, action_help in (
        ("remove", "remove one or more exact watch terms"),
        ("enable", "resume one or more exact watch terms"),
        ("disable", "pause one or more exact watch terms"),
    ):
        action_parser = watchlist_actions.add_parser(action_name, help=action_help)
        action_parser.add_argument("terms", nargs="+")
        action_parser.add_argument(
            "--json", action="store_true", default=argparse.SUPPRESS,
            help="output machine-readable watchlist status",
        )
    watchlist_clear = watchlist_actions.add_parser("clear", help="remove every saved watch rule")
    watchlist_clear.add_argument("--yes", action="store_true", help="confirm removal of all rules")
    watchlist_clear.add_argument(
        "--json", action="store_true", default=argparse.SUPPRESS,
        help="output machine-readable watchlist status",
    )
    watchlist_path = watchlist_actions.add_parser("path", help="print the shared watchlist path")
    watchlist_path.add_argument(
        "--json", action="store_true", default=argparse.SUPPRESS,
        help="output machine-readable watchlist path",
    )
    watchlist_export = watchlist_actions.add_parser("export", help="write a private portable watchlist JSON file")
    watchlist_export.add_argument("--output", "-o", required=True)
    watchlist_export.add_argument(
        "--json", action="store_true", default=argparse.SUPPRESS,
        help="output machine-readable watchlist status",
    )
    watchlist_import = watchlist_actions.add_parser("import", help="merge a portable watchlist JSON file")
    watchlist_import.add_argument("file")
    watchlist_import.add_argument("--replace", action="store_true", help="replace instead of merging current rules")
    watchlist_import.add_argument(
        "--json", action="store_true", default=argparse.SUPPRESS,
        help="output machine-readable watchlist status",
    )

    connections = sub.add_parser("connections", aliases=["conns"], help="list TCP/UDP sockets with owning processes")
    connections.add_argument("--process", help="case-insensitive process filter")
    connections.add_argument("--state", help="socket state filter, e.g. ESTABLISHED")
    connections.add_argument("--remote-only", action="store_true")
    connections.add_argument("--limit", type=int, default=100, help="maximum rows in text or JSON output")
    connections.add_argument("--json", action="store_true")

    live_parser = sub.add_parser("live", help="continuously refreshed terminal dashboard")
    live_parser.add_argument("--interval", type=float, default=config_get(config, "live", "interval", 1.5))
    live_parser.add_argument("--process")
    live_parser.add_argument("--plain", action="store_true", help="print one non-interactive snapshot")
    live_parser.add_argument("--json-stream", action="store_true", help="stream versioned bounded JSONL records")
    live_parser.add_argument("--duration", type=float, default=0.0, help="stop JSON stream after N seconds; 0 runs until stopped")
    live_parser.add_argument("--max-connections", type=int, default=500)
    live_parser.add_argument("--max-events", type=int, default=500)
    live_parser.add_argument("--max-frame-bytes", type=int, default=1_048_576)

    watch = sub.add_parser(
        "watch", help="passively watch matching applications, endpoints, routes, or states",
        description=tr("Repeat values within a field for OR; different fields and the legacy term group are AND. No DNS lookup or packet payload. Use --demo for an offline example."),
        epilog=tr("Offline example: wirescope watch --demo --process Browser --process Editor --protocol TCP --port 443"),
    )
    watch.add_argument("--match", "-m", dest="matches", action="append", default=[], help="repeatable case-insensitive term")
    watch.add_argument("--demo", action="store_true", help="replay invented offline socket samples (no live sensor or saved rules)")
    watch.add_argument("--process", "--application", dest="watch_processes", action="append", default=[],
                       help="exact observed process name, repeatable")
    watch.add_argument("--pid", dest="watch_pids", type=int, action="append", default=[],
                       help="exact observed process ID, repeatable")
    watch.add_argument("--host", dest="watch_hosts", action="append", default=[],
                       help="remote IP, CIDR, or exact observed hostname (no DNS lookup), repeatable")
    watch.add_argument("--protocol", dest="watch_protocols", action="append", default=[],
                       choices=["tcp", "udp", "TCP", "UDP"], help="TCP or UDP, repeatable")
    watch.add_argument("--port", "--remote-port", dest="watch_remote_ports", type=int, action="append", default=[],
                       help="exact remote port 1–65535, repeatable")
    watch.add_argument("--local-port", dest="watch_local_ports", type=int, action="append", default=[],
                       help="exact local port 1–65535, repeatable")
    watch.add_argument("--state", dest="watch_states", action="append", default=[],
                       help="exact observed socket state, repeatable")
    watch.add_argument("--path", "--route", dest="watch_paths", action="append", default=[],
                       choices=["direct", "loopback", "local-network", "vpn-default"],
                       help="inferred route category, repeatable")
    watch.add_argument("--family", dest="watch_families", action="append", default=[],
                       choices=["IPv4", "IPv6", "ipv4", "ipv6"], help="IP address family, repeatable")
    watch.add_argument("--saved", action="store_true", help="include enabled rules from the shared app and CLI watchlist")
    watch.add_argument("--duration", type=float, default=60.0, help="watch duration in seconds (0–86400); 0 takes one snapshot")
    watch.add_argument("--interval", type=float, default=1.0, help="seconds between bounded snapshots (0.25–10)")
    watch.add_argument("--include-local", action="store_true", help="also match local/listening sockets")
    watch.add_argument("--max-events", type=int, default=500, help="maximum stored change events (1–500)")
    watch.add_argument("--max-connections", type=int, default=500, help="maximum matching connections per snapshot (1–500)")
    watch.add_argument("--output", "-o", help="write the complete result to a private JSON artifact")
    watch_output = watch.add_mutually_exclusive_group()
    watch_output.add_argument("--json", action="store_true", help="print one machine-readable report")
    watch_output.add_argument("--json-stream", action="store_true", help="stream matching changes followed by the final report")

    guard = sub.add_parser("guard", help="passively watch connection changes and protection signals")
    guard.add_argument("--duration", type=float, default=60.0, help="watch duration in seconds; 0 performs one bounded snapshot")
    guard.add_argument("--interval", type=float, default=1.0, help="seconds between bounded snapshots")
    guard.add_argument("--process", help="case-insensitive process filter")
    guard.add_argument("--max-events", type=int, default=500)
    guard_output = guard.add_mutually_exclusive_group()
    guard_output.add_argument("--json", action="store_true", help="print one machine-readable guard report")
    guard_output.add_argument("--json-stream", action="store_true", help="print guard events and final report as JSONL")

    check = sub.add_parser("check", help="safe passive internet and network check")
    check.add_argument("--active", action="store_true", help="also run explicit external DNS, TLS, HTTP and speed probes")
    check.add_argument("--host", default=config_get(config, "quality", "host", "1.1.1.1"))
    check.add_argument("--domain", default=config_get(config, "quality", "domain", "example.com"))
    check.add_argument("--count", type=int, default=config_get(config, "quality", "count", 5))
    check.add_argument("--max-runtime", type=int, default=20)
    check.add_argument("--output", "-o", help="write the complete result to a private JSON artifact")
    check.add_argument("--json", action="store_true", help="output machine-readable JSON")

    routes = sub.add_parser("routes", help="show IPv4 routing table")
    routes.add_argument("--default", action="store_true")
    routes.add_argument("--limit", type=int, default=200, help="maximum rows in text or JSON output")
    routes.add_argument("--json", action="store_true")

    dns = sub.add_parser("dns", help="show resolvers and resolve a domain")
    dns.add_argument("--resolve", metavar="DOMAIN")
    dns.add_argument("--json", action="store_true")

    vpn = sub.add_parser("vpn", help="inspect VPN interfaces and default routes")
    vpn.add_argument("--json", action="store_true")

    interfaces = sub.add_parser("interfaces", aliases=["ifaces"], help="show interfaces, addresses and traffic counters")
    interfaces.add_argument("--json", action="store_true")

    neighbors = sub.add_parser("neighbors", help="show known local ARP/NDP neighbors without scanning")
    neighbors.add_argument("--all", action="store_true", help="include multicast and incomplete entries")
    neighbors.add_argument("--json", action="store_true")

    route = sub.add_parser("route", help="show the effective route for a destination")
    route.add_argument("target")
    route.add_argument("--json", action="store_true")

    tls = sub.add_parser("tls", help="inspect TLS handshake, cipher and certificate")
    tls.add_argument("domain")
    tls.add_argument("--port", type=int, default=443)
    tls.add_argument("--timeout", type=float, default=5.0)
    tls.add_argument("--json", action="store_true")

    trace = sub.add_parser("trace", help="run and parse traceroute")
    trace.add_argument("target")
    trace.add_argument("--max-hops", type=int, default=20)
    trace.add_argument("--wait", type=float, default=1.0)
    trace.add_argument("--json", action="store_true")

    dns_test = sub.add_parser("dns-test", help="compare direct DNS responses and latency")
    dns_test.add_argument("domain")
    dns_test.add_argument("--servers", default=config_get(config, "dns", "comparison_servers", "1.1.1.1,8.8.8.8,9.9.9.9"))
    dns_test.add_argument("--type", choices=("A", "AAAA", "CNAME", "MX", "TXT", "HTTPS"), default="A")
    dns_test.add_argument("--timeout", type=float, default=2.0)
    dns_test.add_argument("--json", action="store_true")

    dns_watch = sub.add_parser("dns-watch", help="watch plaintext DNS packets live (usually needs sudo)")
    dns_watch.add_argument("--interface", "-i", default="any")
    dns_watch.add_argument("--duration", type=float, default=30.0)
    dns_watch.add_argument("--output", "-o", help="optional JSONL event recording")

    leaks = sub.add_parser("leaks", help="audit VPN, DNS and IPv6 routes for likely leaks")
    leaks.add_argument("--json", action="store_true")

    diagnose_parser = sub.add_parser("diagnose", help="run automatic local network diagnostics")
    diagnose_parser.add_argument("--active", action="store_true", help="also run external ping/DNS/TLS/HTTP probes")
    diagnose_parser.add_argument(
        "--scenario",
        choices=GUIDED_DIAGNOSTIC_SCENARIOS,
        help="run an evidence-backed guided diagnostic scenario",
    )
    diagnose_parser.add_argument("--host", default="1.1.1.1")
    diagnose_parser.add_argument("--domain", default="example.com")
    diagnose_parser.add_argument("--output", "-o")
    diagnose_parser.add_argument("--json", action="store_true")

    speed = sub.add_parser("speed", help="run Apple's native networkQuality capacity/responsiveness test")
    speed.add_argument("--interface")
    speed.add_argument("--max-runtime", type=int, default=20)
    speed.add_argument("--json", action="store_true")

    wifi = sub.add_parser("wifi", help="show macOS Wi-Fi profiler data")
    wifi.add_argument("--json", action="store_true")
    wifi.add_argument("--deep", action="store_true", help="include privileged wdutil radio diagnostics when run with sudo")

    bluetooth = sub.add_parser("bluetooth", aliases=["bt"], help="show macOS Bluetooth profiler data")
    bluetooth.add_argument("--json", action="store_true")

    quality = sub.add_parser("quality", help="run ping, DNS, TLS and HTTP probes")
    quality.add_argument("--host", default=config_get(config, "quality", "host", "1.1.1.1"), help="ping target")
    quality.add_argument("--domain", default=config_get(config, "quality", "domain", "example.com"), help="DNS and TLS target")
    quality.add_argument("--url", help="HTTP HEAD target; defaults to https://DOMAIN/")
    quality.add_argument("--count", type=int, default=config_get(config, "quality", "count", 5))
    quality.add_argument("--verbose", action="store_true")
    quality.add_argument("--json", action="store_true")

    record = sub.add_parser("record", help="record connection open/close events to JSONL or .wsdb")
    record.add_argument("--duration", type=float, default=30.0)
    record.add_argument("--interval", type=float, default=1.0)
    record.add_argument("--process")
    record.add_argument("--output", "-o", help="explicit output path; default: private WireScope Sessions directory")
    record.add_argument("--format", choices=("auto", "jsonl", "wsdb"), default="auto", help="auto selects wsdb from the output suffix")

    session_parser = sub.add_parser("session", help="record, inspect and explain correlated .wsdb sessions")
    session_actions = session_parser.add_subparsers(dest="session_action", required=True)

    session_record = session_actions.add_parser("record", help="record sockets and network-state changes into SQLite")
    session_record.add_argument("--duration", type=float, default=30.0)
    session_record.add_argument("--interval", type=float, default=1.0)
    session_record.add_argument("--process")
    session_record.add_argument("--title", default="WireScope system recording")
    session_record.add_argument("--output", "-o", help="explicit .wsdb path; default: private WireScope Sessions directory")
    session_record.add_argument("--forensic-chain", action="store_true", help="chain canonical event hashes for tamper detection")

    session_import = session_actions.add_parser("import", help="import a supported network artifact into a new .wsdb session")
    session_import.add_argument(
        "source",
        help="HAR, WireScope JSONL, PCAP, NetLog, QLOG, Zeek JSON, or Suricata EVE artifact",
    )
    session_import.add_argument("--output", "-o", help="explicit .wsdb path; default: private WireScope Sessions directory")
    session_import.add_argument("--title")
    session_import.add_argument(
        "--format", choices=("har", "jsonl", "pcap", "netlog", "qlog", "zeek-json", "suricata-eve"),
        help="require a specific built-in importer",
    )

    session_ingest = session_actions.add_parser("ingest", help="ingest an artifact into an existing schema-v3 session")
    session_ingest.add_argument("file", help="destination .wsdb session")
    session_ingest.add_argument(
        "source",
        help="HAR, WireScope JSONL, PCAP, NetLog, QLOG, Zeek JSON, or Suricata EVE artifact",
    )
    session_ingest.add_argument("--session-id", help="target recording when the database contains more than one")
    session_ingest.add_argument("--allow-duplicate", action="store_true", help="intentionally ingest an already-seen source hash")
    session_ingest.add_argument(
        "--format", choices=("har", "jsonl", "pcap", "netlog", "qlog", "zeek-json", "suricata-eve"),
        help="require a specific built-in importer",
    )

    session_importers = session_actions.add_parser("importers", help="list or inspect built-in bounded importers")
    session_importer_actions = session_importers.add_subparsers(dest="importers_action", required=True)
    session_importers_list = session_importer_actions.add_parser("list")
    session_importers_list.add_argument("--json", action="store_true")
    session_importers_show = session_importer_actions.add_parser("show")
    session_importers_show.add_argument("importer")
    session_importers_show.add_argument("--json", action="store_true")
    session_importers_inspect = session_importer_actions.add_parser("inspect", help="offline structured-file decoder preview (JSON)")
    session_importers_inspect.add_argument("file")
    session_importers_inspect.add_argument("--format", choices=("har", "jsonl", "netlog", "qlog", "zeek-json", "suricata-eve", "pcap"))
    session_importers_inspect.add_argument("--json", action="store_true", help=argparse.SUPPRESS)


    session_migrate = session_actions.add_parser("migrate", help="copy and migrate a session without modifying the source")
    session_migrate.add_argument("source")
    session_migrate.add_argument("--output", "-o", required=True)
    session_migrate.add_argument("--overwrite", action="store_true", help="replace an existing regular destination atomically")
    session_migrate.add_argument("--json", action="store_true")

    session_recover = session_actions.add_parser("recover", help="create a verified copy-forward derivative of an interrupted recording")
    session_recover.add_argument("source")
    session_recover.add_argument("--output", "-o", required=True)
    session_recover.add_argument("--overwrite", action="store_true")
    session_recover.add_argument("--json", action="store_true")

    session_correlate = session_actions.add_parser("correlate", help="idempotently rebuild cross-sensor relations")
    session_correlate.add_argument("file")
    session_correlate.add_argument("--session-id")
    session_correlate.add_argument(
        "--dns-window",
        type=float,
        default=config_get(config, "correlation", "dns_window_seconds", 30.0),
    )
    session_correlate.add_argument(
        "--request-window",
        type=float,
        default=config_get(config, "correlation", "request_window_seconds", 10.0),
    )
    session_correlate.add_argument("--json", action="store_true")

    session_query = session_actions.add_parser("query", help="run the bounded non-SQL query DSL")
    session_query.add_argument("file")
    session_query.add_argument("expression")
    session_query.add_argument(
        "--max-seconds",
        type=float,
        default=config_get(config, "query", "max_seconds", 2.0),
    )
    session_query.add_argument(
        "--max-bytes",
        type=int,
        default=config_get(config, "query", "max_result_bytes", 16_777_216),
    )
    session_query.add_argument("--page", action="store_true",
                               help="enable paging within the bounded scan prefix")
    session_query.add_argument("--cursor", help="continue using next_cursor and the exact same expression; keep cursors private")
    session_query.add_argument("--json", action="store_true")

    session_diff = session_actions.add_parser(
        "diff", help="compare metrics, topology, evidence sets and compatibility between two sessions"
    )
    session_diff.add_argument("before")
    session_diff.add_argument("after")
    session_diff.add_argument("--max-changes", type=int, default=1000)
    session_diff.add_argument("--output", "-o", help="write versioned JSON or self-contained HTML")
    session_diff.add_argument("--check", action="store_true", help="return a CI exit code for selected changes")
    session_diff.add_argument(
        "--fail-on", action="append", default=[],
        choices=("change", "incompatible", "new-findings", "new-domains"),
        help="condition that fails --check; repeatable (default: any change)",
    )
    session_diff.add_argument("--json", action="store_true")

    session_changes = session_actions.add_parser(
        "changes", help="explain the important changes between two saved sessions"
    )
    session_changes.add_argument("before")
    session_changes.add_argument("after")
    session_changes.add_argument("--max-changes", type=int, default=1000)
    session_changes.add_argument("--output", "-o", help="write versioned JSON or self-contained HTML")
    session_changes.add_argument("--json", action="store_true")

    session_findings = session_actions.add_parser(
        "findings", help="filter findings, enforce a severity gate, or export SARIF 2.1.0"
    )
    session_findings.add_argument("file")
    session_findings.add_argument("--session-id")
    session_findings.add_argument(
        "--minimum-severity", choices=("info", "warning", "error", "critical"), default="info"
    )
    session_findings.add_argument("--status", action="append", default=[])
    session_findings.add_argument("--format", choices=("human", "json", "sarif"), default="human")
    session_findings.add_argument("--output", "-o")
    session_findings.add_argument("--check", action="store_true")

    session_compact = session_actions.add_parser(
        "compact", help="create a verified VACUUMed copy without changing the source session"
    )
    session_compact.add_argument("source")
    session_compact.add_argument("--output", "-o", required=True)
    session_compact.add_argument("--json", action="store_true")

    session_merge = session_actions.add_parser(
        "merge",
        help="merge two or more sessions into a new verified database without changing the sources",
    )
    session_merge.add_argument("sources", nargs="*", metavar="SOURCE", help="source .wsdb files")
    session_merge.add_argument(
        "--source",
        dest="source_files",
        action="append",
        default=[],
        help="source .wsdb file; repeatable and combinable with positional sources",
    )
    session_merge.add_argument("--output", "-o", required=True, help="new destination .wsdb (must not exist)")
    session_merge.add_argument(
        "--clock-offset",
        "--clock-offset-ms",
        dest="clock_offsets",
        action="append",
        default=[],
        metavar="SOURCE=MS",
        help="shift one source timeline by milliseconds; repeatable",
    )
    session_merge.add_argument("--json", action="store_true")

    session_verify = session_actions.add_parser("verify", help="verify schema, integrity, permissions and evidence references")
    session_verify.add_argument("file")
    session_verify.add_argument("--json", action="store_true")

    session_doctor = session_actions.add_parser(
        "doctor",
        help="assess investigation readiness, visibility gaps, and concrete next actions",
    )
    session_doctor.add_argument("file")
    session_doctor.add_argument("--session-id")
    session_doctor.add_argument("--json", action="store_true")

    session_optimize = session_actions.add_parser(
        "optimize",
        help="preview or apply fixed data-preserving indexes and SQLite planner statistics",
    )
    session_optimize.add_argument("file")
    session_optimize.add_argument("--apply", action="store_true")
    session_optimize.add_argument("--json", action="store_true")

    session_show = session_actions.add_parser("show", help="show session metadata and counts")
    session_show.add_argument("file")
    session_show.add_argument("--json", action="store_true")

    session_tag = session_actions.add_parser("tag", help="add one or more searchable tags to a recording")
    session_tag.add_argument("file")
    session_tag.add_argument("tags", nargs="+", metavar="TAG")
    session_tag.add_argument("--session-id", help="recording ID when the database contains more than one")
    session_tag.add_argument("--json", action="store_true")

    session_list_tags = session_actions.add_parser("list-tags", help="list tags stored for a recording")
    session_list_tags.add_argument("file")
    session_list_tags.add_argument("--session-id", help="recording ID when the database contains more than one")
    session_list_tags.add_argument("--json", action="store_true")

    session_prune = session_actions.add_parser(
        "prune",
        help="preview or remove old unreferenced events while preserving markers and evidence",
    )
    session_prune.add_argument("file")
    session_prune.add_argument("--before", required=True, help="ISO-8601 cutoff; events before it are considered")
    session_prune.add_argument("--session-id", help="recording ID when the database contains more than one")
    session_prune.add_argument(
        "--apply",
        action="store_true",
        help="apply deletions; without this flag the command is a non-mutating dry-run",
    )
    session_prune.add_argument("--json", action="store_true")

    session_attach = session_actions.add_parser("attach", help="register an external attachment reference without copying content")
    session_attach.add_argument("file")
    session_attach.add_argument("reference")
    session_attach.add_argument("--type", default="evidence")
    session_attach.add_argument("--mime")
    session_attach.add_argument("--name")
    session_attach.add_argument("--privacy", choices=("private", "share-safe", "reference"), default="private")
    session_attach.add_argument("--event-id")
    session_attach.add_argument("--pinned", action="store_true")
    session_attach.add_argument("--session-id")
    session_attach.add_argument("--json", action="store_true")

    session_attachments = session_actions.add_parser("attachments", help="list attachment references")
    session_attachments.add_argument("file")
    session_attachments.add_argument("--session-id")
    session_attachments.add_argument("--json", action="store_true")

    session_detach = session_actions.add_parser("detach", help="remove a reference without deleting its source")
    session_detach.add_argument("file")
    session_detach.add_argument("attachment")
    session_detach.add_argument("--session-id")
    session_detach.add_argument("--json", action="store_true")

    session_retention = session_actions.add_parser("retention", help="configure and safely preview/apply schema-v3 retention")
    retention_actions = session_retention.add_subparsers(dest="retention_action", required=True)
    retention_set = retention_actions.add_parser("set")
    retention_set.add_argument("file")
    retention_set.add_argument("--max-age-days", type=int)
    retention_set.add_argument("--max-events", type=int)
    retention_set.add_argument("--max-attachments", type=int)
    retention_set.add_argument("--session-id")
    retention_set.add_argument("--json", action="store_true")
    retention_show = retention_actions.add_parser("show")
    retention_show.add_argument("file")
    retention_show.add_argument("--session-id")
    retention_show.add_argument("--json", action="store_true")
    retention_check = retention_actions.add_parser("check")
    retention_check.add_argument("file")
    retention_check.add_argument("--session-id")
    retention_check.add_argument("--apply", action="store_true")
    retention_check.add_argument("--json", action="store_true")

    session_export = session_actions.add_parser(
        "export",
        help="export a share-safe JSON/JSONL/HTML derivative; private mode is explicit",
    )
    session_export.add_argument("file")
    session_export.add_argument("--output", "-o", help="export destination; required unless --preview")
    session_export.add_argument("--preview", action="store_true", help="describe field visibility without reading the session or writing any file")
    session_export.add_argument(
        "--format",
        choices=("json", "jsonl", "html"),
        help="defaults to the output extension, or JSON for an unknown extension",
    )
    session_export_mode = session_export.add_mutually_exclusive_group()
    session_export_mode.add_argument(
        "--share-safe",
        dest="private",
        action="store_false",
        help="strictly redact identifiers for review and sharing (default)",
    )
    session_export_mode.add_argument(
        "--private",
        dest="private",
        action="store_true",
        help="retain private identifiers; the result must not be published",
    )
    session_export.set_defaults(private=False)
    add_redaction_flags(session_export)
    session_export.add_argument("--json", action="store_true", help="print machine-readable export status")

    session_bundle = session_actions.add_parser("bundle", help="create or verify a deterministic support bundle")
    session_bundle_actions = session_bundle.add_subparsers(dest="bundle_action", required=True)
    session_bundle_create = session_bundle_actions.add_parser(
        "create",
        help="create a verified share-safe bundle (raw session inclusion is explicit)",
    )
    session_bundle_create.add_argument("file", help="source .wsdb session")
    session_bundle_create.add_argument("--output", "-o", required=True, help="new bundle path (must not exist)")
    session_bundle_mode = session_bundle_create.add_mutually_exclusive_group()
    session_bundle_mode.add_argument(
        "--share-safe",
        dest="include_raw_private",
        action="store_false",
        help="omit the raw database and strictly redact identifiers (default)",
    )
    session_bundle_mode.add_argument(
        "--include-raw-private",
        dest="include_raw_private",
        action="store_true",
        help="include raw/session.wsdb; creates a private bundle that must not be shared publicly",
    )
    session_bundle_create.set_defaults(include_raw_private=False)
    add_redaction_flags(session_bundle_create)
    session_bundle_create.add_argument("--json", action="store_true")
    session_bundle_verify = session_bundle_actions.add_parser(
        "verify",
        help="verify permissions, safe paths, manifest, sizes, and SHA-256 hashes",
    )
    session_bundle_verify.add_argument("file")
    session_bundle_verify.add_argument("--json", action="store_true")

    session_timeline = session_actions.add_parser("timeline", help="show the unified event timeline")
    session_timeline.add_argument("file")
    session_timeline.add_argument("--type", help="event type, supports * wildcard")
    session_timeline.add_argument("--source")
    session_timeline.add_argument("--entity")
    session_timeline.add_argument("--limit", type=int, default=100)
    session_timeline.add_argument("--reverse", action="store_true", help="show newest events first")
    session_timeline.add_argument("--stories", action="store_true", help="group events into deterministic activity stories")
    session_timeline.add_argument("--json", action="store_true")

    session_entities = session_actions.add_parser("entities", help="list processes, connections, domains and other entities")
    session_entities.add_argument("file")
    session_entities.add_argument("--type")
    session_entities.add_argument("--query")
    session_entities.add_argument("--limit", type=int, default=200)
    session_entities.add_argument("--json", action="store_true")

    session_explain = session_actions.add_parser("explain", help="explain an entity and its network relationships")
    session_explain.add_argument("file")
    session_explain.add_argument("entities", nargs="+", metavar="ENTITY")
    session_explain.add_argument("--json", action="store_true")

    session_what = session_actions.add_parser("what", help="show observations and changes around an entity")
    session_what.add_argument("file")
    session_what.add_argument("entities", nargs="+", metavar="ENTITY")
    session_what.add_argument("--limit", type=int, default=100)
    session_what.add_argument("--json", action="store_true")

    session_why = session_actions.add_parser("why", help="show the evidence chain that produced a finding")
    session_why.add_argument("file")
    session_why.add_argument("finding", help="finding ID, rule ID or exact title")
    session_why.add_argument("--json", action="store_true")

    session_who = session_actions.add_parser("who", help="find which entities communicated with a domain or endpoint")
    session_who.add_argument("file")
    session_who.add_argument("entities", nargs="+", metavar="ENTITY")
    session_who.add_argument("--max-depth", type=int, default=4)
    session_who.add_argument("--max-paths", type=int, default=100)
    session_who.add_argument("--max-nodes", type=int, default=500)
    session_who.add_argument("--json", action="store_true")

    session_graph = session_actions.add_parser("graph", help="show a bounded subgraph and paths between selected entities")
    session_graph.add_argument("file")
    session_graph.add_argument("entities", nargs="+", metavar="ENTITY")
    session_graph.add_argument("--max-depth", type=int, default=4)
    session_graph.add_argument("--max-paths", type=int, default=100)
    session_graph.add_argument("--max-nodes", type=int, default=500)
    session_graph.add_argument(
        "--max-seconds",
        type=float,
        default=config_get(config, "graph", "max_seconds", 2.0),
    )
    session_graph.add_argument("--json", action="store_true")

    session_mark = session_actions.add_parser("mark", help="add a user marker to an existing session")
    session_mark.add_argument("file")
    session_mark.add_argument("message")

    session_report = session_actions.add_parser("report", help="create an offline interactive session timeline report")
    session_report.add_argument("file")
    session_report.add_argument("--output", "-o")
    session_report.add_argument("--title", default="WireScope Session")
    add_redaction_flags(session_report, share_safe=True)

    session_analyze = session_actions.add_parser("analyze", help="run deterministic data-only rules against a session")
    session_analyze.add_argument("file")
    session_analyze.add_argument("--pack", action="append", default=[], help="JSON rule pack; repeatable")
    session_analyze.add_argument("--builtin-pack", action="append", default=[], choices=("core", "privacy", "reliability", "tunnel", "browser"))
    session_analyze.add_argument("--session-id")
    session_analyze.add_argument("--json", action="store_true")

    rules_parser = sub.add_parser("rules", help="list, inspect and validate data-only rule packs")
    rules_actions = rules_parser.add_subparsers(dest="rules_action", required=True)
    rules_list = rules_actions.add_parser("list", help="list built-in or selected pack rules")
    rules_list.add_argument("--pack", action="append", default=[])
    rules_list.add_argument("--json", action="store_true")
    rules_show = rules_actions.add_parser("show", help="show one rule")
    rules_show.add_argument("rule")
    rules_show.add_argument("--pack", action="append", default=[])
    rules_validate = rules_actions.add_parser("validate", help="validate a JSON rule pack without executing it")
    rules_validate.add_argument("file")
    rules_validate.add_argument("--json", action="store_true")
    rules_packs = rules_actions.add_parser("packs", help="list or inspect built-in reviewed data-only packs")
    rules_pack_actions = rules_packs.add_subparsers(dest="packs_action", required=True)
    rules_packs_list = rules_pack_actions.add_parser("list")
    rules_packs_list.add_argument("--json", action="store_true")
    rules_packs_show = rules_pack_actions.add_parser("show")
    rules_packs_show.add_argument("pack_name", choices=("core", "privacy", "reliability", "tunnel", "browser"))
    rules_packs_show.add_argument("--json", action="store_true")

    baseline_parser = sub.add_parser("baseline", help="build and enforce statistical .wsbaseline artifacts")
    baseline_actions = baseline_parser.add_subparsers(dest="baseline_action", required=True)
    baseline_build = baseline_actions.add_parser("build", help="build a baseline from three or more sessions")
    baseline_build.add_argument("sessions", nargs="*")
    baseline_build.add_argument("--cohort", action="append", default=[], metavar="NAME=SESSION")
    baseline_build.add_argument("--output", "-o", required=True)
    baseline_build.add_argument("--single-run", action="store_true", help="allow one sample only with absolute budgets")
    baseline_build.add_argument("--budget", action="append", default=[], metavar="METRIC=VALUE")
    baseline_build.add_argument(
        "--annotation", action="append", default=[], metavar="KEY=VALUE",
        help="attach a bounded release/deployment annotation to every added sample",
    )
    baseline_build.add_argument("--json", action="store_true")
    baseline_update = baseline_actions.add_parser("update", help="append sessions into a new copy-forward baseline")
    baseline_update.add_argument("baseline")
    baseline_update.add_argument("sessions", nargs="*")
    baseline_update.add_argument("--cohort", action="append", default=[], metavar="NAME=SESSION")
    baseline_update.add_argument("--output", "-o", required=True)
    baseline_update.add_argument(
        "--annotation", action="append", default=[], metavar="KEY=VALUE",
        help="attach a bounded release/deployment annotation to every added sample",
    )
    baseline_update.add_argument("--json", action="store_true")
    baseline_trend_parser = baseline_actions.add_parser(
        "trend",
        help="show deterministic per-sample metric series for one retained cohort",
    )
    baseline_trend_parser.add_argument("baseline")
    baseline_trend_parser.add_argument("--cohort", help="required when the baseline contains multiple cohorts")
    baseline_trend_parser.add_argument("--metric", action="append", default=[], help="metric to include; repeatable")
    baseline_trend_parser.add_argument(
        "--segment-by", help="summarize each metric by one retained sample annotation key"
    )
    baseline_trend_parser.add_argument("--json", action="store_true")
    for baseline_action in ("compare", "check"):
        baseline_compare = baseline_actions.add_parser(
            baseline_action,
            help=("compare a session with a baseline" if baseline_action == "compare" else "enforce a baseline in CI"),
        )
        baseline_compare.add_argument("baseline")
        baseline_compare.add_argument("session")
        baseline_compare.add_argument("--cohort", help="required when the baseline contains multiple cohorts")
        baseline_compare.add_argument("--relative-threshold", type=float)
        baseline_compare.add_argument("--mad-multiplier", type=float)
        baseline_compare.add_argument("--output", "-o", help="JSON or self-contained HTML report")
        baseline_compare.add_argument("--json", action="store_true")

    manifest_parser = sub.add_parser("manifest", help="discover, validate and enforce Network Manifest policy")
    manifest_actions = manifest_parser.add_subparsers(dest="manifest_action", required=True)
    manifest_discover = manifest_actions.add_parser("discover", help="create an unapproved proposal from observations")
    manifest_discover.add_argument("source", help="HAR, JSONL or .wsdb")
    manifest_discover.add_argument("--output", "-o", required=True)
    manifest_discover.add_argument("--profile", required=True, help="proposal profile name")
    manifest_discover.add_argument("--json", action="store_true")
    manifest_validate = manifest_actions.add_parser("validate", help="validate a manifest without executing it")
    manifest_validate.add_argument("file")
    manifest_validate.add_argument("--json", action="store_true")
    manifest_check = manifest_actions.add_parser("check", help="enforce a reviewed manifest against an artifact")
    manifest_check.add_argument("file", help="Network Manifest JSON")
    manifest_check.add_argument("source", help="HAR, JSONL or .wsdb")
    manifest_check.add_argument("--profile", required=True, help="profile selection is always explicit")
    manifest_check.add_argument("--format", choices=("human", "json", "junit"), default="human")
    manifest_check.add_argument("--output", "-o")
    manifest_templates = manifest_actions.add_parser("templates", help="list, inspect or initialize reviewed templates")
    manifest_template_actions = manifest_templates.add_subparsers(dest="templates_action", required=True)
    manifest_templates_list = manifest_template_actions.add_parser("list")
    manifest_templates_list.add_argument("--json", action="store_true")
    manifest_templates_show = manifest_template_actions.add_parser("show")
    manifest_templates_show.add_argument("template", choices=("default", "browser", "tunnel"))
    manifest_templates_show.add_argument("--json", action="store_true")
    manifest_templates_init = manifest_template_actions.add_parser("init")
    manifest_templates_init.add_argument("template", choices=("default", "browser", "tunnel"))
    manifest_templates_init.add_argument("--output", "-o", required=True)
    manifest_templates_init.add_argument("--profile", default="default")
    manifest_templates_init.add_argument("--json", action="store_true")

    snapshot = sub.add_parser("snapshot", help="export a comprehensive system network snapshot")
    snapshot.add_argument("--output", "-o", default="wirescope-snapshot.json")
    snapshot.add_argument("--radios", action="store_true", help="include Wi-Fi and Bluetooth profiler data")
    snapshot.add_argument("--quality", action="store_true", help="include active external quality probes")
    snapshot.add_argument("--host", default=config_get(config, "quality", "host", "1.1.1.1"))
    snapshot.add_argument("--domain", default=config_get(config, "quality", "domain", "example.com"))
    snapshot.add_argument("--count", type=int, default=config_get(config, "quality", "count", 5))

    proxy = sub.add_parser("proxy", help="run an HTTP forward proxy and HTTPS CONNECT observer")
    proxy.add_argument("--host", default="127.0.0.1")
    proxy.add_argument("--port", type=int, default=8080)
    proxy.add_argument("--output", "-o", help="append proxy events to JSONL")
    proxy.add_argument("--show-sensitive", action="store_true", help="record sensitive URL parameters and headers")
    proxy.add_argument("--capture-http-bodies", action="store_true", help="capture plaintext HTTP bodies; requires --show-sensitive")
    proxy.add_argument("--max-body-bytes", type=int, default=1_000_000)
    proxy.add_argument("--allow-remote", action="store_true", help="allow binding beyond loopback")

    har = sub.add_parser("har", help="analyze a browser HAR file")
    har.add_argument("file")
    har.add_argument("--limit", type=int, default=50)
    har.add_argument("--show-sensitive", action="store_true")
    har.add_argument("--json", action="store_true")

    analyze = sub.add_parser("analyze", help="deeply analyze CDP, proxy, connection JSONL or HAR")
    analyze.add_argument("file")
    analyze.add_argument("--sort", choices=("slowest", "largest", "errors", "start"), default="slowest")
    analyze.add_argument("--limit", type=int, default=25)
    analyze.add_argument("--show-sensitive", action="store_true")
    analyze.add_argument("--json", action="store_true")

    report_parser = sub.add_parser("report", help="create a self-contained interactive HTML report")
    report_parser.add_argument("file")
    report_parser.add_argument("--output", "-o")
    report_parser.add_argument("--title", default="WireScope Network Report")
    report_parser.add_argument("--show-sensitive", action="store_true")
    add_redaction_flags(report_parser, share_safe=True)

    compare = sub.add_parser("compare", help="compare two recordings or HAR files")
    compare.add_argument("before")
    compare.add_argument("after")
    compare.add_argument("--output", "-o", help="optional .json or .html comparison")
    compare.add_argument("--json", action="store_true")
    add_redaction_flags(compare, share_safe=True)

    budget = sub.add_parser("budget", help="enforce network performance budgets for CI")
    budget.add_argument("file", help="CDP/proxy JSONL or HAR recording to check")
    budget.add_argument("--policy", "-p", help="JSON file with reusable budget limits")
    budget.add_argument("--max-requests", type=int)
    budget.add_argument("--max-transfer", dest="max_transfer_bytes", type=parse_byte_size, metavar="SIZE", help="maximum transfer, e.g. 2MB or 2MiB")
    budget.add_argument("--max-page-span", dest="max_page_span_ms", type=float, metavar="MS")
    budget.add_argument("--max-navigation-onload", dest="max_navigation_onload_ms", type=float, metavar="MS", help="single HAR page onLoad limit; unavailable if absent or ambiguous")
    budget.add_argument("--max-errors", type=int, help="maximum network failures plus HTTP errors")
    budget.add_argument("--max-failed", type=int, help="maximum network-level failures")
    budget.add_argument("--max-http-errors", type=int)
    budget.add_argument("--max-third-party", dest="max_third_party_percent", type=float, metavar="PERCENT")
    budget.add_argument("--max-trackers", type=int)
    budget.add_argument("--min-cache", dest="min_cache_percent", type=float, metavar="PERCENT")
    budget.add_argument("--min-score", dest="min_overall_score", type=float, metavar="SCORE")
    budget.add_argument("--min-performance-score", type=float)
    budget.add_argument("--min-reliability-score", type=float)
    budget.add_argument("--min-privacy-score", type=float)
    budget.add_argument("--min-security-score", type=float)
    budget.add_argument("--show-sensitive", action="store_true")
    budget.add_argument("--output", "-o", help="write the machine-readable result to JSON")
    budget.add_argument("--json", action="store_true", help="print the machine-readable result")
    budget.add_argument("--summary-json", action="store_true",
                        help="print a bounded path-free CI summary (no config or sensor)")

    export = sub.add_parser("export", help="export normalized requests to JSON, CSV or HTML")
    export.add_argument("file")
    export.add_argument("--format", choices=("json", "csv", "html", "har"), required=True)
    export.add_argument("--output", "-o")
    export.add_argument("--show-sensitive", action="store_true")
    export_mode = export.add_mutually_exclusive_group()
    export_mode.add_argument("--share-safe", action="store_true", help="apply strict second-pass sanitization for sharing")
    export_mode.add_argument("--private", dest="share_safe", action="store_false",
                             help="retain private details; do not share (default)")
    export.set_defaults(share_safe=False)
    add_redaction_flags(export)
    export.add_argument("--preview", action="store_true", help="describe field visibility without reading the recording or writing any file")
    export.add_argument("--json", action="store_true", help="machine-readable policy preview (requires --preview)")

    browser = sub.add_parser("browser", help="record every Chrome DevTools network event")
    browser.add_argument("--host", default="127.0.0.1")
    browser.add_argument("--port", type=int, default=config_get(config, "browser", "port", 9223))
    browser.add_argument("--target", type=int, default=0, help="page target index")
    browser.add_argument("--launch", action="store_true", help="launch an isolated Chrome profile with DevTools enabled")
    browser.add_argument("--profile", default=config_get(config, "browser", "profile", "/private/tmp/wirescope-browser-profile"), help="profile used with --launch")
    browser.add_argument("--headless", action="store_true", help="use headless Chrome with --launch")
    browser.add_argument("--keep-browser", action="store_true", help="do not stop Chrome after a --launch recording")
    browser.add_argument("--duration", type=float, default=config_get(config, "browser", "duration", 20.0))
    browser.add_argument("--idle", type=float, default=config_get(config, "browser", "idle", 3.0), help="stop early after this many idle seconds once the page loads")
    browser.add_argument("--navigate", metavar="URL", help="navigate the selected tab before recording")
    browser_cache = browser.add_mutually_exclusive_group()
    browser_cache.add_argument("--disable-cache", dest="disable_cache", action="store_true")
    browser_cache.add_argument("--use-cache", dest="disable_cache", action="store_false")
    browser.set_defaults(disable_cache=bool(config_get(config, "browser", "disable_cache", True)))
    browser.add_argument("--capture-bodies", action="store_true", help="request response bodies from Chrome")
    browser.add_argument("--max-body-bytes", type=int, default=config_get(config, "browser", "max_body_bytes", 1_000_000))
    browser.add_argument("--show-sensitive", action="store_true")
    add_redaction_flags(browser)
    browser.add_argument("--max-ws-frame-bytes", type=int, default=16 * 1024 * 1024)
    browser.add_argument("--max-ws-message-bytes", type=int, default=32 * 1024 * 1024)
    browser.add_argument("--max-cdp-event-bytes", type=int, default=16 * 1024 * 1024)
    browser.add_argument("--quiet", action="store_true", help="do not print live request/response lines")
    browser.add_argument("--output", "-o", default="wirescope-browser.jsonl")
    browser.add_argument("--report", nargs="?", const="auto", help="also create an HTML report; optionally provide its path")

    web = sub.add_parser("web", help="one-command website recording, analysis and report bundle")
    web.add_argument("url")
    web.add_argument("--duration", type=float, default=config_get(config, "browser", "duration", 20.0))
    web.add_argument("--idle", type=float, default=config_get(config, "browser", "idle", 3.0), help="stop after network idle; duration remains the maximum")
    web.add_argument("--output-dir", default=config_get(config, "output", "directory", "wirescope-results"))
    web.add_argument("--port", type=int, default=config_get(config, "browser", "port", 9223))
    web.add_argument("--profile", default=config_get(config, "browser", "profile", "/private/tmp/wirescope-browser-profile"))
    web.add_argument("--show-browser", action="store_true", help="show Chrome instead of using headless mode")
    web.add_argument("--use-cache", action="store_true", help="do not disable the browser cache")
    web.add_argument("--capture-bodies", action="store_true")
    web.add_argument("--max-body-bytes", type=int, default=config_get(config, "browser", "max_body_bytes", 1_000_000))
    web.add_argument("--show-sensitive", action="store_true")
    add_redaction_flags(web, share_safe=True)
    web.add_argument("--max-ws-frame-bytes", type=int, default=16 * 1024 * 1024)
    web.add_argument("--max-ws-message-bytes", type=int, default=32 * 1024 * 1024)
    web.add_argument("--max-cdp-event-bytes", type=int, default=16 * 1024 * 1024)
    web.add_argument("--quiet", action="store_true")
    web.add_argument("--open-report", action="store_true", help="open the generated report in the default browser")

    capture = sub.add_parser("capture", help="write local packets to PCAP using tcpdump (usually needs sudo)")
    capture.add_argument("--interface", "-i", default="any")
    capture.add_argument("--duration", type=float, default=30.0)
    capture.add_argument("--output", "-o", default="wirescope.pcap")
    capture.add_argument("expression", nargs=argparse.REMAINDER, help="optional tcpdump filter, e.g. port 53")

    pcap = sub.add_parser("pcap", help="summarize a PCAP/PCAPNG using native tcpdump")
    pcap.add_argument("file")
    pcap.add_argument("--limit", type=int, default=0, help="stop after N packets; 0 reads all")
    pcap.add_argument("--json", action="store_true")

    doctor = sub.add_parser("doctor", help="check local runtime capabilities")
    doctor.add_argument("--json", action="store_true")

    config_parser = sub.add_parser("config", help="show or initialize WireScope configuration")
    config_parser.add_argument("action", choices=("show", "path", "init"), nargs="?", default="show")
    config_parser.add_argument("--local", action="store_true", help="write .wirescope.json in the current directory")
    config_parser.add_argument("--force", action="store_true")

    completion = sub.add_parser("completion", help="generate shell completion for zsh, bash or fish")
    completion.add_argument("shell", choices=("zsh", "bash", "fish"))
    return parser


def _root_command_token(argv: Sequence[str]) -> Optional[str]:
    index = 0
    while index < len(argv):
        value = argv[index]
        option, separator, _choice = value.partition("=")
        if option.startswith("--l") and "--language".startswith(option):
            index += 1 if separator else 2
            continue
        if value in ("--version", "-h", "--help"):
            return None
        if value.startswith("-"):
            return None
        return value
    return None


def _reject_unknown_root_command(parser: argparse.ArgumentParser, argv: Sequence[str]) -> None:
    value = _root_command_token(argv)
    if value is None or value in ROOT_COMMANDS:
        return
    suggestion = difflib.get_close_matches(value, ROOT_COMMANDS, n=1, cutoff=0.55)
    message = f"unknown command {value!r}"
    if suggestion:
        message += f"; did you mean {suggestion[0]!r}?"
    parser.error(message)


def main(argv: Optional[List[str]] = None) -> None:
    raw_argv = list(argv) if argv is not None else sys.argv[1:]
    root_command = _root_command_token(raw_argv)
    tokens = raw_argv[:raw_argv.index("--")] if "--" in raw_argv else raw_argv
    preview_requested = root_command in {"export", "session"} and "--preview" in tokens
    inspect_requested = root_command == "session" and "importers" in tokens and "inspect" in tokens
    watch_demo_requested = root_command == "watch" and "--demo" in tokens
    budget_summary_requested = root_command == "budget" and any(
        token.startswith("--su") and "--summary-json".startswith(token) for token in tokens
    )
    if root_command == "demo" or watch_demo_requested or preview_requested or inspect_requested or budget_summary_requested or raw_argv == ["--version"]:
        config, _config_path, config_error = {}, None, None
    else:
        config, _config_path, config_error = load_config()
    selected_language = resolve_language(language_from_argv(raw_argv), config)
    set_language(selected_language)
    parser = build_parser(config)
    _reject_unknown_root_command(parser, raw_argv)
    if budget_summary_requested:
        # argparse can echo invalid command-line values. Keep those out of
        # shared CI logs, just as raw parser diagnostics are kept out.
        try:
            with redirect_stderr(io.StringIO()):
                args = parser.parse_args(raw_argv)
        except SystemExit as exc:
            if exc.code != 0:
                print("wirescope: invalid budget summary arguments; see budget --help", file=sys.stderr)
            raise
    else:
        args = parser.parse_args(raw_argv)
    args.language = selected_language
    if hasattr(args, "limit") and args.limit < 0:
        parser.error("--limit must be zero or greater")
    if config_error:
        print(f"wirescope: ignoring invalid config: {config_error}", file=sys.stderr)
    if args.command == "demo":
        from .demo import write_demo

        try:
            path = write_demo(args.output or f"wirescope-demo.{args.format}", output_format=args.format)
            message = "Синтетическое демо (не реальный трафик)" if selected_language == "ru" else "Synthetic demo (not real traffic)"
            print(f"{message}: {path}")
        except (ValueError, OSError) as exc:
            print(f"wirescope: {exc}", file=sys.stderr)
            raise SystemExit(2) from exc
        return
    session_export = args.command == "session" and args.session_action == "export"
    if args.command == "export" or session_export:
        if args.preview:
            if args.output:
                parser.error("--preview cannot be combined with --output")
            value = export_preview("session" if session_export else "recording",
                                   args.format or "json",
                                   private=args.private if session_export else not args.share_safe,
                                   rules=redaction_rules_from_args(args))
            if args.json:
                json_print(value)
            else:
                print(format_export_preview(value, language=selected_language))
            return
        if session_export and not args.output:
            parser.error("session export requires --output unless --preview is used")
        if not session_export and args.json:
            parser.error("export --json requires --preview")
    if args.command == "session" and args.session_action == "importers" and args.importers_action == "inspect":
        from .import_preview import inspect_import
        result = inspect_import(args.file, args.format)
        json_print(result)
        if result["status"] != "complete":
            raise SystemExit(2)
        return
    if args.command == "watch" and args.demo:
        # Bypass even constructing the real adapter.
        try:
            if args.duration != 60.0 or args.interval != 1.0:
                raise ValueError("--demo uses its fixed five samples; do not set duration or interval")
            if not 1 <= args.max_events <= 500 or not 1 <= args.max_connections <= 500:
                raise ValueError("--max-events and --max-connections must be between 1 and 500")
            raise SystemExit(command_watch(args, None))
        except (ValueError, OSError) as exc:
            print(f"wirescope: {exc}", file=sys.stderr)
            raise SystemExit(2) from exc
    if args.command == "budget" and args.summary_json:
        # A standalone CI summary only reads its explicit input and optional
        # policy. Do not initialize a platform adapter or print raw errors.
        try:
            command_budget(args)
        except (CommandError, ValueError, OSError, sqlite3.Error, TypeError, AttributeError, KeyError,
                OverflowError, RecursionError, IndexError) as exc:
            print("wirescope: budget summary unavailable: invalid input, policy, output or missing metric; "
                  "use private budget mode for details", file=sys.stderr)
            raise SystemExit(2) from exc
        except KeyboardInterrupt:
            print("Stopped.", file=sys.stderr)
            raise SystemExit(130)
        return
    adapter = MacOSAdapter()
    try:
        if args.command is None:
            live(adapter, float(config_get(config, "live", "interval", 1.5)))
        elif args.command in ("guide", "start"):
            command_guide(args)
        elif args.command in ("status", "glance"):
            if not 0.25 <= args.interval <= 10:
                parser.error("--interval must be between 0.25 and 10 seconds")
            if not 0 <= args.sample <= 2:
                parser.error("--sample must be between 0 and 2 seconds")
            if not 0 <= args.duration <= 86_400:
                parser.error("--duration must be between 0 and 86400 seconds")
            if args.watch and args.json:
                parser.error("--watch requires --json-stream instead of --json")
            if args.watch and args.details:
                parser.error("--details cannot be combined with --watch")
            raise SystemExit(command_status(args, adapter))
        elif args.command in ("watchlist", "wl"):
            raise SystemExit(command_watchlist(args))
        elif args.command in ("connections", "conns"):
            command_connections(args, adapter)
        elif args.command == "live":
            if args.duration < 0:
                parser.error("--duration must be zero or greater")
            if args.json_stream:
                stream_live(
                    adapter,
                    interval=args.interval,
                    process=args.process,
                    duration=args.duration,
                    max_connections=args.max_connections,
                    max_events=args.max_events,
                    max_frame_bytes=args.max_frame_bytes,
                )
            else:
                live(adapter, max(0.25, args.interval), process=args.process, plain=args.plain)
        elif args.command == "watch":
            if not 0 <= args.duration <= 86_400:
                parser.error("--duration must be between 0 and 86400 seconds")
            if not 0.25 <= args.interval <= 10:
                parser.error("--interval must be between 0.25 and 10 seconds")
            if not 1 <= args.max_events <= 500:
                parser.error("--max-events must be between 1 and 500")
            if not 1 <= args.max_connections <= 500:
                parser.error("--max-connections must be between 1 and 500")
            raise SystemExit(command_watch(args, adapter))
        elif args.command == "guard":
            if args.duration < 0:
                parser.error("--duration must be zero or greater")
            command_guard(args, adapter)
        elif args.command == "check":
            raise SystemExit(command_check(args, adapter))
        elif args.command == "routes":
            command_routes(args, adapter)
        elif args.command == "dns":
            command_dns(args, adapter)
        elif args.command == "vpn":
            command_vpn(args, adapter)
        elif args.command in ("interfaces", "ifaces"):
            command_interfaces(args, adapter)
        elif args.command == "neighbors":
            command_neighbors(args, adapter)
        elif args.command == "route":
            command_route(args, adapter)
        elif args.command == "tls":
            command_tls(args)
        elif args.command == "trace":
            command_trace(args)
        elif args.command == "dns-test":
            command_dns_test(args)
        elif args.command == "dns-watch":
            command_dns_watch(args)
        elif args.command == "leaks":
            command_leaks(args, adapter)
        elif args.command == "diagnose":
            command_diagnose(args, adapter)
        elif args.command == "speed":
            command_speed(args, adapter)
        elif args.command == "wifi":
            value = adapter.wifi_info(deep=args.deep)
            json_print(value) if args.json else print_nested(value)
        elif args.command in ("bluetooth", "bt"):
            value = adapter.bluetooth_info()
            json_print(value) if args.json else print_nested(value)
        elif args.command == "quality":
            command_quality(args)
        elif args.command == "record":
            if args.duration <= 0 or args.interval <= 0:
                parser.error("record duration and interval must be positive")
            args.output = args.output or new_session_path("wsdb" if args.format == "wsdb" else "jsonl")
            use_wsdb = args.format == "wsdb" or (args.format == "auto" and args.output.lower().endswith(".wsdb"))
            if use_wsdb:
                result = record_system_session(
                    adapter,
                    args.output,
                    duration=args.duration,
                    interval=args.interval,
                    process=args.process,
                )
                summary = result["recording"]
                print(
                    f"Recorded {summary['snapshots']} snapshots: {summary['opened']} opened, "
                    f"{summary['closed']} closed, {result['counts']['events']} events → {args.output}"
                )
            else:
                summary = record_connections(adapter, args.output, args.duration, args.interval, process=args.process)
                print(f"Recorded {summary['snapshots']} snapshots: {summary['opened']} opened, {summary['closed']} closed → {args.output}")
        elif args.command == "session":
            command_session(args, adapter)
        elif args.command == "rules":
            command_rules(args)
        elif args.command == "baseline":
            command_baseline(args)
        elif args.command == "manifest":
            command_manifest(args)
        elif args.command == "snapshot":
            command_snapshot(args, adapter)
        elif args.command == "proxy":
            asyncio.run(
                serve_proxy(
                    args.host,
                    args.port,
                    args.output,
                    args.show_sensitive,
                    args.allow_remote,
                    args.capture_http_bodies,
                    args.max_body_bytes,
                )
            )
        elif args.command == "har":
            command_har(args)
        elif args.command == "analyze":
            command_analyze(args)
        elif args.command == "report":
            command_report(args)
        elif args.command == "compare":
            command_compare(args)
        elif args.command == "budget":
            command_budget(args)
        elif args.command == "export":
            command_export(args)
        elif args.command == "browser":
            chrome_process = None
            if args.launch:
                chrome_process = launch_chrome(args.port, args.profile, "about:blank", args.headless)
                print(f"Chrome DevTools ready on 127.0.0.1:{args.port} (PID {chrome_process.pid})")
            try:
                target, summary = record_browser(
                    args.host,
                    args.port,
                    args.target,
                    args.output,
                    args.duration,
                    args.navigate,
                    args.disable_cache,
                    args.capture_bodies,
                    args.max_body_bytes,
                    args.show_sensitive,
                    not args.quiet,
                    args.idle,
                    args.max_ws_frame_bytes,
                    args.max_ws_message_bytes,
                    args.max_cdp_event_bytes,
                    redaction_rules_from_args(args),
                )
            finally:
                if chrome_process is not None and not args.keep_browser:
                    chrome_process.terminate()
            source = args.navigate or target.get("url") or target.get("title") or "Chrome target"
            print(f"Recorded {summary['requests']} requests from {source!r} → {args.output}")
            json_print(summary)
            if args.report:
                report_path = default_report_path(args.output) if args.report == "auto" else args.report
                analyzed = analyze_recording(args.output, show_sensitive=args.show_sensitive)
                generate_html_report(analyzed, report_path, title=f"WireScope · {source}")
                print(f"HTML report → {report_path}")
        elif args.command == "web":
            command_web(args)
        elif args.command == "capture":
            code = capture_packets(args.interface, args.output, args.duration, args.expression or None)
            if code:
                raise SystemExit(code)
            print(f"Packet capture written to {args.output}")
        elif args.command == "pcap":
            command_pcap(args)
        elif args.command == "doctor":
            raise SystemExit(command_doctor(args, adapter))
        elif args.command == "config":
            command_config(args)
        elif args.command == "completion":
            command_completion(args)
    except BrokenPipeError:
        raise
    except (CommandError, CDPError, SessionError, ValueError, OSError, sqlite3.Error, json.JSONDecodeError) as exc:
        print(f"wirescope: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc
    except KeyboardInterrupt:
        print("\nStopped.", file=sys.stderr)
        raise SystemExit(130)


def _silence_broken_pipe() -> None:
    try:
        stdout_fd = sys.stdout.fileno()
        devnull_fd = os.open(os.devnull, os.O_WRONLY)
        try:
            os.dup2(devnull_fd, stdout_fd)
        finally:
            os.close(devnull_fd)
    except (AttributeError, OSError, ValueError):
        pass


def run(argv: Optional[Sequence[str]] = None) -> None:
    try:
        main(argv)
    except BrokenPipeError:
        _silence_broken_pipe()
        raise SystemExit(0)


if __name__ == "__main__":
    run()
