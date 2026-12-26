from __future__ import annotations

import csv
import heapq
import json
import math
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import parse_qsl, urldefrag, urlsplit

from .assessment import build_assessment_context, calculate_scorecard
from .artifacts import atomic_text_writer, atomic_write_text
from .har import load_har, parse_wall_instant
from .models import utc_now
from .public_suffix import registrable_domain
from .tracker import classify_tracker, is_tracker


def base_domain(host: str) -> str:
    """Backward-compatible name for the PSL-derived registrable domain."""

    return registrable_domain(host)


def read_jsonl(path: str) -> Tuple[List[Dict[str, Any]], List[str]]:
    events: List[Dict[str, Any]] = []
    errors: List[str] = []
    with Path(path).open("r", encoding="utf-8", errors="replace") as stream:
        for number, line in enumerate(stream, 1):
            if not line.strip():
                continue
            try:
                value = json.loads(line)
            except json.JSONDecodeError as exc:
                errors.append(f"line {number}: {exc}")
                continue
            if isinstance(value, dict):
                events.append(value)
            else:
                errors.append(f"line {number}: expected an object")
    return events, errors


def _finite_nonnegative(value: Any) -> Optional[float]:
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        return None
    try:
        result = float(value)
    except OverflowError:
        return None
    return result if math.isfinite(result) and result >= 0 else None


def _byte_count(value: Any) -> Optional[int]:
    if isinstance(value, bool):
        return None
    if isinstance(value, float) and math.isfinite(value) and value.is_integer():
        value = int(value)
    return value if isinstance(value, int) and 0 <= value <= (2**63 - 1) else None


def timing_delta(timing: Dict[str, Any], start_key: str, end_key: str) -> Optional[float]:
    start = _finite_nonnegative(timing.get(start_key))
    end = _finite_nonnegative(timing.get(end_key))
    if start is None or end is None or end < start:
        return None
    return round(end - start, 2)


def _elapsed_cdp_ms(start: Any, end: Any) -> Optional[float]:
    first = _finite_nonnegative(start)
    last = _finite_nonnegative(end)
    if first is None or last is None or last < first:
        return None
    duration = (last - first) * 1000
    return round(duration, 2) if math.isfinite(duration) else None


def _document_base(url: Any) -> str:
    try:
        return base_domain(urlsplit(str(url or "")).hostname or "")
    except ValueError:
        return ""


def new_request(params: Dict[str, Any], redirect_index: int = 0) -> Dict[str, Any]:
    request = params.get("request", {})
    url = str(request.get("url", ""))
    parsed = urlsplit(url)
    headers = request.get("headers", {}) if isinstance(request.get("headers"), dict) else {}
    initiator = params.get("initiator", {}) if isinstance(params.get("initiator"), dict) else {}
    return {
        "id": str(params.get("requestId", "")),
        "redirect_index": redirect_index,
        "url": url,
        "scheme": parsed.scheme,
        "domain": parsed.hostname or "unknown",
        "path": parsed.path or "/",
        "query_keys": sorted({key for key, _value in parse_qsl(parsed.query, keep_blank_values=True)}),
        "method": str(request.get("method", "?")),
        "resource_type": str(params.get("type", "Other")),
        "document_url": str(params.get("documentURL", "")),
        "started_monotonic": params.get("timestamp"),
        "started_wall_time": params.get("wallTime"),
        "started_at": None,
        "duration_ms": None,
        "status": 0,
        "status_text": "",
        "protocol": "unknown",
        "mime_type": "unknown",
        "remote_ip": None,
        "remote_port": None,
        "connection_id": None,
        "connection_reused": False,
        "transfer_bytes": 0,
        "body_bytes": 0,
        "request_headers": dict(headers),
        "response_headers": {},
        "has_post_data": bool(request.get("hasPostData") or request.get("postData")),
        "post_data": request.get("postData"),
        "initial_priority": request.get("initialPriority"),
        "referrer_policy": request.get("referrerPolicy"),
        "initiator_type": initiator.get("type"),
        "initiator": initiator,
        "from_cache": False,
        "from_service_worker": False,
        "from_prefetch_cache": False,
        "failed": False,
        "failure": None,
        "canceled": False,
        "blocked_reason": None,
        "security_state": None,
        "security_details": None,
        "timing": {},
        "redirect": False,
        "third_party": False,
        "tracker": False,
    }


def apply_response(item: Dict[str, Any], response: Dict[str, Any]) -> None:
    item["status"] = int(response.get("status", 0) or 0)
    item["status_text"] = str(response.get("statusText", ""))
    item["protocol"] = str(response.get("protocol") or "unknown")
    item["mime_type"] = str(response.get("mimeType") or "unknown").split(";", 1)[0]
    item["remote_ip"] = response.get("remoteIPAddress")
    item["remote_port"] = response.get("remotePort")
    item["connection_id"] = response.get("connectionId")
    item["connection_reused"] = bool(response.get("connectionReused"))
    item["response_headers"] = dict(response["headers"]) if isinstance(response.get("headers"), dict) else {}
    item["from_cache"] = bool(item.get("from_cache") or response.get("fromDiskCache") or response.get("fromPrefetchCache"))
    item["from_service_worker"] = bool(response.get("fromServiceWorker"))
    item["from_prefetch_cache"] = bool(response.get("fromPrefetchCache"))
    item["security_state"] = response.get("securityState")
    item["security_details"] = response.get("securityDetails")
    timing = response.get("timing", {}) if isinstance(response.get("timing"), dict) else {}
    headers_end = _finite_nonnegative(timing.get("receiveHeadersEnd"))
    item["timing"] = {
        "queueing_ms": timing_delta(timing, "proxyStart", "proxyEnd"),
        "dns_ms": timing_delta(timing, "dnsStart", "dnsEnd"),
        "connect_ms": timing_delta(timing, "connectStart", "connectEnd"),
        "ssl_ms": timing_delta(timing, "sslStart", "sslEnd"),
        "worker_ms": timing_delta(timing, "workerStart", "workerReady"),
        "send_ms": timing_delta(timing, "sendStart", "sendEnd"),
        "ttfb_ms": round(headers_end, 2) if headers_end is not None else None,
    }


def normalize_requests(requests: List[Dict[str, Any]], *, strict_clock: bool = False) -> None:
    first_start = min((value for item in requests
                       if (value := _finite_nonnegative(item.get("started_monotonic"))) is not None),
                      default=None)
    fallback_base = next((base_domain(str(item["domain"])) for item in requests
                          if item.get("domain") and item["domain"] != "unknown"), "")
    # documentURL refers to the document associated with a request, not
    # necessarily the first top-level page; different documents can coexist.
    for item in requests:
        wall_time = _finite_nonnegative(item.get("started_wall_time"))
        if wall_time is not None:
            try:
                item["started_at"] = datetime.fromtimestamp(wall_time, timezone.utc).isoformat(timespec="milliseconds")
            except (OverflowError, OSError, ValueError):
                item["started_at"] = None
        offset = _elapsed_cdp_ms(first_start, item.get("started_monotonic"))
        item["offset_ms"] = offset if offset is not None or strict_clock else 0.0
        request_base = base_domain(str(item.get("domain") or "")) if item.get("domain") != "unknown" else ""
        document_base = _document_base(item.get("document_url"))
        primary_base = document_base or fallback_base
        item["registrable_domain"] = request_base
        item["primary_registrable_domain"] = primary_base
        item["primary_domain_source"] = "document_url" if document_base else "first_request_inference" if fallback_base else "unavailable"
        item["third_party"] = bool(primary_base and request_base and request_base != primary_base)
        item["third_party_confidence"] = "high" if document_base and request_base else "low"
        item["third_party_basis"] = "public-suffix-list-etld-plus-one"
        tracker_match = classify_tracker(str(item.get("url") or ""), str(item.get("domain") or ""))
        item["tracker_match"] = tracker_match
        item["tracker"] = tracker_match is not None
        body = item.get("body_bytes", 0) or 0
        transfer = item.get("transfer_bytes", 0) or 0
        item["compression_ratio"] = round(body / transfer, 2) if transfer and body > transfer else None


def analyze_cdp_events(events: Sequence[Dict[str, Any]], parse_errors: Optional[List[str]] = None) -> Dict[str, Any]:
    # Scope reused IDs by CDP session where the producer supplies sessionId.
    # Terminal events remove active requests, so duplicate terminal events are
    # ignored instead of mutating the completed hop.
    current: Dict[Tuple[str, str], Dict[str, Any]] = {}
    occurrences: Counter[Tuple[str, str]] = Counter()
    requests: List[Dict[str, Any]] = []
    lifecycle: List[Dict[str, Any]] = []
    websocket = {"opened": 0, "closed": 0, "sent_frames": 0, "received_frames": 0, "sent_bytes": 0, "received_bytes": 0}
    performance_metrics: Dict[str, float] = {}
    session_summary: Dict[str, Any] = {}
    source_metadata: Dict[str, Any] = {}
    extra_info: Dict[Tuple[str, str], Dict[str, Any]] = {}
    unassigned_extra = 0

    def close(item: Dict[str, Any], state: str, end: Any) -> None:
        item["cdp_state"] = state
        item["duration_ms"] = _elapsed_cdp_ms(item.get("started_monotonic"), end)

    def transfer(item: Dict[str, Any], value: Any) -> None:
        measured = _byte_count(value)
        if measured is not None:
            item["transfer_bytes"] = measured
            item["cdp_reported_transfer_bytes"] = measured

    def matches_url(item: Dict[str, Any], response: Dict[str, Any]) -> bool:
        # Fragments are not transmitted during an HTTP request.
        url = response.get("url")
        return not isinstance(url, str) or not url or urldefrag(url)[0] == urldefrag(item["url"])[0]

    for event in events:
        event_type = event.get("type")
        if event_type == "session_start":
            source_metadata = event
            continue
        if event_type == "session_end":
            session_summary = event.get("summary", {})
            continue
        if event_type == "cdp_command_result" and event.get("command") == "Performance.getMetrics":
            result = event.get("result") or {}
            for metric in result.get("metrics", []):
                if isinstance(metric, dict) and isinstance(metric.get("value"), (int, float)):
                    performance_metrics[str(metric.get("name"))] = metric["value"]
            continue
        if event_type != "cdp_event":
            continue
        method = event.get("method", "")
        params = event.get("params", {}) if isinstance(event.get("params"), dict) else {}
        request_id = str(params.get("requestId", ""))
        session_id = event.get("sessionId")
        key = (session_id if isinstance(session_id, str) else "", request_id)
        item = current.get(key) if request_id else None
        if method == "Network.requestWillBeSent" and request_id:
            previous = item
            redirect_response = params.get("redirectResponse")
            redirect_index = 0
            if previous is not None:
                if isinstance(redirect_response, dict) and matches_url(previous, redirect_response):
                    redirect_index = int(previous["redirect_index"]) + 1
                    apply_response(previous, redirect_response)
                    previous["redirect"] = True
                    transfer(previous, redirect_response.get("encodedDataLength"))
                    close(previous, "redirected", params.get("timestamp"))
                else:
                    # No redirect evidence. A new request with the same ID
                    # must not provide a fictitious completion for the old one.
                    previous["cdp_state"] = "superseded"
            item = new_request(params, redirect_index=redirect_index)
            item.update(request_occurrence=occurrences[key], cdp_session_id=key[0] or None,
                        cdp_state="unclosed", cdp_reported_transfer_bytes=None,
                        cdp_reported_body_bytes=None)
            occurrences[key] += 1
            current[key] = item
            requests.append(item)
        elif method in ("Network.requestWillBeSentExtraInfo", "Network.responseReceivedExtraInfo"):
            if not request_id:
                unassigned_extra += 1
                continue
            # ExtraInfo can precede or follow the corresponding regular event.
            # The ID alone cannot distinguish redirect hops or a later reuse.
            # Merge only a single unambiguous record into a single-hop ID.
            bucket = extra_info.setdefault(key, {})
            count_key = method + "#count"
            bucket[count_key] = bucket.get(count_key, 0) + 1
            if bucket[count_key] == 1:
                bucket[method] = params
            else:
                bucket.pop(method, None)
        elif item is not None and method in (
                "Network.responseReceived", "Network.requestServedFromCache",
                "Network.dataReceived", "Network.loadingFinished", "Network.loadingFailed"):
            start = _finite_nonnegative(item.get("started_monotonic"))
            timestamp = _finite_nonnegative(params.get("timestamp"))
            # A late event stamped before the current hop started cannot
            # describe that hop. For a single hop, malformed chronology is
            # retained but does not produce a duration.
            if (occurrences[key] > 1 and start is not None and timestamp is not None and timestamp < start):
                continue
            if method == "Network.responseReceived":
                response = params.get("response")
                if isinstance(response, dict) and matches_url(item, response):
                    apply_response(item, response)
            elif method == "Network.requestServedFromCache":
                item["from_cache"] = True
            elif method == "Network.dataReceived":
                received = _byte_count(params.get("dataLength"))
                if received is not None:
                    item["body_bytes"] += received
                    item["cdp_reported_body_bytes"] = item["body_bytes"]
                else:
                    item["cdp_body_sample_invalid"] = True
            elif method == "Network.loadingFinished":
                transfer(item, params.get("encodedDataLength"))
                close(item, "finished", params.get("timestamp"))
                del current[key]
            else:
                item["failed"] = True
                item["failure"] = params.get("errorText")
                item["canceled"] = bool(params.get("canceled"))
                item["blocked_reason"] = params.get("blockedReason")
                close(item, "failed", params.get("timestamp"))
                del current[key]
        elif method in ("Page.lifecycleEvent", "Page.loadEventFired", "Page.domContentEventFired"):
            lifecycle.append({"method": method, **params})
        elif method == "Network.webSocketCreated":
            websocket["opened"] += 1
        elif method == "Network.webSocketClosed":
            websocket["closed"] += 1
        elif method in ("Network.webSocketFrameSent", "Network.webSocketFrameReceived"):
            response = params.get("response", {})
            payload = response.get("payloadData", "") if isinstance(response, dict) else ""
            size = len(payload.encode("utf-8")) if isinstance(payload, str) else 0
            if method.endswith("Sent"):
                websocket["sent_frames"] += 1
                websocket["sent_bytes"] += size
            else:
                websocket["received_frames"] += 1
                websocket["received_bytes"] += size
    for item in requests:
        key = (item["cdp_session_id"] or "", item["id"])
        bucket = extra_info.pop(key, None)
        if bucket is None:
            continue
        for method, headers_key in (("Network.requestWillBeSentExtraInfo", "request_headers"),
                                    ("Network.responseReceivedExtraInfo", "response_headers")):
            count = bucket.get(method + "#count", 0)
            if occurrences[key] == 1 and count == 1:
                params = bucket[method]
                headers = params.get("headers")
                if isinstance(headers, dict):
                    item[headers_key].update(headers)
                if headers_key == "request_headers":
                    item["associated_cookies"] = params.get("associatedCookies")
            else:
                unassigned_extra += count
    unassigned_extra += sum(count for bucket in extra_info.values() for name, count in bucket.items()
                            if name.endswith("#count"))
    normalize_requests(requests, strict_clock=True)
    report = build_report(requests, "chrome-cdp", source_metadata, parse_errors or [])
    report["summary"]["cdp_request_evidence"]["unassigned_extra_info"] = unassigned_extra
    report["browser"] = {
        "lifecycle": lifecycle,
        "performance_metrics": performance_metrics,
        "websocket": websocket,
        "recorder_summary": session_summary,
    }
    return finalize_report(report)


def normalize_har(report: Dict[str, Any]) -> List[Dict[str, Any]]:
    values = []
    # Resolve exact chronology before duration sorting or display rounding.
    entries = sorted(report.get("requests", []), key=lambda row: row["chronology_index"])
    for item in entries:
        index = item["source_index"] - 1
        url = item.get("url", "")
        parsed = urlsplit(url)
        timings = item.get("timings", {})
        values.append(
            {
                "id": f"har-{index}",
                "source_index": index + 1,
                "redirect_index": 0,
                "url": url,
                "scheme": parsed.scheme,
                "domain": item.get("domain") or parsed.hostname or "unknown",
                "path": parsed.path or "/",
                "query_keys": sorted({key for key, _value in parse_qsl(parsed.query, keep_blank_values=True)}),
                "method": item.get("method", "?"),
                "resource_type": item.get("mime_type", "unknown"),
                "document_url": "",
                "started_at": item.get("started"),
                "started_monotonic": None,
                "started_wall_time": None,
                "offset_ms": 0,
                "duration_ms": item.get("duration_ms", 0),
                "status": item.get("status", 0),
                "status_text": "",
                "protocol": item.get("protocol", "unknown"),
                "mime_type": item.get("mime_type", "unknown"),
                "remote_ip": item.get("server_ip"),
                "remote_port": None,
                "connection_id": item.get("connection"),
                "connection_reused": False,
                "transfer_bytes": item.get("transfer_bytes", 0),
                "body_bytes": item.get("body_bytes", 0),
                "har_reported_body_bytes": item.get("har_reported_body_bytes"),
                "har_reported_headers_bytes": item.get("har_reported_headers_bytes"),
                "har_reported_transfer_bytes": item.get("har_reported_transfer_bytes"),
                "har_decoded_content_bytes": item.get("har_decoded_content_bytes"),
                "har_transfer_basis": item.get("har_transfer_basis"),
                "har_cache_hit": item.get("har_cache_hit"),
                "har_cache_metadata_present": item.get("har_cache_metadata_present", False),
                "request_headers": {},
                "response_headers": {},
                "has_post_data": False,
                "post_data": None,
                "initial_priority": None,
                "referrer_policy": None,
                "initiator_type": None,
                "initiator": {},
                "from_cache": item.get("har_cache_hit") in ("memory", "disk"),
                "from_service_worker": False,
                "from_prefetch_cache": False,
                "failed": item.get("status", 0) == 0,
                "failure": None,
                "canceled": False,
                "blocked_reason": None,
                "security_state": None,
                "security_details": None,
                "timing": {
                    "queueing_ms": timings.get("blocked"),
                    "dns_ms": timings.get("dns"),
                    "connect_ms": timings.get("connect"),
                    "ssl_ms": timings.get("ssl"),
                    "send_ms": timings.get("send"),
                    "ttfb_ms": timings.get("wait"),
                    "receive_ms": timings.get("receive"),
                },
                "redirect": bool(item.get("redirect")),
                "third_party": False,
                "tracker": False,
                "compression_ratio": None,
            }
        )
    normalize_requests(values)
    for row, entry in zip(values, entries):
        row["offset_ms"] = entry["offset_ms"]
        # A recorded browser transfer size may exclude cache data or differ
        # from standard response components; body/transfer is not compression.
        row["compression_ratio"] = None
    return values


def _proxy_timing_projection(rows: List[Dict[str, Any]], parse_errors: List[str]) -> Dict[str, Any]:
    """Place explicit proxy start stamps on one wall clock; never use emission order.

    ForwardProxy emits after completion, but its timestamp was sampled at start.
    The elapsed duration comes from its own monotonic timer. These intervals are
    estimates on the recording clock, not a browser navigation/load measurement.
    """
    anchor = None
    earliest_us = 0
    # In-place scratch for this local normalization pass: no second O(n)
    # list of parsed datetime objects and no re-parsing in the second pass.
    for row in rows:
        stamp = parse_wall_instant(row.get("started_at"))
        relative_us = None
        if stamp is not None:
            if anchor is None:
                anchor = stamp
            diff = stamp - anchor
            relative_us = (diff.days * 86400 + diff.seconds) * 1000000 + diff.microseconds
            earliest_us = min(earliest_us, relative_us)
        row["offset_ms"] = relative_us
    bound = None
    placed = 0
    for row in rows:
        relative_us = row["offset_ms"]
        offset = (relative_us - earliest_us) / 1000 if relative_us is not None else None
        duration = _finite_nonnegative(row.get("duration_ms"))
        row["offset_ms"] = round(offset, 2) if offset is not None else None
        row["duration_ms"] = duration
        if offset is not None and duration is not None:
            end = round(offset + duration, 2)
            bound = end if bound is None else max(bound, end)
            placed += 1
    return {"page_span_ms": bound if placed == len(rows) and not parse_errors else None,
            "timed_requests": placed, "observed_span_ms": bound}


def build_report(requests: List[Dict[str, Any]], source_type: str, metadata: Dict[str, Any], parse_errors: List[str]) -> Dict[str, Any]:
    proxy_timing = _proxy_timing_projection(requests, parse_errors) if source_type == "proxy-jsonl" else None
    domains: Dict[str, Dict[str, Any]] = defaultdict(lambda: {"requests": 0, "bytes": 0, "errors": 0, "third_party": False, "tracker": False})
    resource_types: Counter[str] = Counter()
    protocols: Counter[str] = Counter()
    statuses: Counter[str] = Counter()
    methods: Counter[str] = Counter()
    mime_types: Counter[str] = Counter()
    tracker_categories: Counter[str] = Counter()
    tracker_rules: Counter[str] = Counter()
    total_bytes = 0
    total_body = 0
    failed = 0
    http_errors = 0
    cached = 0
    third_party = 0
    trackers = 0
    max_end = 0.0
    url_counts: Counter[str] = Counter()
    for item in requests:
        domain = item.get("domain") or "unknown"
        transfer = int(item.get("transfer_bytes", 0) or 0)
        body = int(item.get("body_bytes", 0) or 0)
        status = int(item.get("status", 0) or 0)
        duration = float(item.get("duration_ms", 0) or 0)
        offset = float(item.get("offset_ms", 0) or 0)
        domain_row = domains[domain]
        domain_row["requests"] += 1
        domain_row["bytes"] += transfer
        domain_row["errors"] += int(item.get("failed") or status >= 400)
        domain_row["third_party"] = domain_row["third_party"] or bool(item.get("third_party"))
        domain_row["tracker"] = domain_row["tracker"] or bool(item.get("tracker"))
        resource_types[str(item.get("resource_type") or "Other")] += 1
        protocols[str(item.get("protocol") or "unknown")] += 1
        statuses[str(status)] += 1
        methods[str(item.get("method") or "?")] += 1
        mime_types[str(item.get("mime_type") or "unknown")] += 1
        total_bytes += transfer
        total_body += body
        failed += int(bool(item.get("failed")))
        http_errors += int(status >= 400)
        cached += int(bool(item.get("from_cache")))
        third_party += int(bool(item.get("third_party")))
        trackers += int(bool(item.get("tracker")))
        tracker_match = item.get("tracker_match")
        if isinstance(tracker_match, dict):
            tracker_categories[str(tracker_match.get("category") or "unknown")] += 1
            tracker_rules[str(tracker_match.get("rule_id") or "unknown")] += 1
        if source_type not in {"har", "proxy-jsonl"}:
            max_end = max(max_end, offset + duration)
        url_counts[str(item.get("url", ""))] += 1
    sorted_domains = dict(sorted(domains.items(), key=lambda pair: (-pair[1]["bytes"], -pair[1]["requests"], pair[0])))
    summary = {
        "requests": len(requests),
        "domains": len(domains),
        "transfer_bytes": total_bytes,
        "body_bytes": total_body,
        "page_span_ms": round(max_end, 2),
        "failed": failed,
        "http_errors": http_errors,
        "cached": cached,
        "cache_percent": round(cached / len(requests) * 100, 1) if requests else 0,
        "third_party": third_party,
        "third_party_percent": round(third_party / len(requests) * 100, 1) if requests else 0,
        "trackers": trackers,
        "duplicate_requests": sum(count - 1 for count in url_counts.values() if count > 1),
        "redirects": sum(bool(item.get("redirect")) for item in requests),
        "slow_requests": sum((item.get("duration_ms") or 0) >= 1000 for item in requests),
        "large_requests": sum((item.get("transfer_bytes") or 0) >= 1_000_000 for item in requests),
    }
    if proxy_timing is not None:
        summary.update(proxy_timing)
    if source_type == "har":
        timing = metadata["har_summary"]["har_timing"]
        summary.update(har_timing=timing, navigation_onload_ms=timing["navigation_onload_ms"],
                       page_span_ms=timing["request_span_ms"], timed_requests=timing["timed_requests"],
                       observed_span_ms=timing["observed_lower_bound_ms"])
    if source_type == "chrome-cdp" and all("cdp_state" in item for item in requests):
        count = len(requests)
        placed = [item["offset_ms"] + item["duration_ms"] for item in requests
                  if item.get("offset_ms") is not None and item.get("duration_ms") is not None]
        span = round(max(placed), 2) if placed else None
        transfer_known = sum(item.get("cdp_reported_transfer_bytes") is not None for item in requests)
        body_known = sum(item.get("cdp_reported_body_bytes") is not None for item in requests)
        # Keep v0.2 numeric byte fields as compatibility subtotals. Consumers
        # needing robust budgets use the separately nullable complete totals.
        body_complete = sum(item.get("cdp_reported_body_bytes") is not None
                            and item.get("cdp_state") == "finished"
                            and not item.get("cdp_body_sample_invalid") for item in requests)
        summary.update(page_span_ms=span if len(placed) == count and not parse_errors else None,
                       timed_requests=len(placed), observed_span_ms=span)
        summary["cdp_request_evidence"] = {
            "schema_version": 1, "request_count": count,
            "state_counts": dict(Counter(item.get("cdp_state", "unknown") for item in requests)),
            "timed_requests": len(placed), "observed_span_ms": span,
            "transfer_bytes": {"reported": transfer_known, "unavailable": count - transfer_known,
                               "observed_sum": total_bytes if transfer_known else None,
                               "complete_total": total_bytes if count and transfer_known == count and not parse_errors else None},
            "body_bytes": {"reported": body_known, "unavailable": count - body_known,
                           "observed_sum": total_body if body_known else None,
                           "complete_total": total_body if count and body_complete == count and not parse_errors else None},
            "primary_domain_sources": dict(Counter(item.get("primary_domain_source", "unavailable") for item in requests)),
        }
    return {
        "schema_version": 2,
        "generated_at": utc_now(),
        "source_type": source_type,
        "source_metadata": metadata,
        "parse_errors": parse_errors,
        "summary": summary,
        "aggregates": {
            "domains": sorted_domains,
            "resource_types": dict(resource_types.most_common()),
            "protocols": dict(protocols.most_common()),
            "statuses": dict(statuses.most_common()),
            "methods": dict(methods.most_common()),
            "mime_types": dict(mime_types.most_common(30)),
            "tracker_categories": dict(tracker_categories.most_common()),
            "tracker_rules": dict(tracker_rules.most_common()),
        },
        "requests": requests,
        "scores": {},
        "findings": [],
    }


def calculate_scores(report: Dict[str, Any]) -> Tuple[Dict[str, int], List[Dict[str, Any]]]:
    scorecard = calculate_scorecard(report)
    insecure_items = [
        item
        for item in report["requests"]
        if item.get("scheme") == "http" and item.get("domain") not in ("localhost", "127.0.0.1", "::1")
    ]
    old_tls_items = [
        item
        for item in report["requests"]
        if str((item.get("security_details") or {}).get("protocol", "")).lower() in ("tls 1.0", "tls 1.1")
    ]
    scores = scorecard["scores"]
    findings = []
    if insecure_items:
        findings.append(
            finding(
                "critical",
                "security",
                "unencrypted-http",
                f"{len(insecure_items)} unencrypted HTTP requests",
                "Use HTTPS for every non-local resource.",
                [str(item.get("url") or "") for item in insecure_items[:10]],
                confidence="high",
                basis="observed",
            )
        )
    if old_tls_items:
        findings.append(
            finding(
                "critical",
                "security",
                "legacy-tls",
                f"{len(old_tls_items)} requests use legacy TLS",
                "Disable TLS 1.0/1.1 on the server.",
                [f"{(item.get('security_details') or {}).get('protocol')} {item.get('url', '')}" for item in old_tls_items[:10]],
                confidence="high",
                basis="observed",
            )
        )
    return scores, findings


def finding(
    severity: str,
    category: str,
    code: str,
    title: str,
    recommendation: str = "",
    evidence: Optional[List[str]] = None,
    confidence: str = "high",
    limitations: Optional[List[str]] = None,
    basis: str = "observed",
) -> Dict[str, Any]:
    evidence_values = [str(value) for value in (evidence or [])]
    return {
        "severity": severity,
        "category": category,
        "code": code,
        "title": title,
        "recommendation": recommendation,
        "evidence": evidence_values,
        "confidence": confidence,
        "basis": basis,
        "limitations": limitations or [],
        "evidence_details": [{"type": "observation", "value": value} for value in evidence_values],
    }


def generate_findings(report: Dict[str, Any]) -> List[Dict[str, Any]]:
    summary = report["summary"]
    requests = report["requests"]
    findings: List[Dict[str, Any]] = []
    errors = [item for item in requests if item.get("failed") or (item.get("status") or 0) >= 400]
    if errors:
        findings.append(
            finding(
                "warning",
                "reliability",
                "request-errors",
                f"{len(errors)} requests failed or returned HTTP errors",
                "Inspect the failed-request table and fix broken dependencies or blocked resources.",
                [item.get("url", "") for item in errors[:5]],
            )
        )
    slow = sorted((item for item in requests if (item.get("duration_ms") or 0) >= 1000), key=lambda item: item.get("duration_ms") or 0, reverse=True)
    if slow:
        findings.append(
            finding(
                "warning",
                "performance",
                "slow-requests",
                f"{len(slow)} requests take at least one second",
                "Reduce server latency, connection setup, or resource size; prioritize critical resources.",
                [f"{item.get('duration_ms')}ms {item.get('url')}" for item in slow[:5]],
            )
        )
    large = sorted((item for item in requests if (item.get("transfer_bytes") or 0) >= 1_000_000), key=lambda item: item.get("transfer_bytes") or 0, reverse=True)
    if large:
        findings.append(
            finding(
                "warning",
                "performance",
                "large-resources",
                f"{len(large)} resources exceed 1 MB",
                "Compress, resize, lazy-load, or split large assets.",
                [f"{item.get('transfer_bytes')} bytes {item.get('url')}" for item in large[:5]],
            )
        )
    if summary["duplicate_requests"]:
        duplicates = Counter(item.get("url", "") for item in requests)
        findings.append(
            finding(
                "info",
                "performance",
                "duplicate-requests",
                f"{summary['duplicate_requests']} duplicate network requests",
                "Deduplicate application fetches and verify caching headers.",
                [f"{count}× {url}" for url, count in duplicates.most_common(5) if count > 1],
            )
        )
    if summary["trackers"]:
        tracker_count = int(summary["trackers"])
        request_label = "request" if tracker_count == 1 else "requests"
        tracker_items = [item for item in requests if item.get("tracker_match")]
        tracker_evidence = []
        for item in tracker_items[:10]:
            match = item["tracker_match"]
            tracker_evidence.append(
                f"{item.get('domain', '')} — {match.get('rule_id')} ({match.get('category')}, {match.get('confidence')} confidence)"
            )
        findings.append(
            finding(
                "warning" if summary["trackers"] >= 3 else "info",
                "privacy",
                "tracking-requests",
                f"{tracker_count} {request_label} matched curated tracker signatures",
                "Review consent, necessity, retention, and third-party privacy terms.",
                tracker_evidence,
                confidence="medium",
                limitations=[
                    "Endpoint signatures do not prove user tracking, consent status, purpose, or legal compliance.",
                    "The bundled dataset is intentionally small and unmatched traffic may still contain analytics or tracking.",
                ],
                basis="heuristic",
            )
        )
    if summary["third_party_percent"] >= 50:
        third_party_domains = sorted(
            {
                str(item.get("registrable_domain") or item.get("domain") or "")
                for item in requests
                if item.get("third_party")
            }
        )
        inferred = any(item.get("third_party_confidence") == "low" for item in requests)
        findings.append(
            finding(
                "warning",
                "privacy",
                "third-party-heavy",
                f"{summary['third_party_percent']}% of requests are third-party",
                "Audit third-party dependencies and self-host critical assets where practical.",
                third_party_domains[:10],
                confidence="low" if inferred else "high",
                limitations=["Some request contexts are inferred from the first observed host or unavailable."] if inferred else [],
                basis="derived",
            )
        )
    http1 = sum(count for protocol, count in report["aggregates"]["protocols"].items() if protocol.lower() in ("http/1.0", "http/1.1"))
    if http1 >= 5:
        findings.append(
            finding(
                "info",
                "performance",
                "http1-heavy",
                f"{http1} requests use HTTP/1.x",
                "Enable HTTP/2 or HTTP/3 where supported.",
                [f"Observed protocol counts: {report['aggregates']['protocols']}"],
            )
        )
    har_response = (summary.get("har_timing") or {}).get("response_evidence")
    cache_percent = har_response["cache"]["hit_percent"] if isinstance(har_response, dict) else summary["cache_percent"]
    if cache_percent is not None and cache_percent < 10 and summary["requests"] >= 20:
        findings.append(
            finding(
                "info",
                "performance",
                "low-cache-hit",
                f"Only {summary['cache_percent']}% of requests were served from cache",
                "Review Cache-Control, ETag and immutable asset naming.",
                [f"{summary['cached']}/{summary['requests']} requests were marked as cache hits"],
                confidence="medium",
                limitations=["Cache metadata availability differs between recording sources."],
                basis="derived",
            )
        )
    if not findings:
        findings.append(
            finding(
                "ok",
                "overview",
                "clean-session",
                "No major issues detected by the enabled rules",
                evidence=[f"Evaluated {summary['requests']} requests"],
                confidence="medium",
                limitations=["A clean rule result does not prove that the session is private, secure, or error-free."],
                basis="heuristic",
            )
        )
    return findings


def sort_findings(values: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    order = {"critical": 0, "warning": 1, "info": 2, "ok": 3}
    return sorted(values, key=lambda item: (order.get(item.get("severity", "info"), 2), item.get("category", ""), item.get("code", "")))


def finalize_report(report: Dict[str, Any]) -> Dict[str, Any]:
    """Attach scores plus additive evidence/assessment metadata."""

    report["scores"], initial = calculate_scores(report)
    context = build_assessment_context(report, report["scores"])
    report["facts"] = context["facts"]
    report["assessments"] = context["assessments"]
    report["analysis_metadata"] = {
        "methodology_version": context["methodology_version"],
        "datasets": context["datasets"],
        "score_compatibility": "Scores remain heuristic 0-100 values for existing consumers; assessments carry confidence and limitations.",
    }
    report["findings"] = sort_findings(initial + generate_findings(report))
    return report


def analyze_recording(
    path: str, show_sensitive: bool = False, *,
    _comparison_index: Optional[Dict[Tuple[str, str], List[int]]] = None,
) -> Dict[str, Any]:
    source = Path(path)
    if not source.exists():
        raise FileNotFoundError(path)
    if source.suffix.lower() == ".har":
        raw = load_har(path, show_sensitive=show_sensitive, sort_by_duration=False,
                       _comparison_index=_comparison_index)
        requests = normalize_har(raw)
        report = build_report(requests, "har", {"source": path, "har_summary": raw.get("summary", {})}, [])
        return finalize_report(report)
    events, parse_errors = read_jsonl(path)
    if any(item.get("type") == "cdp_event" for item in events):
        report = analyze_cdp_events(events, parse_errors=parse_errors)
        report["source_metadata"]["path"] = path
        return report
    proxy_events = [item for item in events if item.get("type") == "proxy_request"]
    if proxy_events:
        requests = []
        for index, event in enumerate(proxy_events):
            url = str(event.get("target", ""))
            domain = str(event.get("host") or urlsplit(url).hostname or "unknown")
            response = event.get("response", {}) if isinstance(event.get("response"), dict) else {}
            response_headers = response.get("headers", {}) if isinstance(response.get("headers"), dict) else {}
            requests.append(
                {
                    "id": f"proxy-{index}",
                    "redirect_index": 0,
                    "url": url,
                    "scheme": "https" if event.get("mode") == "tls_tunnel" else (urlsplit(url).scheme or "http"),
                    "domain": domain,
                    "path": urlsplit(url).path or "/",
                    "query_keys": [],
                    "method": event.get("method", "?"),
                    "resource_type": "tunnel" if event.get("mode") == "tls_tunnel" else "http",
                    "document_url": "",
                    "started_at": event.get("timestamp"),
                    "started_monotonic": None,
                    "started_wall_time": None,
                    "offset_ms": 0,
                    "duration_ms": event.get("duration_ms"),
                    "status": int(response.get("status", 0) or 0),
                    "status_text": response.get("reason", ""),
                    "protocol": response.get("http_version") or event.get("http_version", "unknown"),
                    "mime_type": str(response_headers.get("Content-Type") or response_headers.get("content-type") or "unknown").split(";", 1)[0],
                    "transfer_bytes": int(event.get("download_bytes", 0) or 0) + int(event.get("upload_bytes", 0) or 0),
                    "body_bytes": int(event.get("download_bytes", 0) or 0),
                    "failed": not event.get("ok", False),
                    "failure": event.get("error"),
                    "from_cache": False,
                    "third_party": False,
                    "tracker": is_tracker(url, domain),
                    "timing": {"ttfb_ms": event.get("ttfb_ms")},
                    "request_headers": event.get("headers", {}),
                    "response_headers": response_headers,
                    "remote_ip": None,
                    "remote_port": event.get("port"),
                    "security_details": None,
                }
            )
        normalize_requests(requests)
        report = build_report(requests, "proxy-jsonl", {"path": path}, parse_errors)
        return finalize_report(report)
    connection_events = [item for item in events if item.get("type") in ("connection_open", "connection_close")]
    if connection_events:
        processes = Counter(item.get("connection", {}).get("process", "unknown") for item in connection_events)
        return {
            "schema_version": 2,
            "generated_at": utc_now(),
            "source_type": "connection-jsonl",
            "source_metadata": {"path": path},
            "parse_errors": parse_errors,
            "summary": {
                "events": len(connection_events),
                "opened": sum(item.get("type") == "connection_open" for item in connection_events),
                "closed": sum(item.get("type") == "connection_close" for item in connection_events),
                "processes": len(processes),
            },
            "aggregates": {"processes": dict(processes.most_common())},
            "requests": [],
            "scores": {},
            "findings": [],
        }
    raise ValueError("recording contains no supported CDP, proxy, or connection events")


_HAR_COMPARE_PHASES = {
    "blocked": "queueing_ms", "dns": "dns_ms", "connect": "connect_ms", "tls": "ssl_ms",
    "http_send": "send_ms", "http_wait": "ttfb_ms", "http_receive": "receive_ms",
}
_SAFE_DISPLAY_METHODS = frozenset({"GET", "HEAD", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "CONNECT", "TRACE"})


def _har_measurement_delta(before: Any, after: Any) -> Dict[str, Optional[float]]:
    a, b = _finite_nonnegative(before), _finite_nonnegative(after)
    return {"before": a, "after": b, "delta": round(b - a, 2) if a is not None and b is not None else None}


def _request_pair_evidence(before: Dict[str, Any], after: Dict[str, Any]) -> Dict[str, Any]:
    a_timing, b_timing = before["timing"], after["timing"]
    phases = {name: _har_measurement_delta(a_timing.get(field), b_timing.get(field))
              for name, field in _HAR_COMPARE_PHASES.items()}
    increases = {key: value["delta"] for key, value in phases.items()
                 if value["delta"] is not None and value["delta"] > 0}
    largest = max(increases.values()) if increases else None
    method = before["method"]
    return {
        "before_source_index": before["source_index"], "after_source_index": after["source_index"],
        "method": method if method in _SAFE_DISPLAY_METHODS else "OTHER",
        "before_status": before["status"] if 100 <= before["status"] <= 599 else None,
        "after_status": after["status"] if 100 <= after["status"] <= 599 else None,
        "before_redirect": before["redirect"], "after_redirect": after["redirect"],
        "duration_ms": _har_measurement_delta(before.get("duration_ms"), after.get("duration_ms")),
        "phase_ms": phases,
        "paired_phases": sum(value["delta"] is not None for value in phases.values()),
        "largest_observed_increase": [key for key, value in increases.items() if value == largest],
    }


def _compare_har_requests(
    before: Dict[str, Any], after: Dict[str, Any],
    before_index: Dict[Tuple[str, str], List[int]], after_index: Dict[Tuple[str, str], List[int]],
) -> Dict[str, Any]:
    """Unique exact-source matches only. Repeated routes cannot be paired safely."""
    a_rows = {row["source_index"]: row for row in before["requests"]}
    b_rows = {row["source_index"]: row for row in after["requests"]}
    coverage = {
        "matched_pairs": 0, "ambiguous_before": 0, "ambiguous_after": 0,
        "only_before": 0, "only_after": 0,
        "unmatchable_before": len(a_rows) - sum(map(len, before_index.values())),
        "unmatchable_after": len(b_rows) - sum(map(len, after_index.values())),
    }

    def candidates() -> Iterable[Tuple[int, int, int, float]]:
        # Group only by the original event identity. The private key may
        # contain user credentials and must never be shown in evidence.
        for key, a_ids in before_index.items():
            b_ids = after_index.get(key, [])
            if len(a_ids) != 1 or len(b_ids) > 1:
                coverage["ambiguous_before"] += len(a_ids)
                coverage["ambiguous_after"] += len(b_ids)
                continue
            if not b_ids:
                coverage["only_before"] += 1
                continue
            coverage["matched_pairs"] += 1
            a_id, b_id = a_ids[0], b_ids[0]
            a, b = a_rows[a_id], b_rows[b_id]
            duration = _har_measurement_delta(a.get("duration_ms"), b.get("duration_ms"))["delta"]
            status_changed = a["status"] != b["status"] or a["redirect"] != b["redirect"]
            # Rank regressions first, then changed HTTP/redirect status,
            # improvements, unchanged and unknown. Bounds keep JSON compact.
            rank = 0 if duration is not None and duration > 0 else 1 if status_changed else (
                2 if duration is not None and duration < 0 else 3 if duration is not None else 4)
            yield a_id, b_id, rank, -abs(duration or 0)
        for key, b_ids in after_index.items():
            if key not in before_index:
                field = "only_after" if len(b_ids) == 1 else "ambiguous_after"
                coverage[field] += len(b_ids)

    # Select bounded evidence in one pass without allocating a phase table
    # for every matched request in very large archives.
    chosen = heapq.nsmallest(100, candidates(), key=lambda row: (row[2], row[3], row[0], row[1]))
    pairs = [_request_pair_evidence(a_rows[a], b_rows[b]) for a, b, _, _ in chosen]
    return {
        "schema_version": 1, "match_basis": "unique-exact-source-method-url",
        "scope": "HAR request entries; not an end-to-end page or causal comparison",
        "limitations": [
            "The original method and URL must be unique in both archives; known redaction placeholders are excluded.",
            "Other producer-specific placeholder conventions cannot always be detected.",
            "Matching route strings does not establish identical request bodies, page contexts or cache states.",
            "Entry numbers are one-based source indices. Original URLs and comparison keys are not included.",
            "Phase deltas require both recorded measurements. Connect includes TLS; do not sum overlapping phases.",
            "The largest observed increase is descriptive, not proof of cause.",
        ],
        "before_requests": len(a_rows), "after_requests": len(b_rows), **coverage,
        "pair_limit": 100, "omitted_pairs": coverage["matched_pairs"] - len(pairs),
        "pairs": pairs,
    }


def compare_recordings(before_path: str, after_path: str) -> Dict[str, Any]:
    is_har_pair = Path(before_path).suffix.lower() == Path(after_path).suffix.lower() == ".har"
    before_index: Dict[Tuple[str, str], List[int]] = {}
    after_index: Dict[Tuple[str, str], List[int]] = {}
    if is_har_pair:
        before = analyze_recording(before_path, _comparison_index=before_index)
        after = analyze_recording(after_path, _comparison_index=after_index)
    else:
        before = analyze_recording(before_path)
        after = analyze_recording(after_path)
    keys = (
        "requests",
        "domains",
        "transfer_bytes",
        "page_span_ms",
        "failed",
        "http_errors",
        "third_party",
        "trackers",
        "slow_requests",
        "large_requests",
    )
    from .budget import report_metrics

    def comparison_value(report: Dict[str, Any], key: str) -> Any:
        summary = report.get("summary", {})
        if key == "transfer_bytes" and ("cdp_request_evidence" in summary or
                                         "response_evidence" in (summary.get("har_timing") or {})):
            return report_metrics(report).get(key)
        return summary.get(key, 0)

    deltas = {}
    for key in keys:
        old = comparison_value(before, key)
        new = comparison_value(after, key)
        if old is None or new is None:
            deltas[key] = {"before": old, "after": new, "delta": None, "percent": None}
            continue
        deltas[key] = {
            "before": old,
            "after": new,
            "delta": round(new - old, 2),
            "percent": round((new - old) / old * 100, 1) if old else None,
        }
    score_deltas = {}
    for key in set(before.get("scores", {})) | set(after.get("scores", {})):
        old = before.get("scores", {}).get(key, 0)
        new = after.get("scores", {}).get(key, 0)
        score_deltas[key] = {"before": old, "after": new, "delta": new - old}
    return {
        "schema_version": 2,
        "generated_at": utc_now(),
        "before": before_path,
        "after": after_path,
        "deltas": deltas,
        "score_deltas": score_deltas,
        **({"request_comparison": _compare_har_requests(before, after, before_index, after_index)}
           if is_har_pair else {}),
    }


def _csv_display_cell(value: Any) -> Any:
    """Keep formula-like source text literal in the spreadsheet-facing derivative."""
    if not isinstance(value, str):
        return value  # Preserve numeric quantities, booleans and missing values.
    for ch in value:
        if ch in "=+-@＝＋－＠" or ch in "\t\r\n":
            return "'" + value
        if not (ch.isspace() or ord(ch) < 32 or ch == "\x7f" or ch == "\ufeff"):
            break
    return value


def export_requests_csv(report: Dict[str, Any], output: str) -> None:
    fields = [
        "started_at",
        "offset_ms",
        "method",
        "status",
        "protocol",
        "resource_type",
        "mime_type",
        "duration_ms",
        "transfer_bytes",
        "body_bytes",
        "domain",
        "remote_ip",
        "from_cache",
        "third_party",
        "tracker",
        "failed",
        "url",
    ]
    with atomic_text_writer(output, newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        for row in report.get("requests", []):
            writer.writerow({key: _csv_display_cell(row.get(key)) for key in fields})


def export_har(report: Dict[str, Any], output: str) -> None:
    if report.get("source_type") == "har" and any(
        item.get("offset_ms") is None or item.get("duration_ms") is None for item in report.get("requests", [])
    ):
        raise ValueError("HAR export requires valid timing for every entry; use JSON or CSV to retain unknowns")
    entries = []
    for item in report.get("requests", []):
        timing = item.get("timing") or {}
        duration = float(item.get("duration_ms", 0) or 0)
        known = [
            value
            for value in (
                timing.get("queueing_ms"),
                timing.get("dns_ms"),
                timing.get("connect_ms"),
                timing.get("ssl_ms"),
                timing.get("send_ms"),
                timing.get("ttfb_ms"),
            )
            if isinstance(value, (int, float)) and value >= 0
        ]
        receive = max(0.0, duration - sum(known))
        started = item.get("started_at") or report.get("generated_at") or utc_now()
        request_headers = item.get("request_headers") if isinstance(item.get("request_headers"), dict) else {}
        response_headers = item.get("response_headers") if isinstance(item.get("response_headers"), dict) else {}
        # Preserve response-size semantics on export; the total transfer must
        # not be written into a field describing only the response body.
        body_size, headers_size, decoded_size = -1, -1, -1
        response_extension: Dict[str, Any] = {}
        cache_extension: Dict[str, Any] = {}
        if report.get("source_type") == "har" and "har_transfer_basis" in item:
            if item.get("har_reported_body_bytes") is not None:
                body_size = item["har_reported_body_bytes"]
            if item.get("har_reported_headers_bytes") is not None:
                headers_size = item["har_reported_headers_bytes"]
            if item.get("har_decoded_content_bytes") is not None:
                decoded_size = item["har_decoded_content_bytes"]
            if item.get("har_transfer_basis") == "chromium-transfer-size":
                response_extension["_transferSize"] = item["har_reported_transfer_bytes"]
            if item.get("har_cache_hit") in ("memory", "disk"):
                cache_extension["_fromCache"] = item["har_cache_hit"]
        elif report.get("source_type") == "chrome-cdp":
            if item.get("cdp_reported_transfer_bytes") is not None:
                response_extension["_transferSize"] = item["cdp_reported_transfer_bytes"]
            if (item.get("cdp_state") == "finished" and not item.get("cdp_body_sample_invalid")
                    and item.get("cdp_reported_body_bytes") is not None):
                decoded_size = item["cdp_reported_body_bytes"]
        entries.append(
            {
                "startedDateTime": started,
                "time": duration,
                "request": {
                    "method": item.get("method", "GET"),
                    "url": item.get("url", ""),
                    "httpVersion": item.get("protocol", ""),
                    "cookies": [],
                    "headers": [{"name": key, "value": str(value)} for key, value in request_headers.items()],
                    "queryString": [{"name": key, "value": "[not retained]"} for key in item.get("query_keys", [])],
                    "headersSize": -1,
                    "bodySize": -1,
                },
                "response": {
                    "status": int(item.get("status", 0) or 0),
                    "statusText": item.get("status_text", ""),
                    "httpVersion": item.get("protocol", ""),
                    "cookies": [],
                    "headers": [{"name": key, "value": str(value)} for key, value in response_headers.items()],
                    "content": {"size": decoded_size, "mimeType": item.get("mime_type", "unknown")},
                    "redirectURL": "",
                    "headersSize": headers_size,
                    "bodySize": body_size,
                    **response_extension,
                },
                "cache": {"comment": "cache metadata present"} if item.get("har_cache_metadata_present")
                         else {"comment": "served from cache"} if item.get("from_cache") and report.get("source_type") != "har" else {},
                **cache_extension,
                "timings": {
                    "blocked": timing.get("queueing_ms", -1) if timing.get("queueing_ms") is not None else -1,
                    "dns": timing.get("dns_ms", -1) if timing.get("dns_ms") is not None else -1,
                    "connect": timing.get("connect_ms", -1) if timing.get("connect_ms") is not None else -1,
                    "ssl": timing.get("ssl_ms", -1) if timing.get("ssl_ms") is not None else -1,
                    "send": timing.get("send_ms", 0) if timing.get("send_ms") is not None else 0,
                    "wait": timing.get("ttfb_ms", 0) if timing.get("ttfb_ms") is not None else 0,
                    "receive": round(receive, 2),
                },
                "serverIPAddress": item.get("remote_ip"),
                "connection": str(item.get("connection_id") or ""),
                "comment": item.get("failure") or "",
            }
        )
    har = {
        "log": {
            "version": "1.2",
            "creator": {"name": "WireScope", "version": "0.2"},
            "comment": "Generated from a WireScope normalized recording. Redacted fields cannot be reconstructed.",
            "entries": entries,
        }
    }
    atomic_write_text(output, json.dumps(har, ensure_ascii=False, indent=2))
