from __future__ import annotations

import json
import math
import os
import re
from datetime import datetime
import stat
from collections import Counter
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple
from urllib.parse import unquote, urlsplit

from .redact import redact_url

MAX_HAR_BYTES = 256 * 1024 * 1024
MAX_HAR_ENTRIES = 500_000
MAX_HAR_DEPTH = 128
MAX_HAR_NODES = 2_000_000


def _pairs(pairs: Any) -> Dict[str, Any]:
    result: Dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("HAR contains duplicate field names")
        result[key] = value
    return result


def _constant(value: str) -> Any:
    raise ValueError("HAR contains an invalid numeric constant")


def _finite_float(token: str) -> float:
    value = float(token)
    if not math.isfinite(value):
        raise ValueError("HAR contains a non-finite number")
    return value


def _load_bounded_har(path: str) -> Dict[str, Any]:
    source = Path(path)
    info = os.lstat(source)
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise ValueError("HAR input must be a regular non-symlink file")
    if info.st_size > MAX_HAR_BYTES:
        raise ValueError(f"HAR exceeds the {MAX_HAR_BYTES}-byte limit")
    try:
        # A leading BOM is written by some desktop exporters and is harmless.
        with source.open("r", encoding="utf-8-sig") as stream:
            value = json.load(stream, object_pairs_hook=_pairs, parse_constant=_constant, parse_float=_finite_float)
    except UnicodeDecodeError:
        raise ValueError("HAR is not valid UTF-8") from None
    except json.JSONDecodeError as error:
        raise ValueError(f"HAR contains invalid JSON at line {error.lineno}, column {error.colno}") from None
    except RecursionError:
        raise ValueError(f"HAR exceeds nesting depth {MAX_HAR_DEPTH}") from None
    pending = [(value, 0)]
    visited = 0
    while pending:
        item, depth = pending.pop()
        visited += 1
        if visited > MAX_HAR_NODES:
            raise ValueError(f"HAR exceeds {MAX_HAR_NODES} structural nodes")
        if depth > MAX_HAR_DEPTH:
            raise ValueError(f"HAR exceeds nesting depth {MAX_HAR_DEPTH}")
        if isinstance(item, dict):
            pending.extend((child, depth + 1) for child in item.values() if isinstance(child, (dict, list)))
        elif isinstance(item, list):
            pending.extend((child, depth + 1) for child in item if isinstance(child, (dict, list)))
    after = os.lstat(source)
    if (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns) != (
        info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns
    ):
        raise ValueError("HAR input changed while it was being read")
    if not isinstance(value, dict):
        raise ValueError("HAR root must be an object")
    return value


def _har_duration(value: Any) -> Optional[float]:
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        return None
    try:
        duration = float(value)
    except OverflowError:
        return None
    return duration if duration >= 0 and math.isfinite(duration) else None


def _object(value: Any, location: str, *, optional: bool = False) -> Dict[str, Any]:
    if optional and value is None:
        return {}
    if not isinstance(value, dict):
        raise ValueError(f"HAR {location} must be an object")
    return value


def _text(value: Any, location: str) -> Optional[str]:
    if value is not None and not isinstance(value, str):
        raise ValueError(f"HAR {location} must be a string")
    return value


def _integer(value: Any, location: str, minimum: int, maximum: int) -> int:
    if value is None:
        return 0
    if isinstance(value, str):
        digits = value[1:] if value.startswith("-") else value
        if not (0 < len(digits) <= 19 and digits.isascii() and digits.isdecimal()):
            raise ValueError(f"HAR {location} must be an integer")
        value = int(value)
    if isinstance(value, float) and value.is_integer():
        value = int(value)
    if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
        raise ValueError(f"HAR {location} must be an integer between {minimum} and {maximum}")
    return value


def _har_response_size(value: Any, location: str) -> Optional[int]:
    """HAR's -1 and absent fields mean unavailable, not a measured zero."""
    if value is None:
        return None
    size = _integer(value, location, -1, 2**63 - 1)
    return size if size >= 0 else None


def _optional_reported_size(value: Any) -> Optional[int]:
    """Conservative optional/vendor field parser (do not coerce strings)."""
    if isinstance(value, float) and math.isfinite(value) and value.is_integer():
        value = int(value)
    return value if type(value) is int and 0 <= value <= 2**63 - 1 else None


# HAR records use a wall clock, not the monotonic clock of DevTools.
# Normalize fractional precision explicitly for Python 3.9's fromisoformat.
_WALL_INSTANT = re.compile(
    r"(\d{4}-\d{2}-\d{2}[Tt ]\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?([Zz]|[+-]\d{2}:\d{2})",
    re.ASCII,
)


def parse_wall_instant(value: Any) -> Optional[datetime]:
    """Read an explicit-offset wall clock without assuming the local timezone."""
    if not isinstance(value, str):
        return None
    match = _WALL_INSTANT.fullmatch(value)
    if not match:
        return None
    clock, fraction, zone = match.groups()
    if zone.upper() == "Z":
        zone = "+00:00"
    elif int(zone[1:3]) > 23 or int(zone[4:]) > 59:
        return None
    try:
        fraction = "." + fraction[:6].ljust(6, "0") if fraction else ""
        return datetime.fromisoformat(clock + fraction + zone)
    except ValueError:
        return None


def iter_har_rows(path: str, show_sensitive: bool = False) -> Iterator[Tuple[Dict[str, Any], Dict[str, Any]]]:
    """Read raw and normalized rows using the same offline contract as the registry.

    Diagnostics use zero-based JSON paths and never interpolate source values.
    Raw rows are for the existing streaming API only; they are not share-safe.
    """
    yield from _rows(_object(_load_bounded_har(path).get("log"), "log"), show_sensitive)


def _rows(
    log: Dict[str, Any], show_sensitive: bool, *, release_source_entries: bool = False,
) -> Iterator[Tuple[Dict[str, Any], Dict[str, Any]]]:
    entries = log.get("entries")
    if not isinstance(entries, list):
        raise ValueError("HAR log.entries must be an array")
    if len(entries) > MAX_HAR_ENTRIES:
        raise ValueError(f"HAR log.entries exceeds the {MAX_HAR_ENTRIES}-entry limit")
    for index, value in enumerate(entries):
        # Only the owner of a freshly decoded document opts in. Dropping this
        # slot avoids retaining all raw records alongside all normalized rows.
        # The current row and anything deliberately kept by a caller stay valid.
        if release_source_entries:
            entries[index] = None
        loc = f"log.entries[{index}]"
        entry = _object(value, loc)
        request = _object(entry.get("request"), loc + ".request")
        url = request.get("url")
        if not isinstance(url, str) or not url.strip():
            raise ValueError(f"HAR {loc}.request.url must be a non-empty string")
        try:
            parsed = urlsplit(url)
            domain = parsed.hostname or "unknown"
            _ = parsed.port
        except ValueError:
            raise ValueError(f"HAR {loc}.request.url is not a valid URL") from None
        response = _object(entry.get("response"), loc + ".response")
        content = _object(response.get("content"), loc + ".response.content", optional=True)
        timings = _object(entry.get("timings"), loc + ".timings", optional=True)
        cache = _object(entry.get("cache"), loc + ".cache", optional=True)
        body = _har_response_size(response.get("bodySize"), loc + ".response.bodySize")
        headers = _har_response_size(response.get("headersSize"), loc + ".response.headersSize")
        # Chromium's explicitly recorded transfer size is preferred over
        # reconstructing it from HTTP response sizes (e.g. cached resources).
        # Neither represents a packet-level count including all network overhead.
        recorded_transfer = _optional_reported_size(response.get("_transferSize"))
        component_sum = (body or 0) + (headers or 0)
        if recorded_transfer is not None:
            transfer, basis = recorded_transfer, "chromium-transfer-size"
        elif body is not None and headers is not None:
            transfer, basis = component_sum, "har-components"
        elif body is not None or headers is not None:
            transfer, basis = None, "partial-components"
        else:
            transfer, basis = None, "unavailable"
        cache_marker = entry.get("_fromCache")
        cache_hit = cache_marker if isinstance(cache_marker, str) and cache_marker in ("memory", "disk") else None
        duration = _har_duration(entry.get("time"))
        method = _text(request.get("method"), loc + ".request.method")
        request_version = _text(request.get("httpVersion"), loc + ".request.httpVersion")
        response_version = _text(response.get("httpVersion"), loc + ".response.httpVersion")
        mime_type = _text(content.get("mimeType"), loc + ".response.content.mimeType")
        connection = entry.get("connection")
        if type(connection) is int:
            connection = str(connection)
        connection = _text(connection, loc + ".connection")
        status = _integer(response.get("status"), loc + ".response.status", 0, 999)
        yield entry, {
            "source_index": index + 1,
            "started": entry.get("startedDateTime"),
            "method": method or "?",
            "url": redact_url(url, show_sensitive=show_sensitive),
            "domain": domain,
            "status": status,
            "redirect": status in {300, 301, 302, 303, 307, 308} and isinstance(response.get("redirectURL"), str)
                        and bool(response["redirectURL"].strip()),
            "protocol": response_version or request_version or "unknown",
            "mime_type": (mime_type or "unknown").split(";", 1)[0],
            "duration_ms": round(duration, 2) if duration is not None else None,
            "body_bytes": body or 0,
            "transfer_bytes": transfer if transfer is not None else component_sum,
            "har_reported_body_bytes": body,
            "har_reported_headers_bytes": headers,
            "har_reported_transfer_bytes": transfer,
            "har_decoded_content_bytes": _optional_reported_size(content.get("size")),
            "har_transfer_basis": basis,
            "har_cache_hit": cache_hit,
            "har_cache_metadata_present": bool(cache),
            "server_ip": _text(entry.get("serverIPAddress"), loc + ".serverIPAddress"),
            "connection": connection,
            "timings": {key: value for key, value in timings.items() if _har_duration(value) is not None},
            "cache": cache,
        }


# These are known omission/placeholder conventions, not a way to recover
# redacted URLs. A source may use other placeholders that cannot be detected.
_COMPARISON_PLACEHOLDER = re.compile(
    r"(?i)(?:\[(?:redacted|masked|truncated|not retained)\b|"
    r"<(?:redacted|masked|truncated)\b|(?:^|[/=?&:@])(?:redacted|masked|__redacted__|\*{3,})(?:$|[/&#?:]))"
)
_METHOD_TOKEN = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]{1,32}", re.ASCII)


def _comparison_identity(entry: Dict[str, Any]) -> Optional[Tuple[str, str]]:
    """Internal exact-source comparison key, never serialized.

    Compare raw method and URL strings, rather than a redacted projection that
    could collapse different routes. Reject known redaction placeholders,
    missing methods, non-HTTP resources and excessively long identities.
    """
    request = entry["request"]
    method, url = request.get("method"), request.get("url")
    if not isinstance(method, str) or not _METHOD_TOKEN.fullmatch(method):
        return None
    if not isinstance(url, str) or len(url) > 16384:
        return None
    parsed = urlsplit(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return None
    # Redaction markers can be URL-encoded multiple times. Only use decoded
    # text to reject markers; equality itself always uses the untouched URL.
    decoded = url
    for _ in range(4):
        if _COMPARISON_PLACEHOLDER.search(decoded):
            return None
        next_value = unquote(decoded)
        if next_value == decoded:
            return method, url
        decoded = next_value
    # More deeply nested encoding is not eligible for a confident match.
    return None


def load_har(
    path: str, show_sensitive: bool = False, *, sort_by_duration: bool = True,
    _comparison_index: Optional[Dict[Tuple[str, str], List[int]]] = None,
) -> Dict[str, Any]:
    requests: List[Dict[str, Any]] = []
    domains: Counter[str] = Counter()
    methods: Counter[str] = Counter()
    statuses: Counter[str] = Counter()
    protocols: Counter[str] = Counter()
    mime_types: Counter[str] = Counter()
    total_body = 0
    total_transfer = 0
    total_time = 0.0
    failed = 0
    log = _object(_load_bounded_har(path).get("log"), "log")
    for _raw, row in _rows(log, show_sensitive, release_source_entries=True):
        if _comparison_index is not None:
            identity = _comparison_identity(_raw)
            if identity is not None:
                _comparison_index.setdefault(identity, []).append(row["source_index"])
        domains[row["domain"]] += 1
        methods[row["method"]] += 1
        statuses[str(row["status"])] += 1
        protocols[row["protocol"]] += 1
        mime_types[row["mime_type"]] += 1
        total_body += row["body_bytes"]
        total_transfer += row["transfer_bytes"]
        total_time = max(total_time, row["duration_ms"] or 0)
        if row["status"] == 0 or row["status"] >= 400:
            failed += 1
        requests.append(row)
    timing = _timing_projection(requests, log.get("pages"))
    if sort_by_duration:
        requests.sort(key=lambda item: item["duration_ms"] if item["duration_ms"] is not None else -1, reverse=True)
    return {
        "source": str(path),
        "summary": {
            "requests": len(requests),
            "har_timing": timing,
            "failed": failed,
            "domains": len(domains),
            "total_body_bytes": total_body,
            "total_transfer_bytes": total_transfer,
            "longest_request_ms": round(total_time, 2),
            "domain_counts": dict(domains.most_common()),
            "methods": dict(methods),
            "statuses": dict(statuses),
            "protocols": dict(protocols),
            "mime_types": dict(mime_types.most_common()),
        },
        "requests": requests,
    }


_HAR_PHASES = {
    "dns": "dns", "connect": "connect", "tls": "ssl",
    "http_send": "send", "http_wait": "wait", "http_receive": "receive",
}
_HTTP_OVER_TCP = frozenset({"http/1.0", "http/1.1", "h2", "h2c", "http/2", "http/2.0"})


def _stage_evidence(rows: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Count reported timing fields, not handshake successes or wire exchanges.

    HAR connect includes SSL. Only derive its non-TLS portion for a reported
    HTTP/1.x or HTTP/2 protocol and two compatible, explicitly known operands.
    Missing/negative SSL never means a measured zero (including for HTTP).
    """
    stages: Dict[str, Dict[str, Any]] = {
        key: {"reported": 0, "unavailable": len(rows), "max_ms": None}
        for key in (*_HAR_PHASES, "connect_excluding_tls")
    }
    statuses = {key: 0 for key in ("1xx", "2xx", "3xx", "4xx", "5xx", "unavailable")}

    def observe(stage: str, duration: float) -> None:
        count = stages[stage]
        count["reported"] += 1
        count["unavailable"] -= 1
        if count["max_ms"] is None or duration > count["max_ms"]:
            count["max_ms"] = duration

    for row in rows:
        # _rows() has already removed non-finite, negative and non-numeric fields.
        timings = row["timings"]
        for stage, source_key in _HAR_PHASES.items():
            value = timings.get(source_key)
            if value is not None:
                observe(stage, value)
        connect, tls = timings.get("connect"), timings.get("ssl")
        if (connect is not None and tls is not None and tls <= connect
                and row["protocol"].strip().lower() in _HTTP_OVER_TCP):
            observe("connect_excluding_tls", connect - tls)
        status = row["status"]
        statuses[f"{status // 100}xx" if 100 <= status <= 599 else "unavailable"] += 1
    return {"schema_version": 1, "request_count": len(rows), "timings": stages,
            "http_status": statuses}


def _response_evidence(rows: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Count complete and partial recorded response sizes without guessing."""
    fields = {"body_bytes": "har_reported_body_bytes", "headers_bytes": "har_reported_headers_bytes",
              "transfer_bytes": "har_reported_transfer_bytes", "decoded_content_bytes": "har_decoded_content_bytes"}
    counts: Counter[str] = Counter()
    subtotals: Counter[str] = Counter()
    bases: Counter[str] = Counter()
    cache_hits = cache_metadata = partial = 0
    cache_markers: Counter[str] = Counter()
    for row in rows:
        for name, field in fields.items():
            value = row[field]
            if value is not None:
                counts[name] += 1
                subtotals[name] += value
        basis = row["har_transfer_basis"]
        bases[basis] += 1
        if basis == "partial-components":
            partial += 1
            subtotals["transfer_bytes"] += row["transfer_bytes"]
        if row["har_cache_hit"] is not None:
            cache_hits += 1
            cache_markers[row["har_cache_hit"]] += 1
        cache_metadata += int(row["har_cache_metadata_present"])
    count = len(rows)
    evidence: Dict[str, Any] = {"schema_version": 1, "request_count": count}
    for name in fields:
        observed = counts[name] or (name == "transfer_bytes" and partial)
        evidence[name] = {
            "reported": counts[name], "unavailable": count - counts[name],
            "observed_sum": subtotals[name] if observed else None,
            "complete_total": subtotals[name] if count and counts[name] == count else None,
        }
    evidence["transfer_bytes"]["partial"] = partial
    evidence["transfer_basis_counts"] = dict(bases)
    evidence["cache"] = {
        "reported_hits": cache_hits, "unknown": count - cache_hits,
        "metadata_present": cache_metadata,
        "hit_percent": 100.0 if count and cache_hits == count else None,
    }
    evidence["cache_marker_counts"] = dict(cache_markers)
    return evidence


def _timing_projection(rows: List[Dict[str, Any]], pages: Any) -> Dict[str, Any]:
    """Archive-wide interval and the sole HAR page's own navigation clock.

    A prefix/subset of known intervals is only a lower bound. Counts and
    durations are safe to retain independently of URLs, page IDs and titles.
    """
    chronology = [(row, parse_wall_instant(row.get("started"))) for row in rows]
    chronology.sort(key=lambda pair: (pair[1] is None, pair[1]))
    origin = chronology[0][1] if chronology else None
    bound: Optional[float] = None
    placed = 0
    for rank, (row, start) in enumerate(chronology):
        duration = row.get("duration_ms")
        offset = (round((start - origin).total_seconds() * 1000, 2)
                  if origin is not None and start is not None else None)
        row["offset_ms"] = offset
        row["chronology_index"] = rank
        if offset is not None and duration is not None:
            end = round(offset + duration, 2)
            bound = end if bound is None else max(bound, end)
            placed += 1
    page_count = len(pages) if isinstance(pages, list) else None
    load = None
    if isinstance(pages, list) and len(pages) == 1 and isinstance(pages[0], dict):
        timings = pages[0].get("pageTimings")
        if isinstance(timings, dict):
            load = _har_duration(timings.get("onLoad"))
    return {
        "schema_version": 1, "requests": len(rows), "timed_requests": placed,
        "request_span_ms": bound if placed == len(rows) else None,
        "observed_lower_bound_ms": bound, "page_count": page_count,
        "navigation_onload_ms": load, "stage_evidence": _stage_evidence(rows),
        "response_evidence": _response_evidence(rows),
    }
