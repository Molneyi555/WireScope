from __future__ import annotations

import ipaddress
import json
import math
import os
import re
import stat
import subprocess  # legacy no-child-process preview regression hook
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from decimal import Context, Decimal, DecimalException, ROUND_HALF_EVEN, localcontext
from pathlib import Path
from typing import Any, BinaryIO, Dict, Iterator, List, Optional, Sequence, Tuple

from .har import iter_har_rows

IMPORTER_DESCRIPTOR_SCHEMA_VERSION = 1
MAX_JSON_DEPTH = 128
MAX_JSON_NODES = 2_000_000  # containers
MAX_JSON_VALUES = 8_000_000  # containers plus scalar leaves
MAX_JSON_INTEGER_DIGITS = 1024
MAX_JSONL_PHYSICAL_LINES = 4_000_000
MAX_QLOG_EVENT_FIELDS = 128
MAX_NETLOG_BYTES = 512 * 1024 * 1024
MAX_NETLOG_EVENTS = 1_000_000
MAX_QLOG_BYTES = 512 * 1024 * 1024
MAX_QLOG_EVENTS = 1_000_000
MAX_ZEEK_BYTES = 2 * 1024 * 1024 * 1024
MAX_ZEEK_EVENTS = 1_000_000
MAX_EVE_BYTES = 2 * 1024 * 1024 * 1024
MAX_EVE_EVENTS = 1_000_000
MAX_PCAP_BYTES = 2 * 1024 * 1024 * 1024
MAX_PCAP_PACKETS = 1_000_000
MAX_PCAP_SECONDS = 120.0
MAX_JSONL_BYTES = 2 * 1024 * 1024 * 1024
MAX_JSONL_LINE_BYTES = 8 * 1024 * 1024
MAX_HAR_BYTES = 256 * 1024 * 1024
MAX_IMPORTER_STDERR_BYTES = 64 * 1024


class ImporterError(ValueError):
    """Raised when an input is unsafe, ambiguous, or unsupported."""


class UnsupportedImporterFeature(ImporterError):
    """Recognizable file uses a feature the selected decoder does not implement."""


def _pairs(pairs: Sequence[Tuple[str, Any]]) -> Dict[str, Any]:
    result: Dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ImporterError("JSON contains duplicate field")
        result[key] = value
    return result


def _constant(value: str) -> Any:
    raise ImporterError("JSON contains invalid numeric constant")


_NONZERO_DIGIT_OR_EXPONENT = re.compile(r"[1-9eE]")


def _finite_float(value: str) -> float:
    result = float(value)
    if not math.isfinite(result):
        raise ImporterError("JSON contains non-finite number")
    if result == 0.0:
        # parse_float receives a valid JSON token. Only a nonzero digit *before*
        # the exponent makes the mantissa nonzero. Don't copy/expand the token.
        first = _NONZERO_DIGIT_OR_EXPONENT.search(value)
        if first is not None and first[0] not in ("e", "E"):
            raise ImporterError("JSON contains a nonzero number below the supported floating-point range")
    return result


def _bounded_int(value: str) -> int:
    if len(value.lstrip("-")) > MAX_JSON_INTEGER_DIGITS:
        raise ImporterError("JSON integer exceeds digit limit")
    return int(value)


def _valid_unicode(value: str) -> None:
    # Escaped lone UTF-16 surrogates pass json.loads but cannot be represented
    # safely in the UTF-8 event database. Valid surrogate pairs are decoded to
    # a Unicode scalar by json.loads and remain accepted.
    if not value.isascii() and _SURROGATE.search(value):
        raise ImporterError("JSON contains an unpaired Unicode surrogate")


_SURROGATE = re.compile(r"[\ud800-\udfff]")


def _validate_json_shape(value: Any) -> None:
    # Iterator stack uses O(depth) auxiliary memory even for a very wide array.
    pending = [(iter((value,)), 0)]
    containers = values = 0
    while pending:
        iterator, depth = pending[-1]
        try:
            item = next(iterator)
        except StopIteration:
            pending.pop()
            continue
        values += 1
        if values > MAX_JSON_VALUES:
            raise ImporterError(f"JSON input exceeds {MAX_JSON_VALUES} value nodes")
        if isinstance(item, (dict, list)):
            containers += 1
            if containers > MAX_JSON_NODES:
                raise ImporterError(f"JSON input exceeds {MAX_JSON_NODES} structural nodes")
            if depth > MAX_JSON_DEPTH:
                raise ImporterError(f"JSON input exceeds nesting depth {MAX_JSON_DEPTH}")
            if isinstance(item, dict):
                for key in item:
                    _valid_unicode(key)
                children = iter(item.values())
            else:
                children = iter(item)
            pending.append((children, depth + 1))
        elif isinstance(item, str):
            _valid_unicode(item)


def _regular(path: Path) -> os.stat_result:
    try:
        info = os.lstat(path)
    except FileNotFoundError as exc:
        raise ImporterError(f"input does not exist: {path}") from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise ImporterError(f"input must be a regular non-symlink file: {path}")
    return info


def _file_fingerprint(info: os.stat_result) -> Tuple[int, int, int, int, int]:
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


@contextmanager
def _opened_regular(path: Path) -> Iterator[Tuple[BinaryIO, os.stat_result]]:
    """Read from a verified regular descriptor, never a swapped symlink/FIFO."""
    original = _regular(path)
    flags = (os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
             | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise ImporterError("input could not be opened safely") from None
    try:
        opened = os.fstat(descriptor)
        if not stat.S_ISREG(opened.st_mode) or _file_fingerprint(opened) != _file_fingerprint(original):
            raise ImporterError("input changed while it was being opened")
        if _file_fingerprint(_regular(path)) != _file_fingerprint(original):
            raise ImporterError("input changed while it was being opened")
        stream = os.fdopen(descriptor, "rb")
        descriptor = -1
        with stream:
            yield stream, original
            if (_file_fingerprint(os.fstat(stream.fileno())) != _file_fingerprint(original)
                    or _file_fingerprint(_regular(path)) != _file_fingerprint(original)):
                raise ImporterError("input changed while it was being read")
    finally:
        if descriptor >= 0:
            os.close(descriptor)


def _bounded_json(path: Path, maximum: int) -> Any:
    try:
        with _opened_regular(path) as (stream, info):
            if info.st_size > maximum:
                raise ImporterError(f"input exceeds the {maximum}-byte importer limit")
            # Read at most the initial verified size plus one byte; a growing
            # input never turns a bounded decode into an unbounded read().
            raw = stream.read(info.st_size + 1)
            if len(raw) != info.st_size:
                raise ImporterError("input changed while it was being read")
            line = raw.decode("utf-8-sig")
            del raw
            value = json.loads(line, object_pairs_hook=_pairs, parse_constant=_constant,
                               parse_float=_finite_float, parse_int=_bounded_int)
            del line
            _validate_json_shape(value)
            return value
    except RecursionError as exc:
        raise ImporterError("JSON input exceeds nesting limit") from exc
    except UnicodeDecodeError as exc:
        raise ImporterError("JSON input is not valid UTF-8") from exc
    except json.JSONDecodeError as exc:
        raise ImporterError(f"invalid JSON at line {exc.lineno}: {exc.msg}") from exc


def decode_jsonl_object(raw: bytes, line_number: int) -> Dict[str, Any]:
    """Decode one bounded physical record with payload-free diagnostics."""
    try:
        line = raw.decode("utf-8-sig" if line_number == 1 else "utf-8")
    except UnicodeDecodeError:
        raise ImporterError(f"JSONL record {line_number} is not valid UTF-8") from None
    try:
        value = json.loads(line, object_pairs_hook=_pairs, parse_constant=_constant,
                           parse_float=_finite_float, parse_int=_bounded_int)
    except (ImporterError, RecursionError, ValueError):
        raise ImporterError(f"invalid JSONL record {line_number}") from None
    if not isinstance(value, dict):
        raise ImporterError(f"JSONL record {line_number} must be an object")
    try:
        _validate_json_shape(value)
    except ImporterError as exc:
        raise ImporterError(f"invalid JSONL record {line_number}: {exc}") from None
    return value


def _iter_jsonl_objects(
    path: Path, *, maximum_bytes: Optional[int] = None
) -> Iterator[Tuple[int, Dict[str, Any]]]:
    maximum = MAX_JSONL_BYTES if maximum_bytes is None else min(maximum_bytes, MAX_JSONL_BYTES)
    records = 0
    with _opened_regular(path) as (stream, info):
        if info.st_size > maximum:
            raise ImporterError(f"JSONL exceeds the {maximum}-byte limit")
        line_number = 0
        remaining = info.st_size
        while True:
            # Include blank lines and one growth-detection byte in the read budget.
            raw = stream.readline(min(MAX_JSONL_LINE_BYTES + 1, remaining + 1))
            if not raw:
                break
            if len(raw) > remaining:
                raise ImporterError("JSONL input grew while it was being streamed")
            remaining -= len(raw)
            line_number += 1
            if line_number > MAX_JSONL_PHYSICAL_LINES:
                raise ImporterError(f"JSONL exceeds the {MAX_JSONL_PHYSICAL_LINES}-physical-line limit")
            if len(raw) > MAX_JSONL_LINE_BYTES:
                raise ImporterError(
                    f"JSONL record {line_number} exceeds the {MAX_JSONL_LINE_BYTES}-byte limit"
                )
            if not raw.strip():
                continue
            records += 1
            if records > MAX_NETLOG_EVENTS:
                raise ImporterError(f"JSONL exceeds the {MAX_NETLOG_EVENTS}-event limit")
            yield line_number, decode_jsonl_object(raw, line_number)
        if remaining:
            raise ImporterError("JSONL input was truncated while it was being streamed")


@dataclass(frozen=True)
class ImporterDescriptor:
    id: str
    version: str
    title: str
    extensions: Tuple[str, ...]
    capabilities: Tuple[str, ...]
    visibility_limitations: Tuple[str, ...]
    maximum_bytes: int

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": IMPORTER_DESCRIPTOR_SCHEMA_VERSION,
            "id": self.id,
            "version": self.version,
            "title": self.title,
            "extensions": list(self.extensions),
            "capabilities": list(self.capabilities),
            "visibility_limitations": list(self.visibility_limitations),
            "maximum_bytes": self.maximum_bytes,
            "provenance": {"source": "WireScope built-in", "implementation": "wirescope.importers"},
            "reviewed": True,
            "executable_plugin": False,
            "network_access": False,
        }


class Importer:
    descriptor: ImporterDescriptor

    def sniff(self, path: Path, sample: bytes) -> int:
        raise NotImplementedError

    def validate(self, path: Path) -> Dict[str, Any]:
        raise NotImplementedError

    def stream_events(self, path: Path) -> Iterator[Dict[str, Any]]:
        raise NotImplementedError


class HarImporter(Importer):
    descriptor = ImporterDescriptor(
        "har", "1.0.0", "HTTP Archive", (".har",),
        ("browser_requests", "timing", "tls_when_present"),
        ("Process ownership is unavailable.", "Fields depend on the exporting browser."),
        MAX_HAR_BYTES,
    )

    def sniff(self, path: Path, sample: bytes) -> int:
        score = 80 if path.suffix.casefold() == ".har" else 0
        return max(score, 60 if b'"log"' in sample and b'"entries"' in sample else 0)

    def _entries(self, path: Path) -> Iterator[Dict[str, Any]]:
        try:
            for raw, _normalized in iter_har_rows(str(path)):
                yield raw
        except ValueError as exc:
            raise ImporterError(str(exc)) from None

    def validate(self, path: Path) -> Dict[str, Any]:
        return {"records": sum(1 for _ in self._entries(path)), "format": "har"}

    def stream_events(self, path: Path) -> Iterator[Dict[str, Any]]:
        for index, entry in enumerate(self._entries(path), 1):
            yield {"source_index": index, "event": entry}


class JsonlImporter(Importer):
    descriptor = ImporterDescriptor(
        "jsonl", "1.0.0", "WireScope JSON Lines", (".jsonl", ".ndjson"),
        ("typed_events", "sensor_dependent"),
        ("Visibility is determined by the sensor that produced each event.",),
        MAX_JSONL_BYTES,
    )

    def sniff(self, path: Path, sample: bytes) -> int:
        score = 80 if path.suffix.casefold() in self.descriptor.extensions else 0
        first = next((line.strip() for line in sample.splitlines() if line.strip()), b"")
        return max(score, 40 if first.startswith(b"{") and first.endswith(b"}") else 0)

    def validate(self, path: Path) -> Dict[str, Any]:
        records = sum(1 for _line_number, _value in _iter_jsonl_objects(path))
        return {"records": records, "format": "jsonl"}

    def stream_events(self, path: Path) -> Iterator[Dict[str, Any]]:
        for line_number, value in _iter_jsonl_objects(path):
            yield {"source_index": line_number, "event": value}


# Source-clock numeric bounds are intentionally independent of JSON file limits.
# Decimal arithmetic avoids losing millisecond offsets during addition/cancellation.
_CLOCK_MAX = Decimal("1e20")
_UNIX_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
_CLOCK_NUMBER_RE = re.compile(r"[+-]?[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?\Z")
_RFC3339_RE = re.compile(
    r"(?P<date>[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})"
    r"(?:\.(?P<fraction>[0-9]+))?(?P<zone>Z|[+-][0-9]{2}:[0-9]{2})\Z"
)


def _clock_scalar(value: Any) -> Any:
    # Preserve the source scalar for provenance; never treat bool as a number.
    return value if type(value) in (str, int, float, bool) else None


def _clock_decimal(value: Any) -> Optional[Decimal]:
    if type(value) not in (str, int, float):
        return None
    try:
        text = str(value)
        if len(text) > 64 or _CLOCK_NUMBER_RE.fullmatch(text) is None:
            return None
        value_decimal = Decimal(text)
        if not value_decimal.is_finite() or value_decimal.copy_abs() > _CLOCK_MAX:
            return None
        # Reject pathological exponent sizes; qlog and NetLog timestamps
        # require no sub-nanosecond resolution.
        if value_decimal and value_decimal.adjusted() < -12:
            return None
        return value_decimal
    except (ValueError, DecimalException, OverflowError):
        return None


def _clock_ms(value: Any, unit: str) -> Optional[Decimal]:
    number = _clock_decimal(value)
    if number is None or unit not in ("ms", "us"):
        return None
    # Canonicalize signed zero and extreme zero exponents before arithmetic.
    if not number:
        return Decimal(0)
    return number if unit == "ms" else number / Decimal(1000)


def _clock_json_number(value: Optional[Decimal]) -> Any:
    return float(value) if value is not None else None


def _clock_utc(epoch: datetime, milliseconds: Optional[Decimal]) -> Optional[str]:
    if milliseconds is None:
        return None
    try:
        offset_us = int((milliseconds * 1000).to_integral_value())
        return (epoch + timedelta(microseconds=offset_us)).isoformat(timespec="microseconds")
    except (ValueError, OverflowError):
        return None


# The accepted clock scalars are bounded (64 input characters, adjusted
# exponents -12..20). At 128 digits both the sum and ms-to-us conversion
# are exact until the single final round to the storage resolution.
_NETLOG_CLOCK_CONTEXT = Context(prec=128, rounding=ROUND_HALF_EVEN, Emin=-128, Emax=128, traps=[])


def _netlog_wall_time(ticks: Optional[Decimal], offset: Optional[Decimal]) -> Optional[str]:
    if ticks is None or offset is None:
        return None
    # Do not keep an active localcontext across stream_events' yield.
    with localcontext(_NETLOG_CLOCK_CONTEXT):
        return _clock_utc(_UNIX_EPOCH, ticks + offset)


def _epoch_parts(value: Any) -> Optional[Tuple[datetime, Decimal]]:
    if not isinstance(value, str) or not 11 <= len(value) <= 64:
        return None
    match = _RFC3339_RE.fullmatch(value)
    if match is None:
        return None
    zone = match["zone"]
    # RFC3339 local offset -00:00 means the time zone offset is unknown.
    # Require an explicit known zone and valid hours/minutes.
    if zone != "Z" and (zone == "-00:00" or int(zone[1:3]) > 23 or int(zone[4:6]) > 59):
        return None
    try:
        # Parse the whole second independently. Storing fractional seconds in a
        # datetime here would truncate the epoch before event offsets are added.
        iso = match["date"] + ("+00:00" if zone == "Z" else zone)
        fraction_ms = Decimal("0." + (match["fraction"] or "0") + "e3")
        return datetime.fromisoformat(iso).astimezone(timezone.utc), fraction_ms
    except (ValueError, OverflowError):
        return None


def _qlog_wall_time(epoch_value: Any, milliseconds: Optional[Decimal]) -> Optional[str]:
    parts = _epoch_parts(epoch_value)
    if parts is None or milliseconds is None:
        return None
    second, fractional_ms = parts
    # Round once on the final instant, not first on each input. A whole
    # second has an even number of microseconds, including before 1970.
    # Bounded by 64 characters per epoch/time scalar and a 1e20 ms offset.
    with localcontext() as ctx:
        ctx.prec = 128
        ctx.rounding = ROUND_HALF_EVEN
        return _clock_utc(second, fractional_ms + milliseconds)


def _clock_metadata(
    *, raw: Any, unit: str, source_ms: Optional[Decimal], wall_time: Optional[str],
    normalization: str, clock_type: str, estimated: bool = False,
) -> Dict[str, Any]:
    return {
        "normalization": normalization,
        "clock_type": clock_type,
        "source_time": _clock_scalar(raw),
        "source_unit": unit,
        "source_time_ms": _clock_json_number(source_ms),
        "wall_time_utc": wall_time,
        "timestamp_is_event_time": wall_time is not None,
        "storage_timestamp_basis": (
            "source-wall-clock-estimate" if estimated else "source-wall-clock"
        ) if wall_time is not None else "ingest-time-index-only",
        # Having a source calendar instant does not prove synchronized clocks.
        "cross_sensor_time_comparable": False,
    }


class NetLogImporter(Importer):
    descriptor = ImporterDescriptor(
        "netlog", "1.2.1", "Chromium NetLog", (".netlog", ".json"),
        ("browser_network_events", "dns", "sockets", "tls", "quic"),
        (
            "NetLog describes Chromium, not unrelated processes.",
            "Sensitive headers may be absent or redacted.",
            "TimeTicks are milliseconds; timeTickOffset estimates Unix time and can drift after suspend or clock changes.",
            "Without a usable offset, stored timestamp is an ingest-time index only; source wall time is unknown.",
        ),
        MAX_NETLOG_BYTES,
    )

    def sniff(self, path: Path, sample: bytes) -> int:
        score = 80 if path.suffix.casefold() == ".netlog" else 0
        return max(score, 70 if b'"constants"' in sample and b'"events"' in sample else 0)

    @staticmethod
    def _events(value: Any) -> List[Any]:
        events = value.get("events") if isinstance(value, dict) else None
        if not isinstance(events, list):
            raise ImporterError("Chromium NetLog must contain an events array")
        if len(events) > MAX_NETLOG_EVENTS:
            raise ImporterError(f"NetLog exceeds the {MAX_NETLOG_EVENTS}-event limit")
        return events

    def validate(self, path: Path) -> Dict[str, Any]:
        events = self._events(_bounded_json(path, MAX_NETLOG_BYTES))
        return {"records": len(events), "format": "netlog"}

    def stream_events(self, path: Path) -> Iterator[Dict[str, Any]]:
        value = _bounded_json(path, MAX_NETLOG_BYTES)
        events = self._events(value)
        constants = value.get("constants", {}) if isinstance(value.get("constants"), dict) else {}
        event_types = constants.get("logEventTypes", {}) if isinstance(constants.get("logEventTypes"), dict) else {}
        reverse_types: Dict[str, List[str]] = {}
        for name, code in event_types.items():
            if type(code) in (int, str) and str(code):
                reverse_types.setdefault(str(code), []).append(name)
        # Chromium net/log/net_log_util.cc: Unix milliseconds = TimeTicks ms + timeTickOffset.
        # This is an estimate based on a single clock observation, not synchronization proof.
        offset = _clock_ms(constants.get("timeTickOffset"), "ms")
        for index, event in enumerate(events, 1):
            if not isinstance(event, dict):
                continue
            type_value = event.get("type")
            if type(type_value) in (int, str) and str(type_value):
                raw_code = str(type_value)
                names = reverse_types.get(raw_code, [])
                if len(names) == 1:
                    event_name, type_resolution = names[0], "constant-mapping"
                elif len(names) > 1:
                    # Do not let insertion order select a QUIC/TLS fallback.
                    event_name, type_resolution = (raw_code if raw_code.lstrip("-").isdigit() else "UNKNOWN"), "ambiguous"
                else:
                    event_name, type_resolution = raw_code, "source-value"
            else:
                event_name, type_resolution = "UNKNOWN", "unavailable"
            raw_time = event.get("time")
            ticks = _clock_ms(raw_time, "ms")
            wall_time = _netlog_wall_time(ticks, offset)
            clock = _clock_metadata(
                raw=raw_time, unit="ms", source_ms=ticks, wall_time=wall_time,
                normalization="netlog-tick-offset-estimate" if wall_time else "netlog-unmapped-ticks",
                clock_type="monotonic", estimated=True,
            )
            clock["offset_ms"] = _clock_json_number(offset)
            yield {
                "source_index": index,
                "event": {
                    "type": "netlog_event",
                    "netlog_type": event_name,
                    "netlog_type_resolution": type_resolution,
                    "timestamp": wall_time,
                    "netlog_time": _clock_scalar(raw_time),
                    "clock": clock,
                    "source": event.get("source"),
                    "phase": event.get("phase"),
                    "params": event.get("params", {}),
                },
            }


class QlogImporter(Importer):
    descriptor = ImporterDescriptor(
        "qlog", "1.2.1", "IETF QLOG/QUIC event log", (".qlog",),
        ("quic_events", "transport", "recovery", "http3_when_present"),
        (
            "QLOG describes the instrumented QUIC endpoint, not system-wide process ownership.",
            "TLS secrets and application payloads are not inferred when absent.",
            "Array/object JSON traces preserve source and trace position; their relative clocks are not globally comparable.",
            "Modern system clocks with explicit dated epochs permit calendar conversion; legacy numeric references do not establish wall time.",
            "Trace configuration time_offset is retained as alignment metadata rather than changing event timestamps.",
        ),
        MAX_QLOG_BYTES,
    )

    def sniff(self, path: Path, sample: bytes) -> int:
        score = 80 if path.suffix.casefold() == ".qlog" else 0
        markers = (
            b'"qlog_version"' in sample or b'"qlog_format"' in sample
            or b'"urn:ietf:params:qlog:file:contained"' in sample
        )
        return max(score, 75 if markers and (b'"traces"' in sample or b'"events"' in sample) else 0)

    @staticmethod
    def _traces(value: Any) -> List[Dict[str, Any]]:
        if not isinstance(value, dict):
            raise ImporterError("QLOG root must be an object")
        traces = value.get("traces")
        if "traces" in value and "events" in value:
            raise ImporterError("QLOG input mixes trace and top-level event arrays")
        if not isinstance(traces, list):
            if "traces" in value or not isinstance(value.get("events"), list):
                raise ImporterError("QLOG must contain traces[].events or a top-level events array")
            traces = [value]
        records = 0
        for trace in traces:
            if not isinstance(trace, dict) or not isinstance(trace.get("events"), list):
                raise ImporterError("every QLOG trace must contain an events array")
            records += len(trace["events"])
            if records > MAX_QLOG_EVENTS:
                raise ImporterError(f"QLOG exceeds the {MAX_QLOG_EVENTS}-event limit")
        return traces

    def validate(self, path: Path) -> Dict[str, Any]:
        traces = self._traces(_bounded_json(path, MAX_QLOG_BYTES))
        return {"records": sum(len(trace["events"]) for trace in traces), "format": "qlog"}

    @staticmethod
    def _event_fields(trace: Dict[str, Any]) -> Optional[List[str]]:
        if "event_fields" not in trace:
            return None
        fields = trace["event_fields"]
        if not isinstance(fields, list) or not all(isinstance(field, str) for field in fields):
            raise ImporterError("QLOG event_fields must be an array of names")
        if len(fields) > MAX_QLOG_EVENT_FIELDS:
            raise ImporterError(f"QLOG event_fields exceeds {MAX_QLOG_EVENT_FIELDS} names")
        normalized = [field.casefold() for field in fields]
        if len(set(normalized)) != len(normalized):
            raise ImporterError("QLOG event_fields contains duplicate names")
        return normalized

    def stream_events(self, path: Path) -> Iterator[Dict[str, Any]]:
        value = _bounded_json(path, MAX_QLOG_BYTES)
        traces = self._traces(value)
        modern_file = value.get("file_schema") == "urn:ietf:params:qlog:file:contained"
        source_index = 0
        for trace_index, trace in enumerate(traces, 1):
            common = trace.get("common_fields")
            common = common if isinstance(common, dict) else {}
            config = trace.get("configuration")
            config = config if isinstance(config, dict) else {}
            raw_unit = config.get("time_units", "ms")
            unit = raw_unit if isinstance(raw_unit, str) and raw_unit in ("ms", "us") else "unknown"
            alignment = _clock_ms(config.get("time_offset", 0), unit)
            fields = self._event_fields(trace)
            prior: Optional[Decimal] = None
            prior_basis: Any = None
            for trace_record, raw in enumerate(trace["events"], 1):
                source_index += 1
                if isinstance(raw, list):
                    if fields is not None:
                        if len(fields) != len(raw):
                            prior = None
                            continue
                        entry = dict(zip(fields, raw))
                    elif len(raw) >= 4:
                        entry = dict(zip(("time", "category", "name", "data"), raw[:4]))
                    else:
                        prior = None
                        continue
                elif isinstance(raw, dict):
                    entry = raw
                else:
                    prior = None
                    continue

                # Older drafts used relative_time/delta_time fields; current drafts use
                # time + time_format. Do not select one when multiple time fields disagree.
                time_keys = [key for key in ("time", "relative_time", "delta_time") if key in entry]
                time_key = time_keys[0] if len(time_keys) == 1 else None
                raw_time = entry.get(time_key) if time_key is not None else None
                reference = entry.get("reference_time", common.get("reference_time"))
                modern = isinstance(reference, dict)
                raw_format = entry.get("time_format", common.get("time_format"))
                if raw_format is None:
                    raw_format = (
                        "relative" if time_key == "relative_time" else
                        "delta" if time_key == "delta_time" else
                        "relative_to_epoch" if modern or modern_file else "absolute"
                    )
                fmt = raw_format if isinstance(raw_format, str) and raw_format in (
                    "absolute", "delta", "relative", "relative_to_epoch", "relative_to_previous_event"
                ) else "unknown"
                modern_format = fmt in ("relative_to_epoch", "relative_to_previous_event")
                clock_type = "unknown"
                epoch_value: Any = None
                hint: Any = None
                reference_number: Optional[Decimal] = None
                if modern:
                    raw_type = reference.get("clock_type")
                    clock_type = raw_type if isinstance(raw_type, str) and raw_type in ("system", "monotonic") else "unknown"
                    epoch_value = _clock_scalar(reference.get("epoch"))
                    hint = _clock_scalar(reference.get("wall_clock_time"))
                else:
                    reference_number = _clock_ms(reference, unit)
                # Modern time is defined in ms only. Conflicting metadata is not
                # guessed. Legacy numeric references may be uptime/anonymized values.
                reading = _clock_ms(raw_time, unit) if not modern_format or unit == "ms" else None
                # Scope every delta chain to this trace and reference basis; never
                # resume after an unparseable value except with an absolute reading.
                if modern_format:
                    basis = ("modern", clock_type, epoch_value, unit)
                elif fmt == "relative" and reference_number is None:
                    basis = ("legacy-relative-unanchored", unit)
                else:
                    basis = ("legacy", unit, reference_number)
                accumulated = None
                compatible = (
                    time_key is not None and fmt != "unknown"
                    and not ((modern or modern_file) and not modern_format)
                    and not (time_key == "relative_time" and fmt != "relative")
                    and not (time_key == "delta_time" and fmt != "delta")
                )
                if reading is not None and compatible:
                    if fmt in ("delta", "relative_to_previous_event"):
                        if trace_record == 1:
                            accumulated = reading
                        elif prior is not None and prior_basis == basis:
                            accumulated = prior + reading
                    elif fmt == "relative" and reference_number is not None:
                        accumulated = reference_number + reading
                    else:
                        accumulated = reading
                if accumulated is not None and abs(accumulated) > _CLOCK_MAX:
                    accumulated = None
                prior, prior_basis = accumulated, basis
                # IETF draft-ietf-quic-qlog-main-schema-16 §§8.1,8.4:
                # only a system clock with an explicit
                # RFC3339 epoch allows calendar conversion. A monotonic wall-time
                # hint, an old numeric reference, and clock magnitude are insufficient.
                wall_time = (_qlog_wall_time(epoch_value, accumulated)
                             if modern_format and clock_type == "system" else None)
                clock = _clock_metadata(
                    raw=raw_time, unit=unit, source_ms=accumulated, wall_time=wall_time,
                    normalization="qlog-system-epoch" if wall_time else (
                        "qlog-trace-clock-unmapped" if accumulated is not None else "qlog-time-unavailable"
                    ),
                    clock_type=clock_type,
                )
                clock.update(
                    trace_index=trace_index, trace_record=trace_record, time_format=fmt,
                    reference_epoch=epoch_value,
                    reference_wall_clock_hint=hint,
                    reference_time_ms=_clock_json_number(reference_number),
                    alignment_offset_ms=_clock_json_number(alignment),
                    alignment_offset_applied=False,
                )
                # Respect old positional event_fields and modern named events.
                raw_name = str(entry.get("name") or entry.get("event") or entry.get("event_type") or "unknown:event")
                category, separator, name = raw_name.partition(":")
                if not separator:
                    name = category
                    category = str(entry.get("category") or "unknown")
                raw_data = entry.get("data", {})
                data = raw_data if isinstance(raw_data, dict) else {"value": raw_data}
                event_name = f"{category}:{name}".casefold()
                if "connection_closed" in event_name or "connection_state_updated" in event_name:
                    event_type = "network.quic.connection"
                elif "packet_lost" in event_name or "loss_timer" in event_name:
                    event_type = "network.quic.loss"
                elif "packet" in event_name:
                    event_type = "network.quic.packet"
                elif "http" in event_name:
                    event_type = "network.quic.http3"
                else:
                    event_type = "network.quic.observed"
                yield {
                    "source_index": source_index,
                    "event": {
                        "type": event_type,
                        "timestamp": wall_time,
                        "clock": clock,
                        "qlog_time": _clock_scalar(raw_time),
                        "qlog_category": category,
                        "qlog_name": name,
                        "packet_owner": None,
                        "data": data,
                    },
                }


_ZEEK_KNOWN_KINDS = frozenset({"conn", "dns", "http", "ssl", "tls"})
_KIND_COUNT_BASIS = "recognized-types-or-other-v1"


class ZeekJsonImporter(Importer):
    descriptor = ImporterDescriptor(
        "zeek-json", "1.1.0", "Zeek JSON logs", (".zeek", ".zeek.jsonl", ".log"),
        ("network_metadata", "connections", "dns", "tls", "http_when_present"),
        (
            "Process ownership is unavailable unless a separate sensor supplies it.",
            "Encrypted payloads and fields absent from the selected Zeek logs are not inferred.",
        ),
        MAX_ZEEK_BYTES,
    )

    def sniff(self, path: Path, sample: bytes) -> int:
        name = path.name.casefold()
        score = 80 if name.endswith((".zeek", ".zeek.jsonl")) else 0
        markers = (b'"id.orig_h"', b'"id.resp_h"', b'"uid"')
        return max(score, 70 if sum(marker in sample for marker in markers) >= 2 else 0)

    @staticmethod
    def _records(path: Path) -> Iterator[Tuple[int, Dict[str, Any]]]:
        info = _regular(path)
        if info.st_size > MAX_ZEEK_BYTES:
            raise ImporterError(f"Zeek JSON exceeds the {MAX_ZEEK_BYTES}-byte limit")
        count = 0
        for line_number, value in _iter_jsonl_objects(path, maximum_bytes=MAX_ZEEK_BYTES):
            count += 1
            if count > MAX_ZEEK_EVENTS:
                raise ImporterError(f"Zeek JSON exceeds the {MAX_ZEEK_EVENTS}-event limit")
            yield line_number, value

    @staticmethod
    def _kind(value: Dict[str, Any]) -> str:
        explicit = str(value.get("_path") or value.get("path") or value.get("@path") or "").casefold()
        if explicit:
            return explicit.rsplit("/", 1)[-1].removesuffix(".log")
        if "query" in value and ("answers" in value or "qtype_name" in value):
            return "dns"
        if "server_name" in value or "version" in value and "cipher" in value:
            return "ssl"
        if "method" in value and ("host" in value or "uri" in value):
            return "http"
        if "id.orig_h" in value and "id.resp_h" in value:
            return "conn"
        return "event"

    def validate(self, path: Path) -> Dict[str, Any]:
        kinds: Dict[str, int] = {}
        records = 0
        for _line, value in self._records(path):
            records += 1
            kind = self._kind(value)
            # Aggregate metadata must not retain arbitrary source-controlled labels.
            bucket = kind if kind in _ZEEK_KNOWN_KINDS else "other"
            kinds[bucket] = kinds.get(bucket, 0) + 1
        return {"records": records, "format": "zeek-json", "kind_count_basis": _KIND_COUNT_BASIS,
                "log_types": dict(sorted(kinds.items()))}

    def stream_events(self, path: Path) -> Iterator[Dict[str, Any]]:
        for line_number, value in self._records(path):
            kind = self._kind(value)
            timestamp = value.get("ts")
            uid = value.get("uid")
            if kind == "dns":
                event: Dict[str, Any] = {
                    "type": "dns_packet",
                    "timestamp": timestamp,
                    "transaction_id": value.get("trans_id") or uid or line_number,
                    "domain": value.get("query"),
                    "query_type": value.get("qtype_name") or value.get("qtype"),
                    "answers": value.get("answers") or [],
                    "rcode": value.get("rcode_name") or value.get("rcode"),
                    "zeek": value,
                }
            elif kind == "conn":
                event = {
                    "type": "network.zeek.connection",
                    "timestamp": timestamp,
                    "connection_id": uid,
                    "origin": {"host": value.get("id.orig_h"), "port": value.get("id.orig_p")},
                    "remote": {"host": value.get("id.resp_h"), "port": value.get("id.resp_p")},
                    "protocol": value.get("proto"),
                    "service": value.get("service"),
                    "state": value.get("conn_state"),
                    "duration": value.get("duration"),
                    "bytes": {"origin": value.get("orig_bytes"), "response": value.get("resp_bytes")},
                    "zeek": value,
                }
            elif kind in ("ssl", "tls"):
                event = {
                    "type": "tls.observed",
                    "timestamp": timestamp,
                    "connection_id": uid,
                    "server_name": value.get("server_name"),
                    "version": value.get("version"),
                    "cipher": value.get("cipher"),
                    "alpn": value.get("next_protocol") or value.get("alpn"),
                    "established": value.get("established"),
                    "zeek": value,
                }
            elif kind == "http":
                host = str(value.get("host") or "")
                uri = str(value.get("uri") or "/")
                scheme = "https" if value.get("ssl") else "http"
                event = {
                    "type": "imported_request",
                    "timestamp": timestamp,
                    "connection_id": uid,
                    "id": f"{uid or 'unknown'}:http:{line_number}",
                    "method": value.get("method"),
                    "url": f"{scheme}://{host}{uri}" if host else uri,
                    "domain": host or None,
                    "remote_ip": value.get("id.resp_h"),
                    "remote_port": value.get("id.resp_p"),
                    "protocol": value.get("version"),
                    "status": value.get("status_code"),
                    "user_agent": value.get("user_agent"),
                    "zeek": value,
                }
            else:
                event = {"type": "network.zeek.observed", "timestamp": timestamp, "zeek_kind": kind, "zeek": value}
            yield {"source_index": line_number, "event": event}


def _source_id(value: Any) -> Any:
    return value if (type(value) is int and value >= 0) or (isinstance(value, str) and value.strip()) else None


def _source_text(value: Any) -> Optional[str]:
    return value if isinstance(value, str) and value.strip() else None


def _source_port(value: Any) -> Optional[int]:
    return value if type(value) is int and 0 <= value <= 65535 else None


def _dns_name(value: Any) -> Optional[str]:
    name = _source_text(value)
    if name is None or any(char.isspace() or ord(char) < 32 for char in name):
        return None
    normal = name[:-1] if name.endswith(".") else name
    if not normal or normal.startswith(".") or normal.endswith(".") or ".." in normal:
        return None
    return normal


def _suricata_dns_projection(dns: Dict[str, Any]) -> Dict[str, Any]:
    """Project a single observed query and only explicit same-owner A/AAAA data.

    Suricata EVE v3 logs a queries array (v2 used rrname/rrtype). Keep the
    original EVE message separately: multiple questions, CNAME chains,
    grouped answers and different answer owners cannot be assigned to one
    query by choosing the first value.
    """
    raw_queries = dns.get("queries")
    legacy_query = dns.get("query")
    malformed = False
    queries: List[Dict[str, Any]] = []
    if raw_queries is not None or isinstance(legacy_query, list):
        if raw_queries is None:
            raw_queries = legacy_query
        elif isinstance(legacy_query, list) or dns.get("rrname") is not None:
            malformed = True  # conflicting alternative question representations
        if isinstance(raw_queries, list):
            for row in raw_queries:
                if isinstance(row, dict) and (name := _dns_name(row.get("rrname"))) is not None:
                    queries.append({"rrname": name, "rrtype": _source_text(row.get("rrtype"))})
                else:
                    malformed = True
        else:
            malformed = True
    else:
        rrname = _dns_name(dns.get("rrname"))
        query_name = _dns_name(legacy_query)
        if rrname and query_name and rrname.casefold() != query_name.casefold():
            malformed = True
        if rrname or query_name:
            queries.append({"rrname": rrname or query_name,
                            "rrtype": _source_text(dns.get("rrtype"))})
    names = {row["rrname"].casefold() for row in queries}
    domain = queries[0]["rrname"] if len(names) == 1 and not malformed else None
    types = {row["rrtype"] for row in queries if row["rrtype"] is not None}
    query_type = next(iter(types)) if domain is not None and len(types) == 1 else None
    answers_value = dns.get("answers")
    answer_rows: List[Any] = []
    if isinstance(answers_value, list):
        answer_rows = answers_value
    elif answers_value is not None:
        # Keep malformed/unsupported answer representations in the raw event,
        # not as an address shared by unrelated questions.
        answer_rows = [answers_value]
    elif "rdata" in dns:
        # Old EVE format can report one answer directly.
        values = dns["rdata"] if isinstance(dns["rdata"], list) else [dns["rdata"]]
        answer_rows = [
            {"rrname": dns.get("rrname"), "rrtype": dns.get("rrtype"),
             "rdata": value, "ttl": dns.get("ttl")} for value in values
        ]
    associated = []
    message_type = (_source_text(dns.get("type")) or "").casefold()
    rcode = (_source_text(dns.get("rcode")) or "").casefold()
    answer_message = message_type not in ("query", "request") and rcode in ("", "noerror")
    if domain is not None and answer_message:
        for answer in answer_rows:
            if not isinstance(answer, dict):
                continue
            owner = _dns_name(answer.get("rrname"))
            rrtype = (_source_text(answer.get("rrtype")) or "").upper()
            rdata = _source_text(answer.get("rdata"))
            if not owner or owner.casefold() != domain.casefold() or rrtype not in ("A", "AAAA") or rdata is None:
                continue
            try:
                address = ipaddress.ip_address(rdata)
            except ValueError:
                continue
            if (rrtype == "A" and address.version != 4) or (rrtype == "AAAA" and address.version != 6):
                continue
            ttl = answer.get("ttl")
            associated.append({
                "rrname": owner, "rrtype": rrtype, "address": str(address),
                "ttl": ttl if type(ttl) is int and 0 <= ttl <= 0xFFFFFFFF else None,
            })
    return {
        "domain": domain, "query_type": query_type, "dns_queries": queries,
        "answers": associated,
        "answer_association": {
            "basis": "single-explicit-query-same-owner-address-only",
            "query_status": ("single-name" if domain is not None else
                             ("ambiguous-or-malformed" if malformed or queries else "unavailable")),
            "reported_answer_rows": len(answer_rows),
            "associated_address_rows": len(associated),
            "not_associated_rows": len(answer_rows) - len(associated),
            "grouped_answers_present": "grouped" in dns,
            "answer_message_eligible": answer_message,
        },
    }


_EVE_STRUCTURED_KINDS = frozenset({"dns", "tls", "ssl", "http", "alert", "flow", "netflow"})


def _eve_component(value: Dict[str, Any], kind: str, line_number: int) -> Optional[Dict[str, Any]]:
    if kind not in _EVE_STRUCTURED_KINDS:
        return None
    key = "tls" if kind == "ssl" and "tls" in value else kind
    if key not in value:
        return None  # partial sensor metadata is still an observation
    component = value[key]
    if not isinstance(component, dict):
        raise ImporterError(f"Suricata EVE record {line_number} has a non-object event component")
    return component


class SuricataEveImporter(Importer):
    descriptor = ImporterDescriptor(
        "suricata-eve", "1.2.0", "Suricata EVE JSON", (".eve.json", ".eve.jsonl"),
        ("network_metadata", "flows", "dns", "tls", "http", "ids_alerts"),
        (
            "EVE flow metadata does not identify the owning local process.",
            "An IDS alert is an observed engine result, not independent proof of malicious intent.",
            "Encrypted payloads and fields absent from EVE are not inferred.",
            "DNS v2/v3 address associations require a single query name and matching explicit answer owner/type.",
            "Grouped, CNAME-linked, multiple-question or otherwise ambiguous answers remain source observations, not guessed domain/IP associations.",
        ),
        MAX_EVE_BYTES,
    )

    def sniff(self, path: Path, sample: bytes) -> int:
        name = path.name.casefold()
        score = 85 if name.endswith((".eve.json", ".eve.jsonl")) else 0
        markers = (b'"event_type"', b'"flow_id"', b'"src_ip"', b'"dest_ip"')
        return max(score, 72 if sum(marker in sample for marker in markers) >= 3 else 0)

    @staticmethod
    def _records(path: Path) -> Iterator[Tuple[int, Dict[str, Any]]]:
        info = _regular(path)
        if info.st_size > MAX_EVE_BYTES:
            raise ImporterError(f"Suricata EVE exceeds the {MAX_EVE_BYTES}-byte limit")
        count = 0
        for line_number, value in _iter_jsonl_objects(path, maximum_bytes=MAX_EVE_BYTES):
            count += 1
            if count > MAX_EVE_EVENTS:
                raise ImporterError(f"Suricata EVE exceeds the {MAX_EVE_EVENTS}-event limit")
            event_type = value.get("event_type")
            if not isinstance(event_type, str) or not event_type.strip():
                raise ImporterError(f"Suricata EVE record {line_number} has no event_type")
            _eve_component(value, event_type.casefold(), line_number)
            yield line_number, value

    def validate(self, path: Path) -> Dict[str, Any]:
        kinds: Dict[str, int] = {}
        records = 0
        for _line, value in self._records(path):
            records += 1
            kind = str(value["event_type"]).casefold()
            # Aggregate metadata must not retain arbitrary source-controlled labels.
            bucket = kind if kind in _EVE_STRUCTURED_KINDS else "other"
            kinds[bucket] = kinds.get(bucket, 0) + 1
        return {"records": records, "format": "suricata-eve", "kind_count_basis": _KIND_COUNT_BASIS,
                "event_types": dict(sorted(kinds.items()))}

    def stream_events(self, path: Path) -> Iterator[Dict[str, Any]]:
        for line_number, value in self._records(path):
            kind = str(value["event_type"]).casefold()
            timestamp = value.get("timestamp")
            flow_id = _source_id(value.get("flow_id"))
            remote = {"host": _source_text(value.get("dest_ip")), "port": _source_port(value.get("dest_port"))}
            component = _eve_component(value, kind, line_number)
            if not component and kind in ("dns", "tls", "ssl", "http", "alert"):
                # The engine reported a kind, but no details are available for
                # a typed projection. Preserve that record instead of making up
                # a request URL, DNS name or alert signature.
                event: Dict[str, Any] = {
                    "type": "network.suricata.observed", "timestamp": timestamp,
                    "suricata_kind": kind, "projection_status": "component-unavailable",
                    "connection_id": flow_id, "suricata": value,
                }
            elif kind == "dns":
                dns = component or {}
                dns_id = _source_id(dns.get("id"))
                event = {
                    "type": "dns_packet", "timestamp": timestamp,
                    "transaction_id": dns_id if dns_id is not None else (flow_id if flow_id is not None else line_number),
                    "connection_id": flow_id, **_suricata_dns_projection(dns),
                    "dns_message_type": _source_text(dns.get("type")),
                    "rcode": _source_text(dns.get("rcode")),
                    "suricata": value,
                }
            elif kind in ("tls", "ssl"):
                tls = component or {}
                event = {
                    "type": "tls.observed", "timestamp": timestamp, "connection_id": flow_id,
                    "remote": remote, "server_name": tls.get("sni"), "version": tls.get("version"),
                    "subject": tls.get("subject"), "issuer": tls.get("issuerdn"),
                    "fingerprint": tls.get("fingerprint"), "suricata": value,
                }
            elif kind == "http":
                http = component or {}
                host = _source_text(http.get("hostname"))
                url = _source_text(http.get("url"))
                event = {
                    "type": "imported_request", "timestamp": timestamp,
                    "id": f"{flow_id if flow_id is not None else 'unknown'}:http:{line_number}", "connection_id": flow_id,
                    "method": _source_text(http.get("http_method")),
                    "url": f"http://{host}{url}" if host and url and url.startswith("/") else url, "domain": host,
                    "remote_ip": remote["host"], "remote_port": remote["port"],
                    "protocol": http.get("protocol"), "status": http.get("status"),
                    "user_agent": http.get("http_user_agent"), "suricata": value,
                }
            elif kind == "alert":
                alert = component or {}
                event = {
                    "type": "security.alert", "timestamp": timestamp, "connection_id": flow_id,
                    "signature_id": alert.get("signature_id"), "signature": alert.get("signature"),
                    "category": alert.get("category"), "severity": alert.get("severity"),
                    "action": alert.get("action"), "remote": remote, "suricata": value,
                }
            else:
                flow = component or {}
                event = {
                    "type": "network.suricata.flow" if kind in ("flow", "netflow") else "network.suricata.observed",
                    "timestamp": timestamp, "connection_id": flow_id, "remote": remote,
                    "protocol": value.get("proto"), "application_protocol": value.get("app_proto"),
                    "state": flow.get("state"),
                    "suricata_kind": kind, "suricata": value,
                }
            yield {"source_index": line_number, "event": event}


class PacketImportLimit(ImporterError):
    """A native packet decoder hit a file or frame budget before proceeding."""

    def __init__(self, code: str, message: str):
        self.code = code
        super().__init__(message)


class PcapImporter(Importer):
    descriptor = ImporterDescriptor(
        "pcap", "2.1.0", "Offline Ethernet packet capture", (".pcap", ".pcapng", ".cap"),
        ("packets", "endpoints", "plaintext_dns_single_question"),
        (
            "Process ownership and application identity are unavailable.",
            "Offline classic PCAP 2.4 with unflagged Ethernet link type 1 only.",
            "PCAPNG 1.0: one section, Ethernet interfaces, enhanced packet blocks, decimal µs/ns; unsupported blocks/options fail closed.",
            "TCP/UDP headers are metadata, not payload inspection; TLS, DoH and DoT are not decoded.",
            "Fragmented/unsupported packets and truncated capture records are retained with unavailable metadata.",
            "Capture timestamps are not proof of synchronization with another source.",
        ),
        MAX_PCAP_BYTES,
    )

    def __init__(self, *, byte_limit: Optional[int] = None, frame_limit: Optional[int] = None):
        self.byte_limit = byte_limit
        self.frame_limit = frame_limit

    def _caps(self, size: int) -> Tuple[int, int]:
        byte_limit = MAX_PCAP_BYTES if self.byte_limit is None else min(self.byte_limit, MAX_PCAP_BYTES)
        frame_limit = MAX_PCAP_PACKETS if self.frame_limit is None else min(self.frame_limit, MAX_PCAP_PACKETS)
        if size > byte_limit:
            raise PacketImportLimit("source-limit", f"PCAP exceeds the {byte_limit}-byte limit")
        return byte_limit, frame_limit

    def sniff(self, path: Path, sample: bytes) -> int:
        from .pcap import PCAP_MAGICS, PCAPNG_MAGIC
        score = 80 if path.suffix.casefold() in self.descriptor.extensions else 0
        magic = sample[:4]
        return max(score, 90 if magic in PCAP_MAGICS or magic == PCAPNG_MAGIC else 0)

    def validate(self, path: Path) -> Dict[str, Any]:
        from .pcap import PcapFormatError, PcapRecordLimit, UnsupportedPcapFeature, read_header, records
        from .pcapng import CaptureReader, is_pcapng
        try:
            with _opened_regular(path) as (stream, info):
                byte_limit, frame_limit = self._caps(info.st_size)
                if is_pcapng(stream):
                    reader = CaptureReader(stream, info.st_size, byte_limit)
                    count = truncated = 0
                    for block in reader.packets(frame_limit, MAX_PCAP_SECONDS):
                        count += 1
                        truncated += int(block.record.captured_length < block.record.original_length)
                    return reader.summary(count, truncated)
                header = read_header(stream, info.st_size, byte_limit)
                count = truncated = 0
                for record in records(stream, header, info.st_size, frame_limit, MAX_PCAP_SECONDS):
                    count += 1
                    truncated += int(record.captured_length < record.original_length)
                return {
                    "records": count, "format": "pcap", "container": "classic-pcap-2.4",
                    "link_type": "ethernet", "timestamp_precision": header.precision,
                    "byte_order": "little" if header.byte_order == "<" else "big",
                    "snaplen": header.snaplen, "capture_truncated_records": truncated,
                    "decoder": "native-offline-metadata",
                }
        except UnsupportedPcapFeature as exc:
            raise UnsupportedImporterFeature(str(exc)) from None
        except PcapRecordLimit as exc:
            raise PacketImportLimit("frame-limit", str(exc)) from None
        except PcapFormatError as exc:
            raise ImporterError(str(exc)) from None

    def stream_events(self, path: Path) -> Iterator[Dict[str, Any]]:
        from .pcap import PcapFormatError, PcapRecordLimit, UnsupportedPcapFeature, read_header, records, decode_record
        from .pcapng import CaptureReader, is_pcapng
        try:
            with _opened_regular(path) as (stream, info):
                byte_limit, frame_limit = self._caps(info.st_size)
                if is_pcapng(stream):
                    reader = CaptureReader(stream, info.st_size, byte_limit)
                    for index, block in enumerate(reader.packets(frame_limit, MAX_PCAP_SECONDS), 1):
                        event = decode_record(block.header, block.record)
                        event.update(pcap_container="pcapng-1.0", pcapng_section_index=0,
                                     pcapng_interface_id=block.interface_id, pcapng_block_index=block.block_index)
                        yield {"source_index": index, "event": event}
                    return
                header = read_header(stream, info.st_size, byte_limit)
                for index, record in enumerate(
                    records(stream, header, info.st_size, frame_limit, MAX_PCAP_SECONDS), 1
                ):
                    yield {"source_index": index, "event": decode_record(header, record)}
        except UnsupportedPcapFeature as exc:
            raise UnsupportedImporterFeature(str(exc)) from None
        except PcapRecordLimit as exc:
            raise PacketImportLimit("frame-limit", str(exc)) from None
        except PcapFormatError as exc:
            raise ImporterError(str(exc)) from None


IMPORTERS: Dict[str, Importer] = {
    importer.descriptor.id: importer
    for importer in (
        HarImporter(), JsonlImporter(), NetLogImporter(), QlogImporter(), ZeekJsonImporter(),
        SuricataEveImporter(), PcapImporter()
    )
}


def list_importers() -> List[Dict[str, Any]]:
    return [IMPORTERS[key].descriptor.to_dict() for key in sorted(IMPORTERS)]


def show_importer(identifier: str) -> Dict[str, Any]:
    importer = IMPORTERS.get(identifier)
    if importer is None:
        raise ImporterError(f"unknown importer: {identifier}")
    return importer.descriptor.to_dict()


def get_importer(identifier: str) -> Importer:
    importer = IMPORTERS.get(identifier)
    if importer is None:
        raise ImporterError(f"unknown importer: {identifier}")
    return importer


def detect_importer(path: str) -> Importer:
    source = Path(os.path.abspath(str(Path(path).expanduser())))
    with _opened_regular(source) as (stream, info):
        sample = stream.read(min(64 * 1024, info.st_size))
    scored = sorted(
        ((importer.sniff(source, sample), identifier, importer) for identifier, importer in IMPORTERS.items()),
        key=lambda item: (-item[0], item[1]),
    )
    if not scored or scored[0][0] <= 0:
        raise ImporterError("input format was not recognized; pass --format explicitly")
    tied = [item for item in scored if item[0] == scored[0][0]]
    if len(tied) > 1:
        raise ImporterError(
            "input format is ambiguous between " + ", ".join(item[1] for item in tied) + "; pass --format"
        )
    return scored[0][2]
