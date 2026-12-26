from __future__ import annotations

import ast
import base64
import binascii
import hashlib
import heapq
import json
import math
import re
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from fnmatch import fnmatchcase
from typing import Any, Callable, Dict, Generator, Iterator, List, Optional, Sequence, Tuple

from .session import MAX_GRAPH_SECONDS, SessionError, SessionStore, _load_json, confidence_band


QUERY_RESULT_SCHEMA_VERSION = 1
MAX_QUERY_CHARS = 32_768
MAX_QUERY_TOKENS = 2_048
MAX_QUERY_DEPTH = 32
MAX_QUERY_SCAN = 50_000
MAX_QUERY_RESULTS = 10_000
DEFAULT_QUERY_RESULT_BYTES = 16 * 1024 * 1024
MAX_QUERY_RESULT_BYTES = 64 * 1024 * 1024
DEFAULT_QUERY_SECONDS = 2.0
MAX_QUERY_SECONDS = 30.0
MAX_TRAVERSE_DEPTH = 8
MAX_PAGE_CURSOR_CHARS = 32_768
PAGE_CURSOR_VERSION = 1


class QueryError(ValueError):
    """Raised when the bounded data-only query language is invalid."""


@dataclass(frozen=True)
class Token:
    value: str
    quoted: bool = False


_TOKEN = re.compile(
    r"\s+|!=|<=|>=|=|<|>|\(|\)|\[|\]|,|"
    r"\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|"
    r"[A-Za-z0-9_.*:/+@%-]+"
)
_NUMBER = re.compile(r"^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?$")
_SUFFIXES = {"since", "until", "order", "limit", "traverse"}
_SOURCES = {"events", "entities", "relations", "findings"}


def _tokenize(text: str) -> List[Token]:
    if not isinstance(text, str) or not text.strip():
        raise QueryError("query must be a non-empty string")
    if len(text) > MAX_QUERY_CHARS:
        raise QueryError(f"query exceeds {MAX_QUERY_CHARS} characters")
    result: List[Token] = []
    position = 0
    for match in _TOKEN.finditer(text):
        if match.start() != position:
            raise QueryError(f"invalid query token near character {position + 1}")
        position = match.end()
        raw = match.group(0)
        if raw.isspace():
            continue
        if raw[:1] in ('"', "'"):
            try:
                decoded = json.loads(raw) if raw.startswith('"') else ast.literal_eval(raw)
            except (ValueError, SyntaxError, UnicodeError) as exc:
                raise QueryError("invalid quoted query value") from exc
            result.append(Token(str(decoded), True))
        else:
            result.append(Token(raw))
        if len(result) > MAX_QUERY_TOKENS:
            raise QueryError(f"query exceeds {MAX_QUERY_TOKENS} tokens")
    if position != len(text):
        raise QueryError(f"invalid query token near character {position + 1}")
    return result


def _literal(token: Token) -> Any:
    if token.quoted:
        return token.value
    folded = token.value.casefold()
    if folded == "true":
        return True
    if folded == "false":
        return False
    if folded == "null":
        return None
    if _NUMBER.fullmatch(token.value):
        try:
            value = float(token.value) if "." in token.value else int(token.value)
        except (ValueError, OverflowError) as exc:
            raise QueryError("invalid numeric query value") from exc
        if isinstance(value, float) and not math.isfinite(value):
            raise QueryError("query numbers must be finite")
        return value
    return token.value


class _Parser:
    def __init__(self, tokens: Sequence[Token]) -> None:
        self.tokens = list(tokens)
        self.index = 0

    def peek(self) -> Optional[Token]:
        return self.tokens[self.index] if self.index < len(self.tokens) else None

    def take(self) -> Token:
        token = self.peek()
        if token is None:
            raise QueryError("query ended unexpectedly")
        self.index += 1
        return token

    def keyword(self, value: str) -> bool:
        token = self.peek()
        return bool(token and not token.quoted and token.value.casefold() == value)

    def accept(self, value: str) -> bool:
        token = self.peek()
        if self.keyword(value) or (token is not None and token.value == value):
            self.index += 1
            return True
        return False

    def expression(self, depth: int = 0) -> Dict[str, Any]:
        if depth > MAX_QUERY_DEPTH:
            raise QueryError(f"query expression exceeds depth {MAX_QUERY_DEPTH}")
        node = self.and_expression(depth + 1)
        while self.accept("or"):
            node = {"op": "or", "left": node, "right": self.and_expression(depth + 1)}
        return node

    def and_expression(self, depth: int) -> Dict[str, Any]:
        node = self.not_expression(depth + 1)
        while self.accept("and"):
            node = {"op": "and", "left": node, "right": self.not_expression(depth + 1)}
        return node

    def not_expression(self, depth: int) -> Dict[str, Any]:
        if self.accept("not"):
            return {"op": "not", "value": self.not_expression(depth + 1)}
        if self.accept("("):
            node = self.expression(depth + 1)
            if not self.accept(")"):
                raise QueryError("query expression is missing a closing parenthesis")
            return node
        return self.predicate()

    def predicate(self) -> Dict[str, Any]:
        if self.accept("exists"):
            field = self.take().value
            return {"op": "exists", "field": field}
        field_token = self.take()
        if field_token.quoted or field_token.value in ("(", ")", "[", "]", ","):
            raise QueryError("query predicate requires a field name")
        field = field_token.value
        if self.accept("exists"):
            return {"op": "exists", "field": field}
        operator = self.take().value.casefold()
        if operator not in ("=", "!=", "<", "<=", ">", ">=", "in", "contains", "glob"):
            raise QueryError(f"unsupported query operator: {operator}")
        if operator == "in":
            opener = self.take().value
            closer = ")" if opener == "(" else "]" if opener == "[" else ""
            if not closer:
                raise QueryError("in requires a parenthesized or bracketed value list")
            values: List[Any] = []
            token = self.peek()
            if token is not None and token.value != closer:
                while True:
                    values.append(_literal(self.take()))
                    if not self.accept(","):
                        break
            if not self.accept(closer):
                raise QueryError("in value list is missing its closing delimiter")
            if not values:
                raise QueryError("in value list must not be empty")
            return {"op": "in", "field": field, "value": values}
        return {"op": operator, "field": field, "value": _literal(self.take())}


def parse_query(text: str) -> Dict[str, Any]:
    tokens = _tokenize(text)
    parser = _Parser(tokens)
    source = parser.take().value.casefold()
    if source not in _SOURCES:
        raise QueryError(f"query source must be one of: {', '.join(sorted(_SOURCES))}")
    expression = None
    if parser.accept("where"):
        expression = parser.expression()
    since = until = None
    order_field: Optional[str] = None
    order_direction = "asc"
    limit = 100
    traverse = None
    seen = set()
    while parser.peek() is not None:
        keyword = parser.take().value.casefold()
        if keyword not in _SUFFIXES:
            raise QueryError(f"unexpected query clause: {keyword}")
        if keyword in seen:
            raise QueryError(f"duplicate query clause: {keyword}")
        seen.add(keyword)
        if keyword == "since":
            since = _literal(parser.take())
        elif keyword == "until":
            until = _literal(parser.take())
        elif keyword == "order":
            if not parser.accept("by"):
                raise QueryError("order clause must use 'order by FIELD'")
            order_field = parser.take().value
            if parser.keyword("asc") or parser.keyword("desc"):
                order_direction = parser.take().value.casefold()
        elif keyword == "limit":
            raw = _literal(parser.take())
            if not isinstance(raw, int) or isinstance(raw, bool) or not 1 <= raw <= MAX_QUERY_RESULTS:
                raise QueryError(f"query limit must be between 1 and {MAX_QUERY_RESULTS}")
            limit = raw
        elif keyword == "traverse":
            raw = _literal(parser.take())
            if source != "entities":
                raise QueryError("traverse is available only for entity queries")
            if not isinstance(raw, int) or isinstance(raw, bool) or not 1 <= raw <= MAX_TRAVERSE_DEPTH:
                raise QueryError(f"traverse depth must be between 1 and {MAX_TRAVERSE_DEPTH}")
            traverse = raw
    return {
        "source": source,
        "where": expression,
        "since": since,
        "until": until,
        "order_by": order_field,
        "order": order_direction,
        "limit": limit,
        "traverse": traverse,
    }


def _resolve(value: Any, field: str) -> Any:
    current = value
    for component in field.split("."):
        if isinstance(current, dict) and component in current:
            current = current[component]
        else:
            return None
    return current


def _equal(first: Any, second: Any) -> bool:
    if isinstance(first, bool) or isinstance(second, bool):
        return type(first) is type(second) and first == second
    if isinstance(first, (int, float)) and isinstance(second, (int, float)):
        return float(first) == float(second)
    return type(first) is type(second) and first == second


def _compile_string_sets(node: Optional[Dict[str, Any]], event_source: bool) -> None:
    """Index long string-only IN predicates once; never change public parse output.

    Parsed literals and decoded SQLite/JSON strings have exact type str.
    Do not merge numbers with booleans or change semantic clock membership.
    All storage is per query and bounded by MAX_QUERY_TOKENS.
    """
    stack = [node] if node else []
    while stack:
        item = stack.pop()
        op = item["op"]
        if op in ("and", "or"):
            stack.extend((item["left"], item["right"]))
        elif op == "not":
            stack.append(item["value"])
        elif (op == "in" and len(item["value"]) >= 8
              and not (event_source and item["field"] in ("timestamp", "event_time_utc"))
              and all(type(value) is str for value in item["value"])):
            item["_string_set"] = frozenset(item["value"])


def _matches(
    node: Optional[Dict[str, Any]], row: Dict[str, Any], *,
    event_time: bool = False, observed: Optional[datetime] = None,
) -> bool:
    if node is None:
        return True
    operator = node["op"]
    if operator == "and":
        return _matches(node["left"], row, event_time=event_time, observed=observed) and _matches(
            node["right"], row, event_time=event_time, observed=observed)
    if operator == "or":
        return _matches(node["left"], row, event_time=event_time, observed=observed) or _matches(
            node["right"], row, event_time=event_time, observed=observed)
    if operator == "not":
        return not _matches(node["value"], row, event_time=event_time, observed=observed)
    actual = _resolve(row, node["field"])
    if operator == "exists":
        return actual is not None
    expected = node["value"]
    if event_time and node["field"] in ("timestamp", "event_time_utc"):
        if operator == "in":
            # The query-local set contains only valid UTC instants. Unknown
            # time matches a literal null, never an invalid timestamp literal.
            if "_clock_in" in node:
                allow_null, instants = node["_clock_in"]
                return allow_null if actual is None else observed is not None and observed in instants

            # Private matcher calls on a noncompiled AST keep the same behavior.
            left = _source_instant(actual)
            def equal_time(value: Any) -> bool:
                if value is None:
                    return actual is None
                right = _instant(value)
                return left is not None and right is not None and left == right
            return any(equal_time(value) for value in expected)
        if operator in ("=", "!=", "<", "<=", ">", ">="):
            if "_clock_literal" in node:
                left, right = observed, node["_clock_literal"]
            else:
                left, right = _source_instant(actual), _instant(expected)
            if operator == "=":
                return actual is None if expected is None else left is not None and right is not None and left == right
            if operator == "!=":
                if expected is None:
                    return actual is not None
                return actual is not None and right is not None and (left is None or left != right)
            if left is None or right is None:
                return False
            if operator == "<":
                return left < right
            if operator == "<=":
                return left <= right
            if operator == ">":
                return left > right
            return left >= right
    if operator == "=":
        return _equal(actual, expected)
    if operator == "!=":
        return not _equal(actual, expected)
    if operator == "in":
        if "_string_set" in node:
            return type(actual) is str and actual in node["_string_set"]
        return any(_equal(actual, item) for item in expected)
    if operator == "contains":
        if isinstance(actual, str):
            return str(expected).casefold() in actual.casefold()
        if isinstance(actual, (list, tuple, set)):
            return any(_equal(item, expected) for item in actual)
        if isinstance(actual, dict):
            return str(expected) in actual
        return False
    if operator == "glob":
        return isinstance(actual, str) and fnmatchcase(actual.casefold(), str(expected).casefold())
    if isinstance(actual, bool) or isinstance(expected, bool) or actual is None or expected is None:
        return False
    if not isinstance(actual, (int, float, str)) or not isinstance(expected, (int, float, str)):
        return False
    if isinstance(actual, (int, float)) != isinstance(expected, (int, float)):
        return False
    try:
        if isinstance(actual, (int, float)) and isinstance(expected, (int, float)):
            left: Any = float(actual)
            right: Any = float(expected)
        elif isinstance(actual, str) and isinstance(expected, str):
            left = actual
            right = expected
        else:
            return False
        if operator == "<":
            return bool(left < right)
        if operator == "<=":
            return bool(left <= right)
        if operator == ">":
            return bool(left > right)
        if operator == ">=":
            return bool(left >= right)
        return False
    except (TypeError, ValueError):
        return False


# Require explicit source time and offset; normalize fractional precision for
# Python 3.9 and reject datetime's permissive invalid-offset rollover.
_SOURCE_TIMESTAMP = re.compile(
    r"(\d{4}-\d{2}-\d{2}[Tt ]\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?([Zz]|[+-]\d{2}:\d{2})",
    re.ASCII,
)


def _source_instant(value: Any) -> Optional[datetime]:
    if not isinstance(value, str):
        return None
    match = _SOURCE_TIMESTAMP.fullmatch(value)
    if not match:
        return None
    stamp, fraction, zone = match.groups()
    if zone.upper() == "Z":
        zone = "+00:00"
    elif int(zone[1:3]) > 23 or int(zone[4:6]) > 59:
        return None
    fraction = "." + fraction[:6].ljust(6, "0") if fraction else ""
    try:
        return datetime.fromisoformat(stamp + fraction + zone).astimezone(timezone.utc)
    except (ValueError, OverflowError, OSError):
        return None


def _instant(value: Any) -> Optional[datetime]:
    # Preserve the query language's UTC convention for explicitly supplied
    # naive user bounds, not for clockless source observations.
    instant = _source_instant(value)
    if instant is not None:
        return instant
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value)
        return parsed.replace(tzinfo=timezone.utc) if parsed.tzinfo is None else None
    except (ValueError, OverflowError, OSError):
        return None


def _compile_clock_predicates(node: Optional[Dict[str, Any]]) -> None:
    """Parse bounded timestamp literals once, only on the private execution AST.

    Each event projection already returns the exact UTC datetime used for
    windows and display. Reuse it for comparisons instead of parsing the
    formatted timestamp and every literal again on every scanned row.
    """
    stack = [node] if node is not None else []
    while stack:
        item = stack.pop()
        operator = item["op"]
        if operator in ("and", "or"):
            stack.extend((item["left"], item["right"]))
        elif operator == "not":
            stack.append(item["value"])
        elif item["field"] in ("timestamp", "event_time_utc"):
            if operator == "in":
                values = item["value"]
                parsed = (_instant(value) for value in values if value is not None)
                item["_clock_in"] = (any(value is None for value in values),
                                     frozenset(value for value in parsed if value is not None))
            elif operator in ("=", "!=", "<", "<=", ">", ">="):
                item["_clock_literal"] = _instant(item["value"])


def _event_observed_instant(row: Dict[str, Any], payload: Any) -> Tuple[Optional[datetime], str]:
    """Resolve source-observed time independently of SQLite's storage index."""
    if not isinstance(payload, dict):
        return None, "unavailable"
    clock = payload.get("clock")
    if row.get("source") == "browser.har":
        if "clock" in payload and (not isinstance(clock, dict)
                or clock.get("timestamp_is_event_time") is False
                or clock.get("storage_timestamp_basis") == "ingest-time-index-only"
                or clock.get("normalization") in ("ingest-time", "unparseable-source-time", "assumed-utc")
                or ("timestamp_is_event_time" in clock and clock["timestamp_is_event_time"] is not True)):
            return None, "unavailable"
        request = payload.get("request")
        if not isinstance(request, dict):
            return None, "unavailable"
        offset = request.get("offset_ms")
        if (isinstance(offset, bool) or not isinstance(offset, (int, float))
                or (isinstance(offset, float) and not math.isfinite(offset)) or offset < 0):
            return None, "unavailable"
        value = _source_instant(request.get("started_at"))
        return (value, "har-request-start") if value is not None else (None, "unavailable")

    if "clock" in payload:
        if not isinstance(clock, dict):
            return None, "unavailable"
        marker = clock.get("timestamp_is_event_time")
        basis = clock.get("storage_timestamp_basis")
        normalization = clock.get("normalization")
        if (marker is False or basis == "ingest-time-index-only"
                or normalization in ("ingest-time", "unparseable-source-time", "assumed-utc")):
            return None, "unavailable"
        if "timestamp_is_event_time" in clock and marker is not True:
            return None, "unavailable"
        if marker is True or "wall_time_utc" in clock:
            wall = _source_instant(clock.get("wall_time_utc"))
            if wall is None:
                return None, "unavailable"
            return wall, "source-wall-clock-estimate" if basis == "source-wall-clock-estimate" else "source-wall-clock"
        if normalization == "unix-seconds":
            value = _source_instant(row.get("storage_timestamp", row.get("timestamp")))
            return (value, "unix-seconds") if value is not None else (None, "unavailable")
        if normalization == "source-timezone":
            original = row.get("original_timestamp")
            value = _source_instant(original)
            if value is not None:
                return value, "source-timezone"
            if original is not None:
                return None, "unavailable"
            value = _source_instant(row.get("storage_timestamp", row.get("timestamp")))
            return (value, "source-timezone") if value is not None else (None, "unavailable")
        return None, "unavailable"

    source = row.get("source")
    if row.get("artifact_id") is not None or (
            isinstance(source, str) and (source in ("import", "qlog", "netlog") or source.startswith("import."))):
        # Legacy import paths sometimes discard clock normalization metadata.
        # Only an explicitly timezone-aware original value establishes wall
        # time; do not infer an epoch from an untyped numeric original.
        value = _source_instant(row.get("original_timestamp"))
        return (value, "source-timezone") if value is not None else (None, "unavailable")

    value = _source_instant(row.get("storage_timestamp", row.get("timestamp")))
    return (value, "recorded-event-time") if value is not None else (None, "unavailable")


def _project_event_time(row: Dict[str, Any]) -> Optional[datetime]:
    if "storage_timestamp" not in row:
        row["storage_timestamp"] = row.get("timestamp")
    if "event_time_basis" in row:
        return _source_instant(row.get("event_time_utc"))
    payload = row.get("payload")
    if isinstance(payload, str):
        # Keep payloads lazy for direct events without a clock contract.
        # Imported events always require provenance; escaped clock keys in
        # older JSON records also need decoding.
        needs_clock = (row.get("artifact_id") is not None or row.get("source") == "browser.har"
                       or '"clock"' in payload or "\\u" in payload)
        if needs_clock:
            payload = _load_json(payload, None)
            row["payload"] = {} if payload is None else payload
        else:
            payload = {}
    observed, basis = _event_observed_instant(row, payload)
    value = observed.isoformat(timespec="microseconds") if observed is not None else None
    row["timestamp"] = value
    row["event_time_utc"] = value
    row["event_time_basis"] = basis
    return observed


def _uses_field(node: Optional[Dict[str, Any]], field: str) -> bool:
    """Check the parsed expression once, not once per candidate row."""
    stack = [node] if node else []
    while stack:
        item = stack.pop()
        if item["op"] in ("and", "or"):
            stack.extend((item["left"], item["right"]))
        elif item["op"] == "not":
            stack.append(item["value"])
        elif item["field"].split(".", 1)[0] == field:
            return True
    return False


def _rows(store: SessionStore, source: str, *, stable: bool = False) -> Generator[Dict[str, Any], None, None]:
    """Stream source projections in the same scan order as the storage list APIs.

    Keep JSON fields encoded until the query needs them. Unlike the public
    relation/finding list methods (capped at 50,000), fetch one extra sentinel
    row so an incomplete scan cannot silently look exhaustive.
    """
    statement = {
        "events": "SELECT * FROM events ORDER BY sequence LIMIT ?",
        "entities": "SELECT * FROM entities ORDER BY last_seen DESC LIMIT ?",
        "relations": """SELECT r.*, s.entity_type AS source_type, s.label AS source_label,
                              t.entity_type AS target_type, t.label AS target_label
                       FROM relations r
                       JOIN entities s ON s.id=r.source_id
                       JOIN entities t ON t.id=r.target_id
                       ORDER BY r.last_seen DESC LIMIT ?""",
        "findings": "SELECT * FROM findings ORDER BY timestamp DESC LIMIT ?",
    }[source]
    if stable and source != "events":
        # Cursor mode requires deterministic source order even when dates tie.
        tie = "r.id" if source == "relations" else "id"
        statement = statement.replace(" DESC LIMIT ?", f" DESC, {tie} ASC LIMIT ?")
    renamed = {
        "events": {"payload_json": "payload"},
        "entities": {"attributes_json": "attributes"},
        "relations": {},
        "findings": {"evidence_json": "evidence", "limitations_json": "limitations"},
    }[source]
    cursor = store.connection.execute(statement, (MAX_QUERY_SCAN + 1,))
    try:
        # sqlite3.Row name lookup scans its column names. Resolve the names once
        # and build each dictionary directly from the positional row values.
        columns = [renamed.get(column[0], column[0]) for column in cursor.description]
        old_findings = source == "findings" and "limitations" not in columns
        relation_rules = source == "relations" and "rule_id" in columns
        for row in cursor:
            item = dict(zip(columns, row))
            if source == "relations":
                # Keep the existing public SessionStore.relations projection,
                # including optional rule fields on old-schema databases.
                yield {
                    "id": item["id"],
                    "session_id": item["session_id"],
                    "relation": item["relation_type"],
                    "source": {"id": item["source_id"], "type": item["source_type"], "label": item["source_label"]},
                    "target": {"id": item["target_id"], "type": item["target_type"], "label": item["target_label"]},
                    "first_seen": item["first_seen"],
                    "last_seen": item["last_seen"],
                    "confidence": item["confidence"],
                    "confidence_band": confidence_band(item["confidence"]),
                    **(
                        {
                            "rule_id": item["rule_id"],
                            "rule_version": item["rule_version"],
                            "confidence_basis": item["confidence_basis"],
                        }
                        if relation_rules else {}
                    ),
                    "evidence": item["evidence_json"],
                }
            else:
                if old_findings:
                    item["limitations"] = None  # Decode to the historical [] fallback.
                yield item
    finally:
        cursor.close()


def _fingerprint_sql_value(value: Any) -> Dict[str, Any]:
    # SQLite's dynamic typing can return BLOBs even from a TEXT column.
    # A plain str() fallback would collide with TEXT containing that repr.
    # No projected SQLite scalar can naturally have this object shape.
    if isinstance(value, bytes):
        return {"sqlite_blob_sha256": hashlib.sha256(value).hexdigest(), "size": len(value)}
    raise QueryError("unsupported source value during page cursor verification")


def _page_cursor(
    expression_hash: str, fingerprint: str, rank: Tuple[int, Any, int],
) -> Optional[str]:
    kind, value, index = rank
    # Encode floats exactly, including infinity if encountered in old data.
    # A NaN rank is not a reliable boundary and must never become a cursor.
    if kind == 1:
        if math.isnan(value):
            return None
        value = value.hex()
    payload = {
        "v": PAGE_CURSOR_VERSION, "query": expression_hash, "scan": fingerprint,
        "max_scan": MAX_QUERY_SCAN, "rank": [kind, value, index],
    }
    raw = json.dumps(payload, ensure_ascii=True, separators=(",", ":"), sort_keys=True).encode("ascii")
    token = base64.urlsafe_b64encode(raw).decode("ascii")
    return token if len(token) <= MAX_PAGE_CURSOR_CHARS else None


def _read_page_cursor(
    token: str, expression_hash: str, reverse: bool,
) -> Tuple[str, Tuple[int, Any, int]]:
    if not isinstance(token, str) or not 1 <= len(token) <= MAX_PAGE_CURSOR_CHARS:
        raise QueryError("invalid or oversized page cursor")
    try:
        raw = base64.b64decode(token, altchars=b"-_", validate=True)
        payload = json.loads(raw)
        if not isinstance(payload, dict) or set(payload) != {"v", "query", "scan", "max_scan", "rank"}:
            raise ValueError("unexpected cursor fields")
        if type(payload["v"]) is not int or payload["v"] != PAGE_CURSOR_VERSION:
            raise ValueError("unsupported cursor version")
        if type(payload["max_scan"]) is not int or payload["max_scan"] != MAX_QUERY_SCAN:
            raise ValueError("scan limit changed")
        if payload["query"] != expression_hash:
            raise QueryError("page cursor belongs to a different query; reuse the exact expression")
        fingerprint = payload["scan"]
        if not isinstance(fingerprint, str) or not re.fullmatch(r"[a-f0-9]{64}", fingerprint):
            raise ValueError("invalid scan fingerprint")
        rank = payload["rank"]
        if not isinstance(rank, list) or len(rank) != 3:
            raise ValueError("invalid cursor rank")
        kind, value, index = rank
        if type(kind) is not int or type(index) is not int or not (
            -(MAX_QUERY_SCAN - 1) <= index <= 0 if reverse else 0 <= index < MAX_QUERY_SCAN
        ):
            raise ValueError("invalid cursor position")
        if kind == 1 and isinstance(value, str):
            value = float.fromhex(value)
            if math.isnan(value):
                raise ValueError("invalid cursor numeric value")
        elif kind in (2, 3) and isinstance(value, str):
            pass
        elif kind == 0 and type(value) is int and value in (0, 1):
            pass
        elif kind == (-1 if reverse else 4) and type(value) is int and value == 0:
            pass
        else:
            raise ValueError("invalid cursor rank type")
        result = (kind, value, index)
        # Reject malformed/noncanonical encodings, including duplicate fields.
        if _page_cursor(expression_hash, fingerprint, result) != token:
            raise ValueError("noncanonical cursor")
        return fingerprint, result
    except QueryError:
        raise
    except (ValueError, TypeError, UnicodeError, OverflowError, binascii.Error, RecursionError) as exc:
        raise QueryError("invalid page cursor") from exc


def execute_query(
    store: SessionStore,
    text: str,
    *,
    max_seconds: float = DEFAULT_QUERY_SECONDS,
    max_result_bytes: int = DEFAULT_QUERY_RESULT_BYTES,
    page: bool = False,
    cursor: Optional[str] = None,
) -> Dict[str, Any]:
    if (
        not isinstance(max_seconds, (int, float))
        or isinstance(max_seconds, bool)
        or not math.isfinite(float(max_seconds))
        or not 0 < float(max_seconds) <= MAX_QUERY_SECONDS
    ):
        raise QueryError(f"query max_seconds must be between 0 and {MAX_QUERY_SECONDS:g}")
    if (
        not isinstance(max_result_bytes, int)
        or isinstance(max_result_bytes, bool)
        or not 1_024 <= max_result_bytes <= MAX_QUERY_RESULT_BYTES
    ):
        raise QueryError(
            f"query max_result_bytes must be between 1024 and {MAX_QUERY_RESULT_BYTES}"
        )
    seconds_limit = float(max_seconds)
    started = time.monotonic()
    deadline = started + seconds_limit
    spec = parse_query(text)
    since = _instant(str(spec["since"])) if spec["since"] is not None else None
    until = _instant(str(spec["until"])) if spec["until"] is not None else None
    if spec["since"] is not None and since is None:
        raise QueryError("since must be an ISO-8601 timestamp")
    if spec["until"] is not None and until is None:
        raise QueryError("until must be an ISO-8601 timestamp")
    if since is not None and until is not None and since > until:
        raise QueryError("since must not be later than until")
    time_field = {
        "events": "timestamp",
        "entities": "last_seen",
        "relations": "last_seen",
        "findings": "timestamp",
    }[spec["source"]]
    order_field = spec["order_by"] or time_field
    reverse = spec["order"] == "desc"
    if type(page) is not bool:
        raise QueryError("page must be a boolean")
    paging = page or cursor is not None
    if paging and spec["traverse"] is not None:
        raise QueryError("page mode does not support graph traversal")
    expression_hash = hashlib.sha256(text.encode("utf-8")).hexdigest() if paging else ""
    expected_fingerprint = None
    boundary: Optional[Tuple[int, Any, int]] = None
    if cursor is not None:
        expected_fingerprint, boundary = _read_page_cursor(cursor, expression_hash, reverse)
    fingerprint = hashlib.sha256() if paging else None
    encoded_fields: Tuple[Tuple[str, Callable[[], Any]], ...] = {
        "events": (("payload", dict),),
        "entities": (("attributes", dict),),
        "relations": (("evidence", dict),),
        "findings": (("evidence", list), ("limitations", list)),
    }[spec["source"]]
    eager_fields = tuple(
        (key, fallback) for key, fallback in encoded_fields
        if order_field.split(".", 1)[0] == key or _uses_field(spec["where"], key)
    )
    deferred_fields = tuple(field for field in encoded_fields if field not in eager_fields)
    event_source = spec["source"] == "events"
    event_time_fields = ("timestamp", "event_time_utc", "event_time_basis")
    temporal_scan = event_source and (
        since is not None or until is not None or order_field in event_time_fields
        or any(_uses_field(spec["where"], field) for field in event_time_fields)
    )
    # A nested sort key is only needed for matching rows. Do not spend
    # time parsing it for rows rejected by an independent filter. Keep
    # event-clock scans eager: clock projection can inspect/replace payload,
    # including malformed, escaped-key and string-valued JSON records.
    sort_only = None
    if spec["where"] is not None and not temporal_scan:
        order_root = order_field.split(".", 1)[0]
        sort_only = next(
            ((key, fallback) for key, fallback in eager_fields
             if key == order_root and not _uses_field(spec["where"], key)), None,
        )
        if sort_only is not None:
            eager_fields = tuple(field for field in eager_fields if field != sort_only)
    _compile_string_sets(spec["where"], event_source)
    if temporal_scan:
        _compile_clock_predicates(spec["where"])
    predicate = spec["where"]
    scalar_guard = None
    # Keep WHERE's original evaluation order. For A AND B where only B
    # reads encoded JSON, a failed A never needs the decoded projection.
    # Fingerprint all raw rows first, and leave clock/window accounting alone.
    if (predicate is not None and predicate["op"] == "and" and eager_fields
            and not temporal_scan and since is None and until is None
            and not any(_uses_field(predicate["left"], key) for key, _ in encoded_fields)
            and any(_uses_field(predicate["right"], key) for key, _ in encoded_fields)):
        scalar_guard, predicate = predicate["left"], predicate["right"]
    unknown_time_excluded = 0
    known_event_times = 0
    checked_event_times = 0
    matched_count = 0
    eligible_count = 0
    processed = 0
    scan_truncated = False
    time_truncated = False
    boundary_found = False

    def sort_key(item: Dict[str, Any]) -> Tuple[int, Any]:
        value = _resolve(item, order_field)
        if value is None:
            # Missing fields sort last in both directions; ties retain source order.
            return (-1 if reverse else 4, 0)
        if isinstance(value, bool):
            return (0, int(value))
        if isinstance(value, (int, float)):
            return (1, float(value))
        if isinstance(value, str):
            return (2, value.casefold())
        return (3, json.dumps(value, ensure_ascii=False, sort_keys=True, default=str))

    def matches() -> Iterator[Any]:
        nonlocal matched_count, eligible_count, processed, scan_truncated, time_truncated, boundary_found
        nonlocal unknown_time_excluded, known_event_times, checked_event_times
        if time.monotonic() >= deadline:
            time_truncated = True
            return
        stream = _rows(store, spec["source"], stable=True) if paging else _rows(store, spec["source"])
        try:
            for index, row in enumerate(stream):
                if index == MAX_QUERY_SCAN:
                    scan_truncated = True
                    break
                if index % 128 == 0 and time.monotonic() >= deadline:
                    time_truncated = True
                    break
                processed += 1
                if fingerprint is not None:
                    # Include every row in the scanned prefix, even nonmatches.
                    # Changes inside this prefix invalidate old cursors.
                    fingerprint.update(json.dumps(
                        row, ensure_ascii=True, sort_keys=True, default=_fingerprint_sql_value,
                        separators=(",", ":"),
                    ).encode("ascii") + b"\n")
                if event_source:
                    row["storage_timestamp"] = row.get("timestamp")
                if scalar_guard is not None and not _matches(scalar_guard, row, event_time=event_source):
                    continue
                for key, fallback in eager_fields:
                    row[key] = _load_json(row[key], fallback())
                instant = None
                if temporal_scan:
                    instant = _project_event_time(row)
                    checked_event_times += 1
                    known_event_times += int(instant is not None)
                if since is not None or until is not None:
                    if not event_source:
                        instant = _instant(row.get(time_field))
                    if instant is None:
                        unknown_time_excluded += int(event_source)
                        continue
                    if (since is not None and instant < since) or (until is not None and instant > until):
                        continue
                if not _matches(predicate, row, event_time=event_source, observed=instant):
                    continue
                if sort_only is not None:
                    key, fallback = sort_only
                    row[key] = _load_json(row[key], fallback())
                matched_count += 1
                if paging:
                    rank: Tuple[int, Any, int] = (*sort_key(row), -index if reverse else index)
                    if boundary is not None:
                        if rank == boundary:
                            boundary_found = True
                        if not (rank < boundary if reverse else rank > boundary):
                            continue
                    eligible_count += 1
                    yield rank, row
                else:
                    yield row
        finally:
            stream.close()

    # Each page stores only a bounded top-K after its keyset boundary; no
    # growing offset buffer, even for a deep continuation.
    top = heapq.nlargest if reverse else heapq.nsmallest
    if paging:
        ranked = top(spec["limit"], matches(), key=lambda entry: entry[0])
    else:
        ranked = top(spec["limit"], matches(), key=sort_key)
    if time.monotonic() >= deadline:
        time_truncated = True
    if fingerprint is not None:
        fingerprint.update(b"scan-limit" if scan_truncated else b"end")
        scan_digest = fingerprint.hexdigest()
        if cursor is not None:
            if time_truncated:
                raise QueryError("page cursor could not be verified before time limit; increase max_seconds and retry")
            if expected_fingerprint != scan_digest or not boundary_found:
                raise QueryError("page cursor is stale; start again from the first page")
    else:
        scan_digest = ""
    scan_time_truncated = time_truncated
    selected = []
    result_bytes = 0
    size_truncated = False
    last_rank = None
    for entry in ranked:
        if paging and (time_truncated or time.monotonic() >= deadline):
            time_truncated = True
            break
        if paging:
            rank, item = entry
        else:
            rank, item = None, entry
        if event_source and "event_time_basis" not in item:
            _project_event_time(item)
        for key, fallback in deferred_fields:
            if not (event_source and key == "payload" and not isinstance(item[key], str)):
                item[key] = _load_json(item[key], fallback())
        item_bytes = len(
            json.dumps(item, ensure_ascii=False, sort_keys=True, default=str).encode("utf-8")
        )
        if result_bytes + item_bytes > max_result_bytes:
            size_truncated = True
            break
        selected.append(item)
        result_bytes += item_bytes
        last_rank = rank
    remaining_matches = max(0, eligible_count - len(selected)) if paging else 0
    result_truncated = (
        remaining_matches > 0 if paging else matched_count > spec["limit"] or len(selected) < len(ranked)
    )
    result = {
        "schema_version": QUERY_RESULT_SCHEMA_VERSION,
        "kind": "wirescope-query-result",
        "query": text,
        "source": spec["source"],
        "results": selected,
        "count": len(selected),
        "matched": matched_count,
        "scanned": processed,
        "result_bytes": result_bytes,
        "truncated": scan_truncated or result_truncated or size_truncated or time_truncated,
        "limits": {
            "max_query_chars": MAX_QUERY_CHARS,
            "max_scan": MAX_QUERY_SCAN,
            "max_results": MAX_QUERY_RESULTS,
            "max_result_bytes": max_result_bytes,
            "max_seconds": seconds_limit,
        },
    }
    if event_source:
        result["event_time"] = {
            "schema_version": 1,
            "basis": "source-observed-or-unavailable",
            "storage_field": "storage_timestamp",
            "coverage_scope": "scanned-events" if temporal_scan else "returned-events",
            "checked": checked_event_times if temporal_scan else len(selected),
            "known": known_event_times if temporal_scan else sum(
                row.get("event_time_utc") is not None for row in selected),
            "excluded_unknown_by_window": unknown_time_excluded,
        }
    if paging:
        next_cursor = None
        if scan_time_truncated:
            status = "time-limit"
        elif remaining_matches and last_rank is not None:
            next_cursor = _page_cursor(expression_hash, scan_digest, last_rank)
            status = "more-in-scan" if next_cursor is not None else "cursor-limit"
        elif remaining_matches:
            status = "time-limit" if time_truncated else "byte-limit"
        else:
            status = "scan-limit" if scan_truncated else "complete"
        result["pagination"] = {
            "schema_version": PAGE_CURSOR_VERSION,
            "status": status,
            "scope": "bounded-scan-prefix",
            "scan_complete": not scan_truncated and not scan_time_truncated,
            "scan_limit_reached": scan_truncated,
            "time_limit_reached": time_truncated,
            "previous_matches": matched_count - eligible_count if not scan_time_truncated else None,
            "remaining_in_scan": remaining_matches if not scan_time_truncated else None,
            "next_cursor": next_cursor,
        }
    if spec["traverse"] is not None:
        identifiers = [str(row["id"]) for row in result["results"] if row.get("id")]
        remaining = deadline - time.monotonic()
        if identifiers and remaining > 0:
            result["graph"] = store.graph(
                identifiers,
                max_depth=spec["traverse"],
                max_nodes=min(MAX_QUERY_RESULTS, 1_000),
                max_paths=500,
                max_seconds=min(remaining, MAX_GRAPH_SECONDS),
            )
        else:
            result["graph"] = {
                "schema_version": 1,
                "kind": "wirescope-graph-selection",
                "selection": [],
                "entities": [],
                "relations": [],
                "paths": [],
                "explanations": [],
                "limits": {
                    "max_depth": spec["traverse"],
                    "max_nodes": 1_000,
                    "max_paths": 500,
                    "max_seconds": max(0.0, remaining),
                },
                "elapsed_ms": 0.0,
                "truncated": bool(identifiers),
            }
            if identifiers:
                result["truncated"] = True
    result["elapsed_ms"] = round((time.monotonic() - started) * 1000, 3)
    return result


def query_session(
    path: str,
    text: str,
    *,
    max_seconds: float = DEFAULT_QUERY_SECONDS,
    max_result_bytes: int = DEFAULT_QUERY_RESULT_BYTES,
    page: bool = False,
    cursor: Optional[str] = None,
) -> Dict[str, Any]:
    try:
        with SessionStore(path, read_only=True) as store:
            return execute_query(
                store,
                text,
                max_seconds=max_seconds,
                max_result_bytes=max_result_bytes,
                page=page,
                cursor=cursor,
            )
    except QueryError:
        raise
    except (OSError, SessionError) as exc:
        raise QueryError(str(exc)) from exc
