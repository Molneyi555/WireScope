"""Private, read-only comparison projection for two explicitly selected HARs."""
from __future__ import annotations

import math
from typing import Any, Dict, Optional, Set, Tuple

# The source package and the installed review bundle have different module roots.
if __package__:
    from .review_har import MAX_MS, _analyze_snapshot, _cancellable_snapshot_directory, _copy_selected_har, _ms, _project
else:
    from review_har import MAX_MS, _analyze_snapshot, _cancellable_snapshot_directory, _copy_selected_har, _ms, _project


PHASES = ("blocked", "dns", "connect", "tls", "http_send", "http_wait", "http_receive")
METHODS = frozenset({"GET", "HEAD", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "CONNECT", "TRACE", "OTHER"})
COUNTS = ("matched_pairs", "ambiguous_before", "ambiguous_after", "only_before", "only_after",
          "unmatchable_before", "unmatchable_after")
PAIR_LIMIT = 100
LIMITATIONS = [
    "Only the two selected local HARs were read; no live capture, DNS lookup or active probe.",
    "Matches require unique exact original method and URL in both archives; known redaction placeholders are excluded. Ambiguous duplicates are not paired.",
    "Other producer-specific placeholder conventions may not be detectable. A match does not establish identical request bodies, page contexts or cache states.",
    "Entry numbers are one-based source ordinals, not original request IDs. URLs, paths, identifiers, private comparison keys and file names are not returned.",
    "Unknown measurements remain null. Phase deltas require both recorded measurements. Connect includes TLS; do not sum overlapping phases.",
    "Summary counts describe all decoded rows. Cache hits are explicit markers only. Request span and navigation onLoad are different measurements.",
    "Only up to 100 prioritized pair details are displayed. Match counts include omitted pairs. The largest observed increase is descriptive, not proof of cause.",
    "This projection is minimized, not anonymous: counts, relative timing, sizes and patterns can still reveal activity.",
]


def _signed_ms(value: Any) -> Optional[float]:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if not -MAX_MS <= value <= MAX_MS:
        return None
    number = float(value)
    return number if math.isfinite(number) else None


def _phase(value: Dict[str, Any]) -> Dict[str, Optional[float]]:
    a, b = _ms(value["before"]), _ms(value["after"])
    delta = _signed_ms(value["delta"]) if a is not None and b is not None else None
    if a is not None and b is not None and delta != round(b - a, 2):
        raise ValueError("review comparison measurement delta disagrees")
    return {"before": a, "after": b, "delta": delta}


def _status(value: Any) -> Optional[int]:
    return value if type(value) is int and 100 <= value <= 599 else None


def _ordinal(value: Any, total: int) -> int:
    if type(value) is not int or not 1 <= value <= total:
        raise ValueError("review comparison ordinal out of range")
    return value


def _pair(raw: Dict[str, Any], before: int, after: int) -> Dict[str, Any]:
    phases = {name: _phase(raw["phase_ms"][name]) for name in PHASES}
    increases = {name: measured["delta"] for name, measured in phases.items()
                 if measured["delta"] is not None and measured["delta"] > 0}
    largest = max(increases.values()) if increases else None
    if type(raw["before_redirect"]) is not bool or type(raw["after_redirect"]) is not bool:
        raise ValueError("review comparison redirect marker invalid")
    return {
        "before_source_index": _ordinal(raw["before_source_index"], before),
        "after_source_index": _ordinal(raw["after_source_index"], after),
        "method": raw["method"] if raw["method"] in METHODS else "OTHER",
        "before_status": _status(raw["before_status"]),
        "after_status": _status(raw["after_status"]),
        "before_redirect": raw["before_redirect"],
        "after_redirect": raw["after_redirect"],
        "duration_ms": _phase(raw["duration_ms"]),
        "phase_ms": phases,
        "paired_phases": sum(value["delta"] is not None for value in phases.values()),
        "largest_observed_increase": [name for name, value in increases.items() if value == largest],
    }


def _project_comparison(raw: Dict[str, Any], before: Dict[str, Any], after: Dict[str, Any]) -> Dict[str, Any]:
    a_count, b_count = before["total_requests"], after["total_requests"]
    if (raw.get("schema_version") != 1 or raw.get("match_basis") != "unique-exact-source-method-url"
            or raw.get("before_requests") != a_count or raw.get("after_requests") != b_count
            or raw.get("pair_limit") != PAIR_LIMIT):
        raise ValueError("review comparison contract mismatch")
    counts = {key: raw[key] for key in COUNTS}
    if any(type(value) is not int or value < 0 for value in counts.values()):
        raise ValueError("review comparison counts invalid")
    matched = counts["matched_pairs"]
    for side, count in (("before", a_count), ("after", b_count)):
        if matched + counts[f"ambiguous_{side}"] + counts[f"only_{side}"] + counts[f"unmatchable_{side}"] != count:
            raise ValueError("review comparison counts do not account for all rows")
    pairs = [_pair(row, a_count, b_count) for row in raw["pairs"]]
    if len(pairs) != min(matched, PAIR_LIMIT) or raw.get("omitted_pairs") != matched - len(pairs):
        raise ValueError("review comparison evidence coverage invalid")
    # Guard the projected ordinals too: a matched entry appears once per side.
    seen_before: Set[int] = set()
    seen_after: Set[int] = set()
    for pair in pairs:
        left, right = pair["before_source_index"], pair["after_source_index"]
        if left in seen_before or right in seen_after:
            raise ValueError("review comparison duplicate pair")
        seen_before.add(left)
        seen_after.add(right)

    summary = {}
    for key in ("requests", "transfer_bytes", "page_span_ms", "navigation_onload_ms", "http_errors", "cached"):
        a, b = before["summary"][key], after["summary"][key]
        delta = None if a is None or b is None else round(b-a, 2) if key.endswith("_ms") else b-a
        summary[key] = {"before": a, "after": b, "delta": delta}
    complete = (matched > 0 and matched == a_count == b_count
                and before["status"] == after["status"] == "complete")
    return {
        "schema_version": 1,
        "source": "selected-local-har-comparison",
        "status": "complete" if complete else "incomplete",
        "match_basis": "unique-exact-source-method-url",
        "before_requests": a_count,
        "after_requests": b_count,
        **counts,
        "pair_limit": PAIR_LIMIT,
        "omitted_pairs": matched - len(pairs),
        "pairs": pairs,
        "summary": summary,
        "limitations": list(LIMITATIONS),
    }


def review_compare(before_path: str, after_path: str) -> Dict[str, Any]:
    # Reuse the existing analyzer's unique-exact matching implementation.
    # Do not match aliases, redacted URLs, order or a second weaker heuristic.
    from wirescope.analyzer import _compare_har_requests

    with _cancellable_snapshot_directory("wirescope-selected-har-pair-") as directory:
        before_snapshot = directory / "baseline.har"
        after_snapshot = directory / "candidate.har"
        _copy_selected_har(before_path, before_snapshot)
        _copy_selected_har(after_path, after_snapshot)
        before_index: Dict[Tuple[str, str], list] = {}
        after_index: Dict[Tuple[str, str], list] = {}
        before, before_count = _analyze_snapshot(before_snapshot, before_index)
        after, after_count = _analyze_snapshot(after_snapshot, after_index)
        # Both selected archives are strictly decoded before matching;
        # private exact-match indexes are scoped to this temporary invocation.
        comparison = _compare_har_requests(before, after, before_index, after_index)
        return _project_comparison(comparison, _project(before, before_count), _project(after, after_count))
