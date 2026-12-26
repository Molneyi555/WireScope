"""Small versioned read-only API for local HAR and packet-capture reviews.

Only data chosen explicitly by the caller is read. No configuration discovery,
network operations, command execution, session database, or snapshot is created.
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Tuple, Union

from .analyzer import build_report, finalize_report, normalize_har
from .budget import BUDGET_RULES, evaluate_budgets, normalize_budget_policy, report_metrics
from .har import _object, _rows, _timing_projection
from .importers import _bounded_json, _regular
from .import_preview import _inspect_import

SDK_SCHEMA_VERSION = 1
DEFAULT_SOURCE_BYTES = 16 * 1024 * 1024
MAX_SDK_SOURCE_BYTES = 32 * 1024 * 1024
DEFAULT_REQUEST_LIMIT = 10_000
MAX_SDK_REQUESTS = 25_000
DEFAULT_FRAME_LIMIT = 10_000
MAX_SDK_FRAMES = 25_000
__all__ = ["SDKError", "SDK_SCHEMA_VERSION", "review_har", "compare_har_files", "review_packet_file"]


class SDKError(ValueError):
    """A stable error code and static explanation, never source text or paths."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


def _path(filename: Union[str, os.PathLike], *, packet: bool = False) -> Path:
    label = "packet capture" if packet else "HAR"
    try:
        value = os.fspath(filename)
    except TypeError:
        raise SDKError("invalid-input", f"Provide a local {label} file path.") from None
    if not isinstance(value, str) or not value or "://" in value or "\x00" in value:
        raise SDKError("invalid-input", f"Provide a local {label} file path, not a URL.")
    try:
        # Bind relative paths to the caller's current directory once. Do not
        # resolve symlinks before the guarded file reader can reject them.
        source = Path(os.path.abspath(value))
    except (OSError, ValueError):
        raise SDKError("invalid-input", f"Provide a local {label} file path.") from None
    suffix = source.suffix.casefold()
    if packet and suffix not in (".pcap", ".pcapng", ".cap"):
        raise SDKError("invalid-input", "Provide a local .pcap, .pcapng or .cap file.")
    if not packet and suffix != ".har":
        raise SDKError("invalid-input", "Only explicit .har file paths are supported.")
    return source


def _limit(value: int, maximum: int, name: str) -> int:
    if type(value) is not int or not 1 <= value <= maximum:
        raise SDKError("invalid-limit", f"{name} must be an integer between 1 and {maximum}.")
    return value


def _budget_result(
    report: Mapping[str, Any], policy: Optional[Mapping[str, Any]], metrics: Mapping[str, Any],
    lower_bounds: Mapping[str, int],
) -> Optional[Dict[str, Any]]:
    if policy is None:
        return None
    known = {key: limit for key, limit in policy.items() if BUDGET_RULES[key].metric in metrics}
    evaluated = {}
    if known:
        evaluated = {check["policy"]: check for check in evaluate_budgets(report, known)["checks"]}
    checks = []
    for key, limit in sorted(policy.items()):
        rule = BUDGET_RULES[key]
        if key in evaluated:
            check = evaluated[key]
            checks.append({**check, "state": "pass" if check["passed"] else "fail"})
        else:
            lower = lower_bounds.get(rule.metric)
            violated = lower is not None and rule.operator == "max" and lower > limit
            checks.append({"policy": key, "metric": rule.metric, "label": rule.label,
                           "operator": "<=" if rule.operator == "max" else ">=",
                           "limit": limit, "actual": None, "overage": None,
                           "passed": False if violated else None, "state": "fail" if violated else "unknown",
                           **({"observed_lower_bound": lower} if lower is not None else {})})
    failed = sum(check["state"] == "fail" for check in checks)
    unknown = sum(check["state"] == "unknown" for check in checks)
    state = "fail" if failed else "unknown" if unknown else "pass"
    return {"state": state, "passed": False if failed else None if unknown else True,
            "failed": failed, "unknown": unknown, "checked": len(checks) - unknown,
            "checks": checks}


def _read_har_projection(
    source: Path, byte_limit: int, request_limit: int,
) -> Tuple[List[Dict[str, Any]], Dict[str, Any], int]:
    """One bounded descriptor read. Callers must never return the source rows."""
    try:
        # The registry's bounded descriptor reader rejects final symlinks,
        # nonregular files, replaced files, changed descriptors, growth and
        # malformed/unbounded JSON. No copies or temporary files are made.
        if _regular(source).st_size > byte_limit:
            raise SDKError("source-limit", "The HAR exceeds the requested source byte limit.")
        value = _bounded_json(source, byte_limit)
        log = _object(_object(value, "root").get("log"), "log")
        entries = log.get("entries")
        if not isinstance(entries, list):
            raise ValueError("invalid entry list")
        if len(entries) > request_limit:
            raise SDKError("request-limit", "The HAR exceeds the requested entry limit.")
        # Reuse the same row normalization, chronology, evidence and budget
        # logic used by offline CLI analysis, without a second file read.
        rows = []
        explicit_zero = 0
        for entry, normalized in _rows(log, False):
            # Legacy normalization collapses missing/null response.status to 0.
            # Only an explicitly recorded zero is the SDK's status-zero failure proxy.
            if normalized["status"] == 0 and (entry.get("response") or {}).get("status") is not None:
                explicit_zero += 1
            rows.append(normalized)
        timing = _timing_projection(rows, log.get("pages"))
        return rows, timing, explicit_zero
    except SDKError:
        raise
    except (OSError, ValueError, TypeError, KeyError, AttributeError, OverflowError, RecursionError):
        raise SDKError("invalid-input", "The HAR is invalid, unreadable, unsafe, or changed during reading.") from None


def review_har(
    filename: Union[str, os.PathLike], *,
    budgets: Optional[Mapping[str, Any]] = None,
    max_source_bytes: int = DEFAULT_SOURCE_BYTES,
    max_requests: int = DEFAULT_REQUEST_LIMIT,
) -> Dict[str, Any]:
    """Analyze one local HAR and optionally evaluate recognized budget limits.

    The return value contains only fixed aggregate fields, evidence coverage,
    numeric values and static labels. Unknown measurements are JSON null.
    Source identities, requests, bodies, headers, URLs, paths and source
    metadata never appear in the output or SDKError messages.
    """
    byte_limit = _limit(max_source_bytes, MAX_SDK_SOURCE_BYTES, "max_source_bytes")
    request_limit = _limit(max_requests, MAX_SDK_REQUESTS, "max_requests")
    source = _path(filename)
    policy = None
    if budgets is not None:
        try:
            policy = normalize_budget_policy(budgets)
        except (ValueError, TypeError, OverflowError):
            raise SDKError("invalid-budget-policy", "Provide supported non-negative budget limits.") from None
    try:
        rows, timing, explicit_zero = _read_har_projection(source, byte_limit, request_limit)
        normalized = normalize_har({"requests": rows})
        report = finalize_report(build_report(normalized, "har", {"har_summary": {"har_timing": timing}}, []))
        metrics = report_metrics(report)
        status = timing["stage_evidence"]["http_status"]
        http_observed = status["4xx"] + status["5xx"]
        unusable = status["unavailable"] - explicit_zero
        lower_bounds = {}
        # Only known 4xx/5xx are observed HTTP errors. Incomplete evidence
        # can prove a ceiling was exceeded but cannot prove a pass.
        if status["unavailable"]:
            for key, lower in (("http_errors", http_observed), ("errors", http_observed + explicit_zero)):
                metrics.pop(key, None)
                lower_bounds[key] = lower
        if unusable:
            metrics.pop("failed", None)
            lower_bounds["failed"] = explicit_zero
        budget = _budget_result(report, policy, metrics, lower_bounds)
    except SDKError:
        raise
    except (OSError, ValueError, TypeError, KeyError, AttributeError, OverflowError, RecursionError):
        # The legacy error text sometimes includes source paths. Do not copy
        # it into an SDK exception exposed to callers or CI logs.
        raise SDKError("invalid-input", "The HAR is invalid, unreadable, unsafe, or changed during reading.") from None

    summary = report["summary"]
    response = timing["response_evidence"]
    metric_names = sorted({rule.metric for rule in BUDGET_RULES.values()})
    return {
        "schema_version": SDK_SCHEMA_VERSION,
        "kind": "wirescope-sdk-har-review",
        "source_format": "har",
        "status": "complete",
        "metrics": {name: metrics.get(name) for name in metric_names},
        "counts": {**{key: summary[key] for key in ("requests", "domains", "redirects")},
                   "failed": explicit_zero, "http_errors": http_observed},
        "coverage": {
            "http_status": {"reported": len(rows) - status["unavailable"],
                            "explicit_zero": explicit_zero, "unusable": unusable},
            "timed_requests": timing["timed_requests"],
            "observed_request_span_ms": timing["observed_lower_bound_ms"],
            "page_count": timing["page_count"],
            "transfer_bytes": {key: response["transfer_bytes"].get(key) for key in
                               ("reported", "unavailable", "partial", "observed_sum", "complete_total")},
            "body_bytes": {key: response["body_bytes"].get(key) for key in
                           ("reported", "unavailable", "observed_sum", "complete_total")},
            "cache": {key: response["cache"].get(key) for key in
                      ("reported_hits", "unknown", "metadata_present", "hit_percent")},
        },
        "budget": budget,
        "heuristic_metrics": [name for name in metric_names
                              if name.endswith("_score") or name in ("third_party_percent", "trackers")],
        "limitations": [
            "Complete means this file decoded successfully, not that the capture contains all traffic.",
            "Transfer measures recorded response sizes, not all packet-level wire bytes.",
            "Unavailable timings, cache-hit rate or incomplete transfer totals remain null.",
            "Scores, third-party classification and tracker signatures are estimates, not definitive security or tracking verdicts.",
        ],
    }


def _har_endpoint(source: Path, byte_limit: int, request_limit: int) -> Tuple[Dict[str, Any], str]:
    # The raw/normalized inputs for one side fall out of scope before the
    # other is read. No request matching, snapshots or heuristic scoring.
    rows, timing, _ = _read_har_projection(source, byte_limit, request_limit)
    response = timing["response_evidence"]
    status = timing["stage_evidence"]["http_status"]
    bases = response["transfer_basis_counts"]
    basis = next((name for name in ("chromium-transfer-size", "har-components")
                  if rows and bases.get(name) == len(rows)), "mixed-or-unavailable")
    return {
        "requests": len(rows),
        "http_errors": None if status["unavailable"] else status["4xx"] + status["5xx"],
        "request_span_ms": timing["request_span_ms"],
        "navigation_onload_ms": timing["navigation_onload_ms"],
        "response_body_bytes": response["body_bytes"]["complete_total"],
        "response_transfer_bytes": response["transfer_bytes"]["complete_total"],
    }, basis


def compare_har_files(
    before: Union[str, os.PathLike], after: Union[str, os.PathLike], *,
    same_workload: bool = False, max_source_bytes: int = DEFAULT_SOURCE_BYTES,
    max_requests: int = DEFAULT_REQUEST_LIMIT,
) -> Dict[str, Any]:
    """Compare complete recorded aggregates, never request identities or URLs.

    same_workload=True is a caller assertion, not a result of inspecting
    private identifiers. Without it, endpoints remain visible but no deltas
    are computed. Limits apply separately to each sequentially-read file.
    """
    if type(same_workload) is not bool:
        raise SDKError("invalid-input", "same_workload must be a boolean.")
    byte_limit = _limit(max_source_bytes, MAX_SDK_SOURCE_BYTES, "max_source_bytes")
    request_limit = _limit(max_requests, MAX_SDK_REQUESTS, "max_requests")
    left_path, right_path = _path(before), _path(after)
    left, left_basis = _har_endpoint(left_path, byte_limit, request_limit)
    right, right_basis = _har_endpoint(right_path, byte_limit, request_limit)
    metrics = {}
    for key, old in left.items():
        new = right[key]
        if old is None or new is None:
            state = "unavailable"
        elif not same_workload:
            state = "unconfirmed-workload"
        elif key == "response_transfer_bytes" and (
            left_basis != right_basis or left_basis == "mixed-or-unavailable"
        ):
            state = "incompatible-basis"
        else:
            state = "measured"
        metrics[key] = {"before": old, "after": new,
                        "delta": new - old if state == "measured" else None, "state": state}
    return {
        "kind": "wirescope-sdk-har-comparison", "schema_version": SDK_SCHEMA_VERSION,
        "workload": "caller-confirmed" if same_workload else "unconfirmed",
        "transfer_basis": {"before": left_basis, "after": right_basis},
        "metrics": metrics,
    }


def review_packet_file(
    filename: Union[str, os.PathLike], *,
    max_source_bytes: int = DEFAULT_SOURCE_BYTES,
    max_frames: int = DEFAULT_FRAME_LIMIT,
) -> Dict[str, Any]:
    """Review one explicitly selected Ethernet capture; return aggregate counts only.

    Zero means zero records in a valid capture. Unsupported, unreadable,
    corrupt, changed, or over-budget inputs raise SDKError, never an empty
    review. No capture is started and no sessions or temp copies are created.
    """
    byte_limit = _limit(max_source_bytes, MAX_SDK_SOURCE_BYTES, "max_source_bytes")
    frame_limit = _limit(max_frames, MAX_SDK_FRAMES, "max_frames")
    source = _path(filename, packet=True)
    preview = _inspect_import(str(source), "pcap", packet_limits=(byte_limit, frame_limit))
    if preview["status"] != "complete":
        error = preview.get("error") or {}
        code = error.get("code")
        if code == "source-limit":
            raise SDKError("source-limit", "The capture exceeds the requested source byte limit.")
        if code == "frame-limit":
            raise SDKError("frame-limit", "The capture exceeds the requested frame limit.")
        if preview["status"] == "unsupported":
            raise SDKError("unsupported-packet-variant", "The capture uses an unsupported container feature.")
        raise SDKError("invalid-input", "The capture is invalid, unreadable, incomplete, unsafe, or changed.")
    # Allowlist the schema, rather than forwarding arbitrary preview/event fields.
    packet = preview["projection_evidence"]
    return {
        "schema_version": SDK_SCHEMA_VERSION,
        "kind": "wirescope-sdk-packet-review",
        "status": "complete",
        "container": packet["container"],
        "counts": {key: preview["counts"][key] for key in ("declared", "decoded", "not_decoded")},
        "header_coverage": {key: packet[key] for key in (
            "capture_truncated_records", "headers_decoded_records", "capture_truncated_header_only_records",
            "other_header_status_records")},
        "clock_coverage": {key: preview["clock_counts"][key] for key in (
            "wall_time", "estimated_wall_time", "unknown_wall_time", "not_normalized_by_preview")},
        "http_requests": None,
        "owning_processes": None,
    }
