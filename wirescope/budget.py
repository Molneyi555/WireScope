from __future__ import annotations

import json
import math
import os
import re
import stat
import tempfile
from contextlib import contextmanager
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, Dict, Iterator, Mapping, Optional, Sequence, Tuple, Union


@dataclass(frozen=True)
class BudgetRule:
    metric: str
    operator: str
    label: str


BUDGET_RULES: Dict[str, BudgetRule] = {
    "max_requests": BudgetRule("requests", "max", "Requests"),
    "max_transfer_bytes": BudgetRule("transfer_bytes", "max", "Transferred bytes"),
    "max_page_span_ms": BudgetRule("page_span_ms", "max", "Request span"),
    "max_navigation_onload_ms": BudgetRule("navigation_onload_ms", "max", "Navigation onLoad"),
    "max_errors": BudgetRule("errors", "max", "Failed and HTTP-error requests"),
    "max_failed": BudgetRule("failed", "max", "Failed requests"),
    "max_http_errors": BudgetRule("http_errors", "max", "HTTP-error requests"),
    "max_third_party_percent": BudgetRule("third_party_percent", "max", "Third-party requests"),
    "max_trackers": BudgetRule("trackers", "max", "Likely trackers"),
    "min_cache_percent": BudgetRule("cache_percent", "min", "Cache hits"),
    "min_overall_score": BudgetRule("overall_score", "min", "Overall score"),
    "min_performance_score": BudgetRule("performance_score", "min", "Performance score"),
    "min_reliability_score": BudgetRule("reliability_score", "min", "Reliability score"),
    "min_privacy_score": BudgetRule("privacy_score", "min", "Privacy score"),
    "min_security_score": BudgetRule("security_score", "min", "Security score"),
}


_SIZE_PATTERN = re.compile(r"^\s*([0-9]+(?:\.[0-9]+)?)\s*([kmgt]?i?b)?\s*$", re.IGNORECASE)
BUDGET_POLICY_SCHEMA_VERSION = 1
MAX_BUDGET_POLICY_BYTES = 64 * 1024
MAX_BUDGET_SUMMARY_INPUT_BYTES = 64 * 1024 * 1024
MAX_BYTE_SIZE_CHARS = 128
Numeric = Union[int, float]
_SIZE_MULTIPLIERS = {
    "": 1,
    "b": 1,
    "kb": 1_000,
    "mb": 1_000_000,
    "gb": 1_000_000_000,
    "tb": 1_000_000_000_000,
    "kib": 1 << 10,
    "mib": 1 << 20,
    "gib": 1 << 30,
    "tib": 1 << 40,
}


def _finite_nonnegative(value: Any) -> Optional[Numeric]:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        if value < 0 or not math.isfinite(value):
            return None
    except OverflowError:
        return None
    return value


def parse_byte_size(value: Any) -> int:
    """Parse byte counts exactly; floor fractional bytes at the final step."""
    if isinstance(value, Decimal):
        if not value.is_finite() or value < 0 or not math.isfinite(float(value)):
            raise ValueError("byte size must be a finite non-negative number")
        # Decimal JSON token is converted directly to integer, not rounded
        # through a binary float.
        return int(value)
    if isinstance(value, (int, float)):
        if _finite_nonnegative(value) is None:
            raise ValueError("byte size must be a finite non-negative number")
        return int(value)
    if not isinstance(value, str) or len(value) > MAX_BYTE_SIZE_CHARS:
        raise ValueError("byte size must be bounded numeric text or a finite non-negative number")
    match = _SIZE_PATTERN.fullmatch(value)
    if match is None:
        raise ValueError("invalid byte size; use bytes, KB, MB, GB, TB, KiB, MiB, GiB, or TiB")
    number, unit = match.groups()
    scale = _SIZE_MULTIPLIERS.get((unit or "").lower())
    if scale is None:
        raise ValueError("unknown byte size unit")
    whole, _, fraction = number.partition(".")
    # Decimal text is a rational with a power-of-ten denominator. Avoid
    # float rounding (which can allow one more byte than a strict maximum).
    return int(whole + fraction) * scale // (10 ** len(fraction))


def _unique_pairs(pairs: Sequence[Tuple[str, Any]]) -> Dict[str, Any]:
    result: Dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("budget policy contains duplicate fields")
        result[key] = value
    return result


def _reject_constant(_value: str) -> Any:
    raise ValueError("budget policy must contain finite numeric limits")


def normalize_budget_policy(policy: Mapping[str, Any]) -> Dict[str, float]:
    if not isinstance(policy, Mapping):
        raise ValueError("budget policy must be a JSON object")
    if any(not isinstance(key, str) for key in policy):
        raise ValueError("budget keys must be strings")
    unknown = sorted(set(policy) - set(BUDGET_RULES))
    if unknown:
        raise ValueError(f"unknown budget key(s): {', '.join(unknown)}")
    normalized: Dict[str, float] = {}
    for key, value in sorted(policy.items()):
        if value is None:
            continue
        if key == "max_transfer_bytes":
            parsed: float = parse_byte_size(value)
        else:
            if isinstance(value, Decimal):
                if not value.is_finite() or value < 0:
                    raise ValueError(f"{key} must be a finite non-negative number")
                if (key.endswith("_percent") or key.endswith("_score")) and value > 100:
                    raise ValueError(f"{key} must be between 0 and 100")
                value = float(value)
            numeric = _finite_nonnegative(value)
            if numeric is None:
                raise ValueError(f"{key} must be a finite non-negative number")
            parsed = numeric
        if (key.endswith("_percent") or key.endswith("_score")) and parsed > 100:
            raise ValueError(f"{key} must be between 0 and 100")
        normalized[key] = parsed
    if not normalized:
        raise ValueError("budget policy contains no limits")
    return normalized


def _bounded_snapshot(source: str, target: Path, limit: int) -> None:
    if not getattr(os, "O_NOFOLLOW", 0):
        raise ValueError("safe summary input is unavailable on this platform")
    fd = os.open(source, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or not 1 <= before.st_size <= limit:
            raise ValueError("summary input must be a bounded regular file")
        with os.fdopen(os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as out:
            count = 0
            for chunk in iter(lambda: stream.read(64 * 1024), b""):
                count += len(chunk)
                if count > before.st_size or count > limit:
                    raise ValueError("summary input changed during snapshot")
                out.write(chunk)
        after = os.fstat(stream.fileno())
        def signature(info: os.stat_result) -> tuple:
            return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
        if count != before.st_size or signature(before) != signature(after):
            raise ValueError("summary input changed during snapshot")


@contextmanager
def bounded_summary_inputs(recording: str, policy: Optional[str]) -> Iterator[Tuple[str, Optional[str]]]:
    """Take private immutable snapshots of the explicit, bounded CI inputs."""
    with tempfile.TemporaryDirectory(prefix="wirescope-budget-summary-") as directory:
        root = Path(directory)
        recording_copy = root / ("recording.har" if Path(recording).suffix.casefold() == ".har" else "recording.jsonl")
        _bounded_snapshot(recording, recording_copy, MAX_BUDGET_SUMMARY_INPUT_BYTES)
        policy_copy = root / "policy.json"
        if policy:
            _bounded_snapshot(policy, policy_copy, MAX_BUDGET_POLICY_BYTES)
        yield str(recording_copy), str(policy_copy) if policy else None


def summary_request_count(recording: str) -> Optional[int]:
    """Strictly preflight explicit JSONL records before gating their metrics.

    CDP's normal analyzer tolerates incomplete sensor data; malformed request
    identities must not disappear silently from a CI request-count budget.
    """
    if Path(recording).suffix.casefold() == ".har":
        return None  # The HAR analyzer uses the strict bounded HAR parser.
    from .importers import _iter_jsonl_objects

    cdp = proxy = 0
    saw_cdp = False
    request_events = {"Network.requestWillBeSent", "Network.responseReceived",
                      "Network.requestWillBeSentExtraInfo", "Network.responseReceivedExtraInfo",
                      "Network.dataReceived", "Network.requestServedFromCache",
                      "Network.loadingFinished", "Network.loadingFailed"}
    for _, row in _iter_jsonl_objects(Path(recording)):
        if row.get("type") == "cdp_event":
            saw_cdp = True
            method, params = row.get("method"), row.get("params")
            if not isinstance(method, str) or not isinstance(params, dict):
                raise ValueError("invalid CDP event structure")
            if method in request_events and (not isinstance(params.get("requestId"), str)
                                            or not params["requestId"]):
                raise ValueError("missing CDP request identity")
            if method == "Network.requestWillBeSent":
                request = params.get("request")
                if not isinstance(request, dict) or any(
                    not isinstance(request.get(field), str) or not request[field] for field in ("url", "method")
                ):
                    raise ValueError("invalid CDP request structure")
                if "redirectResponse" in params and not isinstance(params["redirectResponse"], dict):
                    raise ValueError("invalid redirect response")
                cdp += 1
            if method == "Network.responseReceived" and not isinstance(params.get("response"), dict):
                raise ValueError("invalid CDP response structure")
        elif row.get("type") == "proxy_request":
            if not isinstance(row.get("target"), str) or not row["target"]:
                raise ValueError("invalid proxy target")
            if "response" in row and not isinstance(row["response"], dict):
                raise ValueError("invalid proxy response")
            proxy += 1
    if saw_cdp and proxy:
        raise ValueError("mixed CDP/proxy sources cannot be evaluated as one budget")
    if not cdp and not proxy:
        raise ValueError("no recorded request starts available for budget")
    return cdp or proxy


def load_budget_policy(path: str) -> Dict[str, float]:
    source = Path(path)
    with source.open("rb") as stream:
        raw = stream.read(MAX_BUDGET_POLICY_BYTES + 1)
    if len(raw) > MAX_BUDGET_POLICY_BYTES:
        raise ValueError("budget policy exceeds 64 KiB")
    try:
        value = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=_unique_pairs,
                           parse_constant=_reject_constant, parse_float=Decimal)
    except InvalidOperation as exc:
        raise ValueError("budget policy contains an invalid decimal number") from exc
    except RecursionError as exc:
        raise ValueError("budget policy JSON is nested too deeply") from exc
    if not isinstance(value, dict):
        raise ValueError("budget policy root must be a JSON object")
    # schema_version is a discriminator, not a budget knob. Never try the
    # legacy form if it is present but unsupported or the envelope is invalid.
    if "schema_version" in value:
        version = value["schema_version"]
        if type(version) is not int or version != BUDGET_POLICY_SCHEMA_VERSION:
            raise ValueError("$.schema_version: unsupported budget policy schema_version; expected integer 1")
        if "budgets" not in value:
            raise ValueError("$.budgets: required in a versioned policy")
        if len(value) != 2:
            raise ValueError("$: only schema_version and budgets are permitted")
        limits = value["budgets"]
        if not isinstance(limits, dict) or not limits:
            raise ValueError("$.budgets: expected a nonempty object")
        normalized: Dict[str, float] = {}
        for key in sorted(limits):
            # Private diagnostics may identify documented metrics or ordinary
            # misspellings, but never expand arbitrary strings into log paths.
            path_label = f"$.budgets.{key}" if re.fullmatch(r"[a-z_]{1,48}", key) else "$.budgets[?]"
            if key not in BUDGET_RULES:
                raise ValueError(f"{path_label}: unknown budget key")
            if limits[key] is None:
                raise ValueError(f"{path_label}: null is not a limit")
            try:
                normalized.update(normalize_budget_policy({key: limits[key]}))
            except ValueError as exc:
                raise ValueError(f"{path_label}: {exc}") from exc
        return normalized
    elif "budgets" in value:
        if len(value) != 1:
            raise ValueError("a policy with a 'budgets' object cannot contain other top-level keys")
        value = value["budgets"]
    return normalize_budget_policy(value)


def merge_budget_policy(file_policy: Mapping[str, Any], overrides: Mapping[str, Any]) -> Dict[str, float]:
    combined = dict(file_policy)
    combined.update({key: value for key, value in overrides.items() if value is not None})
    return normalize_budget_policy(combined)


def report_metrics(report: Mapping[str, Any]) -> Dict[str, float]:
    summary = report.get("summary", {})
    scores = report.get("scores", {})
    if not isinstance(summary, Mapping) or not isinstance(scores, Mapping):
        raise ValueError("analysis does not contain summary and score objects")
    metrics: Dict[str, float] = {}
    for key in (
        "requests",
        "transfer_bytes",
        "page_span_ms",
        "navigation_onload_ms",
        "failed",
        "http_errors",
        "third_party_percent",
        "trackers",
        "cache_percent",
    ):
        value = _finite_nonnegative(summary.get(key))
        if value is None:
            continue
        if key.endswith("_percent"):
            if value > 100:
                continue
        elif not key.endswith("_ms") and value != int(value):
            continue
        metrics[key] = value
    har_timing = summary.get("har_timing")
    har_evidence_present = isinstance(har_timing, Mapping) and "response_evidence" in har_timing
    if "cdp_request_evidence" in summary or har_evidence_present:
        # Legacy summary.transfer_bytes is an observed subtotal; require complete
        # recorded coverage if newer evidence is present. Older reports retain
        # their previous behavior.
        metrics.pop("transfer_bytes", None)
        evidence = summary.get("cdp_request_evidence") if "cdp_request_evidence" in summary else har_timing["response_evidence"]
        transfer = evidence.get("transfer_bytes") if isinstance(evidence, Mapping) else None
        if isinstance(transfer, Mapping):
            total = _finite_nonnegative(transfer.get("complete_total"))
            observed = _finite_nonnegative(transfer.get("observed_sum"))
            reported = transfer.get("reported")
            unavailable = transfer.get("unavailable")
            if (total is not None and total == int(total) and observed == total
                    and type(reported) is int and reported >= 0
                    and type(unavailable) is int and unavailable == 0
                    and reported == metrics.get("requests")
                    and (not har_evidence_present or (type(transfer.get("partial")) is int
                         and transfer["partial"] == 0
                         and type(evidence.get("request_count")) is int
                         and evidence["request_count"] == reported))):
                metrics["transfer_bytes"] = total
        if har_evidence_present:
            metrics.pop("cache_percent", None)
            cache = evidence.get("cache") if isinstance(evidence, Mapping) else None
            if isinstance(cache, Mapping):
                hits = cache.get("reported_hits")
                unknown = cache.get("unknown")
                percentage = _finite_nonnegative(cache.get("hit_percent"))
                if (type(hits) is int and hits > 0 and type(unknown) is int and unknown == 0
                        and hits == metrics.get("requests") and percentage == 100
                        and type(evidence.get("request_count")) is int and evidence["request_count"] == hits):
                    metrics["cache_percent"] = percentage
    if "failed" in metrics and "http_errors" in metrics:
        combined = _finite_nonnegative(metrics["failed"] + metrics["http_errors"])
        if combined is not None:
            metrics["errors"] = combined
    for key in ("overall", "performance", "reliability", "privacy", "security"):
        value = _finite_nonnegative(scores.get(key))
        if value is not None and value <= 100:
            metrics[f"{key}_score"] = value
    return metrics


def evaluate_budgets(report: Mapping[str, Any], policy: Mapping[str, Any]) -> Dict[str, Any]:
    budgets = normalize_budget_policy(policy)
    if report.get("parse_errors"):
        raise ValueError("budget metrics are not available for a partially decoded recording")
    metrics = report_metrics(report)
    checks = []
    for policy_key, limit in sorted(budgets.items()):
        rule = BUDGET_RULES[policy_key]
        if rule.metric not in metrics:
            source_type = report.get("source_type", "recording")
            raise ValueError(f"metric {rule.metric!r} is not available for {source_type}")
        actual = metrics[rule.metric]
        passed = actual <= limit if rule.operator == "max" else actual >= limit
        overage = max(0, actual - limit) if rule.operator == "max" else max(0, limit - actual)
        checks.append(
            {
                "policy": policy_key,
                "metric": rule.metric,
                "label": rule.label,
                "operator": "<=" if rule.operator == "max" else ">=",
                "limit": limit,
                "actual": actual,
                "overage": round(overage, 2),
                "passed": passed,
            }
        )
    violations = [item for item in checks if not item["passed"]]
    return {
        "schema_version": 1,
        "source_type": report.get("source_type", "recording"),
        "passed": not violations,
        "checked": len(checks),
        "budgets": budgets,
        "metrics": {item["metric"]: item["actual"] for item in checks},
        "checks": checks,
        "violations": violations,
    }
