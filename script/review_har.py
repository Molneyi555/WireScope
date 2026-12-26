"""Private, read-only HAR projection for the deliberately restricted review engine."""
from __future__ import annotations

from contextlib import contextmanager
import math
import os
from pathlib import Path
import signal
import stat
import tempfile
from typing import Any, Dict, Iterator, Optional

MAX_INPUT_BYTES = 16 * 1024 * 1024
MAX_INPUT_REQUESTS = 20_000
MAX_DISPLAY_REQUESTS = 200
MAX_BYTES = 2**63 - 1
MAX_MS = 1e15

FINDINGS = {
    "unencrypted-http": ("Observed cleartext HTTP", "Review whether the recorded resource can use HTTPS."),
    "legacy-tls": ("Legacy TLS observed", "Review the recorded TLS evidence and server configuration."),
    "request-errors": ("HTTP errors or no-response markers", "Inspect the original recording locally for the affected requests."),
    "slow-requests": ("Slow recorded requests", "Review recorded durations and individual timing stages."),
    "large-resources": ("Large observed response sizes", "Review complete size evidence and optimize resource size where relevant."),
    "duplicate-requests": ("Repeated redacted targets", "Check related requests and caching in the original recording."),
    "tracking-requests": ("Possible tracking signatures", "Review whether matched endpoints are necessary; signatures are not proof of tracking."),
    "third-party-heavy": ("Possible high third-party share", "Review inferred origin and dependencies; request context may be incomplete."),
    "http1-heavy": ("HTTP/1.x observed", "Review the recorded protocol before considering HTTP/2 or HTTP/3."),
    "low-cache-hit": ("Low recorded cache-hit estimate", "Review cache evidence; an absent marker is not a cache miss."),
    "clean-session": ("No flagged rule in recorded evidence", "This limited report does not prove security or complete capture."),
}
LIMITATIONS = [
    "Only the selected local HAR was read; no live capture, DNS lookup or active probe.",
    "All host labels and request IDs are local aliases; URLs, paths, query values, headers, IPs, file names and raw findings are omitted.",
    "Unknown measurements remain null. HTTP status and cache counts reflect recorded evidence only; a no-response marker is not proof of a transport fault.",
    "Request span and the sole HAR page's navigation onLoad use different clocks. Repeated-target counts use the analyzer's redacted targets, not identical request content.",
    "Summary and slowest request describe all decoded rows. Only the first 200 chronological rows are shown.",
    "This projection is minimized, not anonymous: counts, relative timing, sizes and patterns can still reveal activity.",
]


class ReviewCancelled(BaseException):
    """Interrupt selected-file analysis without being swallowed as bad input."""
    def __init__(self, signum: int):
        super().__init__("selected HAR operation cancelled")
        self.signum = signum


@contextmanager
def _cancellable_snapshot_directory(prefix: str) -> Iterator[Path]:
    """Own raw snapshots until the selected command completes or is interrupted.

    SIGTERM is the native runner's cooperative cancellation signal. SIGINT
    is the ordinary Terminal interrupt. A first signal unwinds Python file
    and temporary-directory contexts; repeated signals are deferred while
    that cleanup runs. SIGKILL and process/OS crashes remain outside this
    guarantee.
    """
    watched = (signal.SIGTERM, signal.SIGINT)
    previous = {sig: signal.getsignal(sig) for sig in watched}
    if any(handler is None for handler in previous.values()):
        # Python cannot restore a foreign C-only handler. Refuse before
        # creating a raw snapshot rather than leaving process handlers altered.
        raise ValueError("selected HAR cancellation handler is unavailable")
    interrupted: Optional[int] = None

    def cancel(signum: int, _frame: Any) -> None:
        nonlocal interrupted
        if interrupted is None:
            interrupted = signum
            # A BaseException deliberately bypasses generic analyzer/input
            # Exception handlers. Never interrupt cleanup a second time.
            raise ReviewCancelled(signum)

    workspace = None
    try:
        # The selected engine routes execute on Python's main thread. Install
        # only for this workspace, never on normal CLI or sensor execution.
        for sig in watched:
            signal.signal(sig, cancel)
        try:
            workspace = tempfile.TemporaryDirectory(prefix=prefix)
            try:
                yield Path(workspace.name)
            finally:
                workspace.cleanup()
        except ReviewCancelled:
            # The first signal might have arrived DURING a normal cleanup,
            # after TemporaryDirectory detached its finalizer. A second,
            # idempotent cleanup handles remaining files with repeat signals
            # suppressed. No raw bytes can be written before assignment.
            if workspace is not None:
                workspace.cleanup()
            raise
    finally:
        for sig in reversed(watched):
            signal.signal(sig, previous[sig])


def _signature(info: os.stat_result) -> tuple:
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _copy_selected_har(path: str, target: Path) -> None:
    """Open one regular file through directory descriptors, never follow links."""
    if (not isinstance(path, str) or not path.startswith("/") or len(path) > 4096
            or "\0" in path or Path(path).suffix.lower() != ".har"):
        raise ValueError("review requires an absolute HAR path")
    components = path.split("/")[1:]
    if any(part in ("", ".", "..") for part in components):
        raise ValueError("review requires a canonical absolute file path")
    # Keep the opened directory identity at each step. A concurrent rename
    # cannot redirect this walk via a replacement symlink. Nonblocking open
    # prevents a substituted FIFO from hanging before fstat.
    nofollow = os.O_NOFOLLOW
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | nofollow
    parent = os.open("/", dir_flags)
    try:
        for component in components[:-1]:
            child = os.open(component, dir_flags, dir_fd=parent)
            os.close(parent)
            parent = child
        descriptor = os.open(components[-1], os.O_RDONLY | nofollow | os.O_NONBLOCK, dir_fd=parent)
    finally:
        os.close(parent)
    with os.fdopen(descriptor, "rb") as source:
        before = os.fstat(source.fileno())
        if not stat.S_ISREG(before.st_mode) or not 1 <= before.st_size <= MAX_INPUT_BYTES:
            raise ValueError("review input is not a bounded regular HAR file")
        count = 0
        # The analyzer accepts a pathname. Snapshot the already opened file
        # privately, then pass only this immutable-by-construction copy.
        output = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(output, "wb") as stream:
            for chunk in iter(lambda: source.read(64 * 1024), b""):
                count += len(chunk)
                if count > before.st_size or count > MAX_INPUT_BYTES:
                    raise ValueError("review input changed or exceeds file limit")
                stream.write(chunk)
        after = os.fstat(source.fileno())
        if _signature(before) != _signature(after) or count != before.st_size:
            raise ValueError("review input changed during snapshot")


def _bytes(value: Any) -> Optional[int]:
    return value if type(value) is int and 0 <= value <= MAX_BYTES else None


def _ms(value: Any) -> Optional[float]:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if not 0 <= value <= MAX_MS:
        return None
    number = float(value)
    return number if math.isfinite(number) else None


def _type(value: Any) -> str:
    mime = value[:128].lower().split(";", 1)[0].strip() if isinstance(value, str) else ""
    if mime in ("text/html", "application/xhtml+xml"):
        return "Document"
    if mime.startswith("image/"):
        return "Image"
    if mime in ("application/javascript", "text/javascript", "application/x-javascript", "application/ecmascript"):
        return "Script"
    if mime == "text/css":
        return "Stylesheet"
    if mime.startswith("font/") or mime in ("application/font-woff", "application/vnd.ms-fontobject", "application/x-font-ttf"):
        return "Font"
    if mime.startswith(("audio/", "video/")):
        return "Media"
    if mime in ("application/json", "application/xml", "text/xml", "application/octet-stream") or mime.endswith("+json"):
        return "Data"
    return "Other"


def _project(report: Dict[str, Any], declared: int) -> Dict[str, Any]:
    rows = report["requests"]
    raw_summary = report["summary"]
    if report.get("source_type") != "har" or report.get("parse_errors") or len(rows) != declared:
        raise ValueError("review archive was not completely decoded")
    hosts: Dict[str, str] = {}
    displayed = []
    slowest = None
    cached = http_errors = failed = known_transfers = transfer_sum = 0
    full_measurements = bool(rows)
    for index, row in enumerate(rows, 1):
        host = row.get("domain")
        if isinstance(host, str) and host and host != "unknown":
            if host not in hosts:
                hosts[host] = f"Host {len(hosts)+1}"
            alias = hosts[host]
        else:
            alias = None
        raw_status = row.get("status")
        status = raw_status if type(raw_status) is int and 100 <= raw_status <= 599 else None
        no_response = True if type(raw_status) is int and raw_status == 0 else False if status is not None else None
        transfer = _bytes(row.get("har_reported_transfer_bytes"))
        if transfer is not None:
            known_transfers += 1
            transfer_sum += transfer
        cached_hit = True if row.get("har_cache_hit") in ("memory", "disk") else None
        cached += int(cached_hit is True)
        http_errors += int(status is not None and status >= 400)
        failed += int(no_response is True)
        timings = row.get("timing") or {}
        request = {
            "id": f"Request {index}",
            "domain": alias,
            "resource_type": _type(row.get("resource_type")),
            "offset_ms": _ms(row.get("offset_ms")),
            "duration_ms": _ms(row.get("duration_ms")),
            "waiting_ms": _ms(timings.get("ttfb_ms")),
            "status": status,
            "transfer_bytes": transfer,
            "from_cache": cached_hit,
            "failed": no_response,
        }
        if any(request[key] is None for key in ("offset_ms", "duration_ms", "waiting_ms", "status", "transfer_bytes")):
            full_measurements = False
        if index <= MAX_DISPLAY_REQUESTS:
            displayed.append(request)
        if request["duration_ms"] is not None and (slowest is None or request["duration_ms"] > slowest["duration_ms"]):
            slowest = request
    declared_transfer = _bytes(raw_summary["har_timing"]["response_evidence"]["transfer_bytes"]["complete_total"])
    total_transfer = (declared_transfer if rows and known_transfers == len(rows)
                      and declared_transfer == transfer_sum else None)
    span = _ms(raw_summary.get("page_span_ms"))
    duplicates = raw_summary.get("duplicate_requests")
    if type(duplicates) is not int or not 0 <= duplicates <= len(rows):
        raise ValueError("review duplicate count unavailable")
    findings = []
    for finding in report.get("findings", []):
        code = finding.get("code")
        severity = finding.get("severity")
        if code not in FINDINGS or severity not in ("critical", "warning", "info", "ok"):
            continue
        if code == "request-errors" and not (http_errors or failed):
            continue
        title, recommendation = FINDINGS[code]
        findings.append({"code": code, "severity": severity, "title": title, "recommendation": recommendation})
        if len(findings) >= 12:
            break
    return {
        "schema_version": 1,
        "source": "selected-local-har",
        "status": "complete" if full_measurements and span is not None and total_transfer is not None else "incomplete",
        "total_requests": declared,
        "truncated": len(displayed) < declared,
        "summary": {
            "requests": len(rows),
            "domains": len(hosts),
            "transfer_bytes": total_transfer,
            "page_span_ms": span,
            "navigation_onload_ms": _ms(raw_summary.get("navigation_onload_ms")),
            "http_errors": http_errors,
            "cached": cached,
            "duplicate_requests": duplicates,
        },
        "requests": displayed,
        "slowest_request": slowest,
        "findings": findings,
        "limitations": list(LIMITATIONS),
    }


def _analyze_snapshot(snapshot: Path, comparison_index=None) -> tuple:
    from wirescope.analyzer import analyze_recording
    from wirescope.har import _load_bounded_har

    # Reuse the strict parser to enforce the lower review-specific row cap
    # before materializing normalized analysis rows. Both reads see the
    # same isolated snapshot, not the original path.
    parsed = _load_bounded_har(str(snapshot))
    log = parsed.get("log")
    entries = log.get("entries") if isinstance(log, dict) else None
    if not isinstance(entries, list) or len(entries) > MAX_INPUT_REQUESTS:
        raise ValueError("review HAR entry limit or format is invalid")
    declared = len(entries)
    del parsed, log, entries
    if comparison_index is None:
        report = analyze_recording(str(snapshot), show_sensitive=False)
    else:
        report = analyze_recording(str(snapshot), show_sensitive=False, _comparison_index=comparison_index)
    if report.get("source_type") != "har" or report.get("parse_errors") or len(report["requests"]) != declared:
        raise ValueError("review archive was not completely decoded")
    return report, declared


def review_har(path: str) -> Dict[str, Any]:
    with _cancellable_snapshot_directory("wirescope-selected-har-") as directory:
        snapshot = directory / "selected.har"
        _copy_selected_har(path, snapshot)
        report, declared = _analyze_snapshot(snapshot)
        return _project(report, declared)
