from __future__ import annotations

import errno
import hashlib
import json
import math
import mimetypes
import os
import platform
import re
import sqlite3
import stat
import tempfile
import time
import uuid
from bisect import insort_right
from collections import deque
from contextlib import closing
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, BinaryIO, Callable, Deque, Dict, Iterable, List, Optional, Sequence, Tuple, cast
from urllib.parse import urlsplit

from . import __version__
from .artifacts import PRIVATE_FILE_MODE, ArtifactSecurityError, verify_private_artifact
from .models import Connection, utc_now


SESSION_SCHEMA_VERSION = 3
EVENT_SCHEMA_VERSION = 2
SUPPORTED_SESSION_SCHEMA_VERSIONS = (1, 2, 3)
SUPPORTED_EVENT_SCHEMA_VERSIONS = (1, 2)
DEFAULT_SESSION_SUFFIX = ".wsdb"
SQLITE_APPLICATION_ID = 0x57534350  # "WSCP"
SQLITE_USER_VERSION = SESSION_SCHEMA_VERSION
HIGH_CONFIDENCE_MIN = 0.85
MEDIUM_CONFIDENCE_MIN = 0.60

# Import and SQLite limits are deliberately generous enough for long captures,
# while preventing a single hostile scalar/line/file from consuming unbounded
# memory in parsers that necessarily materialize JSON.
MAX_SQLITE_VALUE_BYTES = 16 * 1024 * 1024
MAX_JSON_VALUE_CHARS = 16 * 1024 * 1024
MAX_JSONL_FILE_BYTES = 2 * 1024 * 1024 * 1024
MAX_HAR_FILE_BYTES = 256 * 1024 * 1024
MAX_JSONL_LINE_BYTES = 8 * 1024 * 1024
MAX_INGEST_EVENTS = 1_000_000
MAX_HAR_REQUESTS = 500_000
MAX_EVIDENCE_NODES = 100_000
MAX_EVIDENCE_REFERENCES = 100_000
MAX_VERIFY_REFERENCE_EVENTS = 2_000_000
MAX_VERIFY_SQLITE_BYTES = 8 * 1024 * 1024 * 1024
MAX_HASH_FILE_BYTES = 8 * 1024 * 1024 * 1024
MAX_SUMMARY_SESSIONS = 10_000
MAX_SUMMARY_GROUPS = 10_000
MAX_SUMMARY_TEXT_BYTES = 64 * 1024 * 1024
MAX_ATTACHMENTS = 100_000
MAX_ATTACHMENT_URI_CHARS = 16_384
DEFAULT_GRAPH_SECONDS = 2.0
MAX_GRAPH_SECONDS = 30.0
RETENTION_POLICY_SCHEMA_VERSION = 1
FORENSIC_CHAIN_ALGORITHM = "sha256-chain-v1"

# These stable numeric categories come from SQLite's public sqlite3_limit API.
# Python 3.9 exposes Connection.setlimit only on some builds and its typeshed
# stubs do not expose the module constants, so keep compatible local aliases.
_SQLITE_LIMIT_LENGTH: int = getattr(sqlite3, "SQLITE_LIMIT_LENGTH", 0)
_SQLITE_LIMIT_SQL_LENGTH: int = getattr(sqlite3, "SQLITE_LIMIT_SQL_LENGTH", 1)
_SQLITE_LIMIT_ATTACHED: int = getattr(sqlite3, "SQLITE_LIMIT_ATTACHED", 7)

CANONICAL_EVENT_TYPES = {
    "connection_open": "connection.opened",
    "connection_close": "connection.closed",
    "session_start": "session.started",
    "session_end": "session.finished",
}


class SessionError(RuntimeError):
    """Raised when a WireScope session cannot be opened or interpreted."""


class ImportCancelled(KeyboardInterrupt):
    """Cooperative offline import cancellation, before final publication/commit."""


def _check_import_cancel(cancel_requested: Optional[Callable[[], bool]]) -> None:
    if cancel_requested is not None and cancel_requested():
        # A KeyboardInterrupt subclass also maps to CLI exit code 130.
        # Do not include source values or a callback repr in diagnostics.
        raise ImportCancelled("offline session import cancelled")


@dataclass(frozen=True)
class EventEnvelope:
    event_type: str
    source: str
    payload: Dict[str, Any] = field(default_factory=dict)
    timestamp: str = field(default_factory=utc_now)
    severity: str = "info"
    confidence: Optional[float] = None
    entity_id: Optional[str] = None
    correlation_id: Optional[str] = None
    artifact_id: Optional[str] = None
    source_index: Optional[int] = None
    original_timestamp: Optional[str] = None
    schema_version: int = EVENT_SCHEMA_VERSION

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class EventBus:
    """Small synchronous event bus shared by recorders and future views."""

    def __init__(self) -> None:
        self._subscribers: List[Callable[[EventEnvelope], None]] = []

    def subscribe(self, callback: Callable[[EventEnvelope], None]) -> Callable[[], None]:
        self._subscribers.append(callback)

        def unsubscribe() -> None:
            if callback in self._subscribers:
                self._subscribers.remove(callback)

        return unsubscribe

    def publish(self, event: EventEnvelope) -> None:
        for callback in tuple(self._subscribers):
            callback(event)


def _json(value: Any) -> str:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    )


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"invalid JSON numeric constant: {token}")


def _load_json(value: Optional[str], fallback: Any) -> Any:
    if not value or not isinstance(value, str) or len(value) > MAX_JSON_VALUE_CHARS:
        return fallback
    try:
        return json.loads(value, parse_constant=_reject_json_constant)
    except (TypeError, ValueError, RecursionError):
        return fallback


def confidence_band(value: Optional[float]) -> str:
    if value is None:
        return "unknown"
    if value >= HIGH_CONFIDENCE_MIN:
        return "high"
    if value >= MEDIUM_CONFIDENCE_MIN:
        return "medium"
    return "low"


_SOURCE_CLOCK_TIMESTAMP = re.compile(
    r"(\d{4}-\d{2}-\d{2}[Tt ]\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?([Zz]|[+-]\d{2}:\d{2})",
    re.ASCII,
)
_UNKNOWN_CLOCK_NORMALIZATIONS = ("ingest-time", "unparseable-source-time", "assumed-utc")
_NO_SOURCE_CLOCK = object()


def _source_clock_instant(value: Any) -> Optional[datetime]:
    """Strict, explicit timezone source time (not a storage index)."""
    if not isinstance(value, str):
        return None
    match = _SOURCE_CLOCK_TIMESTAMP.fullmatch(value)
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
    except (OSError, OverflowError, ValueError):
        return None


def _normalize_timestamp(value: Any) -> Tuple[str, Optional[str], str]:
    """Return a storage timestamp, original representation and clock basis."""
    if value in (None, ""):
        return utc_now(), None, "ingest-time"
    original = str(value)
    try:
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            parsed = datetime.fromtimestamp(float(value), timezone.utc)
            return parsed.isoformat(timespec="milliseconds"), original, "unix-seconds"
        aware = _source_clock_instant(value)
        if aware is not None:
            return aware.isoformat(timespec="milliseconds"), original, "source-timezone"
        if isinstance(value, str):
            parsed = datetime.fromisoformat(value)
            if parsed.tzinfo is None:
                # Kept for storage compatibility only; NOT actual UTC evidence.
                return parsed.replace(tzinfo=timezone.utc).isoformat(timespec="milliseconds"), original, "assumed-utc"
    except (OSError, OverflowError, ValueError):
        pass
    return utc_now(), original, "unparseable-source-time"


def _with_source_clock(payload: Dict[str, Any], clock_basis: Optional[str],
                       source_clock: Any = _NO_SOURCE_CLOCK) -> Dict[str, Any]:
    """Keep provenance even on specialized ingestion paths.

    The normalized storage clock must not promote a producer's explicitly
    unknown or unaligned source clock into observed UTC.
    """
    if source_clock is _NO_SOURCE_CLOCK:
        source_clock = payload.get("clock", _NO_SOURCE_CLOCK)
    if source_clock is not _NO_SOURCE_CLOCK:
        if isinstance(source_clock, dict):
            clock = dict(source_clock)
            original_basis = clock.get("normalization")
            if clock_basis and (clock_basis in _UNKNOWN_CLOCK_NORMALIZATIONS
                                or original_basis not in _UNKNOWN_CLOCK_NORMALIZATIONS):
                clock["normalization"] = clock_basis
            payload["clock"] = clock
        else:
            # Malformed/redacted metadata is retained as unknown, never
            # overwritten with a known-looking normalized storage timestamp.
            payload["clock"] = source_clock
    elif clock_basis:
        payload["clock"] = {"normalization": clock_basis}
    return payload


def validate_retention_policy(value: Any) -> Dict[str, Any]:
    if not isinstance(value, dict):
        raise ValueError("retention policy must be a JSON object")
    allowed = {"schema_version", "max_age_days", "max_unreferenced_events", "max_attachment_references"}
    unknown = set(value) - allowed
    if unknown:
        raise ValueError(f"retention policy has unknown fields: {', '.join(sorted(unknown))}")
    version = value.get("schema_version", RETENTION_POLICY_SCHEMA_VERSION)
    if not isinstance(version, int) or isinstance(version, bool) or version != RETENTION_POLICY_SCHEMA_VERSION:
        raise ValueError("unsupported retention policy schema")
    normalized: Dict[str, Any] = {"schema_version": RETENTION_POLICY_SCHEMA_VERSION}
    for name in ("max_age_days", "max_unreferenced_events", "max_attachment_references"):
        raw = value.get(name)
        if raw is None:
            normalized[name] = None
            continue
        if not isinstance(raw, int) or isinstance(raw, bool) or raw < 0:
            raise ValueError(f"retention policy {name} must be a non-negative integer or null")
        normalized[name] = raw
    if all(normalized[name] is None for name in allowed - {"schema_version"}):
        raise ValueError("retention policy must define at least one limit")
    return normalized


def _hash_file(
    path: Path, *, cancel_requested: Optional[Callable[[], bool]] = None
) -> Tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    _check_import_cancel(cancel_requested)
    with _open_regular_binary(path) as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            _check_import_cancel(cancel_requested)
            digest.update(chunk)
            size += len(chunk)
            if size > MAX_HASH_FILE_BYTES:
                raise SessionError(f"input exceeds the {MAX_HASH_FILE_BYTES}-byte hashing limit: {path}")
    _check_import_cancel(cancel_requested)
    return digest.hexdigest(), size


def _hash_file_bounded(
    path: Path, max_bytes: int, *, cancel_requested: Optional[Callable[[], bool]] = None
) -> Tuple[str, int]:
    _check_import_cancel(cancel_requested)
    before = _inspect_session_path(path)
    if before.st_size > max_bytes:
        raise SessionError(f"input exceeds the {max_bytes}-byte processing limit: {path}")
    if cancel_requested is None:
        digest, size = _hash_file(path)
    else:
        digest, size = _hash_file(path, cancel_requested=cancel_requested)
    if size > max_bytes:
        raise SessionError(f"input exceeds the {max_bytes}-byte processing limit: {path}")
    return digest, size


def _sqlite_content_state(path: Path) -> Dict[str, Tuple[str, int]]:
    """Fingerprint durable SQLite content (main DB plus transactional sidecars)."""

    state = {"database": _hash_file_bounded(path, MAX_VERIFY_SQLITE_BYTES)}
    remaining_bytes = MAX_VERIFY_SQLITE_BYTES - state["database"][1]
    for label, candidate in (
        ("wal", Path(f"{path}-wal")),
        ("journal", Path(f"{path}-journal")),
    ):
        try:
            info = os.lstat(candidate)
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(info.st_mode):
            raise ArtifactSecurityError(f"refusing symlink SQLite sidecar: {candidate}")
        if not stat.S_ISREG(info.st_mode):
            raise ArtifactSecurityError(f"SQLite sidecar is not a regular file: {candidate}")
        try:
            state[label] = _hash_file_bounded(candidate, remaining_bytes)
            remaining_bytes -= state[label][1]
        except FileNotFoundError as exc:
            raise SessionError(f"SQLite sidecar changed while it was being fingerprinted: {candidate}") from exc
    return state


def _sqlite_content_fingerprint(state: Dict[str, Tuple[str, int]]) -> str:
    encoded = _json(
        [
            {"component": name, "sha256": digest, "size_bytes": size}
            for name, (digest, size) in sorted(state.items())
        ]
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _same_file(first: Path, second: Path) -> bool:
    """Compare paths without requiring a missing destination to exist."""

    if first == second:
        return True
    try:
        return os.path.samefile(first, second)
    except OSError:
        return False


def _publish_new_private_file(temporary: Path, destination: Path, label: str) -> None:
    """Publish with create-if-absent semantics, closing the lstat/replace race."""

    try:
        os.link(temporary, destination, follow_symlinks=False)
    except FileExistsError as exc:
        raise SessionError(f"{label} destination appeared during publication: {destination}") from exc
    except OSError as exc:
        raise SessionError(f"cannot publish {label} destination atomically: {destination}: {exc}") from exc
    temporary.unlink()
    verify_private_artifact(destination, repair_mode=False)


def _entity_id(session_id: str, entity_type: str, key: str) -> str:
    digest = hashlib.sha256(f"{session_id}\0{entity_type}\0{key}".encode("utf-8", errors="replace")).hexdigest()[:24]
    return f"{entity_type[:4]}_{digest}"


def _inspect_session_path(path: Path) -> os.stat_result:
    try:
        info = os.lstat(path)
    except FileNotFoundError as exc:
        raise SessionError(f"session does not exist: {path}") from exc
    if stat.S_ISLNK(info.st_mode):
        raise ArtifactSecurityError(f"refusing symlink session path: {path}")
    if not stat.S_ISREG(info.st_mode):
        raise ArtifactSecurityError(f"session path is not a regular file: {path}")
    return info


def _open_regular_binary(path: Path) -> BinaryIO:
    """Open a regular input without following a swapped final symlink."""

    before = _inspect_session_path(path)
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.EMLINK):
            raise ArtifactSecurityError(f"refusing symlink input path: {path}") from exc
        raise
    try:
        opened = os.fstat(descriptor)
        if not stat.S_ISREG(opened.st_mode):
            raise ArtifactSecurityError(f"input path is not a regular file: {path}")
        if (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino):
            raise ArtifactSecurityError(f"input path changed while it was being opened: {path}")
        return os.fdopen(descriptor, "rb")
    except BaseException:
        os.close(descriptor)
        raise


def _ensure_sqlite_path(path: Path) -> bool:
    """Prepare a destination and return whether it is an empty new database."""

    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        flags = (
            os.O_WRONLY
            | os.O_CREAT
            | os.O_EXCL
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NOFOLLOW", 0)
        )
        try:
            descriptor = os.open(path, flags, PRIVATE_FILE_MODE)
        except FileExistsError as exc:
            raise ArtifactSecurityError(f"session destination appeared while it was being created: {path}") from exc
        try:
            opened = os.fstat(descriptor)
            if not stat.S_ISREG(opened.st_mode):
                raise ArtifactSecurityError(f"session destination is not a regular file: {path}")
            os.fchmod(descriptor, PRIVATE_FILE_MODE)
        finally:
            os.close(descriptor)
        return True
    if stat.S_ISLNK(info.st_mode):
        raise ArtifactSecurityError(f"refusing symlink session destination: {path}")
    if not stat.S_ISREG(info.st_mode):
        raise ArtifactSecurityError(f"session destination is not a regular file: {path}")
    return info.st_size == 0


def _sqlite_uri(path: Path, mode: str) -> str:
    # Path.as_uri() percent-encodes URI delimiters such as ?, # and %, so a
    # caller-controlled filename cannot alter SQLite's query parameters.
    return f"{path.as_uri()}?mode={mode}&nofollow=1"


def _read_only_sqlite_uri(path: Path) -> str:
    return _sqlite_uri(path, "ro")


def _inspect_sqlite_sidecars(path: Path) -> None:
    for candidate in (Path(f"{path}-wal"), Path(f"{path}-shm"), Path(f"{path}-journal")):
        try:
            info = os.lstat(candidate)
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(info.st_mode):
            raise ArtifactSecurityError(f"refusing symlink SQLite sidecar: {candidate}")
        if not stat.S_ISREG(info.st_mode):
            raise ArtifactSecurityError(f"SQLite sidecar is not a regular file: {candidate}")


def _harden_sqlite_files(
    path: Path,
    expected_database_identity: Optional[Tuple[int, int]] = None,
) -> None:
    for candidate in (path, Path(f"{path}-wal"), Path(f"{path}-shm"), Path(f"{path}-journal")):
        try:
            before = os.lstat(candidate)
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(before.st_mode):
            raise ArtifactSecurityError(f"refusing symlink SQLite file: {candidate}")
        if not stat.S_ISREG(before.st_mode):
            raise ArtifactSecurityError(f"SQLite file is not a regular file: {candidate}")
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
        try:
            descriptor = os.open(candidate, flags)
        except FileNotFoundError:
            continue
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.EMLINK):
                raise ArtifactSecurityError(f"refusing symlink SQLite file: {candidate}") from exc
            raise
        try:
            opened = os.fstat(descriptor)
            if not stat.S_ISREG(opened.st_mode):
                raise ArtifactSecurityError(f"SQLite file is not a regular file: {candidate}")
            if (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino):
                raise ArtifactSecurityError(f"SQLite file changed while being hardened: {candidate}")
            if candidate == path and expected_database_identity is not None:
                if (opened.st_dev, opened.st_ino) != expected_database_identity:
                    raise ArtifactSecurityError(f"session path was replaced while open: {path}")
            os.fchmod(descriptor, PRIVATE_FILE_MODE)
            if stat.S_IMODE(os.fstat(descriptor).st_mode) != PRIVATE_FILE_MODE:
                raise ArtifactSecurityError(f"SQLite file permissions are not owner-only: {candidate}")
        finally:
            os.close(descriptor)


def _archived_wal_snapshot(path: Path) -> Optional[tempfile.TemporaryDirectory]:
    """Isolate a detached WAL-mode export, never treat a live DB as immutable.

    Some SQLite builds create a WAL and SHM even for mode=ro on a clean
    WAL header. With an active writer and both sidecars, leave concurrency
    to SQLite. With an unpaired sidecar, do not infer database state.
    """
    wal, shm, journal = (Path(f"{path}-{ext}") for ext in ("wal", "shm", "journal"))
    if wal.exists() and shm.exists():
        return None
    with _open_regular_binary(path) as src:
        header = src.read(20)
        if len(header) != 20 or header[:16] != b"SQLite format 3\0" or header[18:20] != b"\x02\x02":
            return None
        if any(p.exists() for p in (wal, shm, journal)):
            raise SessionError("cannot read an incomplete WAL sidecar set; close the writer or use a consistent backup")
        before = os.fstat(src.fileno())
        if before.st_size > MAX_VERIFY_SQLITE_BYTES:
            raise SessionError("closed WAL snapshot exceeds the session size limit")
        private = tempfile.TemporaryDirectory(prefix="wirescope-read-")
        target = Path(private.name) / "snapshot.wsdb"
        try:
            src.seek(0)
            amount = 0
            with os.fdopen(os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY, PRIVATE_FILE_MODE), "wb") as out:
                for chunk in iter(lambda: src.read(1024 * 1024), b""):
                    amount += len(chunk)
                    if amount > before.st_size:
                        raise SessionError("source changed while copying the WAL snapshot")
                    out.write(chunk)
            after = _inspect_session_path(path)
            old = (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns)
            new = (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)
            if amount != before.st_size or old != new or any(p.exists() for p in (wal, shm, journal)):
                raise SessionError("source changed while copying the WAL snapshot")
            return private
        except BaseException:
            private.cleanup()
            raise


class SessionStore:
    """Versioned, portable SQLite storage for correlated network observations."""

    def __init__(self, path: str, *, read_only: bool = False) -> None:
        # Keep the final path component unresolved so the private-artifact
        # boundary can detect and refuse a caller-supplied symlink.
        self.path = Path(os.path.abspath(str(Path(path).expanduser())))
        self.read_only = read_only
        self.schema_version = SESSION_SCHEMA_VERSION
        self.connection: sqlite3.Connection
        self._database_identity: Optional[Tuple[int, int]] = None
        self._snapshot: Optional[tempfile.TemporaryDirectory] = None
        connection: Optional[sqlite3.Connection] = None
        try:
            _inspect_sqlite_sidecars(self.path)
            if read_only:
                prepared = _inspect_session_path(self.path)
                self._snapshot = _archived_wal_snapshot(self.path)
                read_path = Path(self._snapshot.name) / "snapshot.wsdb" if self._snapshot is not None else self.path
                # Only WireScope's private detached copy is immutable; never apply this to a live user path.
                uri = _read_only_sqlite_uri(read_path) + ("&immutable=1" if self._snapshot is not None else "")
                connection = sqlite3.connect(uri, uri=True, timeout=5.0)
            else:
                is_empty = _ensure_sqlite_path(self.path)
                prepared = _inspect_session_path(self.path)
                if not is_empty:
                    validation_connection = sqlite3.connect(
                        _read_only_sqlite_uri(self.path), uri=True, timeout=5.0
                    )
                    try:
                        validation_connection.row_factory = sqlite3.Row
                        if hasattr(validation_connection, "setlimit"):
                            validation_connection.setlimit(
                                _SQLITE_LIMIT_LENGTH,
                                MAX_SQLITE_VALUE_BYTES,
                            )
                            validation_connection.setlimit(_SQLITE_LIMIT_ATTACHED, 0)
                        validation_connection.execute("PRAGMA query_only=ON")
                        validation_connection.execute("PRAGMA trusted_schema=OFF")
                        validation_connection.execute("PRAGMA cell_size_check=ON")
                        self.connection = validation_connection
                        self.schema_version = self._validate_schema()
                        if self.schema_version != SESSION_SCHEMA_VERSION:
                            raise SessionError(
                                f"session schema {self.schema_version} is read-only; migrate it to schema "
                                f"{SESSION_SCHEMA_VERSION} before writing"
                            )
                    finally:
                        validation_connection.close()
                    after_validation = _inspect_session_path(self.path)
                    if (prepared.st_dev, prepared.st_ino) != (
                        after_validation.st_dev,
                        after_validation.st_ino,
                    ):
                        raise ArtifactSecurityError(
                            f"session path changed while it was being validated: {self.path}"
                        )
                    _inspect_sqlite_sidecars(self.path)
                connection = sqlite3.connect(_sqlite_uri(self.path, "rw"), uri=True, timeout=5.0)
            after_open = _inspect_session_path(self.path)
            if (prepared.st_dev, prepared.st_ino) != (after_open.st_dev, after_open.st_ino):
                raise ArtifactSecurityError(f"session path changed while SQLite was opening it: {self.path}")
            self._database_identity = (after_open.st_dev, after_open.st_ino)
            self.connection = connection
            self.connection.row_factory = sqlite3.Row
            if hasattr(self.connection, "setlimit"):
                self.connection.setlimit(_SQLITE_LIMIT_LENGTH, MAX_SQLITE_VALUE_BYTES)
                self.connection.setlimit(_SQLITE_LIMIT_SQL_LENGTH, 1024 * 1024)
                self.connection.setlimit(_SQLITE_LIMIT_ATTACHED, 0)
            self.connection.execute("PRAGMA busy_timeout=5000")
            self.connection.execute("PRAGMA trusted_schema=OFF")
            self.connection.execute("PRAGMA recursive_triggers=OFF")
            self.connection.execute("PRAGMA cell_size_check=ON")
            if read_only:
                self.connection.execute("PRAGMA query_only=ON")
                self.schema_version = self._validate_schema()
            elif is_empty:
                self.connection.execute("PRAGMA foreign_keys=ON")
                self._initialize()
                self.connection.execute("PRAGMA journal_mode=WAL")
                self.connection.execute("PRAGMA synchronous=NORMAL")
                _harden_sqlite_files(self.path, self._database_identity)
            else:
                # Validate before changing permissions, journal mode, schema, or
                # any other state in a caller-supplied SQLite file.
                self.schema_version = self._validate_schema()
                if self.schema_version != SESSION_SCHEMA_VERSION:
                    raise SessionError(
                        f"session schema {self.schema_version} is read-only; migrate it to schema "
                        f"{SESSION_SCHEMA_VERSION} before writing"
                    )
                _harden_sqlite_files(self.path, self._database_identity)
                self.connection.execute("PRAGMA foreign_keys=ON")
                self.connection.execute("PRAGMA journal_mode=WAL")
                self.connection.execute("PRAGMA synchronous=NORMAL")
                _harden_sqlite_files(self.path, self._database_identity)
        except BaseException:
            if connection is not None:
                connection.close()
            if self._snapshot is not None:
                self._snapshot.cleanup()
            raise

    def __enter__(self) -> "SessionStore":
        return self

    def __exit__(self, exc_type: Any, exc: Any, traceback: Any) -> None:
        try:
            if exc_type is None and not self.read_only:
                self.connection.commit()
            elif not self.read_only:
                self.connection.rollback()
        finally:
            self.close()

    def close(self) -> None:
        identity_error: Optional[Exception] = None
        try:
            self._assert_database_identity()
        except Exception as exc:
            identity_error = exc
        if not self.read_only and identity_error is None:
            try:
                # On last clean writer close, store a self-contained DB. Never wait for or disrupt other writers.
                self.connection.execute("PRAGMA busy_timeout=0")
                result = self.connection.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
                if result and result[0] == 0 and not self.connection.in_transaction:
                    self.connection.execute("PRAGMA journal_mode=DELETE")
            except sqlite3.Error:
                pass
        self.connection.close()
        if self._snapshot is not None:
            self._snapshot.cleanup()
        if not self.read_only and identity_error is None:
            _harden_sqlite_files(self.path, self._database_identity)
        if identity_error is not None:
            raise identity_error

    def _assert_database_identity(self) -> None:
        if self._database_identity is None:
            return
        current = _inspect_session_path(self.path)
        if (current.st_dev, current.st_ino) != self._database_identity:
            raise ArtifactSecurityError(f"session path was replaced while open: {self.path}")

    def _initialize(self) -> None:
        self.connection.executescript(
            f"""
            PRAGMA application_id={SQLITE_APPLICATION_ID};
            PRAGMA user_version={SQLITE_USER_VERSION};
            BEGIN IMMEDIATE;
            CREATE TABLE IF NOT EXISTS schema_info (
                component TEXT PRIMARY KEY,
                version INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS sessions (
                id TEXT PRIMARY KEY,
                title TEXT NOT NULL,
                source TEXT NOT NULL,
                status TEXT NOT NULL,
                started_at TEXT NOT NULL,
                ended_at TEXT,
                wirescope_version TEXT NOT NULL,
                host_json TEXT NOT NULL,
                config_json TEXT NOT NULL,
                summary_json TEXT NOT NULL DEFAULT '{{}}'
            );
            CREATE TABLE IF NOT EXISTS metadata (
                key TEXT PRIMARY KEY,
                value_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS artifacts (
                id TEXT PRIMARY KEY,
                session_id TEXT NOT NULL REFERENCES sessions(id),
                sha256 TEXT NOT NULL,
                size_bytes INTEGER NOT NULL,
                source_path TEXT NOT NULL,
                source_type TEXT NOT NULL,
                imported_at TEXT NOT NULL,
                metadata_json TEXT NOT NULL DEFAULT '{{}}',
                UNIQUE(session_id, sha256)
            );
            CREATE INDEX IF NOT EXISTS artifacts_hash_idx ON artifacts(session_id, sha256);
            CREATE INDEX IF NOT EXISTS artifacts_type_idx ON artifacts(session_id, source_type, imported_at);
            CREATE TABLE IF NOT EXISTS entities (
                id TEXT PRIMARY KEY,
                session_id TEXT NOT NULL REFERENCES sessions(id),
                entity_type TEXT NOT NULL,
                entity_key TEXT NOT NULL,
                label TEXT NOT NULL,
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                attributes_json TEXT NOT NULL DEFAULT '{{}}',
                UNIQUE(session_id, entity_type, entity_key),
                UNIQUE(session_id, id)
            );
            CREATE INDEX IF NOT EXISTS entities_type_idx ON entities(session_id, entity_type, last_seen);
            CREATE INDEX IF NOT EXISTS entities_label_idx ON entities(session_id, label, last_seen);
            CREATE TABLE IF NOT EXISTS relations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id TEXT NOT NULL REFERENCES sessions(id),
                source_id TEXT NOT NULL,
                relation_type TEXT NOT NULL,
                target_id TEXT NOT NULL,
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                confidence REAL,
                rule_id TEXT NOT NULL DEFAULT 'direct-observation',
                rule_version TEXT NOT NULL DEFAULT '1',
                confidence_basis TEXT,
                evidence_json TEXT NOT NULL DEFAULT '{{}}',
                UNIQUE(session_id, source_id, relation_type, target_id),
                FOREIGN KEY(session_id, source_id) REFERENCES entities(session_id, id),
                FOREIGN KEY(session_id, target_id) REFERENCES entities(session_id, id)
            );
            CREATE INDEX IF NOT EXISTS relations_source_idx ON relations(session_id, source_id, relation_type);
            CREATE INDEX IF NOT EXISTS relations_target_idx ON relations(session_id, target_id, relation_type);
            CREATE INDEX IF NOT EXISTS relations_type_time_idx ON relations(session_id, relation_type, last_seen);
            CREATE TABLE IF NOT EXISTS events (
                sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id TEXT NOT NULL UNIQUE,
                schema_version INTEGER NOT NULL,
                session_id TEXT NOT NULL REFERENCES sessions(id),
                timestamp TEXT NOT NULL,
                source TEXT NOT NULL,
                event_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                confidence REAL,
                entity_id TEXT,
                correlation_id TEXT,
                artifact_id TEXT,
                source_index INTEGER,
                original_timestamp TEXT,
                payload_json TEXT NOT NULL,
                FOREIGN KEY(session_id, entity_id) REFERENCES entities(session_id, id),
                FOREIGN KEY(artifact_id) REFERENCES artifacts(id)
            );
            CREATE INDEX IF NOT EXISTS events_time_idx ON events(session_id, timestamp, sequence);
            CREATE INDEX IF NOT EXISTS events_type_idx ON events(session_id, event_type, source);
            CREATE INDEX IF NOT EXISTS events_entity_idx ON events(session_id, entity_id, timestamp);
            CREATE INDEX IF NOT EXISTS events_correlation_idx ON events(session_id, correlation_id, timestamp);
            CREATE INDEX IF NOT EXISTS events_artifact_idx ON events(artifact_id, source_index);
            CREATE TABLE IF NOT EXISTS findings (
                id TEXT PRIMARY KEY,
                session_id TEXT NOT NULL REFERENCES sessions(id),
                timestamp TEXT NOT NULL,
                rule_id TEXT NOT NULL,
                title TEXT NOT NULL,
                category TEXT NOT NULL,
                severity TEXT NOT NULL,
                confidence REAL,
                entity_id TEXT REFERENCES entities(id),
                evidence_json TEXT NOT NULL,
                explanation TEXT NOT NULL,
                recommendation TEXT NOT NULL,
                pack_id TEXT,
                pack_version TEXT,
                limitations_json TEXT NOT NULL DEFAULT '[]',
                status TEXT NOT NULL DEFAULT 'open'
            );
            CREATE TABLE IF NOT EXISTS attachments (
                id TEXT PRIMARY KEY,
                session_id TEXT NOT NULL REFERENCES sessions(id),
                event_id TEXT REFERENCES events(event_id),
                attachment_type TEXT NOT NULL,
                mime_type TEXT NOT NULL,
                display_name TEXT NOT NULL,
                uri TEXT NOT NULL,
                size_bytes INTEGER,
                sha256 TEXT,
                availability TEXT NOT NULL,
                privacy_mode TEXT NOT NULL,
                pinned INTEGER NOT NULL DEFAULT 0,
                added_at TEXT NOT NULL,
                provenance_json TEXT NOT NULL DEFAULT '{{}}',
                UNIQUE(session_id, uri, sha256)
            );
            CREATE INDEX IF NOT EXISTS findings_status_idx ON findings(session_id, status, severity, timestamp);
            CREATE INDEX IF NOT EXISTS attachments_session_idx ON attachments(session_id, added_at);
            CREATE INDEX IF NOT EXISTS attachments_event_idx ON attachments(event_id);
            CREATE TABLE IF NOT EXISTS retention_policies (
                session_id TEXT PRIMARY KEY REFERENCES sessions(id),
                schema_version INTEGER NOT NULL,
                policy_json TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS recovery_journal (
                session_id TEXT PRIMARY KEY REFERENCES sessions(id),
                state TEXT NOT NULL,
                heartbeat_at TEXT NOT NULL,
                last_sequence INTEGER NOT NULL DEFAULT 0,
                sensors_json TEXT NOT NULL DEFAULT '{{}}',
                completed INTEGER NOT NULL DEFAULT 0,
                updated_at TEXT NOT NULL
            );
            ALTER TABLE sessions ADD COLUMN forensic_chain INTEGER NOT NULL DEFAULT 0;
            ALTER TABLE sessions ADD COLUMN chain_root TEXT;
            ALTER TABLE sessions ADD COLUMN parent_chain_root TEXT;
            ALTER TABLE events ADD COLUMN previous_hash TEXT;
            ALTER TABLE events ADD COLUMN event_hash TEXT;
            CREATE UNIQUE INDEX IF NOT EXISTS events_hash_idx ON events(session_id, event_hash) WHERE event_hash IS NOT NULL;
            INSERT INTO schema_info(component, version) VALUES('session', {SESSION_SCHEMA_VERSION});
            INSERT INTO schema_info(component, version) VALUES('event', {EVENT_SCHEMA_VERSION});
            COMMIT;
            """
        )
        self.connection.commit()

    def _validate_schema(self) -> int:
        try:
            application_id = int(self.connection.execute("PRAGMA application_id").fetchone()[0])
            user_version = int(self.connection.execute("PRAGMA user_version").fetchone()[0])
        except (sqlite3.Error, TypeError, ValueError) as exc:
            raise SessionError(f"not a valid WireScope session database: {self.path}") from exc
        if application_id != SQLITE_APPLICATION_ID:
            raise SessionError(
                f"refusing foreign SQLite database (application_id={application_id}): {self.path}"
            )
        if user_version > SQLITE_USER_VERSION:
            raise SessionError(
                f"session schema {user_version} is newer than supported schema {SQLITE_USER_VERSION}: {self.path}"
            )
        if user_version not in SUPPORTED_SESSION_SCHEMA_VERSIONS:
            raise SessionError(
                f"unsupported session schema {user_version}; supported schemas are "
                f"{', '.join(str(value) for value in SUPPORTED_SESSION_SCHEMA_VERSIONS)}: {self.path}"
            )
        try:
            versions = {
                str(row["component"]): int(row["version"])
                for row in self.connection.execute("SELECT component, version FROM schema_info LIMIT 101")
            }
        except (sqlite3.Error, TypeError, ValueError) as exc:
            raise SessionError(f"WireScope schema metadata is missing or invalid: {self.path}") from exc
        session_component = versions.get("session")
        event_component = versions.get("event")
        if session_component != user_version:
            raise SessionError(
                f"session schema metadata {session_component!r} does not match SQLite user_version {user_version}"
            )
        if event_component not in SUPPORTED_EVENT_SCHEMA_VERSIONS:
            raise SessionError(
                f"unsupported event schema {event_component}; supported schemas are "
                f"{', '.join(str(value) for value in SUPPORTED_EVENT_SCHEMA_VERSIONS)}"
            )

        required_columns = {
            "sessions": {"id", "title", "source", "status", "started_at", "ended_at"},
            "metadata": {"key", "value_json"},
            "entities": {"id", "session_id", "entity_type", "entity_key", "attributes_json"},
            "relations": {"id", "session_id", "source_id", "relation_type", "target_id"},
            "events": {"sequence", "event_id", "schema_version", "session_id", "event_type", "payload_json"},
            "findings": {"id", "session_id", "rule_id", "severity", "evidence_json"},
        }
        if user_version >= 2:
            required_columns.update(
                {
                    "artifacts": {"id", "session_id", "sha256", "source_type", "metadata_json"},
                    "events": required_columns["events"] | {"artifact_id", "source_index", "original_timestamp"},
                    "relations": required_columns["relations"] | {"rule_id", "rule_version", "confidence_basis"},
                    "findings": required_columns["findings"] | {"pack_id", "pack_version", "limitations_json"},
                }
            )
        if user_version >= 3:
            required_columns.update(
                {
                    "sessions": required_columns["sessions"] | {"forensic_chain", "chain_root", "parent_chain_root"},
                    "events": required_columns["events"] | {"previous_hash", "event_hash"},
                    "attachments": {
                        "id", "session_id", "event_id", "attachment_type", "mime_type", "display_name",
                        "uri", "size_bytes", "sha256", "availability", "privacy_mode", "pinned",
                        "added_at", "provenance_json",
                    },
                    "retention_policies": {"session_id", "schema_version", "policy_json", "updated_at"},
                    "recovery_journal": {
                        "session_id", "state", "heartbeat_at", "last_sequence", "sensors_json",
                        "completed", "updated_at",
                    },
                }
            )
        try:
            object_types = {
                str(row["name"]): str(row["type"])
                for row in self.connection.execute(
                    "SELECT name, type FROM sqlite_schema WHERE name IN (%s)"
                    % ",".join("?" for _name in required_columns),
                    tuple(required_columns),
                )
            }
        except sqlite3.Error as exc:
            raise SessionError(f"cannot inspect WireScope schema objects: {self.path}") from exc
        invalid_objects = sorted(
            name for name in required_columns if object_types.get(name) != "table"
        )
        if invalid_objects:
            raise SessionError(
                "WireScope schema requires regular tables: " + ", ".join(invalid_objects)
            )
        for table, required in required_columns.items():
            try:
                columns = {str(row["name"]) for row in self.connection.execute(f'PRAGMA table_info("{table}")')}
            except sqlite3.Error as exc:
                raise SessionError(f"cannot inspect WireScope table {table}: {self.path}") from exc
            missing = required - columns
            if missing:
                raise SessionError(
                    f"WireScope schema v{user_version} table {table} is missing columns: {', '.join(sorted(missing))}"
                )
        return user_version

    def start_session(
        self,
        *,
        title: str = "WireScope session",
        source: str = "system",
        config: Optional[Dict[str, Any]] = None,
        forensic_chain: bool = False,
        parent_chain_root: Optional[str] = None,
    ) -> str:
        session_id = f"ses_{uuid.uuid4().hex}"
        host = {
            "system": platform.system(),
            "release": platform.release(),
            "machine": platform.machine(),
            "python": platform.python_version(),
            "node": platform.node(),
        }
        self.connection.execute(
            """INSERT INTO sessions
               (id, title, source, status, started_at, wirescope_version, host_json, config_json, summary_json,
                forensic_chain, parent_chain_root)
               VALUES (?, ?, ?, 'recording', ?, ?, ?, ?, '{}', ?, ?)""",
            (
                session_id, title, source, utc_now(), __version__, _json(host), _json(config or {}),
                1 if forensic_chain else 0, parent_chain_root,
            ),
        )
        now = utc_now()
        self.connection.execute(
            """INSERT INTO recovery_journal
               (session_id, state, heartbeat_at, last_sequence, sensors_json, completed, updated_at)
               VALUES(?, 'recording', ?, 0, '{}', 0, ?)""",
            (session_id, now, now),
        )
        self.set_metadata("active_session_id", session_id)
        self.connection.commit()
        return session_id

    def active_session_id(self) -> Optional[str]:
        value = self.get_metadata("active_session_id")
        if isinstance(value, str):
            row = self.connection.execute("SELECT id FROM sessions WHERE id=?", (value,)).fetchone()
            if row:
                return value
        row = self.connection.execute("SELECT id FROM sessions ORDER BY started_at DESC LIMIT 1").fetchone()
        return str(row["id"]) if row else None

    def _require_session_id(self, session_id: Optional[str] = None) -> str:
        active = session_id or self.active_session_id()
        if not active:
            raise SessionError("session database does not contain a recording")
        return active

    def finish_session(self, session_id: str, summary: Optional[Dict[str, Any]] = None, *, status: str = "complete") -> None:
        cursor = self.connection.execute(
            "UPDATE sessions SET ended_at=?, status=?, summary_json=? WHERE id=?",
            (utc_now(), status, _json(summary or {}), session_id),
        )
        if cursor.rowcount != 1:
            raise SessionError(f"session not found: {session_id}")
        now = utc_now()
        self.connection.execute(
            """UPDATE recovery_journal
               SET state=?, heartbeat_at=?, completed=1, updated_at=? WHERE session_id=?""",
            (status, now, now, session_id),
        )
        self.connection.commit()
        self._assert_database_identity()
        _harden_sqlite_files(self.path, self._database_identity)

    def set_metadata(self, key: str, value: Any) -> None:
        self.connection.execute(
            "INSERT OR REPLACE INTO metadata(key, value_json) VALUES(?, ?)",
            (key, _json(value)),
        )

    def get_metadata(self, key: str, fallback: Any = None) -> Any:
        row = self.connection.execute("SELECT value_json FROM metadata WHERE key=?", (key,)).fetchone()
        return _load_json(row["value_json"], fallback) if row else fallback

    def upsert_entity(
        self,
        entity_type: str,
        key: str,
        *,
        label: Optional[str] = None,
        attributes: Optional[Dict[str, Any]] = None,
        observed_at: Optional[str] = None,
        session_id: Optional[str] = None,
    ) -> str:
        active = self._require_session_id(session_id)
        timestamp = observed_at or utc_now()
        entity_id = _entity_id(active, entity_type, key)
        existing = self.connection.execute("SELECT attributes_json FROM entities WHERE id=?", (entity_id,)).fetchone()
        merged = _load_json(existing["attributes_json"], {}) if existing else {}
        if attributes:
            merged.update(attributes)
        self.connection.execute(
            """INSERT INTO entities(id, session_id, entity_type, entity_key, label, first_seen, last_seen, attributes_json)
               VALUES(?, ?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT(id) DO UPDATE SET
                   label=excluded.label,
                   first_seen=MIN(entities.first_seen, excluded.first_seen),
                   last_seen=MAX(entities.last_seen, excluded.last_seen),
                   attributes_json=excluded.attributes_json""",
            (entity_id, active, entity_type, key, label or key, timestamp, timestamp, _json(merged)),
        )
        return entity_id

    def link(
        self,
        source_id: str,
        relation_type: str,
        target_id: str,
        *,
        confidence: Optional[float] = None,
        evidence: Optional[Dict[str, Any]] = None,
        rule_id: str = "direct-observation",
        rule_version: str = "1",
        confidence_basis: Optional[str] = None,
        observed_at: Optional[str] = None,
        session_id: Optional[str] = None,
    ) -> None:
        active = self._require_session_id(session_id)
        timestamp = observed_at or utc_now()
        self.connection.execute(
            """INSERT INTO relations
               (session_id, source_id, relation_type, target_id, first_seen, last_seen, confidence,
                rule_id, rule_version, confidence_basis, evidence_json)
               VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT(session_id, source_id, relation_type, target_id) DO UPDATE SET
                   first_seen=MIN(relations.first_seen, excluded.first_seen),
                   last_seen=MAX(relations.last_seen, excluded.last_seen),
                   confidence=COALESCE(excluded.confidence, relations.confidence),
                   rule_id=excluded.rule_id,
                   rule_version=excluded.rule_version,
                   confidence_basis=COALESCE(excluded.confidence_basis, relations.confidence_basis),
                   evidence_json=excluded.evidence_json""",
            (
                active,
                source_id,
                relation_type,
                target_id,
                timestamp,
                timestamp,
                confidence,
                rule_id,
                rule_version,
                confidence_basis,
                _json(evidence or {}),
            ),
        )

    def add_event(self, event: EventEnvelope, *, session_id: Optional[str] = None) -> int:
        active = self._require_session_id(session_id)
        event_id = f"evt_{uuid.uuid4().hex}"
        event_type = CANONICAL_EVENT_TYPES.get(event.event_type, event.event_type)
        session_row = self.connection.execute(
            "SELECT forensic_chain, chain_root FROM sessions WHERE id=?", (active,)
        ).fetchone()
        forensic = bool(session_row and int(session_row["forensic_chain"] or 0))
        previous_hash = str(session_row["chain_root"]) if forensic and session_row["chain_root"] else None
        event_hash: Optional[str] = None
        if forensic:
            canonical = _json(
                {
                    "event_id": event_id,
                    "schema_version": event.schema_version,
                    "session_id": active,
                    "timestamp": event.timestamp,
                    "source": event.source,
                    "event_type": event_type,
                    "severity": event.severity,
                    "confidence": event.confidence,
                    "entity_id": event.entity_id,
                    "correlation_id": event.correlation_id,
                    "artifact_id": event.artifact_id,
                    "source_index": event.source_index,
                    "original_timestamp": event.original_timestamp,
                    "payload": event.payload,
                    "previous_hash": previous_hash,
                    "algorithm": FORENSIC_CHAIN_ALGORITHM,
                }
            )
            event_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        cursor = self.connection.execute(
            """INSERT INTO events
               (event_id, schema_version, session_id, timestamp, source, event_type, severity,
                confidence, entity_id, correlation_id, artifact_id, source_index, original_timestamp,
                payload_json, previous_hash, event_hash)
               VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                event_id,
                event.schema_version,
                active,
                event.timestamp,
                event.source,
                event_type,
                event.severity,
                event.confidence,
                event.entity_id,
                event.correlation_id,
                event.artifact_id,
                event.source_index,
                event.original_timestamp,
                _json(event.payload),
                previous_hash,
                event_hash,
            ),
        )
        sequence = int(cast(int, cursor.lastrowid))
        if forensic:
            self.connection.execute("UPDATE sessions SET chain_root=? WHERE id=?", (event_hash, active))
        now = utc_now()
        self.connection.execute(
            """UPDATE recovery_journal SET heartbeat_at=?, last_sequence=?, updated_at=?
               WHERE session_id=? AND completed=0""",
            (now, sequence, now, active),
        )
        return sequence

    def register_artifact(
        self,
        source: str,
        *,
        source_type: str,
        session_id: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
        allow_duplicate: bool = False,
        cancel_requested: Optional[Callable[[], bool]] = None,
    ) -> Dict[str, Any]:
        if self.schema_version < 2:
            raise SessionError("artifact provenance requires session schema 2")
        active = self._require_session_id(session_id)
        source_path = Path(os.path.abspath(str(Path(source).expanduser())))
        if _same_file(source_path, self.path):
            raise SessionError("a session database cannot ingest itself as a source artifact")
        info = _inspect_session_path(source_path)
        artifact_limit = MAX_HAR_FILE_BYTES if source_type == "har" else MAX_JSONL_FILE_BYTES
        digest, size = _hash_file_bounded(source_path, artifact_limit, cancel_requested=cancel_requested)
        existing = self.connection.execute(
            "SELECT * FROM artifacts WHERE session_id=? AND sha256=?",
            (active, digest),
        ).fetchone()
        if existing is not None and not allow_duplicate:
            raise SessionError(
                f"source was already ingested into this session (sha256={digest}); "
                "pass --allow-duplicate to ingest it again"
            )
        if existing is not None:
            return {**dict(existing), "duplicate": True}
        artifact_digest = hashlib.sha256(f"{active}\0{digest}".encode()).hexdigest()[:24]
        artifact_id = f"art_{artifact_digest}"
        self.connection.execute(
            """INSERT INTO artifacts
               (id, session_id, sha256, size_bytes, source_path, source_type, imported_at, metadata_json)
               VALUES(?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                artifact_id,
                active,
                digest,
                int(info.st_size if info.st_size == size else size),
                str(source_path),
                source_type,
                utc_now(),
                _json(metadata or {}),
            ),
        )
        return {
            "id": artifact_id,
            "session_id": active,
            "sha256": digest,
            "size_bytes": size,
            "source_path": str(source_path),
            "source_type": source_type,
            "metadata": metadata or {},
            "duplicate": False,
        }

    def artifacts(self, *, session_id: Optional[str] = None) -> List[Dict[str, Any]]:
        if self.schema_version < 2:
            return []
        where = "WHERE session_id=?" if session_id else ""
        values: List[Any] = [session_id] if session_id else []
        rows = self.connection.execute(
            f"SELECT * FROM artifacts {where} ORDER BY imported_at, id",
            values,
        ).fetchall()
        return [
            {
                **{key: row[key] for key in row.keys() if key != "metadata_json"},
                "metadata": _load_json(row["metadata_json"], {}),
            }
            for row in rows
        ]

    def add_attachment(
        self,
        reference: str,
        *,
        attachment_type: str = "evidence",
        mime_type: Optional[str] = None,
        display_name: Optional[str] = None,
        privacy_mode: str = "private",
        provenance: Optional[Dict[str, Any]] = None,
        event_id: Optional[str] = None,
        pinned: bool = False,
        session_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        if self.schema_version < 3:
            raise SessionError("attachment references require session schema 3")
        active = self._require_session_id(session_id)
        if not isinstance(reference, str) or not reference.strip() or len(reference) > MAX_ATTACHMENT_URI_CHARS:
            raise ValueError("attachment reference must be a non-empty bounded string")
        if privacy_mode not in ("private", "share-safe", "reference"):
            raise ValueError("attachment privacy mode must be private, share-safe, or reference")
        if not attachment_type.strip() or len(attachment_type) > 100:
            raise ValueError("attachment type must be a non-empty string of at most 100 characters")
        if event_id is not None:
            row = self.connection.execute(
                "SELECT event_id FROM events WHERE session_id=? AND event_id=?", (active, event_id)
            ).fetchone()
            if row is None:
                raise SessionError(f"attachment event does not exist in the selected recording: {event_id}")
        count = int(
            self.connection.execute("SELECT COUNT(*) FROM attachments WHERE session_id=?", (active,)).fetchone()[0]
        )
        if count >= MAX_ATTACHMENTS:
            raise SessionError(f"recording already contains the {MAX_ATTACHMENTS}-attachment limit")

        raw_reference = reference.strip()
        is_uri = "://" in raw_reference and not raw_reference.lower().startswith("file://")
        size: Optional[int] = None
        digest: Optional[str] = None
        availability = "external"
        uri = raw_reference
        inferred_name = raw_reference.rsplit("/", 1)[-1] or "attachment"
        if not is_uri:
            path_text = raw_reference[7:] if raw_reference.lower().startswith("file://") else raw_reference
            path = Path(os.path.abspath(str(Path(path_text).expanduser())))
            uri = path.as_uri()
            inferred_name = path.name or "attachment"
            try:
                info = _inspect_session_path(path)
                digest, size = _hash_file(path)
                if info.st_size != size:
                    raise SessionError("attachment changed while it was being hashed")
                availability = "available"
            except FileNotFoundError:
                availability = "missing"
            except SessionError as exc:
                if "does not exist" in str(exc):
                    availability = "missing"
                else:
                    raise
        resolved_mime = mime_type or mimetypes.guess_type(inferred_name)[0] or "application/octet-stream"
        name = (display_name or inferred_name).strip()
        if not name or len(name) > 1024 or len(resolved_mime) > 255:
            raise ValueError("attachment name or MIME type is invalid")
        identity = _json(
            {"session_id": active, "uri": uri, "sha256": digest, "event_id": event_id, "type": attachment_type}
        )
        attachment_id = f"att_{hashlib.sha256(identity.encode()).hexdigest()[:32]}"
        try:
            self.connection.execute(
                """INSERT INTO attachments
                   (id, session_id, event_id, attachment_type, mime_type, display_name, uri,
                    size_bytes, sha256, availability, privacy_mode, pinned, added_at, provenance_json)
                   VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    attachment_id, active, event_id, attachment_type.strip(), resolved_mime, name, uri,
                    size, digest, availability, privacy_mode, 1 if pinned else 0, utc_now(),
                    _json(provenance or {}),
                ),
            )
        except sqlite3.IntegrityError as exc:
            raise SessionError("the same attachment reference is already registered") from exc
        row = self.connection.execute("SELECT * FROM attachments WHERE id=?", (attachment_id,)).fetchone()
        if row is None:
            raise SessionError("attachment registration failed")
        return self._attachment_value(row)

    @staticmethod
    def _attachment_value(row: sqlite3.Row) -> Dict[str, Any]:
        return {
            **{key: row[key] for key in row.keys() if key != "provenance_json"},
            "pinned": bool(row["pinned"]),
            "provenance": _load_json(row["provenance_json"], {}),
        }

    def attachments(self, *, session_id: Optional[str] = None) -> List[Dict[str, Any]]:
        if self.schema_version < 3:
            return []
        conditions = "WHERE session_id=?" if session_id else ""
        values: List[Any] = [session_id] if session_id else []
        rows = self.connection.execute(
            f"SELECT * FROM attachments {conditions} ORDER BY added_at, id LIMIT ?",
            values + [MAX_ATTACHMENTS],
        ).fetchall()
        return [self._attachment_value(row) for row in rows]

    def detach_attachment(self, attachment_id: str, *, session_id: Optional[str] = None) -> Dict[str, Any]:
        if self.schema_version < 3:
            raise SessionError("attachment references require session schema 3")
        active = self._require_session_id(session_id)
        row = self.connection.execute(
            "SELECT * FROM attachments WHERE session_id=? AND id=?", (active, attachment_id)
        ).fetchone()
        if row is None:
            raise SessionError(f"attachment not found: {attachment_id}")
        value = self._attachment_value(row)
        self.connection.execute("DELETE FROM attachments WHERE session_id=? AND id=?", (active, attachment_id))
        return {**value, "source_deleted": False}

    def update_recovery_checkpoint(
        self,
        *,
        state: str = "recording",
        sensors: Optional[Dict[str, Any]] = None,
        session_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        if self.schema_version < 3:
            raise SessionError("recovery checkpoints require session schema 3")
        active = self._require_session_id(session_id)
        last_sequence = int(
            self.connection.execute(
                "SELECT COALESCE(MAX(sequence), 0) FROM events WHERE session_id=?", (active,)
            ).fetchone()[0]
        )
        now = utc_now()
        self.connection.execute(
            """INSERT INTO recovery_journal
               (session_id, state, heartbeat_at, last_sequence, sensors_json, completed, updated_at)
               VALUES(?, ?, ?, ?, ?, 0, ?)
               ON CONFLICT(session_id) DO UPDATE SET state=excluded.state,
                   heartbeat_at=excluded.heartbeat_at, last_sequence=excluded.last_sequence,
                   sensors_json=excluded.sensors_json, updated_at=excluded.updated_at""",
            (active, state, now, last_sequence, _json(sensors or {}), now),
        )
        return {
            "session_id": active,
            "state": state,
            "heartbeat_at": now,
            "last_sequence": last_sequence,
            "sensors": sensors or {},
            "completed": False,
        }

    def rebuild_forensic_chain(self, *, session_id: Optional[str] = None) -> Optional[str]:
        if self.schema_version < 3:
            raise SessionError("forensic chains require session schema 3")
        active = self._require_session_id(session_id)
        session_row = self.connection.execute(
            "SELECT forensic_chain, chain_root, parent_chain_root FROM sessions WHERE id=?", (active,)
        ).fetchone()
        if session_row is None or not bool(session_row["forensic_chain"]):
            return None
        original_root = str(session_row["chain_root"]) if session_row["chain_root"] else None
        previous: Optional[str] = None
        for row in self.connection.execute(
            "SELECT sequence FROM events WHERE session_id=? ORDER BY sequence", (active,)
        ).fetchall():
            self.connection.execute(
                "UPDATE events SET previous_hash=?, event_hash=NULL WHERE sequence=?",
                (previous, row["sequence"]),
            )
            event_row = self.connection.execute("SELECT * FROM events WHERE sequence=?", (row["sequence"],)).fetchone()
            if event_row is None:
                raise SessionError("forensic event disappeared while rebuilding the chain")
            event_hash = _forensic_hash_from_row(event_row)
            self.connection.execute(
                "UPDATE events SET event_hash=? WHERE sequence=?", (event_hash, row["sequence"])
            )
            previous = event_hash
        self.connection.execute(
            """UPDATE sessions SET chain_root=?, parent_chain_root=COALESCE(parent_chain_root, ?)
               WHERE id=?""",
            (previous, original_root, active),
        )
        return previous

    def set_retention_policy(
        self,
        policy: Dict[str, Any],
        *,
        session_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        if self.schema_version < 3:
            raise SessionError("retention policies require session schema 3")
        active = self._require_session_id(session_id)
        normalized = validate_retention_policy(policy)
        now = utc_now()
        self.connection.execute(
            """INSERT INTO retention_policies(session_id, schema_version, policy_json, updated_at)
               VALUES(?, ?, ?, ?)
               ON CONFLICT(session_id) DO UPDATE SET schema_version=excluded.schema_version,
                   policy_json=excluded.policy_json, updated_at=excluded.updated_at""",
            (active, RETENTION_POLICY_SCHEMA_VERSION, _json(normalized), now),
        )
        return {"session_id": active, "updated_at": now, **normalized}

    def retention_policy(self, *, session_id: Optional[str] = None) -> Optional[Dict[str, Any]]:
        if self.schema_version < 3:
            return None
        active = self._require_session_id(session_id)
        row = self.connection.execute(
            "SELECT schema_version, policy_json, updated_at FROM retention_policies WHERE session_id=?",
            (active,),
        ).fetchone()
        if row is None:
            return None
        if int(row["schema_version"]) != RETENTION_POLICY_SCHEMA_VERSION:
            raise SessionError("stored retention policy uses an unsupported schema")
        policy = validate_retention_policy(_load_json(row["policy_json"], None))
        return {"session_id": active, "updated_at": row["updated_at"], **policy}

    def add_marker(self, message: str, *, session_id: Optional[str] = None) -> int:
        if not message.strip():
            raise ValueError("marker message must not be empty")
        return self.add_event(
            EventEnvelope(event_type="user.marker", source="user", payload={"message": message.strip()}),
            session_id=session_id,
        )

    def add_finding(
        self,
        *,
        rule_id: str,
        pack_id: str,
        pack_version: str,
        title: str,
        category: str,
        severity: str,
        confidence: Optional[float],
        evidence: Sequence[Dict[str, Any]],
        limitations: Sequence[str],
        explanation: str,
        recommendation: str,
        entity_id: Optional[str] = None,
        session_id: Optional[str] = None,
    ) -> str:
        active = self._require_session_id(session_id)
        normalized_evidence = sorted((_json(item) for item in evidence))
        identity = _json(
            {
                "session_id": active,
                "pack_id": pack_id,
                "pack_version": pack_version,
                "rule_id": rule_id,
                "evidence": normalized_evidence,
            }
        )
        finding_id = f"fnd_{hashlib.sha256(identity.encode()).hexdigest()[:32]}"
        self.connection.execute(
            """INSERT INTO findings
               (id, session_id, timestamp, rule_id, title, category, severity, confidence,
                entity_id, evidence_json, explanation, recommendation, pack_id, pack_version,
                limitations_json)
               VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT(id) DO UPDATE SET
                   title=excluded.title,
                   category=excluded.category,
                   severity=excluded.severity,
                   confidence=excluded.confidence,
                   entity_id=excluded.entity_id,
                   evidence_json=excluded.evidence_json,
                   explanation=excluded.explanation,
                   recommendation=excluded.recommendation,
                   pack_id=excluded.pack_id,
                   pack_version=excluded.pack_version,
                   limitations_json=excluded.limitations_json""",
            (
                finding_id,
                active,
                utc_now(),
                rule_id,
                title,
                category,
                severity,
                confidence,
                entity_id,
                _json(list(evidence)),
                explanation,
                recommendation,
                pack_id,
                pack_version,
                _json(list(limitations)),
            ),
        )
        return finding_id

    def commit(self) -> None:
        self.connection.commit()
        if not self.read_only:
            self._assert_database_identity()
            _harden_sqlite_files(self.path, self._database_identity)

    def timeline(
        self,
        *,
        limit: int = 100,
        event_type: Optional[str] = None,
        source: Optional[str] = None,
        entity_id: Optional[str] = None,
        session_id: Optional[str] = None,
        reverse: bool = False,
    ) -> List[Dict[str, Any]]:
        conditions: List[str] = []
        values: List[Any] = []
        if event_type:
            conditions.append("event_type LIKE ?")
            values.append(event_type.replace("*", "%"))
        if source:
            conditions.append("source=?")
            values.append(source)
        if entity_id:
            conditions.append("entity_id=?")
            values.append(entity_id)
        if session_id:
            conditions.append("session_id=?")
            values.append(session_id)
        where = f"WHERE {' AND '.join(conditions)}" if conditions else ""
        order = "DESC" if reverse else "ASC"
        values.append(max(1, min(limit, 10000)))
        with closing(self.connection.execute(
            f"SELECT * FROM events {where} ORDER BY sequence {order} LIMIT ?",
            values,
        )) as rows:
            return [
                {
                    **{key: row[key] for key in row.keys() if key != "payload_json"},
                    "payload": _load_json(row["payload_json"], {}),
                }
                for row in rows
            ]

    def entities(
        self,
        *,
        entity_type: Optional[str] = None,
        query: Optional[str] = None,
        session_id: Optional[str] = None,
        limit: int = 200,
    ) -> List[Dict[str, Any]]:
        conditions: List[str] = []
        values: List[Any] = []
        if entity_type:
            conditions.append("entity_type=?")
            values.append(entity_type)
        if query:
            conditions.append("(label LIKE ? OR entity_key LIKE ?)")
            pattern = f"%{query}%"
            values.extend((pattern, pattern))
        if session_id:
            conditions.append("session_id=?")
            values.append(session_id)
        where = f"WHERE {' AND '.join(conditions)}" if conditions else ""
        values.append(max(1, min(limit, 10000)))
        with closing(self.connection.execute(
            f"SELECT * FROM entities {where} ORDER BY last_seen DESC LIMIT ?", values
        )) as rows:
            return [
                {
                    **{key: row[key] for key in row.keys() if key != "attributes_json"},
                    "attributes": _load_json(row["attributes_json"], {}),
                }
                for row in rows
            ]

    def relations(self, *, session_id: Optional[str] = None, limit: int = 1000) -> List[Dict[str, Any]]:
        where = "WHERE r.session_id=?" if session_id else ""
        values: List[Any] = [session_id] if session_id else []
        values.append(max(1, min(limit, 50000)))
        with closing(self.connection.execute(
            f"""SELECT r.*, s.entity_type AS source_type, s.label AS source_label,
                      t.entity_type AS target_type, t.label AS target_label
               FROM relations r
               JOIN entities s ON s.id=r.source_id
               JOIN entities t ON t.id=r.target_id
               {where} ORDER BY r.last_seen DESC LIMIT ?""",
            values,
        )) as rows:
            return [
                {
                    "id": row["id"],
                    "session_id": row["session_id"],
                    "relation": row["relation_type"],
                    "source": {"id": row["source_id"], "type": row["source_type"], "label": row["source_label"]},
                    "target": {"id": row["target_id"], "type": row["target_type"], "label": row["target_label"]},
                    "first_seen": row["first_seen"],
                    "last_seen": row["last_seen"],
                    "confidence": row["confidence"],
                    "confidence_band": confidence_band(row["confidence"]),
                    **(
                        {
                            "rule_id": row["rule_id"],
                            "rule_version": row["rule_version"],
                            "confidence_basis": row["confidence_basis"],
                        }
                        if "rule_id" in row.keys()
                        else {}
                    ),
                    "evidence": _load_json(row["evidence_json"], {}),
                }
                for row in rows
            ]

    def findings(self, *, session_id: Optional[str] = None, limit: int = 1000) -> List[Dict[str, Any]]:
        where = "WHERE session_id=?" if session_id else ""
        values: List[Any] = [session_id] if session_id else []
        values.append(max(1, min(limit, 50000)))
        with closing(self.connection.execute(
            f"SELECT * FROM findings {where} ORDER BY timestamp DESC LIMIT ?", values
        )) as rows:
            return [
                {
                    **{
                        key: row[key]
                        for key in row.keys()
                        if key not in ("evidence_json", "limitations_json")
                    },
                    "evidence": _load_json(row["evidence_json"], []),
                    "limitations": _load_json(row["limitations_json"], []) if "limitations_json" in row.keys() else [],
                }
                for row in rows
            ]

    def explain(self, entity: str, *, event_limit: int = 20) -> Dict[str, Any]:
        row = self.connection.execute(
            "SELECT * FROM entities WHERE id=? OR entity_key=? OR label=? ORDER BY last_seen DESC LIMIT 1",
            (entity, entity, entity),
        ).fetchone()
        if row is None:
            row = self.connection.execute(
                "SELECT * FROM entities WHERE label LIKE ? OR entity_key LIKE ? ORDER BY last_seen DESC LIMIT 1",
                (f"%{entity}%", f"%{entity}%"),
            ).fetchone()
        if row is None:
            raise SessionError(f"entity not found: {entity}")
        entity_id = str(row["id"])
        session_id = str(row["session_id"])
        relation_rows = self.connection.execute(
            """SELECT r.*, s.entity_type AS source_type, s.label AS source_label,
                      t.entity_type AS target_type, t.label AS target_label
               FROM relations r
               JOIN entities s ON s.id=r.source_id
               JOIN entities t ON t.id=r.target_id
               WHERE r.session_id=? AND (r.source_id=? OR r.target_id=?)
               ORDER BY r.last_seen DESC""",
            (session_id, entity_id, entity_id),
        ).fetchall()
        findings = self.connection.execute(
            "SELECT * FROM findings WHERE session_id=? AND entity_id=? ORDER BY timestamp DESC", (session_id, entity_id)
        ).fetchall()
        return {
            "entity": {
                **{key: row[key] for key in row.keys() if key != "attributes_json"},
                "attributes": _load_json(row["attributes_json"], {}),
            },
            "relations": [
                {
                    "relation": item["relation_type"],
                    "source": {"id": item["source_id"], "type": item["source_type"], "label": item["source_label"]},
                    "target": {"id": item["target_id"], "type": item["target_type"], "label": item["target_label"]},
                    "confidence": item["confidence"],
                    "confidence_band": confidence_band(item["confidence"]),
                    **(
                        {
                            "rule_id": item["rule_id"],
                            "rule_version": item["rule_version"],
                            "confidence_basis": item["confidence_basis"],
                        }
                        if "rule_id" in item.keys()
                        else {}
                    ),
                    "evidence": _load_json(item["evidence_json"], {}),
                    "first_seen": item["first_seen"],
                    "last_seen": item["last_seen"],
                }
                for item in relation_rows
            ],
            "events": self.timeline(limit=event_limit, entity_id=entity_id, session_id=session_id, reverse=True),
            "findings": [
                {
                    **{
                        key: item[key]
                        for key in item.keys()
                        if key not in ("evidence_json", "limitations_json")
                    },
                    "evidence": _load_json(item["evidence_json"], []),
                    "limitations": (
                        _load_json(item["limitations_json"], [])
                        if "limitations_json" in item.keys()
                        else []
                    ),
                }
                for item in findings
            ],
        }

    def what(self, entity: str, *, event_limit: int = 100) -> Dict[str, Any]:
        """Return observations and changes directly attached to an entity."""

        explanation = self.explain(entity, event_limit=event_limit)
        entity_value = explanation["entity"]
        related_ids = {entity_value["id"]}
        for relation in explanation["relations"]:
            related_ids.add(relation["source"]["id"])
            related_ids.add(relation["target"]["id"])
        placeholders = ",".join("?" for _item in sorted(related_ids))
        values: List[Any] = sorted(related_ids)
        values.append(max(1, min(int(event_limit), 10000)))
        rows = self.connection.execute(
            f"""SELECT * FROM events
                WHERE entity_id IN ({placeholders})
                ORDER BY sequence DESC LIMIT ?""",
            values,
        ).fetchall()
        events = [
            {
                **{key: row[key] for key in row.keys() if key != "payload_json"},
                "payload": _load_json(row["payload_json"], {}),
            }
            for row in rows
        ]
        return {
            "entity": entity_value,
            "related_entity_ids": sorted(related_ids - {entity_value["id"]}),
            "events": events,
            "relations": explanation["relations"],
            "findings": explanation["findings"],
        }

    def why(self, finding: str) -> Dict[str, Any]:
        """Resolve the exact evidence that produced a finding."""

        row = self.connection.execute(
            """SELECT * FROM findings
               WHERE id=? OR rule_id=? OR title=?
               ORDER BY timestamp DESC LIMIT 1""",
            (finding, finding, finding),
        ).fetchone()
        if row is None:
            raise SessionError(f"finding not found: {finding}")
        evidence = _load_json(row["evidence_json"], [])
        references = sorted(_event_references(evidence))
        if references:
            placeholders = ",".join("?" for _item in references)
            event_rows = self.connection.execute(
                f"SELECT * FROM events WHERE event_id IN ({placeholders}) ORDER BY sequence",
                references,
            ).fetchall()
        else:
            event_rows = []
        events = [
            {
                **{key: item[key] for key in item.keys() if key != "payload_json"},
                "payload": _load_json(item["payload_json"], {}),
            }
            for item in event_rows
        ]
        finding_value = {
            **{
                key: row[key]
                for key in row.keys()
                if key not in ("evidence_json", "limitations_json")
            },
            "evidence": evidence,
            "limitations": _load_json(row["limitations_json"], []) if "limitations_json" in row.keys() else [],
        }
        return {
            "finding": finding_value,
            "events": events,
            "unresolved_event_ids": sorted(set(references) - {str(item["event_id"]) for item in events}),
        }

    def who(
        self,
        entity: str,
        *,
        max_depth: int = 4,
        max_paths: int = 100,
        max_nodes: int = 500,
    ) -> Dict[str, Any]:
        """Find bounded communication paths from matching endpoints to actors."""

        depth_limit = max(1, min(int(max_depth), 8))
        path_limit = max(1, min(int(max_paths), 1000))
        node_limit = max(1, min(int(max_nodes), 5000))
        seeds = self.connection.execute(
            """SELECT * FROM entities
               WHERE id=? OR entity_key=? OR label=?
               ORDER BY last_seen DESC LIMIT 20""",
            (entity, entity, entity),
        ).fetchall()
        if not seeds:
            pattern = f"%{entity}%"
            seeds = self.connection.execute(
                """SELECT * FROM entities
                   WHERE label LIKE ? OR entity_key LIKE ?
                   ORDER BY last_seen DESC LIMIT 20""",
                (pattern, pattern),
            ).fetchall()
        if not seeds:
            raise SessionError(f"entity not found: {entity}")

        def entity_value(row: sqlite3.Row) -> Dict[str, Any]:
            return {
                **{key: row[key] for key in row.keys() if key != "attributes_json"},
                "attributes": _load_json(row["attributes_json"], {}),
            }

        def relation_value(row: sqlite3.Row) -> Dict[str, Any]:
            return {
                "id": row["id"],
                "session_id": row["session_id"],
                "relation": row["relation_type"],
                "source": {"id": row["source_id"], "type": row["source_type"], "label": row["source_label"]},
                "target": {"id": row["target_id"], "type": row["target_type"], "label": row["target_label"]},
                "confidence": row["confidence"],
                "evidence": _load_json(row["evidence_json"], {}),
                "first_seen": row["first_seen"],
                "last_seen": row["last_seen"],
            }

        actor_types = {"process", "http_request"}
        matches = [entity_value(row) for row in seeds]
        paths: List[Dict[str, Any]] = []
        emitted: set = set()
        expanded = 0
        discovered = 0
        for seed in seeds:
            if len(paths) >= path_limit or discovered >= node_limit:
                break
            seed_id = str(seed["id"])
            session_id = str(seed["session_id"])
            queue: Deque[Tuple[str, List[Dict[str, Any]], List[Dict[str, Any]]]] = deque(
                [(seed_id, [entity_value(seed)], [])]
            )
            visited = {seed_id}
            discovered += 1
            while queue and len(paths) < path_limit and expanded < node_limit:
                current_id, nodes, edges = queue.popleft()
                expanded += 1
                if len(edges) >= depth_limit:
                    continue
                remaining_nodes = node_limit - discovered
                if remaining_nodes <= 0:
                    continue
                relation_rows = self.connection.execute(
                    """SELECT r.*, s.entity_type AS source_type, s.label AS source_label,
                              t.entity_type AS target_type, t.label AS target_label
                       FROM relations r
                       JOIN entities s ON s.id=r.source_id
                       JOIN entities t ON t.id=r.target_id
                       WHERE r.session_id=? AND (r.source_id=? OR r.target_id=?)
                       ORDER BY r.last_seen DESC LIMIT ?""",
                    (session_id, current_id, current_id, remaining_nodes),
                ).fetchall()
                for relation in relation_rows:
                    neighbor_id = str(relation["target_id"] if relation["source_id"] == current_id else relation["source_id"])
                    if neighbor_id in visited:
                        continue
                    neighbor = self.connection.execute(
                        "SELECT * FROM entities WHERE session_id=? AND id=?",
                        (session_id, neighbor_id),
                    ).fetchone()
                    if neighbor is None:
                        continue
                    visited.add(neighbor_id)
                    discovered += 1
                    neighbor_value = entity_value(neighbor)
                    next_nodes = nodes + [neighbor_value]
                    next_edges = edges + [relation_value(relation)]
                    if neighbor["entity_type"] in actor_types:
                        identity = (seed_id, neighbor_id)
                        if identity not in emitted:
                            emitted.add(identity)
                            paths.append(
                                {
                                    "session_id": session_id,
                                    "target": entity_value(seed),
                                    "actor": neighbor_value,
                                    "hops": len(next_edges),
                                    "nodes": next_nodes,
                                    "relations": next_edges,
                                }
                            )
                            if len(paths) >= path_limit:
                                break
                    queue.append((neighbor_id, next_nodes, next_edges))
                    if discovered >= node_limit:
                        break

        return {
            "query": entity,
            "matches": matches,
            "paths": paths,
            "limits": {"max_depth": depth_limit, "max_paths": path_limit, "max_nodes": node_limit},
            "truncated": len(paths) >= path_limit or discovered >= node_limit,
        }

    def graph(
        self,
        entities: Sequence[str],
        *,
        max_depth: int = 4,
        max_nodes: int = 500,
        max_paths: int = 100,
        max_seconds: float = DEFAULT_GRAPH_SECONDS,
    ) -> Dict[str, Any]:
        if isinstance(entities, (str, bytes)) or not isinstance(entities, Sequence) or not entities:
            raise ValueError("graph selection must contain one or more entity identifiers")
        if len(entities) > 20:
            raise ValueError("graph selection accepts at most 20 entities")
        depth_limit = max(1, min(int(max_depth), 8))
        node_limit = max(1, min(int(max_nodes), 10_000))
        path_limit = max(1, min(int(max_paths), 1_000))
        if not isinstance(max_seconds, (int, float)) or isinstance(max_seconds, bool):
            raise ValueError("graph max_seconds must be a finite positive number")
        seconds_limit = float(max_seconds)
        if not 0 < seconds_limit <= MAX_GRAPH_SECONDS or not math.isfinite(seconds_limit):
            raise ValueError(f"graph max_seconds must be between 0 and {MAX_GRAPH_SECONDS:g}")
        started = time.monotonic()
        deadline = started + seconds_limit

        def entity_value(row: sqlite3.Row) -> Dict[str, Any]:
            return {
                **{key: row[key] for key in row.keys() if key != "attributes_json"},
                "attributes": _load_json(row["attributes_json"], {}),
            }

        seeds: List[sqlite3.Row] = []
        used = set()
        for identifier in entities:
            if not isinstance(identifier, str) or not identifier:
                raise ValueError("graph entity identifiers must be non-empty strings")
            row = self.connection.execute(
                """SELECT * FROM entities WHERE id=? OR entity_key=? OR label=?
                   ORDER BY last_seen DESC LIMIT 1""",
                (identifier, identifier, identifier),
            ).fetchone()
            if row is None:
                row = self.connection.execute(
                    """SELECT * FROM entities WHERE label LIKE ? OR entity_key LIKE ?
                       ORDER BY last_seen DESC LIMIT 1""",
                    (f"%{identifier}%", f"%{identifier}%"),
                ).fetchone()
            if row is None:
                raise SessionError(f"entity not found: {identifier}")
            if row["id"] not in used:
                used.add(row["id"])
                seeds.append(row)

        nodes: Dict[str, Dict[str, Any]] = {str(row["id"]): entity_value(row) for row in seeds}
        relations: Dict[int, Dict[str, Any]] = {}
        adjacency: Dict[str, List[Tuple[str, int]]] = {}
        queue: Deque[Tuple[str, str, int]] = deque(
            (str(row["session_id"]), str(row["id"]), 0) for row in seeds
        )
        expanded = set()
        truncated = False
        while queue:
            if time.monotonic() >= deadline:
                truncated = True
                break
            session_id, current, depth = queue.popleft()
            identity = (session_id, current)
            if identity in expanded:
                continue
            expanded.add(identity)
            if depth >= depth_limit:
                continue
            rows = self.connection.execute(
                """SELECT r.*, s.entity_type AS source_type, s.label AS source_label,
                          t.entity_type AS target_type, t.label AS target_label
                   FROM relations r JOIN entities s ON s.id=r.source_id JOIN entities t ON t.id=r.target_id
                   WHERE r.session_id=? AND (r.source_id=? OR r.target_id=?)
                   ORDER BY r.last_seen DESC LIMIT ?""",
                (session_id, current, current, node_limit + 1),
            ).fetchall()
            for row in rows:
                if time.monotonic() >= deadline:
                    truncated = True
                    queue.clear()
                    break
                relation_id = int(row["id"])
                neighbor_id = str(row["target_id"] if row["source_id"] == current else row["source_id"])
                if relation_id not in relations:
                    relations[relation_id] = {
                        "id": relation_id,
                        "session_id": row["session_id"],
                        "relation": row["relation_type"],
                        "source": {"id": row["source_id"], "type": row["source_type"], "label": row["source_label"]},
                        "target": {"id": row["target_id"], "type": row["target_type"], "label": row["target_label"]},
                        "first_seen": row["first_seen"],
                        "last_seen": row["last_seen"],
                        "confidence": row["confidence"],
                        "confidence_band": confidence_band(row["confidence"]),
                        "rule_id": row["rule_id"],
                        "rule_version": row["rule_version"],
                        "confidence_basis": row["confidence_basis"],
                        "evidence": _load_json(row["evidence_json"], {}),
                    }
                adjacency.setdefault(str(row["source_id"]), []).append((str(row["target_id"]), relation_id))
                adjacency.setdefault(str(row["target_id"]), []).append((str(row["source_id"]), relation_id))
                if neighbor_id not in nodes:
                    if len(nodes) >= node_limit:
                        truncated = True
                        continue
                    neighbor = self.connection.execute(
                        "SELECT * FROM entities WHERE session_id=? AND id=?", (session_id, neighbor_id)
                    ).fetchone()
                    if neighbor is None:
                        continue
                    nodes[neighbor_id] = entity_value(neighbor)
                if (session_id, neighbor_id) not in expanded:
                    queue.append((session_id, neighbor_id, depth + 1))

        paths: List[Dict[str, Any]] = []
        seed_ids = [str(row["id"]) for row in seeds]
        for start_index, start in enumerate(seed_ids):
            if time.monotonic() >= deadline:
                truncated = True
                break
            for target in seed_ids[start_index + 1 :]:
                if time.monotonic() >= deadline:
                    truncated = True
                    break
                if len(paths) >= path_limit:
                    truncated = True
                    break
                pending: Deque[Tuple[str, List[str], List[int]]] = deque([(start, [start], [])])
                visited = {start}
                found = None
                while pending:
                    if time.monotonic() >= deadline:
                        truncated = True
                        pending.clear()
                        break
                    current, path_nodes, path_relations = pending.popleft()
                    if len(path_relations) >= depth_limit:
                        continue
                    for neighbor, relation_id in adjacency.get(current, []):
                        if neighbor in visited:
                            continue
                        next_nodes = path_nodes + [neighbor]
                        next_relations = path_relations + [relation_id]
                        if neighbor == target:
                            found = (next_nodes, next_relations)
                            pending.clear()
                            break
                        visited.add(neighbor)
                        pending.append((neighbor, next_nodes, next_relations))
                if found is not None:
                    paths.append(
                        {
                            "from": start,
                            "to": target,
                            "hops": len(found[1]),
                            "nodes": [nodes[node_id] for node_id in found[0]],
                            "relations": [relations[relation_id] for relation_id in found[1]],
                        }
                    )
            if len(paths) >= path_limit:
                break
        explanations = []
        for entity_id in seed_ids:
            if time.monotonic() >= deadline:
                truncated = True
                break
            explanations.append(self.explain(entity_id, event_limit=20))
        elapsed_ms = round((time.monotonic() - started) * 1000, 3)
        return {
            "schema_version": 1,
            "kind": "wirescope-graph-selection",
            "selection": seed_ids,
            "entities": list(nodes.values()),
            "relations": list(relations.values()),
            "paths": paths,
            "explanations": explanations,
            "limits": {
                "max_depth": depth_limit,
                "max_nodes": node_limit,
                "max_paths": path_limit,
                "max_seconds": seconds_limit,
            },
            "elapsed_ms": elapsed_ms,
            "truncated": truncated,
        }

    def explain_many(self, entities: Sequence[str], *, event_limit: int = 20) -> Dict[str, Any]:
        values = [self.explain(entity, event_limit=event_limit) for entity in entities]
        return {"schema_version": 1, "kind": "wirescope-multi-explanation", "results": values}

    def what_many(self, entities: Sequence[str], *, event_limit: int = 100) -> Dict[str, Any]:
        values = [self.what(entity, event_limit=event_limit) for entity in entities]
        return {"schema_version": 1, "kind": "wirescope-multi-observation", "results": values}

    def who_many(
        self,
        entities: Sequence[str],
        *,
        max_depth: int = 4,
        max_paths: int = 100,
        max_nodes: int = 500,
    ) -> Dict[str, Any]:
        values = [
            self.who(entity, max_depth=max_depth, max_paths=max_paths, max_nodes=max_nodes)
            for entity in entities
        ]
        return {"schema_version": 1, "kind": "wirescope-multi-who", "results": values}

    def summary(self) -> Dict[str, Any]:
        session_count = int(self.connection.execute("SELECT COUNT(*) FROM sessions").fetchone()[0])
        if session_count > MAX_SUMMARY_SESSIONS:
            raise SessionError(f"summary exceeds the {MAX_SUMMARY_SESSIONS}-session limit")
        summary_text_bytes = int(
            self.connection.execute(
                """SELECT COALESCE(SUM(
                       length(title) + length(source) + length(host_json) +
                       length(config_json) + length(summary_json)
                   ), 0) FROM sessions"""
            ).fetchone()[0]
        )
        if summary_text_bytes > MAX_SUMMARY_TEXT_BYTES:
            raise SessionError(
                f"summary session metadata exceeds {MAX_SUMMARY_TEXT_BYTES} characters"
            )
        session_rows = self.connection.execute("SELECT * FROM sessions ORDER BY started_at").fetchall()
        event_type_rows = self.connection.execute(
            "SELECT event_type, COUNT(*) AS count FROM events GROUP BY event_type"
        ).fetchmany(MAX_SUMMARY_GROUPS + 1)
        event_source_rows = self.connection.execute(
            "SELECT source, COUNT(*) AS count FROM events GROUP BY source"
        ).fetchmany(MAX_SUMMARY_GROUPS + 1)
        entity_type_rows = self.connection.execute(
            "SELECT entity_type, COUNT(*) AS count FROM entities GROUP BY entity_type"
        ).fetchmany(MAX_SUMMARY_GROUPS + 1)
        if any(
            len(rows) > MAX_SUMMARY_GROUPS
            for rows in (event_type_rows, event_source_rows, entity_type_rows)
        ):
            raise SessionError(f"summary exceeds the {MAX_SUMMARY_GROUPS}-group limit")
        event_counts = {
            row["event_type"]: row["count"]
            for row in event_type_rows
        }
        source_counts = {
            row["source"]: row["count"]
            for row in event_source_rows
        }
        entity_counts = {
            row["entity_type"]: row["count"]
            for row in entity_type_rows
        }
        recovery = {}
        if self.schema_version >= 3:
            recovery = {
                str(row["session_id"]): {
                    "state": row["state"],
                    "heartbeat_at": row["heartbeat_at"],
                    "last_sequence": row["last_sequence"],
                    "sensors": _load_json(row["sensors_json"], {}),
                    "completed": bool(row["completed"]),
                    "updated_at": row["updated_at"],
                }
                for row in self.connection.execute("SELECT * FROM recovery_journal")
            }

        session_values = []
        for row in session_rows:
            value = {
                **{key: row[key] for key in row.keys() if key not in ("host_json", "config_json", "summary_json")},
                "host": _load_json(row["host_json"], {}),
                "config": _load_json(row["config_json"], {}),
                "summary": _load_json(row["summary_json"], {}),
            }
            journal = recovery.get(str(row["id"]))
            if journal is not None:
                value["recovery"] = journal
                if value.get("status") == "recording" and not journal["completed"]:
                    value["stored_status"] = "recording"
                    value["status"] = "interrupted"
            session_values.append(value)
        return {
            "schema_version": self.schema_version,
            "path": str(self.path),
            "sessions": session_values,
            "counts": {
                "events": self.connection.execute("SELECT COUNT(*) FROM events").fetchone()[0],
                "entities": self.connection.execute("SELECT COUNT(*) FROM entities").fetchone()[0],
                "relations": self.connection.execute("SELECT COUNT(*) FROM relations").fetchone()[0],
                "findings": self.connection.execute("SELECT COUNT(*) FROM findings").fetchone()[0],
                "artifacts": (
                    self.connection.execute("SELECT COUNT(*) FROM artifacts").fetchone()[0]
                    if self.schema_version >= 2
                    else 0
                ),
                "attachments": (
                    self.connection.execute("SELECT COUNT(*) FROM attachments").fetchone()[0]
                    if self.schema_version >= 3
                    else 0
                ),
            },
            "events_by_type": event_counts,
            "events_by_source": source_counts,
            "entities_by_type": entity_counts,
        }


def _table_columns(connection: sqlite3.Connection, table: str) -> set:
    return {str(row[1]) for row in connection.execute(f'PRAGMA table_info("{table}")')}


def _migrate_v1_to_v2(connection: sqlite3.Connection) -> None:
    connection.execute("PRAGMA foreign_keys=OFF")
    connection.execute("BEGIN IMMEDIATE")
    try:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS artifacts (
                id TEXT PRIMARY KEY,
                session_id TEXT NOT NULL REFERENCES sessions(id),
                sha256 TEXT NOT NULL,
                size_bytes INTEGER NOT NULL,
                source_path TEXT NOT NULL,
                source_type TEXT NOT NULL,
                imported_at TEXT NOT NULL,
                metadata_json TEXT NOT NULL DEFAULT '{}',
                UNIQUE(session_id, sha256)
            )
            """
        )
        connection.execute("CREATE INDEX IF NOT EXISTS artifacts_hash_idx ON artifacts(session_id, sha256)")
        additions = {
            "events": {
                "artifact_id": "artifact_id TEXT REFERENCES artifacts(id)",
                "source_index": "source_index INTEGER",
                "original_timestamp": "original_timestamp TEXT",
            },
            "relations": {
                "rule_id": "rule_id TEXT NOT NULL DEFAULT 'direct-observation'",
                "rule_version": "rule_version TEXT NOT NULL DEFAULT '1'",
                "confidence_basis": "confidence_basis TEXT",
            },
            "findings": {
                "pack_id": "pack_id TEXT",
                "pack_version": "pack_version TEXT",
                "limitations_json": "limitations_json TEXT NOT NULL DEFAULT '[]'",
            },
        }
        for table, columns in additions.items():
            existing = _table_columns(connection, table)
            for name, declaration in columns.items():
                if name not in existing:
                    connection.execute(f'ALTER TABLE "{table}" ADD COLUMN {declaration}')
        connection.execute("CREATE INDEX IF NOT EXISTS events_artifact_idx ON events(artifact_id, source_index)")
        connection.execute(
            "INSERT OR REPLACE INTO schema_info(component, version) VALUES('session', ?)",
            (2,),
        )
        connection.execute(
            "INSERT OR REPLACE INTO schema_info(component, version) VALUES('event', ?)",
            (EVENT_SCHEMA_VERSION,),
        )
        connection.execute("PRAGMA user_version=2")
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.execute("PRAGMA foreign_keys=ON")


def _migrate_v2_to_v3(connection: sqlite3.Connection) -> None:
    connection.execute("PRAGMA foreign_keys=OFF")
    connection.execute("BEGIN IMMEDIATE")
    try:
        session_columns = _table_columns(connection, "sessions")
        for name, declaration in {
            "forensic_chain": "forensic_chain INTEGER NOT NULL DEFAULT 0",
            "chain_root": "chain_root TEXT",
            "parent_chain_root": "parent_chain_root TEXT",
        }.items():
            if name not in session_columns:
                connection.execute(f'ALTER TABLE sessions ADD COLUMN {declaration}')
        event_columns = _table_columns(connection, "events")
        for name, declaration in {
            "previous_hash": "previous_hash TEXT",
            "event_hash": "event_hash TEXT",
        }.items():
            if name not in event_columns:
                connection.execute(f'ALTER TABLE events ADD COLUMN {declaration}')
        connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS attachments (
                id TEXT PRIMARY KEY,
                session_id TEXT NOT NULL REFERENCES sessions(id),
                event_id TEXT REFERENCES events(event_id),
                attachment_type TEXT NOT NULL,
                mime_type TEXT NOT NULL,
                display_name TEXT NOT NULL,
                uri TEXT NOT NULL,
                size_bytes INTEGER,
                sha256 TEXT,
                availability TEXT NOT NULL,
                privacy_mode TEXT NOT NULL,
                pinned INTEGER NOT NULL DEFAULT 0,
                added_at TEXT NOT NULL,
                provenance_json TEXT NOT NULL DEFAULT '{}',
                UNIQUE(session_id, uri, sha256)
            );
            CREATE INDEX IF NOT EXISTS attachments_session_idx ON attachments(session_id, added_at);
            CREATE INDEX IF NOT EXISTS attachments_event_idx ON attachments(event_id);
            CREATE TABLE IF NOT EXISTS retention_policies (
                session_id TEXT PRIMARY KEY REFERENCES sessions(id),
                schema_version INTEGER NOT NULL,
                policy_json TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS recovery_journal (
                session_id TEXT PRIMARY KEY REFERENCES sessions(id),
                state TEXT NOT NULL,
                heartbeat_at TEXT NOT NULL,
                last_sequence INTEGER NOT NULL DEFAULT 0,
                sensors_json TEXT NOT NULL DEFAULT '{}',
                completed INTEGER NOT NULL DEFAULT 0,
                updated_at TEXT NOT NULL
            );
            CREATE UNIQUE INDEX IF NOT EXISTS events_hash_idx
                ON events(session_id, event_hash) WHERE event_hash IS NOT NULL;
            CREATE INDEX IF NOT EXISTS artifacts_type_idx
                ON artifacts(session_id, source_type, imported_at);
            CREATE INDEX IF NOT EXISTS entities_label_idx
                ON entities(session_id, label, last_seen);
            CREATE INDEX IF NOT EXISTS relations_type_time_idx
                ON relations(session_id, relation_type, last_seen);
            CREATE INDEX IF NOT EXISTS findings_status_idx
                ON findings(session_id, status, severity, timestamp);
            """
        )
        now = utc_now()
        connection.execute(
            """INSERT OR IGNORE INTO recovery_journal
               (session_id, state, heartbeat_at, last_sequence, sensors_json, completed, updated_at)
               SELECT s.id,
                      CASE WHEN s.status='recording' THEN 'interrupted' ELSE s.status END,
                      COALESCE(s.ended_at, s.started_at),
                      COALESCE((SELECT MAX(e.sequence) FROM events e WHERE e.session_id=s.id), 0),
                      '{}', CASE WHEN s.status='recording' THEN 0 ELSE 1 END, ?
               FROM sessions s""",
            (now,),
        )
        connection.execute(
            "INSERT OR REPLACE INTO schema_info(component, version) VALUES('session', 3)"
        )
        connection.execute(
            "INSERT OR REPLACE INTO schema_info(component, version) VALUES('event', ?)",
            (EVENT_SCHEMA_VERSION,),
        )
        connection.execute("PRAGMA user_version=3")
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.execute("PRAGMA foreign_keys=ON")


def migrate_session(source: str, destination: str, *, overwrite: bool = False) -> Dict[str, Any]:
    """Copy and migrate a session without ever modifying the source file."""

    source_path = Path(os.path.abspath(str(Path(source).expanduser())))
    destination_path = Path(os.path.abspath(str(Path(destination).expanduser())))
    if source_path == destination_path:
        raise SessionError("migration destination must differ from the source")
    source_info = _inspect_session_path(source_path)
    source_storage_bytes = int(source_info.st_size)
    for candidate in (Path(f"{source_path}-wal"), Path(f"{source_path}-journal")):
        try:
            info = os.lstat(candidate)
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            raise ArtifactSecurityError(f"invalid SQLite sidecar for migration: {candidate}")
        source_storage_bytes += int(info.st_size)
    if source_storage_bytes > MAX_VERIFY_SQLITE_BYTES:
        raise SessionError(
            f"source session is {source_storage_bytes} bytes; migration limit is {MAX_VERIFY_SQLITE_BYTES} bytes"
        )
    destination_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        destination_info = os.lstat(destination_path)
    except FileNotFoundError:
        destination_info = None
    if destination_info is not None:
        if stat.S_ISLNK(destination_info.st_mode):
            raise ArtifactSecurityError(f"refusing symlink migration destination: {destination_path}")
        if not stat.S_ISREG(destination_info.st_mode):
            raise ArtifactSecurityError(f"migration destination is not a regular file: {destination_path}")
        if not overwrite:
            raise SessionError(f"migration destination already exists: {destination_path}; pass --overwrite to replace it")
        try:
            if os.path.samefile(source_path, destination_path):
                raise SessionError("migration destination must differ from the source")
        except FileNotFoundError:
            pass

    source_content_before = _sqlite_content_state(source_path)
    source_hash_before, source_size = source_content_before["database"]
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{destination_path.name}.",
        suffix=".tmp",
        dir=str(destination_path.parent),
    )
    temporary_path = Path(temporary_name)
    os.fchmod(descriptor, PRIVATE_FILE_MODE)
    os.close(descriptor)
    destination_connection: Optional[sqlite3.Connection] = None
    source_schema = 0
    try:
        with SessionStore(str(source_path), read_only=True) as source_store:
            source_schema = source_store.schema_version
            data_version_before = int(source_store.connection.execute("PRAGMA data_version").fetchone()[0])
            destination_connection = sqlite3.connect(
                _sqlite_uri(temporary_path, "rw"), uri=True, timeout=5.0
            )
            if hasattr(destination_connection, "setlimit"):
                destination_connection.setlimit(_SQLITE_LIMIT_LENGTH, MAX_SQLITE_VALUE_BYTES)
                destination_connection.setlimit(_SQLITE_LIMIT_ATTACHED, 0)
            destination_connection.execute("PRAGMA trusted_schema=OFF")
            destination_connection.execute("PRAGMA recursive_triggers=OFF")
            source_store.connection.backup(destination_connection)
            data_version_after = int(source_store.connection.execute("PRAGMA data_version").fetchone()[0])
            if data_version_after != data_version_before:
                raise SessionError("source session changed during migration; destination was not published")
            # A backup of a WAL-mode source retains WAL mode in the database
            # header.  Switch the temporary copy to a self-contained journal
            # before renaming it, otherwise a read-only open would look for
            # sidecars under the temporary filename.
            destination_connection.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            destination_connection.execute("PRAGMA journal_mode=DELETE")
            if source_schema == 1:
                _migrate_v1_to_v2(destination_connection)
            if source_schema <= 2:
                _migrate_v2_to_v3(destination_connection)
            destination_connection.row_factory = sqlite3.Row
            integrity = str(destination_connection.execute("PRAGMA integrity_check").fetchone()[0])
            if integrity.lower() != "ok":
                raise SessionError(f"migrated session failed integrity_check: {integrity}")
            foreign_rows = destination_connection.execute("PRAGMA foreign_key_check").fetchall()
            if foreign_rows:
                raise SessionError(f"migrated session has {len(foreign_rows)} foreign-key violations")
            destination_connection.commit()
            destination_connection.close()
            destination_connection = None
        source_content_after = _sqlite_content_state(source_path)
        if source_content_after != source_content_before:
            raise SessionError("source session changed during migration; destination was not published")
        os.chmod(temporary_path, PRIVATE_FILE_MODE)
        with temporary_path.open("rb") as stream:
            os.fsync(stream.fileno())
        verify_private_artifact(temporary_path, repair_mode=False)
        verification = verify_session(str(temporary_path))
        if not verification["passed"]:
            raise SessionError(f"migrated session failed verification: {verification['checks']}")
        if destination_info is None:
            _publish_new_private_file(temporary_path, destination_path, "migration")
        else:
            current_destination = os.lstat(destination_path)
            if stat.S_ISLNK(current_destination.st_mode) or not stat.S_ISREG(current_destination.st_mode):
                raise ArtifactSecurityError(f"migration destination changed type: {destination_path}")
            if (current_destination.st_dev, current_destination.st_ino) != (
                destination_info.st_dev,
                destination_info.st_ino,
            ):
                raise SessionError(f"migration destination changed during migration: {destination_path}")
            os.replace(temporary_path, destination_path)
        verify_private_artifact(destination_path, repair_mode=False)
    except Exception:
        if destination_connection is not None:
            destination_connection.close()
        temporary_path.unlink(missing_ok=True)
        raise

    with SessionStore(str(destination_path), read_only=True) as migrated:
        summary = migrated.summary()
    return {
        "source": str(source_path),
        "destination": str(destination_path),
        "source_schema_version": source_schema,
        "destination_schema_version": SESSION_SCHEMA_VERSION,
        "source_sha256": source_hash_before,
        "source_snapshot_sha256": _sqlite_content_fingerprint(source_content_before),
        "source_unchanged": True,
        "summary": summary,
    }


def retention_session(
    session: str,
    *,
    policy: Optional[Dict[str, Any]] = None,
    apply: bool = False,
    session_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Preview or apply the v3 retention policy without deleting source attachments."""

    with SessionStore(session) as store:
        active = store._require_session_id(session_id)
        effective: Optional[Dict[str, Any]] = (
            store.set_retention_policy(policy, session_id=active)
            if policy is not None
            else store.retention_policy(session_id=active)
        )
        if effective is None:
            raise SessionError("recording has no retention policy; provide one before checking retention")
        normalized = validate_retention_policy(
            {key: value for key, value in effective.items() if key not in {"session_id", "updated_at"}}
        )
        protected = {
            str(row[0])
            for row in store.connection.execute(
                "SELECT event_id FROM events WHERE session_id=? AND event_type='user.marker'", (active,)
            )
        }
        for query, fallback in (
            ("SELECT evidence_json FROM relations WHERE session_id=?", {}),
            ("SELECT evidence_json FROM findings WHERE session_id=?", []),
        ):
            for row in store.connection.execute(query, (active,)):
                protected.update(_event_references(_load_json(row[0], fallback)))
        protected.update(
            str(row[0])
            for row in store.connection.execute(
                "SELECT event_id FROM attachments WHERE session_id=? AND event_id IS NOT NULL", (active,)
            )
        )
        event_rows = store.connection.execute(
            "SELECT sequence, event_id, timestamp FROM events WHERE session_id=? ORDER BY sequence", (active,)
        ).fetchall()
        unreferenced = [row for row in event_rows if str(row["event_id"]) not in protected]
        candidate_event_ids = set()
        max_age_days = normalized["max_age_days"]
        cutoff: Optional[datetime] = None
        if max_age_days is not None:
            cutoff = datetime.now(timezone.utc) - timedelta(days=max_age_days)
            for row in unreferenced:
                try:
                    rendered = str(row["timestamp"])
                    parsed = datetime.fromisoformat(rendered[:-1] + "+00:00" if rendered.endswith("Z") else rendered)
                    if parsed.tzinfo is None:
                        parsed = parsed.replace(tzinfo=timezone.utc)
                    if parsed.astimezone(timezone.utc) < cutoff:
                        candidate_event_ids.add(str(row["event_id"]))
                except (ValueError, OverflowError, OSError):
                    continue
        max_events = normalized["max_unreferenced_events"]
        if max_events is not None and len(unreferenced) > max_events:
            candidate_event_ids.update(str(row["event_id"]) for row in unreferenced[:-max_events or None])

        attachment_rows = store.connection.execute(
            """SELECT * FROM attachments WHERE session_id=? AND pinned=0 AND event_id IS NULL
               ORDER BY added_at, id""",
            (active,),
        ).fetchall()
        candidate_attachment_ids = set()
        if cutoff is not None:
            for row in attachment_rows:
                try:
                    rendered = str(row["added_at"])
                    parsed = datetime.fromisoformat(rendered[:-1] + "+00:00" if rendered.endswith("Z") else rendered)
                    if parsed.tzinfo is None:
                        parsed = parsed.replace(tzinfo=timezone.utc)
                    if parsed.astimezone(timezone.utc) < cutoff:
                        candidate_attachment_ids.add(str(row["id"]))
                except (ValueError, OverflowError, OSError):
                    continue
        max_attachments = normalized["max_attachment_references"]
        if max_attachments is not None and len(attachment_rows) > max_attachments:
            candidate_attachment_ids.update(
                str(row["id"]) for row in attachment_rows[:-max_attachments or None]
            )

        forensic = bool(
            store.connection.execute("SELECT forensic_chain FROM sessions WHERE id=?", (active,)).fetchone()[0]
        )
        if apply and forensic and candidate_event_ids:
            raise SessionError(
                "forensic-chain recordings cannot be pruned in place; export or recover to a new derivative"
            )
        if apply:
            store.connection.execute("SAVEPOINT retention_apply")
            try:
                if candidate_attachment_ids:
                    placeholders = ",".join("?" for _value in candidate_attachment_ids)
                    store.connection.execute(
                        f"DELETE FROM attachments WHERE session_id=? AND id IN ({placeholders})",
                        (active, *sorted(candidate_attachment_ids)),
                    )
                if candidate_event_ids:
                    placeholders = ",".join("?" for _value in candidate_event_ids)
                    store.connection.execute(
                        f"DELETE FROM events WHERE session_id=? AND event_id IN ({placeholders})",
                        (active, *sorted(candidate_event_ids)),
                    )
                store.connection.execute("RELEASE retention_apply")
                store.connection.commit()
            except Exception:
                store.connection.execute("ROLLBACK TO retention_apply")
                store.connection.execute("RELEASE retention_apply")
                raise
        return {
            "schema_version": RETENTION_POLICY_SCHEMA_VERSION,
            "session_id": active,
            "policy": normalized,
            "apply": apply,
            "candidate_event_ids": sorted(candidate_event_ids),
            "candidate_attachment_ids": sorted(candidate_attachment_ids),
            "candidate_events": len(candidate_event_ids),
            "candidate_attachments": len(candidate_attachment_ids),
            "preserved_events": len(event_rows) - len(candidate_event_ids),
            "source_files_deleted": 0,
        }


def recover_session(source: str, destination: str, *, overwrite: bool = False) -> Dict[str, Any]:
    """Create and annotate a verified recovery derivative without changing its source."""

    with SessionStore(source, read_only=True) as source_store:
        if source_store.schema_version >= 3:
            interrupted = source_store.connection.execute(
                """SELECT 1 FROM sessions s LEFT JOIN recovery_journal r ON r.session_id=s.id
                   WHERE s.status='recording' OR COALESCE(r.completed, 1)=0 LIMIT 1"""
            ).fetchone()
        else:
            interrupted = source_store.connection.execute(
                "SELECT 1 FROM sessions WHERE status='recording' LIMIT 1"
            ).fetchone()
        if interrupted is None:
            raise SessionError("source does not contain an interrupted recording")

    migrated = migrate_session(source, destination, overwrite=overwrite)
    recovered = []
    with SessionStore(destination) as store:
        rows = store.connection.execute(
            """SELECT s.id, s.status, s.chain_root, r.state, r.heartbeat_at, r.last_sequence, r.completed
               FROM sessions s LEFT JOIN recovery_journal r ON r.session_id=s.id
               WHERE s.status='recording' OR COALESCE(r.completed, 1)=0"""
        ).fetchall()
        if not rows:
            raise SessionError("source does not contain an interrupted recording")
        for row in rows:
            active = str(row["id"])
            original_root = str(row["chain_root"]) if row["chain_root"] else None
            store.connection.execute(
                """UPDATE sessions SET status='interrupted', ended_at=COALESCE(ended_at, ?),
                   parent_chain_root=COALESCE(parent_chain_root, ?) WHERE id=?""",
                (row["heartbeat_at"] or utc_now(), original_root, active),
            )
            now = utc_now()
            store.connection.execute(
                """UPDATE recovery_journal SET state='recovered', completed=1,
                   heartbeat_at=?, updated_at=? WHERE session_id=?""",
                (now, now, active),
            )
            sequence = store.add_event(
                EventEnvelope(
                    event_type="session.recovered",
                    source="recovery",
                    severity="notice",
                    payload={
                        "source_snapshot_sha256": migrated["source_snapshot_sha256"],
                        "last_committed_sequence": row["last_sequence"],
                        "previous_state": row["state"] or row["status"],
                    },
                ),
                session_id=active,
            )
            store.connection.execute(
                "UPDATE recovery_journal SET last_sequence=? WHERE session_id=?",
                (sequence, active),
            )
            event_row = store.connection.execute("SELECT event_id FROM events WHERE sequence=?", (sequence,)).fetchone()
            finding_id = store.add_finding(
                rule_id="interrupted-recording-recovered",
                pack_id="wirescope.recovery",
                pack_version="1.0.0",
                title="Interrupted recording recovered",
                category="reliability",
                severity="notice",
                confidence=1.0,
                evidence=[{"event_id": event_row["event_id"]}] if event_row else [],
                limitations=["Recovery preserves committed evidence only; in-flight sensor data may have been lost."],
                explanation="A copy-forward recovery derivative was created from an unfinished recording.",
                recommendation="Review the final checkpoint and sensor states before relying on capture completeness.",
                session_id=active,
            )
            recovered.append({"session_id": active, "finding_id": finding_id, "sequence": sequence})
        store.commit()
    verification = verify_session(destination)
    if not verification["passed"]:
        raise SessionError(f"recovered session failed verification: {verification['checks']}")
    return {**migrated, "recovered": recovered, "verification": verification}


def _event_references(value: Any) -> set:
    references = set()
    pending = [value]
    visited = 0
    while pending:
        current = pending.pop()
        visited += 1
        if visited > MAX_EVIDENCE_NODES:
            raise SessionError(f"evidence structure exceeds {MAX_EVIDENCE_NODES} nodes")
        if isinstance(current, dict):
            for key, item in current.items():
                if key in ("event_id", "evidence_event_id") and isinstance(item, str) and item.startswith("evt_"):
                    references.add(item)
                elif key in ("event_ids", "evidence_ids") and isinstance(item, list):
                    for entry in item:
                        if isinstance(entry, str) and entry.startswith("evt_"):
                            references.add(entry)
                            if len(references) > MAX_EVIDENCE_REFERENCES:
                                raise SessionError(
                                    f"evidence exceeds {MAX_EVIDENCE_REFERENCES} event references"
                                )
                if len(references) > MAX_EVIDENCE_REFERENCES:
                    raise SessionError(f"evidence exceeds {MAX_EVIDENCE_REFERENCES} event references")
                if isinstance(item, (dict, list)):
                    if visited + len(pending) >= MAX_EVIDENCE_NODES:
                        raise SessionError(f"evidence structure exceeds {MAX_EVIDENCE_NODES} nodes")
                    pending.append(item)
        elif isinstance(current, list):
            for item in current:
                if not isinstance(item, (dict, list)):
                    continue
                if visited + len(pending) >= MAX_EVIDENCE_NODES:
                    raise SessionError(f"evidence structure exceeds {MAX_EVIDENCE_NODES} nodes")
                pending.append(item)
    return references


def _forensic_hash_from_row(row: sqlite3.Row) -> str:
    canonical = _json(
        {
            "event_id": row["event_id"],
            "schema_version": row["schema_version"],
            "session_id": row["session_id"],
            "timestamp": row["timestamp"],
            "source": row["source"],
            "event_type": row["event_type"],
            "severity": row["severity"],
            "confidence": row["confidence"],
            "entity_id": row["entity_id"],
            "correlation_id": row["correlation_id"],
            "artifact_id": row["artifact_id"],
            "source_index": row["source_index"],
            "original_timestamp": row["original_timestamp"],
            "payload": _load_json(row["payload_json"], None),
            "previous_hash": row["previous_hash"],
            "algorithm": FORENSIC_CHAIN_ALGORITHM,
        }
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _missing_evidence_references(connection: sqlite3.Connection) -> List[str]:
    """Resolve archive-wide evidence, retaining references instead of every recorded ID."""
    referenced_ids = set()
    for query, fallback in (
        ("SELECT evidence_json FROM relations", {}),
        ("SELECT evidence_json FROM findings", []),
    ):
        for row in connection.execute(query):
            for reference in _event_references(_load_json(row[0], fallback)):
                referenced_ids.add(reference)
                if len(referenced_ids) > MAX_EVIDENCE_REFERENCES:
                    raise SessionError(
                        f"verification exceeds {MAX_EVIDENCE_REFERENCES} evidence references"
                    )
    # Consume the full cursor even when no references remain: unreadable TEXT
    # must still fail verification, exactly as with the old materialized set.
    for row in connection.execute("SELECT event_id FROM events"):
        referenced_ids.discard(str(row[0]))
    return sorted(referenced_ids)


def verify_session(path: str) -> Dict[str, Any]:
    """Run non-mutating schema, integrity, permission, and provenance checks."""

    session_path = Path(os.path.abspath(str(Path(path).expanduser())))
    checks: List[Dict[str, Any]] = []

    def check(name: str, passed: bool, detail: str, *, count: Optional[int] = None) -> None:
        item: Dict[str, Any] = {"name": name, "passed": bool(passed), "detail": detail}
        if count is not None:
            item["count"] = count
        checks.append(item)

    for candidate in (
        session_path,
        Path(f"{session_path}-wal"),
        Path(f"{session_path}-shm"),
        Path(f"{session_path}-journal"),
    ):
        if candidate != session_path and not candidate.exists():
            continue
        try:
            verify_private_artifact(candidate, repair_mode=False)
            check(f"private-permissions:{candidate.name}", True, "regular owner-only file (0600)")
        except (OSError, ArtifactSecurityError) as exc:
            check(f"private-permissions:{candidate.name}", False, str(exc))

    sqlite_bytes = 0
    size_inspection_safe = True
    for candidate in (
        session_path,
        Path(f"{session_path}-wal"),
        Path(f"{session_path}-journal"),
    ):
        try:
            info = os.lstat(candidate)
        except FileNotFoundError:
            continue
        if not stat.S_ISREG(info.st_mode):
            size_inspection_safe = False
            continue
        sqlite_bytes += int(info.st_size)
    bounded_size = size_inspection_safe and sqlite_bytes <= MAX_VERIFY_SQLITE_BYTES
    check(
        "resource-limits",
        bounded_size,
        f"SQLite content is {sqlite_bytes} bytes (limit {MAX_VERIFY_SQLITE_BYTES})"
        if size_inspection_safe
        else "SQLite path or sidecar is not a regular file",
        count=sqlite_bytes,
    )
    if not bounded_size:
        return {
            "schema_version": None,
            "path": str(session_path),
            "passed": False,
            "checks": checks,
            "counts": {},
        }

    schema_version: Optional[int] = None
    counts: Dict[str, int] = {}
    try:
        with SessionStore(str(session_path), read_only=True) as store:
            # Count, evidence, and event IDs must refer to the same committed snapshot.
            store.connection.execute("BEGIN")
            schema_version = store.schema_version
            check("schema", True, f"supported WireScope schema {schema_version}")
            integrity_rows = store.connection.execute("PRAGMA integrity_check(100)").fetchmany(101)
            integrity_messages = [str(row[0]) for row in integrity_rows]
            integrity_ok = integrity_messages == ["ok"]
            check("sqlite-integrity", integrity_ok, "; ".join(integrity_messages[:10]))

            foreign_rows = store.connection.execute("PRAGMA foreign_key_check").fetchmany(101)
            if not foreign_rows:
                foreign_detail = "no dangling foreign keys"
            elif len(foreign_rows) == 101:
                foreign_detail = f"at least {len(foreign_rows)} violations"
            else:
                foreign_detail = f"{len(foreign_rows)} violations"
            check(
                "foreign-keys",
                not foreign_rows,
                foreign_detail,
                count=len(foreign_rows),
            )
            dangling_relations = int(
                store.connection.execute(
                    """SELECT COUNT(*) FROM relations r
                       LEFT JOIN entities s ON s.session_id=r.session_id AND s.id=r.source_id
                       LEFT JOIN entities t ON t.session_id=r.session_id AND t.id=r.target_id
                       WHERE s.id IS NULL OR t.id IS NULL"""
                ).fetchone()[0]
            )
            check(
                "relation-endpoints",
                dangling_relations == 0,
                "all relation endpoints exist" if not dangling_relations else f"{dangling_relations} dangling relations",
                count=dangling_relations,
            )

            counted_tables = ["sessions", "artifacts", "entities", "relations", "events", "findings"]
            if schema_version >= 3:
                counted_tables.extend(("attachments", "retention_policies", "recovery_journal"))
            for table in counted_tables:
                if table == "artifacts" and schema_version < 2:
                    counts[table] = 0
                else:
                    counts[table] = int(store.connection.execute(f'SELECT COUNT(*) FROM "{table}"').fetchone()[0])

            json_columns = {
                "sessions": ("host_json", "config_json", "summary_json"),
                "metadata": ("value_json",),
                "entities": ("attributes_json",),
                "relations": ("evidence_json",),
                "events": ("payload_json",),
                "findings": ("evidence_json",),
            }
            if schema_version >= 2:
                json_columns["artifacts"] = ("metadata_json",)
                json_columns["findings"] = ("evidence_json", "limitations_json")
            if schema_version >= 3:
                json_columns["attachments"] = ("provenance_json",)
                json_columns["retention_policies"] = ("policy_json",)
                json_columns["recovery_journal"] = ("sensors_json",)
            invalid_json = 0
            oversized_json = 0
            try:
                json_valid_supported = bool(
                    store.connection.execute("SELECT json_valid('null')").fetchone()[0]
                )
            except sqlite3.Error:
                json_valid_supported = False
            for table, columns in json_columns.items():
                for column in columns:
                    oversized_json += int(
                        store.connection.execute(
                            f'SELECT COUNT(*) FROM "{table}" '
                            f'WHERE typeof("{column}") != \'text\' OR length("{column}") > ?',
                            (MAX_JSON_VALUE_CHARS,),
                        ).fetchone()[0]
                    )
                    if json_valid_supported:
                        invalid_json += int(
                            store.connection.execute(
                                f'SELECT COUNT(*) FROM "{table}" '
                                f'WHERE length("{column}") <= ? AND json_valid("{column}") != 1',
                                (MAX_JSON_VALUE_CHARS,),
                            ).fetchone()[0]
                        )
                    else:
                        for row in store.connection.execute(
                            f'SELECT "{column}" FROM "{table}" '
                            f'WHERE typeof("{column}") = \'text\' AND length("{column}") <= ?',
                            (MAX_JSON_VALUE_CHARS,),
                        ):
                            try:
                                json.loads(
                                    row[0],
                                    parse_constant=_reject_json_constant,
                                )
                            except (TypeError, ValueError, RecursionError):
                                invalid_json += 1
            check(
                "json-fields",
                invalid_json == 0 and oversized_json == 0,
                "all stored JSON fields are valid and bounded"
                if invalid_json == 0 and oversized_json == 0
                else f"{invalid_json} invalid and {oversized_json} oversized JSON fields",
                count=invalid_json + oversized_json,
            )

            if counts["events"] > MAX_VERIFY_REFERENCE_EVENTS:
                check(
                    "evidence-references",
                    False,
                    f"reference verification is limited to {MAX_VERIFY_REFERENCE_EVENTS} events",
                    count=counts["events"],
                )
            else:
                missing_evidence = _missing_evidence_references(store.connection)
                check(
                    "evidence-references",
                    not missing_evidence,
                    "all referenced events exist"
                    if not missing_evidence
                    else f"missing: {', '.join(missing_evidence[:10])}",
                    count=len(missing_evidence),
                )
            if schema_version >= 3:
                invalid_attachments = int(
                    store.connection.execute(
                        """SELECT COUNT(*) FROM attachments
                           WHERE length(uri)=0 OR length(uri)>? OR length(display_name)=0
                              OR privacy_mode NOT IN ('private','share-safe','reference')
                              OR availability NOT IN ('available','missing','external')
                              OR pinned NOT IN (0,1)
                              OR size_bytes < 0
                              OR (sha256 IS NOT NULL AND (length(sha256)!=64 OR lower(sha256) GLOB '*[^0-9a-f]*'))""",
                        (MAX_ATTACHMENT_URI_CHARS,),
                    ).fetchone()[0]
                )
                check(
                    "attachments",
                    invalid_attachments == 0 and counts.get("attachments", 0) <= MAX_ATTACHMENTS * max(1, counts["sessions"]),
                    "attachment references are bounded and structurally valid"
                    if invalid_attachments == 0
                    else f"{invalid_attachments} invalid attachment references",
                    count=invalid_attachments,
                )

                invalid_policies = 0
                for row in store.connection.execute("SELECT schema_version, policy_json FROM retention_policies"):
                    try:
                        if int(row["schema_version"]) != RETENTION_POLICY_SCHEMA_VERSION:
                            raise ValueError("unsupported schema")
                        validate_retention_policy(_load_json(row["policy_json"], None))
                    except (TypeError, ValueError):
                        invalid_policies += 1
                check(
                    "retention-policies",
                    invalid_policies == 0,
                    "retention policies are valid" if not invalid_policies else f"{invalid_policies} invalid policies",
                    count=invalid_policies,
                )

                # Do not coerce stored values with int(): a REAL fraction
                # is not a sequence, and TEXT can raise (and leak its value).
                # Stream only the bounded projection, not every full journal.
                journal_count = invalid_journals = 0
                for row in store.connection.execute(
                    """SELECT (typeof(r.completed)='integer' AND r.completed IN (0,1)
                                 AND typeof(r.last_sequence)='integer' AND r.last_sequence BETWEEN 0 AND
                                 COALESCE((SELECT MAX(e.sequence) FROM events e WHERE e.session_id=r.session_id),0))
                                 AS valid_checkpoint,
                              CASE WHEN typeof(r.sensors_json)='text' AND length(r.sensors_json)<=?
                                   THEN r.sensors_json END AS sensors_json
                       FROM recovery_journal r""",
                    (MAX_JSON_VALUE_CHARS,),
                ):
                    journal_count += 1
                    if not row["valid_checkpoint"] or not isinstance(_load_json(row["sensors_json"], None), dict):
                        invalid_journals += 1
                journal_ok = journal_count == counts["sessions"] and invalid_journals == 0
                check(
                    "recovery-journal",
                    journal_ok,
                    "every recording has a valid recovery checkpoint"
                    if journal_ok
                    else f"{journal_count} journals for {counts['sessions']} recordings; {invalid_journals} invalid",
                    count=invalid_journals,
                )

                invalid_chain_events = 0
                invalid_chain_roots = 0
                for session_row in store.connection.execute(
                    "SELECT id, forensic_chain, chain_root FROM sessions ORDER BY id"
                ):
                    forensic = bool(session_row["forensic_chain"])
                    if not forensic:
                        # Without a chain only NULL/non-NULL matters. Do not
                        # materialize the private event payload in Python.
                        invalid_chain_events += int(store.connection.execute(
                            """SELECT COUNT(*) FROM events WHERE session_id=?
                               AND (previous_hash IS NOT NULL OR event_hash IS NOT NULL)""",
                            (session_row["id"],),
                        ).fetchone()[0])
                        if session_row["chain_root"]:
                            invalid_chain_roots += 1
                        continue
                    previous: Optional[str] = None
                    last: Optional[str] = None
                    for event_row in store.connection.execute(
                        "SELECT * FROM events WHERE session_id=? ORDER BY sequence", (session_row["id"],)
                    ):
                        expected = _forensic_hash_from_row(event_row)
                        if event_row["previous_hash"] != previous or event_row["event_hash"] != expected:
                            invalid_chain_events += 1
                        previous = str(event_row["event_hash"]) if event_row["event_hash"] else None
                        last = previous
                    root = str(session_row["chain_root"]) if session_row["chain_root"] else None
                    if root != last:
                        invalid_chain_roots += 1
                chain_ok = invalid_chain_events == 0 and invalid_chain_roots == 0
                check(
                    "forensic-chain",
                    chain_ok,
                    f"all {FORENSIC_CHAIN_ALGORITHM} links and roots are valid"
                    if chain_ok
                    else f"{invalid_chain_events} invalid events and {invalid_chain_roots} invalid roots",
                    count=invalid_chain_events + invalid_chain_roots,
                )
    except (TypeError, ValueError, OverflowError, RecursionError):
        check("invalid-metadata", False, "invalid typed session metadata")
    except (SessionError, sqlite3.Error, OSError) as exc:
        check("schema", False, str(exc))

    return {
        "schema_version": schema_version,
        "path": str(session_path),
        "passed": bool(checks) and all(item["passed"] for item in checks),
        "checks": checks,
        "counts": counts,
    }


class CorrelationEngine:
    """Builds deterministic entities and relations from normalized sensor events."""

    def __init__(self, store: SessionStore, session_id: Optional[str] = None) -> None:
        self.store = store
        self.session_id = store._require_session_id(session_id)
        self._request_entities: Dict[str, str] = {}

    @staticmethod
    def _provenance(artifact_id: Optional[str], source_index: Optional[int]) -> Dict[str, Any]:
        return {
            key: value
            for key, value in {"artifact_id": artifact_id, "source_index": source_index}.items()
            if value is not None
        }

    def observe_connection(
        self,
        connection: Connection,
        event_type: str,
        *,
        timestamp: Optional[str] = None,
        artifact_id: Optional[str] = None,
        source_index: Optional[int] = None,
        original_timestamp: Optional[str] = None,
        clock_basis: Optional[str] = None,
        source_clock: Any = _NO_SOURCE_CLOCK,
    ) -> str:
        observed_at = timestamp or utc_now()
        provenance = self._provenance(artifact_id, source_index)
        process_key = f"{connection.pid}:{connection.process}"
        process_id = self.store.upsert_entity(
            "process",
            process_key,
            label=f"{connection.process} ({connection.pid})",
            attributes={"pid": connection.pid, "name": connection.process, "user": connection.user},
            observed_at=observed_at,
            session_id=self.session_id,
        )
        connection_id = self.store.upsert_entity(
            "connection",
            connection.key(),
            label=(connection.remote.display() if connection.remote else connection.local.display()),
            attributes=connection.to_dict(),
            observed_at=observed_at,
            session_id=self.session_id,
        )
        self.store.link(
            process_id,
            "PROCESS_OWNS_CONNECTION",
            connection_id,
            confidence=1.0,
            evidence=provenance,
            rule_id="socket-owner-exact",
            rule_version="2",
            confidence_basis="process and socket ownership observed in the same source event",
            observed_at=observed_at,
            session_id=self.session_id,
        )
        if connection.remote:
            remote_type = "ip" if _looks_like_ip(connection.remote.host) else "domain"
            remote_id = self.store.upsert_entity(
                remote_type,
                connection.remote.host,
                label=connection.remote.host,
                attributes={"port": connection.remote.port},
                observed_at=observed_at,
                session_id=self.session_id,
            )
            self.store.link(
                connection_id,
                "CONNECTION_TARGETS_ENDPOINT",
                remote_id,
                confidence=1.0,
                evidence={"remote": connection.remote.display(), **provenance},
                rule_id="socket-remote-exact",
                rule_version="2",
                confidence_basis="remote endpoint observed on the socket",
                observed_at=observed_at,
                session_id=self.session_id,
            )
        self.store.add_event(
            EventEnvelope(
                event_type=event_type,
                source="system.sockets",
                payload=_with_source_clock({"connection": connection.to_dict()}, clock_basis, source_clock),
                timestamp=observed_at,
                entity_id=connection_id,
                correlation_id=connection_id,
                artifact_id=artifact_id,
                source_index=source_index,
                original_timestamp=original_timestamp,
            ),
            session_id=self.session_id,
        )
        return connection_id

    def observe_cdp_event(
        self,
        event: Dict[str, Any],
        *,
        artifact_id: Optional[str] = None,
        source_index: Optional[int] = None,
        timestamp: Optional[str] = None,
        original_timestamp: Optional[str] = None,
        clock_basis: Optional[str] = None,
    ) -> None:
        payload_value = event.get("payload")
        method_value = event.get("method")
        if method_value is None and isinstance(payload_value, dict):
            method_value = payload_value.get("method")
        if not isinstance(method_value, str) or not method_value:
            raise ValueError("CDP event method must be a non-empty string")
        method = method_value
        params = event.get("params")
        if not isinstance(params, dict):
            params = payload_value.get("params", {}) if isinstance(payload_value, dict) else {}
        if not isinstance(params, dict):
            raise ValueError("CDP event params must be an object")
        timestamp = timestamp or str(event.get("timestamp") or utc_now())
        request_id = str(params.get("requestId") or "")
        request_key = f"{artifact_id or 'live'}:{request_id}" if request_id else ""
        provenance = self._provenance(artifact_id, source_index)
        entity_id: Optional[str] = None
        if method == "Network.requestWillBeSent":
            request = params.get("request", {}) if isinstance(params.get("request"), dict) else {}
            url = str(request.get("url") or "")
            host = urlsplit(url).hostname
            if request_id:
                entity_id = self.store.upsert_entity(
                    "http_request",
                    request_key,
                    label=f"{request.get('method', 'GET')} {url}",
                    attributes={"url": url, "method": request.get("method"), "initiator": params.get("initiator")},
                    observed_at=timestamp,
                    session_id=self.session_id,
                )
                self._request_entities[request_key] = entity_id
            if host and entity_id:
                domain_id = self.store.upsert_entity(
                    "domain", host, label=host, observed_at=timestamp, session_id=self.session_id
                )
                self.store.link(
                    entity_id,
                    "HTTP_TARGETS_DOMAIN",
                    domain_id,
                    confidence=1.0,
                    evidence=provenance,
                    rule_id="browser-request-url-exact",
                    rule_version="2",
                    confidence_basis="domain parsed from the observed request URL",
                    observed_at=timestamp,
                    session_id=self.session_id,
                )
        elif method == "Network.responseReceived" and request_id:
            entity_id = self._request_entities.get(request_key) or self.store.upsert_entity(
                "http_request", request_key, observed_at=timestamp, session_id=self.session_id
            )
            response = params.get("response", {}) if isinstance(params.get("response"), dict) else {}
            remote_ip = response.get("remoteIPAddress")
            if remote_ip:
                ip_id = self.store.upsert_entity(
                    "ip", str(remote_ip), label=str(remote_ip), observed_at=timestamp, session_id=self.session_id
                )
                self.store.link(
                    entity_id,
                    "HTTP_USES_REMOTE_IP",
                    ip_id,
                    confidence=1.0,
                    evidence={"connection_id": response.get("connectionId"), **provenance},
                    rule_id="browser-response-ip-exact",
                    rule_version="2",
                    confidence_basis="remote IP reported by the browser response",
                    observed_at=timestamp,
                    session_id=self.session_id,
                )
            security = response.get("securityDetails")
            if isinstance(security, dict):
                tls_key = f"{request_id}:{security.get('protocol')}:{security.get('cipher')}"
                tls_id = self.store.upsert_entity(
                    "tls",
                    tls_key,
                    label=str(security.get("protocol") or "TLS"),
                    attributes=security,
                    observed_at=timestamp,
                    session_id=self.session_id,
                )
                self.store.link(
                    entity_id,
                    "HTTP_USES_TLS",
                    tls_id,
                    confidence=1.0,
                    evidence=provenance,
                    rule_id="browser-security-details-exact",
                    rule_version="2",
                    confidence_basis="TLS details reported by the browser",
                    observed_at=timestamp,
                    session_id=self.session_id,
                )
        self.store.add_event(
            EventEnvelope(
                event_type=f"browser.{method}",
                source="browser.cdp",
                payload=_with_source_clock(
                    {"method": method, "params": params}, clock_basis,
                    event.get("clock", payload_value.get("clock", _NO_SOURCE_CLOCK)
                              if isinstance(payload_value, dict) else _NO_SOURCE_CLOCK),
                ),
                timestamp=timestamp,
                entity_id=entity_id,
                correlation_id=request_id or None,
                artifact_id=artifact_id,
                source_index=source_index,
                original_timestamp=original_timestamp,
            ),
            session_id=self.session_id,
        )

    def observe_normalized_request(
        self,
        request: Dict[str, Any],
        *,
        source: str,
        event_type: str = "http.request.observed",
        artifact_id: Optional[str] = None,
        source_index: Optional[int] = None,
        timestamp: Optional[str] = None,
        original_timestamp: Optional[str] = None,
        clock_basis: Optional[str] = None,
        source_clock: Any = _NO_SOURCE_CLOCK,
    ) -> str:
        observed_at = timestamp or utc_now()
        request_id = str(request.get("id") or source_index or "request")
        request_key = f"{artifact_id or source}:{request_id}"
        url = str(request.get("url") or request.get("target") or "")
        domain = str(request.get("domain") or request.get("host") or urlsplit(url).hostname or "")
        provenance = self._provenance(artifact_id, source_index)
        request_entity = self.store.upsert_entity(
            "http_request",
            request_key,
            label=f"{request.get('method', 'GET')} {url or domain}",
            attributes=request,
            observed_at=observed_at,
            session_id=self.session_id,
        )
        if domain:
            domain_entity = self.store.upsert_entity(
                "domain",
                domain,
                label=domain,
                observed_at=observed_at,
                session_id=self.session_id,
            )
            self.store.link(
                request_entity,
                "HTTP_TARGETS_DOMAIN",
                domain_entity,
                confidence=1.0,
                evidence=provenance,
                rule_id="normalized-request-domain-exact",
                rule_version="2",
                confidence_basis="domain is present in or parsed from the request",
                observed_at=observed_at,
                session_id=self.session_id,
            )
        remote_ip = request.get("remote_ip") or request.get("server_ip")
        ip_entity: Optional[str] = None
        if remote_ip and _looks_like_ip(str(remote_ip)):
            ip_entity = self.store.upsert_entity(
                "ip",
                str(remote_ip),
                label=str(remote_ip),
                observed_at=observed_at,
                session_id=self.session_id,
            )
            self.store.link(
                request_entity,
                "HTTP_USES_REMOTE_IP",
                ip_entity,
                confidence=1.0,
                evidence=provenance,
                rule_id="normalized-request-ip-exact",
                rule_version="2",
                confidence_basis="remote IP is present in the source request record",
                observed_at=observed_at,
                session_id=self.session_id,
            )
        connection_key = request.get("connection_id") or request.get("connection")
        if connection_key not in (None, ""):
            connection_entity = self.store.upsert_entity(
                "connection",
                f"{artifact_id or source}:{connection_key}",
                label=f"browser connection {connection_key}",
                attributes={"source_connection_id": connection_key},
                observed_at=observed_at,
                session_id=self.session_id,
            )
            self.store.link(
                request_entity,
                "HTTP_USES_CONNECTION",
                connection_entity,
                confidence=1.0,
                evidence=provenance,
                rule_id="source-connection-id-exact",
                rule_version="2",
                confidence_basis="request and connection share an explicit source identifier",
                observed_at=observed_at,
                session_id=self.session_id,
            )
            if ip_entity:
                self.store.link(
                    connection_entity,
                    "CONNECTION_TARGETS_ENDPOINT",
                    ip_entity,
                    confidence=1.0,
                    evidence=provenance,
                    rule_id="source-connection-ip-exact",
                    rule_version="2",
                    confidence_basis="connection identifier and remote IP occur in the same request record",
                    observed_at=observed_at,
                    session_id=self.session_id,
                )
        security = request.get("security_details")
        if isinstance(security, dict) and security:
            tls_key = f"{request_key}:{security.get('protocol')}:{security.get('cipher')}"
            tls_entity = self.store.upsert_entity(
                "tls",
                tls_key,
                label=str(security.get("protocol") or "TLS"),
                attributes=security,
                observed_at=observed_at,
                session_id=self.session_id,
            )
            self.store.link(
                request_entity,
                "HTTP_USES_TLS",
                tls_entity,
                confidence=1.0,
                evidence=provenance,
                rule_id="normalized-request-tls-exact",
                rule_version="2",
                confidence_basis="TLS details are present in the source request record",
                observed_at=observed_at,
                session_id=self.session_id,
            )
        self.store.add_event(
            EventEnvelope(
                event_type=event_type,
                source=source,
                payload=_with_source_clock({"request": request}, clock_basis, source_clock),
                timestamp=observed_at,
                entity_id=request_entity,
                correlation_id=request_id,
                artifact_id=artifact_id,
                source_index=source_index,
                original_timestamp=original_timestamp,
            ),
            session_id=self.session_id,
        )
        return request_entity

    def _observe_dns(
        self,
        event: Dict[str, Any],
        *,
        artifact_id: Optional[str],
        source_index: Optional[int],
        timestamp: str,
        original_timestamp: Optional[str],
        clock_basis: Optional[str] = None,
    ) -> None:
        domain = str(event.get("domain") or "").rstrip(".")
        raw_transaction = event.get("transaction_id")
        explicit_transaction = (str(raw_transaction) if raw_transaction not in (None, "")
                                and not isinstance(raw_transaction, bool) else None)
        transaction = explicit_transaction if explicit_transaction is not None else str(source_index or "unknown")
        query_key = f"{artifact_id or 'dns'}:{transaction}:{source_index or 0}"
        provenance = self._provenance(artifact_id, source_index)
        query_entity = self.store.upsert_entity(
            "dns_query",
            query_key,
            label=f"{event.get('query_type', 'DNS')} {domain or transaction}",
            attributes={key: value for key, value in event.items() if key != "raw"},
            observed_at=timestamp,
            session_id=self.session_id,
        )
        domain_entity: Optional[str] = None
        if domain:
            domain_entity = self.store.upsert_entity(
                "domain", domain, label=domain, observed_at=timestamp, session_id=self.session_id
            )
            self.store.link(
                query_entity,
                "DNS_QUERIES_DOMAIN",
                domain_entity,
                confidence=1.0,
                evidence={"transaction_id": transaction, **provenance},
                rule_id="dns-query-name-exact",
                rule_version="2",
                confidence_basis="query name and transaction were observed in the DNS event",
                observed_at=timestamp,
                session_id=self.session_id,
            )
        answers = event.get("answers") or event.get("records") or []
        if isinstance(answers, (str, dict)):
            answers = [answers]
        if domain_entity and isinstance(answers, list):
            for answer in answers:
                if isinstance(answer, dict):
                    address = answer.get("address") or answer.get("data") or answer.get("value")
                    ttl = answer.get("ttl")
                else:
                    address = answer
                    ttl = event.get("ttl")
                if not address or not _looks_like_ip(str(address)):
                    continue
                ip_entity = self.store.upsert_entity(
                    "ip", str(address), label=str(address), observed_at=timestamp, session_id=self.session_id
                )
                self.store.link(
                    domain_entity,
                    "DNS_RESOLVED_TO_IP",
                    ip_entity,
                    confidence=0.90,
                    evidence={"transaction_id": transaction, "ttl": ttl, **provenance},
                    rule_id="dns-answer-within-ttl",
                    rule_version="2",
                    confidence_basis="IP is an explicit answer for this domain; validity is bounded by TTL",
                    observed_at=timestamp,
                    session_id=self.session_id,
                )
        self.store.add_event(
            EventEnvelope(
                event_type="dns.observed",
                source="packets.dns",
                payload=_with_source_clock(
                    {key: value for key, value in event.items() if key not in ("type", "timestamp")}, clock_basis,
                ),
                timestamp=timestamp,
                entity_id=query_entity,
                correlation_id=explicit_transaction,
                artifact_id=artifact_id,
                source_index=source_index,
                original_timestamp=original_timestamp,
            ),
            session_id=self.session_id,
        )

    def observe_generic(
        self,
        event: Dict[str, Any],
        *,
        artifact_id: Optional[str] = None,
        source_index: Optional[int] = None,
        timestamp: Optional[str] = None,
        original_timestamp: Optional[str] = None,
        clock_basis: Optional[str] = None,
    ) -> None:
        raw_type = str(event.get("type") or "unknown")
        if raw_type != "imported_request" and (raw_type == "cdp_event" or event.get("method")):
            self.observe_cdp_event(
                event,
                artifact_id=artifact_id,
                source_index=source_index,
                timestamp=timestamp,
                original_timestamp=original_timestamp,
                clock_basis=clock_basis,
            )
            return
        if raw_type == "imported_request":
            imported_source = "import.suricata" if "suricata" in event else "import.zeek"
            self.observe_normalized_request(
                {
                    "id": str(event.get("id") or source_index or "imported"),
                    "url": event.get("url"),
                    "domain": event.get("domain"),
                    "method": event.get("method"),
                    "remote_ip": event.get("remote_ip"),
                    "remote_port": event.get("remote_port"),
                    "connection_id": event.get("connection_id"),
                    "protocol": event.get("protocol"),
                    "status": event.get("status"),
                    "user_agent": event.get("user_agent"),
                    "source_record": event.get("suricata") or event.get("zeek"),
                },
                source=imported_source,
                event_type="network.suricata.http" if imported_source == "import.suricata" else "network.zeek.http",
                artifact_id=artifact_id,
                source_index=source_index,
                timestamp=timestamp,
                original_timestamp=original_timestamp,
                clock_basis=clock_basis,
                source_clock=event.get("clock", _NO_SOURCE_CLOCK),
            )
            return
        event_type = CANONICAL_EVENT_TYPES.get(raw_type, raw_type)
        timestamp = timestamp or str(event.get("timestamp") or utc_now())
        if raw_type == "dns_packet":
            self._observe_dns(
                event,
                artifact_id=artifact_id,
                source_index=source_index,
                timestamp=timestamp,
                original_timestamp=original_timestamp,
                clock_basis=clock_basis,
            )
            return
        if event_type in ("network.zeek.connection", "network.suricata.flow", "tls.observed") and event.get("connection_id"):
            correlation_id = str(event["connection_id"])
            entity_type = "connection" if event_type != "tls.observed" else "tls"
            entity_key = f"{artifact_id or 'import'}:{correlation_id}"
            raw_remote = event.get("remote")
            remote: Dict[str, Any] = raw_remote if isinstance(raw_remote, dict) else {}
            server_name = str(event.get("server_name") or "")
            remote_host = str(remote.get("host") or server_name)
            entity_id = self.store.upsert_entity(
                entity_type,
                entity_key,
                label=remote_host or correlation_id,
                attributes={key: value for key, value in event.items() if key not in ("type", "timestamp")},
                observed_at=timestamp,
                session_id=self.session_id,
            )
            if remote_host:
                remote_type = "ip" if _looks_like_ip(remote_host) else "domain"
                remote_id = self.store.upsert_entity(
                    remote_type,
                    remote_host.casefold() if remote_type == "domain" else remote_host,
                    label=remote_host,
                    observed_at=timestamp,
                    session_id=self.session_id,
                )
                self.store.link(
                    entity_id,
                    "CONNECTION_TARGETS_ENDPOINT" if entity_type == "connection" else "TLS_OBSERVED_FOR_ENDPOINT",
                    remote_id,
                    confidence=1.0,
                    evidence={"connection_id": correlation_id, **self._provenance(artifact_id, source_index)},
                    rule_id="imported-zeek-endpoint-exact",
                    rule_version="1",
                    confidence_basis="endpoint is explicit in the reviewed Zeek source record",
                    observed_at=timestamp,
                    session_id=self.session_id,
                )
            self.store.add_event(
                EventEnvelope(
                    event_type=event_type,
                    source="import.suricata" if "suricata" in event_type or "suricata" in event else "import.zeek",
                    payload=_with_source_clock(
                        {key: value for key, value in event.items() if key not in ("type", "timestamp")}, clock_basis,
                    ),
                    timestamp=timestamp,
                    entity_id=entity_id,
                    correlation_id=correlation_id,
                    artifact_id=artifact_id,
                    source_index=source_index,
                    original_timestamp=original_timestamp,
                ),
                session_id=self.session_id,
            )
            return
        if event_type == "security.alert":
            correlation_id = str(event.get("connection_id") or source_index or "alert")
            signature_id = str(event.get("signature_id") or event.get("signature") or source_index or "unknown")
            alert_id = self.store.upsert_entity(
                "security_alert",
                f"{artifact_id or 'import'}:{correlation_id}:{signature_id}",
                label=str(event.get("signature") or f"Suricata alert {signature_id}"),
                attributes={key: value for key, value in event.items() if key not in ("type", "timestamp")},
                observed_at=timestamp,
                session_id=self.session_id,
            )
            connection_id = self.store.upsert_entity(
                "connection",
                f"{artifact_id or 'import'}:{correlation_id}",
                label=f"observed flow {correlation_id}",
                attributes={"source_connection_id": correlation_id},
                observed_at=timestamp,
                session_id=self.session_id,
            )
            self.store.link(
                alert_id,
                "ALERT_OBSERVED_ON_CONNECTION",
                connection_id,
                confidence=1.0,
                evidence={"connection_id": correlation_id, **self._provenance(artifact_id, source_index)},
                rule_id="suricata-alert-flow-id-exact",
                rule_version="1",
                confidence_basis="alert and flow share the explicit Suricata flow identifier",
                observed_at=timestamp,
                session_id=self.session_id,
            )
            self.store.add_event(
                EventEnvelope(
                    event_type=event_type,
                    source="import.suricata",
                    payload=_with_source_clock(
                        {key: value for key, value in event.items() if key not in ("type", "timestamp")}, clock_basis,
                    ),
                    timestamp=timestamp,
                    entity_id=alert_id,
                    correlation_id=correlation_id,
                    artifact_id=artifact_id,
                    source_index=source_index,
                    original_timestamp=original_timestamp,
                ),
                session_id=self.session_id,
            )
            return
        if raw_type == "proxy_request":
            self.observe_normalized_request(
                {
                    "id": str(source_index or event.get("request_id") or "proxy"),
                    "url": event.get("target"),
                    "domain": event.get("host"),
                    "method": event.get("method"),
                    "remote_port": event.get("port"),
                    "duration_ms": event.get("duration_ms"),
                    "status": (event.get("response") or {}).get("status")
                    if isinstance(event.get("response"), dict)
                    else None,
                    "protocol": (event.get("response") or {}).get("http_version")
                    if isinstance(event.get("response"), dict)
                    else event.get("http_version"),
                    "failed": not bool(event.get("ok", False)),
                    "mode": event.get("mode"),
                },
                source="proxy",
                event_type="proxy.request",
                artifact_id=artifact_id,
                source_index=source_index,
                timestamp=timestamp,
                original_timestamp=original_timestamp,
                clock_basis=clock_basis,
                source_clock=event.get("clock", _NO_SOURCE_CLOCK),
            )
            return
        payload = {key: value for key, value in event.items() if key not in ("type", "timestamp")}
        _with_source_clock(payload, clock_basis)
        self.store.add_event(
            EventEnvelope(
                event_type=event_type,
                source=_source_for_event(event_type),
                payload=payload,
                timestamp=timestamp,
                correlation_id=str(
                    event.get("request_id") or event.get("requestId") or event.get("connection_id") or ""
                ) or None,
                artifact_id=artifact_id,
                source_index=source_index,
                original_timestamp=original_timestamp,
            ),
            session_id=self.session_id,
        )


def _looks_like_ip(value: str) -> bool:
    import ipaddress

    try:
        ipaddress.ip_address(value.split("%", 1)[0])
        return True
    except ValueError:
        return False


def _source_for_event(event_type: str) -> str:
    if event_type.startswith("proxy"):
        return "proxy"
    if event_type.startswith("dns"):
        return "packets.dns"
    if event_type.startswith("connection"):
        return "system.sockets"
    if event_type.startswith("session"):
        return "recorder"
    return "import"


def _timestamp_seconds(value: Any) -> Optional[float]:
    instant = _source_clock_instant(value)
    return instant.timestamp() if instant is not None else None


def _correlation_instant(row: sqlite3.Row, payload: Dict[str, Any]) -> Optional[datetime]:
    """Only clock-qualified wall time can support cross-sensor window links."""
    clock = payload.get("clock")
    if "clock" in payload:
        if not isinstance(clock, dict):
            return None
        if (clock.get("timestamp_is_event_time") is False
                or ("timestamp_is_event_time" in clock and clock["timestamp_is_event_time"] is not True)
                or ("cross_sensor_time_comparable" in clock and clock["cross_sensor_time_comparable"] is not True)
                or clock.get("storage_timestamp_basis") == "ingest-time-index-only"
                or clock.get("normalization") in _UNKNOWN_CLOCK_NORMALIZATIONS):
            return None
        if (clock.get("storage_timestamp_basis") == "source-wall-clock-estimate"
                and clock.get("cross_sensor_time_comparable") is not True):
            return None

    if row["source"] == "browser.har":
        # Old HAR imports omitted the clock contract, but retained the actual
        # start and HAR-relative position. A missing/naive start is unknown.
        request = payload.get("request")
        if not isinstance(request, dict):
            return None
        offset = request.get("offset_ms")
        if (isinstance(offset, bool) or not isinstance(offset, (int, float))
                or (isinstance(offset, float) and not math.isfinite(offset)) or offset < 0):
            return None
        return _source_clock_instant(request.get("started_at"))

    if isinstance(clock, dict):
        if clock.get("timestamp_is_event_time") is True or "wall_time_utc" in clock:
            return _source_clock_instant(clock.get("wall_time_utc"))
        if clock.get("normalization") == "unix-seconds":
            return _source_clock_instant(row["timestamp"])
        if clock.get("normalization") == "source-timezone":
            original = row["original_timestamp"]
            return _source_clock_instant(original if original is not None else row["timestamp"])
        # A partial clock contract cannot validate an absolute instant.
        return None

    source = row["source"]
    if row["artifact_id"] is not None or (
            isinstance(source, str) and (source in ("import", "qlog", "netlog") or source.startswith("import."))):
        # Legacy import paths dropped normalization metadata. A typed source
        # epoch is no longer distinguishable from a numeric tick/string;
        # use only an explicitly timezone-qualified original value.
        return _source_clock_instant(row["original_timestamp"])
    return _source_clock_instant(row["timestamp"])


class _CorrelationWindowIndex:
    """Prior observations grouped by address, timestamp-sorted within each group.

    Event traversal remains in database (timestamp text, sequence) order. A timestamp
    with a timezone offset can sort out of chronological order, so neither monotone
    timestamps nor irreversible expiry of old observations is assumed.
    """

    def __init__(self) -> None:
        self._by_address: Dict[str, List[Tuple[float, int, str, str]]] = {}
        self._ordinal = 0

    def add(self, address: str, instant: float, key: str, event_id: str) -> None:
        entries = self._by_address.setdefault(address, [])
        self._ordinal += 1
        entry = (instant, self._ordinal, key, event_id)
        if not entries or entries[-1][0] <= instant:
            entries.append(entry)
        else:
            # The normal UTC ingestion path appends. Preserve exact ordering also
            # for less common inputs with mixed offsets/nonchronological instants.
            insort_right(entries, entry)

    def within(
        self, address: str, instant: float, seconds: float, *, past_only: bool
    ) -> List[Tuple[float, int, str, str]]:
        entries = self._by_address.get(address)
        if not entries:
            return []
        # Search using the original subtraction predicates, not subtraction-derived
        # cutoff timestamps: avoids rounding-dependent inclusion at exact boundaries.
        lo, hi = 0, len(entries)
        while lo < hi:
            mid = (lo + hi) // 2
            if instant - entries[mid][0] > seconds:
                lo = mid + 1
            else:
                hi = mid
        start = lo
        hi = len(entries)
        while lo < hi:
            mid = (lo + hi) // 2
            future = entries[mid][0] - instant
            if future > (0 if past_only else seconds):
                hi = mid
            else:
                lo = mid + 1
        return entries[start:lo]


def correlate_store(
    store: SessionStore,
    *,
    session_id: Optional[str] = None,
    dns_window_seconds: float = 30.0,
    request_window_seconds: float = 10.0,
    cancel_requested: Optional[Callable[[], bool]] = None,
) -> Dict[str, Any]:
    """Rebuild bounded v3 cross-sensor relations deterministically."""

    _check_import_cancel(cancel_requested)
    if store.schema_version < 3:
        raise SessionError("cross-sensor correlation requires session schema 3")
    if not (0 < dns_window_seconds <= 3600) or not (0 < request_window_seconds <= 3600):
        raise ValueError("correlation windows must be greater than zero and at most 3600 seconds")
    active = store._require_session_id(session_id)
    # Check the cap using only an index, then stream rows from the same
    # snapshot. Rebuilding writes derived tables but never the event table.
    # An outer transaction is necessary so RELEASE does not commit for callers.
    conn = store.connection
    started_transaction = not conn.in_transaction
    if started_transaction:
        conn.execute("BEGIN")
    conn.execute("SAVEPOINT correlation_rebuild")
    try:
        over_limit = conn.execute(
            "SELECT 1 FROM events WHERE session_id=? LIMIT 1 OFFSET ?",
            (active, MAX_INGEST_EVENTS),
        ).fetchone()
        _check_import_cancel(cancel_requested)
        if over_limit is not None:
            raise SessionError(f"correlation exceeds the {MAX_INGEST_EVENTS}-event limit")
        with closing(conn.execute(
            "SELECT * FROM events WHERE session_id=? ORDER BY timestamp, sequence",
            (active,),
        )) as event_rows:
            result = _correlate_event_rows(
                store, active, event_rows, dns_window_seconds, request_window_seconds, cancel_requested,
            )
        conn.execute("RELEASE correlation_rebuild")
        return result
    except BaseException:
        # A late row conversion error or cancellation must not leave a partial
        # rebuild, even if a direct caller catches the exception and commits.
        if started_transaction:
            conn.rollback()
        elif conn.in_transaction:
            conn.execute("ROLLBACK TO correlation_rebuild")
            conn.execute("RELEASE correlation_rebuild")
        raise


def _correlate_event_rows(
    store: SessionStore,
    active: str,
    event_rows: Iterable[sqlite3.Row],
    dns_window_seconds: float,
    request_window_seconds: float,
    cancel_requested: Optional[Callable[[], bool]],
) -> Dict[str, Any]:
    store.connection.execute(
        "DELETE FROM relations WHERE session_id=? AND rule_id LIKE 'correlate-v3-%'", (active,)
    )
    created = 0
    ambiguous = 0
    skipped = 0
    by_correlation: Dict[Tuple[str, str], List[Tuple[str, str]]] = {}
    dns_answers = _CorrelationWindowIndex()
    connections = _CorrelationWindowIndex()
    active_state: Dict[str, List[str]] = {"route": [], "resolver": [], "tunnel": [], "interface": []}

    def link(
        source_id: str,
        relation_type: str,
        target_id: str,
        *,
        confidence: float,
        rule_id: str,
        basis: str,
        evidence: Dict[str, Any],
        observed_at: str,
    ) -> None:
        nonlocal created
        _check_import_cancel(cancel_requested)
        if source_id == target_id:
            return
        store.link(
            source_id,
            relation_type,
            target_id,
            confidence=confidence,
            evidence=evidence,
            rule_id=rule_id,
            rule_version="3",
            confidence_basis=basis,
            observed_at=observed_at,
            session_id=active,
        )
        created += 1

    for row in event_rows:
        _check_import_cancel(cancel_requested)
        timestamp = str(row["timestamp"])
        event_id = str(row["event_id"])
        event_type = str(row["event_type"])
        entity_id = str(row["entity_id"]) if row["entity_id"] else None
        correlation_id = str(row["correlation_id"]) if row["correlation_id"] else None
        payload = _load_json(row["payload_json"], {})
        if not isinstance(payload, dict):
            skipped += 1
            continue
        if correlation_id and entity_id:
            # Source IDs are meaningful inside their own capture/source, not
            # across unrelated archives that may reuse the same request ID.
            scope = ("artifact:" + str(row["artifact_id"]) if row["artifact_id"]
                     else "live:" + str(row["source"]))
            by_correlation.setdefault((scope, correlation_id), []).append((entity_id, event_id))

        observed = _correlation_instant(row, payload)
        if observed is None:
            # Explicit source-ID associations (above) do not need a clock.
            skipped += 1
            continue
        instant = observed.timestamp()
        if _source_clock_instant(timestamp) != observed:
            # Preserve a known observation time rather than persisting the
            # unrelated storage index in a time-inferred relation.
            timestamp = observed.isoformat(timespec="microseconds")

        if event_type == "dns.observed" or event_type.startswith("dns."):
            domain = str(payload.get("domain") or "").rstrip(".").casefold()
            answers = payload.get("answers") or payload.get("records") or []
            if isinstance(answers, (str, dict)):
                answers = [answers]
            if domain and isinstance(answers, list):
                domain_row = store.connection.execute(
                    "SELECT id FROM entities WHERE session_id=? AND entity_type='domain' AND entity_key=?",
                    (active, domain),
                ).fetchone()
                if domain_row:
                    for answer in answers:
                        address = (
                            answer.get("address") or answer.get("data") or answer.get("value")
                            if isinstance(answer, dict)
                            else answer
                        )
                        if address and _looks_like_ip(str(address)):
                            dns_answers.add(str(address), instant, domain, event_id)

        if event_type.startswith("network.") and (event_type.endswith(".snapshot") or event_type.endswith(".changed")):
            category = event_type.split(".", 2)[1]
            raw_value = payload.get("value")
            values = raw_value if isinstance(raw_value, list) else [raw_value]
            entity_type = {"routes": "route", "dns": "resolver", "vpn": "tunnel"}.get(category)
            if entity_type:
                active_state[entity_type] = []
                for index, value in enumerate(values[:100]):
                    if value in (None, "", [], {}):
                        continue
                    key = hashlib.sha256(_json(value).encode()).hexdigest()[:24]
                    label = str(
                        value.get("destination") or value.get("server") or value.get("interface") or value.get("name") or key
                        if isinstance(value, dict)
                        else value
                    )
                    state_id = store.upsert_entity(
                        entity_type,
                        key,
                        label=label,
                        attributes=value if isinstance(value, dict) else {"value": value},
                        observed_at=timestamp,
                        session_id=active,
                    )
                    active_state[entity_type].append(state_id)
                    interface = value.get("interface") if isinstance(value, dict) else None
                    if interface:
                        interface_id = store.upsert_entity(
                            "interface", str(interface), label=str(interface), observed_at=timestamp, session_id=active
                        )
                        if interface_id not in active_state["interface"]:
                            active_state["interface"].append(interface_id)
                        link(
                            state_id,
                            "STATE_USES_INTERFACE",
                            interface_id,
                            confidence=1.0,
                            rule_id="correlate-v3-state-interface-exact",
                            basis="interface is explicitly named by the network-state observation",
                            evidence={"event_id": event_id, "source_index": index},
                            observed_at=timestamp,
                        )

        if event_type in ("connection.opened", "connection.closed") and entity_id:
            raw_connection = payload.get("connection")
            connection: Dict[str, Any] = raw_connection if isinstance(raw_connection, dict) else {}
            raw_remote = connection.get("remote")
            remote: Dict[str, Any] = raw_remote if isinstance(raw_remote, dict) else {}
            remote_host = str(remote.get("host") or "")
            if remote_host:
                connections.add(remote_host, instant, entity_id, event_id)
                answer_matches = dns_answers.within(remote_host, instant, dns_window_seconds, past_only=True)
                candidates = {answer_domain for _, _, answer_domain, _ in answer_matches}
                if len(candidates) == 1:
                    domain = next(iter(candidates))
                    domain_row = store.connection.execute(
                        "SELECT id FROM entities WHERE session_id=? AND entity_type='domain' AND entity_key=?",
                        (active, domain),
                    ).fetchone()
                    evidence_events = sorted(
                        {
                            dns_event
                            for _, _, answer_domain, dns_event in answer_matches
                            if answer_domain == domain
                        }
                    )
                    if domain_row:
                        link(
                            entity_id,
                            "CONNECTION_RESOLVED_DOMAIN",
                            str(domain_row["id"]),
                            confidence=0.82,
                            rule_id="correlate-v3-dns-connection-window",
                            basis=f"unique DNS answer matched the socket IP within {dns_window_seconds:g}s",
                            evidence={"event_id": event_id, "evidence_ids": evidence_events, "time_window_seconds": dns_window_seconds},
                            observed_at=timestamp,
                        )
                elif len(candidates) > 1:
                    ambiguous += 1
                for state_type, relation_type in (
                    ("route", "CONNECTION_OBSERVED_WITH_ROUTE"),
                    ("resolver", "CONNECTION_OBSERVED_WITH_RESOLVER"),
                    ("tunnel", "CONNECTION_OBSERVED_WITH_TUNNEL"),
                    ("interface", "CONNECTION_OBSERVED_WITH_INTERFACE"),
                ):
                    for state_id in active_state[state_type][:20]:
                        link(
                            entity_id,
                            relation_type,
                            state_id,
                            confidence=0.65,
                            rule_id="correlate-v3-active-network-state",
                            basis="network state was the latest observed snapshot when the socket event occurred",
                            evidence={"event_id": event_id, "state_type": state_type},
                            observed_at=timestamp,
                        )

        if entity_id and (event_type.startswith("http.") or event_type.startswith("browser.") or event_type.startswith("proxy.")):
            raw_request = payload.get("request")
            request: Dict[str, Any] = raw_request if isinstance(raw_request, dict) else payload
            remote_ip = str(request.get("remote_ip") or request.get("server_ip") or "")
            request_candidates = connections.within(remote_ip, instant, request_window_seconds, past_only=False)
            unique_connections = {item[2] for item in request_candidates}
            if len(unique_connections) == 1:
                connection_id = next(iter(unique_connections))
                # Preserve first-observed tie-break even for textually sorted offsetful timestamps.
                nearest = min(request_candidates, key=lambda item: (abs(instant - item[0]), item[1]))
                link(
                    entity_id,
                    "HTTP_CORRELATED_SOCKET",
                    connection_id,
                    confidence=0.78,
                    rule_id="correlate-v3-request-socket-window",
                    basis=f"unique remote IP matched within {request_window_seconds:g}s",
                    evidence={
                        "event_id": event_id,
                        "evidence_event_id": nearest[3],
                        "time_delta_ms": round(abs(instant - nearest[0]) * 1000, 3),
                    },
                    observed_at=timestamp,
                )
            elif len(unique_connections) > 1:
                ambiguous += 1

    for (scope, correlation_id), values in sorted(by_correlation.items()):
        _check_import_cancel(cancel_requested)
        unique = []
        seen = set()
        for entity_id, event_id in values:
            if entity_id not in seen:
                seen.add(entity_id)
                unique.append((entity_id, event_id))
        if len(unique) >= 2:
            for target_entity, target_event in unique[1:]:
                link(
                    unique[0][0],
                    "CORRELATED_BY_SOURCE_ID",
                    target_entity,
                    confidence=1.0,
                    rule_id="correlate-v3-explicit-source-id",
                    basis="observations share an explicit correlation identifier within the same source scope",
                    evidence={"correlation_id": correlation_id, "source_scope": scope,
                              "event_ids": [unique[0][1], target_event]},
                    observed_at=utc_now(),
                )

    result = {
        "schema_version": 1,
        "session_id": active,
        "relations_created": created,
        "ambiguous_matches": ambiguous,
        "skipped_events": skipped,
        "windows": {"dns_connection_seconds": dns_window_seconds, "request_socket_seconds": request_window_seconds},
    }
    store.set_metadata(f"correlation_v3:{active}", result)
    return result


def correlate_session(
    path: str,
    *,
    session_id: Optional[str] = None,
    dns_window_seconds: float = 30.0,
    request_window_seconds: float = 10.0,
) -> Dict[str, Any]:
    with SessionStore(path) as store:
        result = correlate_store(
            store,
            session_id=session_id,
            dns_window_seconds=dns_window_seconds,
            request_window_seconds=request_window_seconds,
        )
        store.commit()
        return result


def _ingest_jsonl_into_store(
    store: SessionStore,
    session_id: str,
    input_path: Path,
    *,
    allow_duplicate: bool,
    cancel_requested: Optional[Callable[[], bool]] = None,
) -> Dict[str, Any]:
    from .importers import ImporterError, decode_jsonl_object

    artifact = store.register_artifact(
        str(input_path),
        source_type="jsonl",
        session_id=session_id,
        metadata={"format": "jsonl"},
        allow_duplicate=allow_duplicate,
        cancel_requested=cancel_requested,
    )
    artifact_id = str(artifact["id"])
    correlator = CorrelationEngine(store, session_id)
    imported = 0
    malformed = 0
    nonempty_lines = 0
    errors: List[Dict[str, Any]] = []
    current_line = 0

    def rejected(line_number: int, reason: str) -> None:
        nonlocal malformed
        malformed += 1
        if len(errors) < 50:
            errors.append({"line": line_number, "reason": reason[:300]})

    try:
        with _open_regular_binary(input_path) as stream:
            while True:
                _check_import_cancel(cancel_requested)
                raw_line = stream.readline(MAX_JSONL_LINE_BYTES + 1)
                if not raw_line:
                    break
                current_line += 1
                oversized = len(raw_line) > MAX_JSONL_LINE_BYTES
                while oversized and raw_line and not raw_line.endswith(b"\n"):
                    _check_import_cancel(cancel_requested)
                    raw_line = stream.readline(MAX_JSONL_LINE_BYTES + 1)
                if not oversized and not raw_line.strip():
                    continue
                nonempty_lines += 1
                if nonempty_lines > MAX_INGEST_EVENTS:
                    raise SessionError(f"recording exceeds the {MAX_INGEST_EVENTS} event import limit")
                if oversized:
                    rejected(current_line, f"JSON line exceeds {MAX_JSONL_LINE_BYTES} bytes")
                    continue
                try:
                    event = decode_jsonl_object(raw_line, current_line)
                except ImporterError as exc:
                    rejected(current_line, str(exc))  # Strict decoder returns only static reasons + position.
                    continue

                store.connection.execute("SAVEPOINT ingest_event")
                try:
                    raw_event_type = event.get("type")
                    if raw_event_type is not None and not isinstance(raw_event_type, str):
                        raise ValueError("event type must be a string")
                    raw_name = str(raw_event_type or "unknown")
                    event_type = CANONICAL_EVENT_TYPES.get(raw_name, raw_name)
                    observed_at, original_timestamp, clock_basis = _normalize_timestamp(event.get("timestamp"))
                    connection_value = event.get("connection")
                    if event_type in ("connection.opened", "connection.closed"):
                        if not isinstance(connection_value, dict):
                            raise ValueError("connection lifecycle event requires a connection object")
                        correlator.observe_connection(
                            _connection_from_dict(connection_value),
                            event_type,
                            timestamp=observed_at,
                            artifact_id=artifact_id,
                            source_index=current_line,
                            original_timestamp=original_timestamp,
                            clock_basis=clock_basis,
                            source_clock=event.get("clock", _NO_SOURCE_CLOCK),
                        )
                    else:
                        normalized_event = dict(event)
                        normalized_event["type"] = event_type
                        correlator.observe_generic(
                            normalized_event,
                            artifact_id=artifact_id,
                            source_index=current_line,
                            timestamp=observed_at,
                            original_timestamp=original_timestamp,
                            clock_basis=clock_basis,
                        )
                except (ValueError, TypeError, AttributeError, OverflowError, RecursionError):
                    store.connection.execute("ROLLBACK TO ingest_event")
                    store.connection.execute("RELEASE ingest_event")
                    rejected(current_line, "event fields could not be normalized")
                    continue
                except BaseException:
                    try:
                        store.connection.execute("ROLLBACK TO ingest_event")
                        store.connection.execute("RELEASE ingest_event")
                    except sqlite3.Error:
                        store.connection.rollback()
                    raise
                store.connection.execute("RELEASE ingest_event")
                imported += 1
    except Exception as exc:
        if isinstance(exc, SessionError):
            raise
        raise SessionError(f"ingest failed near line {current_line}") from None

    status = "complete"
    if malformed:
        status = "partial" if imported else "failed"
    return {
        "artifact": artifact,
        "imported_events": imported,
        "malformed_lines": malformed,
        "total_event_lines": nonempty_lines,
        "source": str(input_path),
        "errors": errors,
        "status": status,
    }


def _ingest_har_into_store(
    store: SessionStore,
    session_id: str,
    input_path: Path,
    *,
    allow_duplicate: bool,
    cancel_requested: Optional[Callable[[], bool]] = None,
) -> Dict[str, Any]:
    from .analyzer import analyze_recording

    artifact = store.register_artifact(
        str(input_path),
        source_type="har",
        session_id=session_id,
        metadata={"format": "har"},
        allow_duplicate=allow_duplicate,
        cancel_requested=cancel_requested,
    )
    descriptor, temporary_name = tempfile.mkstemp(prefix="wirescope-har-", suffix=".har")
    temporary_path = Path(temporary_name)
    digest = hashlib.sha256()
    copied = 0
    try:
        os.fchmod(descriptor, PRIVATE_FILE_MODE)
        output_stream = os.fdopen(descriptor, "wb")
        descriptor = -1
        with output_stream, _open_regular_binary(input_path) as input_stream:
            for chunk in iter(lambda: input_stream.read(1024 * 1024), b""):
                _check_import_cancel(cancel_requested)
                copied += len(chunk)
                if copied > MAX_HAR_FILE_BYTES:
                    raise SessionError(f"HAR exceeds the {MAX_HAR_FILE_BYTES}-byte import limit")
                digest.update(chunk)
                output_stream.write(chunk)
            output_stream.flush()
            os.fsync(output_stream.fileno())
        if copied != int(artifact["size_bytes"]) or digest.hexdigest() != str(artifact["sha256"]):
            raise SessionError("source artifact changed while the HAR snapshot was created")
        _check_import_cancel(cancel_requested)
        report = analyze_recording(str(temporary_path))
        _check_import_cancel(cancel_requested)
    except (OSError, ValueError, TypeError, AttributeError, KeyError, RecursionError) as exc:
        if isinstance(exc, SessionError):
            raise
        raise SessionError(f"cannot parse HAR recording: {exc}") from exc
    finally:
        if descriptor >= 0:
            os.close(descriptor)
        temporary_path.unlink(missing_ok=True)
    if not isinstance(report, dict):
        raise SessionError("HAR analysis did not produce an object")
    correlator = CorrelationEngine(store, session_id)
    requests = report.get("requests", [])
    if not isinstance(requests, list):
        raise SessionError("HAR analysis did not produce a request list")
    if len(requests) > MAX_HAR_REQUESTS:
        raise SessionError(f"HAR contains more than {MAX_HAR_REQUESTS} requests")
    imported = 0
    for request in requests:
        _check_import_cancel(cancel_requested)
        if not isinstance(request, dict):
            continue
        observed_at, original_timestamp, clock_basis = _normalize_timestamp(request.get("started_at"))
        correlator.observe_normalized_request(
            request,
            source="browser.har",
            artifact_id=str(artifact["id"]),
            source_index=request["source_index"],
            timestamp=observed_at,
            original_timestamp=original_timestamp,
            clock_basis=clock_basis,
        )
        imported += 1
    return {
        "artifact": artifact,
        "imported_events": imported,
        **({"har_timing": report["summary"]["har_timing"]} if "har_timing" in report.get("summary", {}) else {}),
        "malformed_lines": len(report.get("parse_errors", [])),
        "total_event_lines": len(requests),
        "source": str(input_path),
        "errors": list(report.get("parse_errors", []))[:50],
        "status": "partial" if report.get("parse_errors") else "complete",
    }


def _ingest_registry_stream(
    store: SessionStore,
    session_id: str,
    input_path: Path,
    *,
    importer: Any,
    allow_duplicate: bool,
    cancel_requested: Optional[Callable[[], bool]] = None,
) -> Dict[str, Any]:
    descriptor = importer.descriptor.to_dict()
    _check_import_cancel(cancel_requested)
    validation = importer.validate(input_path)
    _check_import_cancel(cancel_requested)
    artifact = store.register_artifact(
        str(input_path),
        source_type=str(descriptor["id"]),
        session_id=session_id,
        metadata={"format": descriptor["id"], "importer": descriptor, "validation": validation},
        allow_duplicate=allow_duplicate,
        cancel_requested=cancel_requested,
    )
    correlator = CorrelationEngine(store, session_id)
    imported = 0
    declared = validation["records"]  # Packet decoders may not know the source record count.
    ingest_index_timestamp = utc_now()
    events = importer.stream_events(input_path)
    try:
        for item in events:
            _check_import_cancel(cancel_requested)
            if imported >= MAX_INGEST_EVENTS:
                raise SessionError(f"importer exceeds the {MAX_INGEST_EVENTS}-event limit")
            if not isinstance(item, dict) or not isinstance(item.get("event"), dict):
                raise SessionError(f"invalid decoded event at record {imported + 1}; no events were committed")
            event = dict(item["event"])
            source_index = item.get("source_index", imported + 1)
            if type(source_index) is not int or source_index < 1:
                raise SessionError(f"invalid source position at record {imported + 1}; no events were committed")
            try:
                if descriptor["id"] in ("qlog", "netlog"):
                    source_clock = event.get("clock")
                    if not isinstance(source_clock, dict):
                        raise SessionError("clock provenance is missing from decoded record")
                    # Schema 3 requires a parseable timestamp. Unknown source clocks
                    # retain ingest-time for storage indexing only, never observation time.
                    wall_time = source_clock["wall_time_utc"]
                    observed_at = wall_time if isinstance(wall_time, str) else ingest_index_timestamp
                    raw_source_time = source_clock["source_time"]
                    original_timestamp = None if raw_source_time is None else str(raw_source_time)
                    # observe_generic must not overwrite normalized source-clock metadata.
                    clock_basis = None
                else:
                    raw_timestamp = event.get("timestamp")
                    observed_at, original_timestamp, clock_basis = _normalize_timestamp(raw_timestamp)
                if descriptor["id"] == "netlog":
                    raw_params = event.get("params")
                    params: Dict[str, Any] = raw_params if isinstance(raw_params, dict) else {}
                    event_name = str(event.get("netlog_type") or "")
                    net_error = params.get("net_error")
                    if "QUIC" in event_name and isinstance(net_error, int) and net_error < 0:
                        event["type"] = "network.quic.fallback"
                    elif "SSL" in event_name and isinstance(net_error, int) and net_error < 0:
                        event["type"] = "tls.fallback"
                correlator.observe_generic(
                    event,
                    artifact_id=str(artifact["id"]),
                    source_index=source_index,
                    timestamp=observed_at,
                    original_timestamp=original_timestamp,
                    clock_basis=clock_basis,
                )
            except (ValueError, TypeError, AttributeError, OverflowError, RecursionError):
                raise SessionError(f"event at record {source_index} could not be normalized; no events were committed") from None
            imported += 1
    finally:
        # In particular, closing a PCAP decoder's generator runs its child
        # process cleanup even when the caller cancels during record handling.
        close_events = getattr(events, "close", None)
        if callable(close_events):
            close_events()
    if declared is not None and declared != imported:
        # Keep the existing outer savepoint active until the decoder is fully consumed.
        raise SessionError(
            f"incomplete {descriptor['id']} import: declared {declared} records, decoded {imported}; "
            "no events were committed"
        )
    return {
        "artifact": artifact,
        "importer": descriptor,
        "imported_events": imported,
        "malformed_lines": 0,
        "total_event_lines": imported,
        "source": str(input_path),
        "errors": [],
        "status": "complete",
    }


def _ingest_source(
    store: SessionStore,
    session_id: str,
    source: str,
    *,
    allow_duplicate: bool,
    importer_format: Optional[str] = None,
    cancel_requested: Optional[Callable[[], bool]] = None,
) -> Dict[str, Any]:
    from .importers import ImporterError, detect_importer, get_importer

    _check_import_cancel(cancel_requested)
    input_path = Path(os.path.abspath(str(Path(source).expanduser())))
    try:
        input_info = _inspect_session_path(input_path)
    except SessionError as exc:
        raise SessionError(f"recording does not exist: {source}") from exc
    try:
        importer = get_importer(importer_format) if importer_format else detect_importer(str(input_path))
    except ImporterError as exc:
        raise SessionError(str(exc)) from exc
    compatibility_limit = (
        MAX_HAR_FILE_BYTES
        if importer.descriptor.id == "har"
        else MAX_JSONL_FILE_BYTES
        if importer.descriptor.id == "jsonl"
        else int(importer.descriptor.maximum_bytes)
    )
    maximum_size = min(int(importer.descriptor.maximum_bytes), compatibility_limit)
    if input_info.st_size > maximum_size:
        raise SessionError(
            f"recording is {input_info.st_size} bytes; maximum supported size is {maximum_size} bytes"
        )
    if not store.connection.in_transaction:
        raise SessionError("session ingestion requires an enclosing transaction")
    store.connection.execute("SAVEPOINT ingest_source")
    try:
        if importer.descriptor.id == "har":
            result = _ingest_har_into_store(
                store,
                session_id,
                input_path,
                allow_duplicate=allow_duplicate,
                cancel_requested=cancel_requested,
            )
            result["importer"] = importer.descriptor.to_dict()
        elif importer.descriptor.id == "jsonl":
            result = _ingest_jsonl_into_store(
                store,
                session_id,
                input_path,
                allow_duplicate=allow_duplicate,
                cancel_requested=cancel_requested,
            )
            result["importer"] = importer.descriptor.to_dict()
        else:
            result = _ingest_registry_stream(
                store,
                session_id,
                input_path,
                importer=importer,
                allow_duplicate=allow_duplicate,
                cancel_requested=cancel_requested,
            )
        try:
            digest, size = _hash_file_bounded(input_path, maximum_size, cancel_requested=cancel_requested)
            after = _inspect_session_path(input_path)
        except (OSError, SessionError) as exc:
            raise SessionError("source artifact changed or became unavailable during ingest; no events were committed") from exc
        artifact = result["artifact"]
        before_identity = (input_info.st_dev, input_info.st_ino, input_info.st_size,
                           input_info.st_mtime_ns, input_info.st_ctime_ns)
        after_identity = (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)
        if (digest != artifact["sha256"] or size != artifact["size_bytes"] or before_identity != after_identity):
            raise SessionError("source artifact changed during ingest; no events were committed")
        result["correlation"] = correlate_store(store, session_id=session_id, cancel_requested=cancel_requested)
        _check_import_cancel(cancel_requested)
    except BaseException:
        # KeyboardInterrupt is not an Exception. A caller may handle it
        # without closing the connection, so unwind the nested savepoint.
        try:
            store.connection.execute("ROLLBACK TO ingest_source")
            store.connection.execute("RELEASE ingest_source")
        except sqlite3.Error:
            store.connection.rollback()
        raise
    store.connection.execute("RELEASE ingest_source")
    return result


def _require_no_import_companions(path: Path) -> None:
    for suffix in ("-wal", "-shm", "-journal"):
        try:
            os.lstat(Path(str(path) + suffix))
        except FileNotFoundError:
            continue
        raise SessionError("session import database companion already exists")


def _require_new_import_destination(path: Path) -> None:
    try:
        os.lstat(path)
    except FileNotFoundError:
        pass
    else:
        raise SessionError("session import destination already exists; use session ingest to append")
    _require_no_import_companions(path)


def _verify_closed_import_database(temporary: Path) -> None:
    verify_private_artifact(temporary, repair_mode=False)
    # Some SQLite builds (notably system SQLite on macOS) leave a stale -shm
    # file even after a successful TRUNCATE checkpoint and transition to DELETE.
    # It contains no transaction data and stays inside the private scratch dir.
    # Never publish a main file that still requires a WAL or rollback journal.
    for suffix in ("-wal", "-journal"):
        try:
            os.lstat(Path(str(temporary) + suffix))
        except FileNotFoundError:
            continue
        raise SessionError("temporary import database still has a transactional companion")
    shm = Path(str(temporary) + "-shm")
    try:
        info = os.lstat(shm)
    except FileNotFoundError:
        pass
    else:
        if not stat.S_ISREG(info.st_mode):
            raise SessionError("temporary import database has an unsafe shared-memory companion")
    connection = sqlite3.connect(_read_only_sqlite_uri(temporary), uri=True, timeout=1.0)
    try:
        journal_mode = connection.execute("PRAGMA journal_mode").fetchone()
        if not journal_mode or str(journal_mode[0]).lower() != "delete":
            raise SessionError("temporary import database is not self-contained in DELETE journal mode")
    finally:
        connection.close()


def _publish_import_database(
    temporary: Path, destination: Path, cancel_requested: Optional[Callable[[], bool]]
) -> None:
    # Private directory and closed database: no unfinished SQLite transaction/sidecar
    # may become visible through the destination name. Never use os.replace.
    _verify_closed_import_database(temporary)
    _check_import_cancel(cancel_requested)
    with _open_regular_binary(temporary) as stream:
        temporary_info = os.fstat(stream.fileno())
        os.fsync(stream.fileno())
    _check_import_cancel(cancel_requested)
    _require_new_import_destination(destination)
    try:
        os.link(temporary, destination, follow_symlinks=False)
    except FileExistsError as exc:
        raise SessionError("session import destination appeared during publication") from exc
    except OSError as exc:
        raise SessionError("cannot atomically publish session import") from exc
    # The exclusive link is the final publication boundary. Cancellation checks
    # occur before it, never report a completed publication as rolled back.
    identity = (temporary_info.st_dev, temporary_info.st_ino)
    try:
        published = _inspect_session_path(destination)
        if (published.st_dev, published.st_ino) != identity:
            raise SessionError("session import destination identity changed during publication")
        _require_no_import_companions(destination)
    except Exception:
        # If a companion appeared concurrently, remove only our own new link.
        # Never remove a companion or a foreign replacement.
        try:
            current = os.lstat(destination)
            if (current.st_dev, current.st_ino) == identity:
                destination.unlink()
        except FileNotFoundError:
            pass
        raise


def import_recording(
    source: str,
    destination: str,
    *,
    title: Optional[str] = None,
    importer_format: Optional[str] = None,
    cancel_requested: Optional[Callable[[], bool]] = None,
) -> Dict[str, Any]:
    """Build a new private session and publish only a finished database.

    Cooperative cancellation is checked at hash/record/processing boundaries.
    KeyboardInterrupt (including ImportCancelled) before publication leaves the
    requested filename absent. Large native parser calls may finish a bounded
    operation before the next cooperative checkpoint. Ordinary malformed input
    retains the legacy empty failed-session diagnostic database.
    """
    _check_import_cancel(cancel_requested)
    input_path = Path(os.path.abspath(str(Path(source).expanduser())))
    destination_path = Path(os.path.abspath(str(Path(destination).expanduser())))
    if _same_file(input_path, destination_path):
        raise SessionError("session destination must differ from the source recording")
    _require_new_import_destination(destination_path)
    destination_path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".wirescope-import-", dir=destination_path.parent) as directory:
        temporary_path = Path(directory) / "session.wsdb"
        failure: Optional[Exception] = None
        result: Dict[str, Any] = {}
        with SessionStore(str(temporary_path)) as store:
            session_id = store.start_session(
                title=title or f"Imported {input_path.name}",
                source="import",
                config={"source": str(input_path)},
            )
            # The ingest savepoint must be nested, not a transaction of its own.
            store.connection.execute("BEGIN")
            try:
                summary = _ingest_source(
                    store, session_id, source, allow_duplicate=False,
                    importer_format=importer_format, cancel_requested=cancel_requested,
                )
                _check_import_cancel(cancel_requested)
            except Exception as exc:
                # Ordinary parse errors keep the failed diagnostic session, but not
                # any artifact/events/relations. Cancellation is a BaseException and
                # bypasses this path entirely; its private database is discarded.
                store.connection.rollback()
                failure = exc
                store.finish_session(
                    session_id,
                    {"imported_events": 0, "malformed_lines": 0, "total_event_lines": 0,
                     "source": str(input_path), "errors": [],
                     "failure": f"{type(exc).__name__}: import failed before publication"},
                    status="failed",
                )
            else:
                store.finish_session(session_id, summary, status=str(summary["status"]))
                saved_summary = store.summary()
                saved_summary["path"] = str(destination_path)
                result = {**summary, "session": destination, "session_id": session_id, "summary": saved_summary}
        _publish_import_database(temporary_path, destination_path, cancel_requested)
        if failure is not None:
            raise failure
        return result


def ingest_session(
    session: str,
    source: str,
    *,
    allow_duplicate: bool = False,
    session_id: Optional[str] = None,
    importer_format: Optional[str] = None,
    cancel_requested: Optional[Callable[[], bool]] = None,
) -> Dict[str, Any]:
    _check_import_cancel(cancel_requested)
    session_path = Path(os.path.abspath(str(Path(session).expanduser())))
    source_path = Path(os.path.abspath(str(Path(source).expanduser())))
    if any(_same_file(member, source_path) for member in (
        session_path, *(Path(str(session_path) + suffix) for suffix in ("-wal", "-shm", "-journal"))
    )):
        raise SessionError("a session database cannot ingest itself or a SQLite companion as a source artifact")
    # Unlike a new import, append must never initialize an absent or empty file.
    # This avoids leaving an empty DB behind (or modifying a caller's zero-byte
    # artifact) when _require_session_id later discovers there is no recording.
    if _inspect_session_path(session_path).st_size == 0:
        raise SessionError("cannot ingest into an empty session destination")
    with SessionStore(session) as store:
        # Keep artifact, events, correlation, journal and ingest summary in one
        # transaction. The nested ingest savepoint must not publish half of it.
        store.connection.execute("BEGIN IMMEDIATE")
        active = store._require_session_id(session_id)
        summary = _ingest_source(
            store,
            active,
            source,
            allow_duplicate=allow_duplicate,
            importer_format=importer_format,
            cancel_requested=cancel_requested,
        )
        row = store.connection.execute("SELECT summary_json FROM sessions WHERE id=?", (active,)).fetchone()
        session_summary = _load_json(row["summary_json"], {}) if row else {}
        ingests = session_summary.get("ingests", [])
        if not isinstance(ingests, list):
            ingests = []
        ingests.append(
            {
                "artifact_id": summary["artifact"]["id"],
                "sha256": summary["artifact"]["sha256"],
                "imported_events": summary["imported_events"],
                "status": summary["status"],
                "malformed_lines": summary["malformed_lines"],
                "total_event_lines": summary["total_event_lines"],
                # JSONL normalization uses payload-free, capped, line-level reasons.
                **({"errors": summary["errors"]} if summary["importer"]["id"] == "jsonl" else {}),
                **({"har_timing": summary["har_timing"]} if "har_timing" in summary else {}),
            }
        )
        session_summary["ingests"] = ingests
        store.connection.execute(
            "UPDATE sessions SET summary_json=? WHERE id=?",
            (_json(session_summary), active),
        )
        result = {**summary, "session": session, "session_id": active, "summary": store.summary()}
        _check_import_cancel(cancel_requested)
        store.commit()
        return result


def _connection_from_dict(value: Dict[str, Any]) -> Connection:
    from .models import Endpoint

    local = value.get("local", {}) if isinstance(value.get("local"), dict) else {}
    remote = value.get("remote") if isinstance(value.get("remote"), dict) else None
    return Connection(
        process=str(value.get("process") or "unknown"),
        pid=int(value.get("pid") or 0),
        user=str(value.get("user") or ""),
        fd=str(value.get("fd") or ""),
        family=str(value.get("family") or ""),
        protocol=str(value.get("protocol") or ""),
        local=Endpoint(str(local.get("host") or ""), str(local.get("port")) if local.get("port") is not None else None),
        remote=(Endpoint(str(remote.get("host") or ""), str(remote.get("port")) if remote.get("port") is not None else None) if remote else None),
        state=str(value.get("state") or ""),
        path=str(value.get("path") or "direct"),
    )


def record_system_session(
    adapter: Any,
    output: str,
    *,
    duration: float,
    interval: float,
    process: Optional[str] = None,
    title: str = "WireScope system recording",
    forensic_chain: bool = False,
) -> Dict[str, Any]:
    previous: Dict[str, Connection] = {}
    opened = 0
    closed = 0
    snapshots = 0
    started = time.monotonic()
    last_network_state: Dict[str, str] = {}
    with SessionStore(output) as store:
        capabilities = adapter.capabilities() if hasattr(adapter, "capabilities") else {}
        session_id = store.start_session(
            title=title,
            source="system",
            config={
                "duration_seconds": duration,
                "interval_seconds": interval,
                "process_filter": process,
                "capabilities": capabilities,
                "forensic_chain": forensic_chain,
            },
            forensic_chain=forensic_chain,
        )
        correlator = CorrelationEngine(store, session_id)
        store.add_event(
            EventEnvelope(event_type="session.started", source="recorder", payload={"capabilities": capabilities}),
            session_id=session_id,
        )
        while time.monotonic() - started < duration:
            connections: Iterable[Connection] = adapter.connections()
            if process:
                connections = [item for item in connections if process.lower() in item.process.lower()]
            current = {item.key(): item for item in connections}
            timestamp = utc_now()
            for key in current.keys() - previous.keys():
                correlator.observe_connection(current[key], "connection.opened", timestamp=timestamp)
                opened += 1
            for key in previous.keys() - current.keys():
                correlator.observe_connection(previous[key], "connection.closed", timestamp=timestamp)
                closed += 1
            previous = current
            snapshots += 1
            if snapshots == 1 or snapshots % max(1, int(round(5.0 / interval))) == 0:
                network_values = {
                    "routes": adapter.routes(),
                    "dns": adapter.dns_resolvers(),
                    "vpn": adapter.vpn_status(),
                    "proxy": adapter.proxy_config(),
                }
                for name, value in network_values.items():
                    fingerprint = hashlib.sha256(_json(value).encode("utf-8")).hexdigest()
                    previous_fingerprint = last_network_state.get(name)
                    if previous_fingerprint != fingerprint:
                        store.add_event(
                            EventEnvelope(
                                event_type=f"network.{name}.snapshot" if previous_fingerprint is None else f"network.{name}.changed",
                                source=f"system.{name}",
                                payload={"value": value, "previous_fingerprint": previous_fingerprint, "fingerprint": fingerprint},
                                timestamp=timestamp,
                                severity="notice" if previous_fingerprint else "info",
                            ),
                            session_id=session_id,
                        )
                        last_network_state[name] = fingerprint
            if snapshots % 10 == 0:
                store.update_recovery_checkpoint(
                    session_id=session_id,
                    sensors={"system": "recording", "capabilities": capabilities},
                )
                store.commit()
            remaining = duration - (time.monotonic() - started)
            if remaining > 0:
                time.sleep(min(interval, remaining))
        summary: Dict[str, Any] = {
            "snapshots": snapshots,
            "opened": opened,
            "closed": closed,
            "active_at_end": len(previous),
            "observed_seconds": round(time.monotonic() - started, 3),
        }
        summary["correlation"] = correlate_store(store, session_id=session_id)
        store.add_event(EventEnvelope(event_type="session.finished", source="recorder", payload=summary), session_id=session_id)
        store.finish_session(session_id, summary)
        result = store.summary()
        result["recording"] = summary
        return result
