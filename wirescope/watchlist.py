from __future__ import annotations

import errno
import fcntl
import json
import os
import stat
import unicodedata
import uuid
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from .artifacts import PRIVATE_FILE_MODE, atomic_write_text
from .models import utc_now


WATCHLIST_SCHEMA_VERSION = 1
WATCHLIST_KIND = "wirescope-watchlist"
MAX_WATCHLIST_RULES = 32
MAX_WATCHLIST_TERM_LENGTH = 128
MAX_WATCHLIST_BYTES = 1_048_576


def default_watchlist_path() -> Path:
    configured = os.environ.get("WIRESCOPE_WATCHLIST")
    if configured:
        return Path(configured).expanduser()
    return Path.home() / ".config" / "wirescope" / "watchlist.json"


def normalize_watch_term(value: str) -> str:
    return " ".join(str(value).split())[:MAX_WATCHLIST_TERM_LENGTH]


def canonical_watch_term(value: str) -> str:
    """Return the locale-independent key shared by CLI, TUI, and the app."""

    return unicodedata.normalize("NFKC", normalize_watch_term(value)).casefold()


def _new_rule(term: str, *, enabled: bool = True) -> Dict[str, Any]:
    return {
        "id": str(uuid.uuid4()),
        "term": normalize_watch_term(term),
        "created_at": utc_now(),
        "enabled": bool(enabled),
    }


def empty_watchlist() -> Dict[str, Any]:
    return {
        "schema_version": WATCHLIST_SCHEMA_VERSION,
        "kind": WATCHLIST_KIND,
        "updated_at": utc_now(),
        "rules": [],
    }


def normalize_watchlist(value: Any) -> Tuple[Dict[str, Any], List[str]]:
    if not isinstance(value, dict):
        raise ValueError("watchlist root must be a JSON object")
    schema_version = value.get("schema_version", WATCHLIST_SCHEMA_VERSION)
    if schema_version != WATCHLIST_SCHEMA_VERSION:
        raise ValueError(f"unsupported watchlist schema_version: {schema_version!r}")
    kind = value.get("kind", WATCHLIST_KIND)
    if kind != WATCHLIST_KIND:
        raise ValueError(f"unsupported watchlist kind: {kind!r}")
    raw_rules = value.get("rules", [])
    if not isinstance(raw_rules, list):
        raise ValueError("watchlist rules must be an array")

    warnings: List[str] = []
    rules: List[Dict[str, Any]] = []
    seen = set()
    for index, raw_rule in enumerate(raw_rules):
        if len(rules) >= MAX_WATCHLIST_RULES:
            warnings.append(f"rules after index {index - 1} were ignored because the watchlist limit is 32")
            break
        if not isinstance(raw_rule, dict):
            warnings.append(f"rule {index} was ignored because it is not an object")
            continue
        raw_term = raw_rule.get("term")
        if not isinstance(raw_term, str):
            warnings.append(f"rule {index} was ignored because term is not a string")
            continue
        term = normalize_watch_term(raw_term)
        if not term:
            warnings.append(f"rule {index} was ignored because term is empty")
            continue
        folded = canonical_watch_term(term)
        if folded in seen:
            warnings.append(f"duplicate rule {term!r} was ignored")
            continue
        seen.add(folded)

        raw_id = str(raw_rule.get("id") or "")
        try:
            rule_id = str(uuid.UUID(raw_id))
        except (ValueError, AttributeError):
            rule_id = str(uuid.uuid4())
            if raw_id:
                warnings.append(f"rule {term!r} received a new identifier")
        created_at = raw_rule.get("created_at")
        if not isinstance(created_at, str) or not created_at.strip():
            created_at = utc_now()
        enabled = raw_rule.get("enabled", True)
        if not isinstance(enabled, bool):
            warnings.append(f"rule {term!r} used enabled=true because its stored value was invalid")
            enabled = True
        rules.append({"id": rule_id, "term": term, "created_at": created_at, "enabled": enabled})

    return ({
        "schema_version": WATCHLIST_SCHEMA_VERSION,
        "kind": WATCHLIST_KIND,
        "updated_at": str(value.get("updated_at") or utc_now()),
        "rules": rules,
    }, warnings)


def load_watchlist(
    path: Optional[Path] = None,
    *,
    repair_private: Optional[bool] = None,
) -> Tuple[Dict[str, Any], List[str]]:
    destination = path or default_watchlist_path()
    should_repair = path is None if repair_private is None else repair_private
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        descriptor = os.open(destination, flags)
    except FileNotFoundError:
        return empty_watchlist(), []
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.EMLINK):
            raise OSError(f"refusing symlink watchlist: {destination}") from exc
        raise
    try:
        information = os.fstat(descriptor)
        if not stat.S_ISREG(information.st_mode):
            raise OSError(f"watchlist is not a regular file: {destination}")
        if information.st_size > MAX_WATCHLIST_BYTES:
            raise ValueError(f"watchlist exceeds the {MAX_WATCHLIST_BYTES}-byte limit")
        if should_repair:
            os.fchmod(descriptor, PRIVATE_FILE_MODE)
        with os.fdopen(descriptor, "rb") as stream:
            descriptor = -1
            raw = stream.read(MAX_WATCHLIST_BYTES + 1)
        if len(raw) > MAX_WATCHLIST_BYTES:
            raise ValueError(f"watchlist exceeds the {MAX_WATCHLIST_BYTES}-byte limit")
        value = json.loads(raw.decode("utf-8"))
    except UnicodeDecodeError as exc:
        raise ValueError(f"invalid watchlist UTF-8 at {destination}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid watchlist JSON at {destination}: {exc}") from exc
    finally:
        if descriptor >= 0:
            os.close(descriptor)
    return normalize_watchlist(value)


def write_watchlist(value: Dict[str, Any], path: Optional[Path] = None) -> Dict[str, Any]:
    destination = path or default_watchlist_path()
    if path is None and not os.environ.get("WIRESCOPE_WATCHLIST"):
        destination.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(destination.parent, 0o700)
    normalized, _warnings = normalize_watchlist(value)
    normalized["updated_at"] = utc_now()
    atomic_write_text(destination, json.dumps(normalized, ensure_ascii=False, indent=2, sort_keys=True) + "\n")
    return normalized


def mutate_watchlist(
    mutation: Callable[[Dict[str, Any]], Dict[str, Any]],
    path: Optional[Path] = None,
) -> Tuple[Dict[str, Any], List[str]]:
    """Atomically load, mutate, and replace a watchlist under an advisory lock.

    The lock lives beside the JSON document so Python and the native app can
    coordinate even though the JSON itself is replaced atomically.
    """

    destination = path or default_watchlist_path()
    if path is None and not os.environ.get("WIRESCOPE_WATCHLIST"):
        destination.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(destination.parent, 0o700)
    lock_path = destination.with_name(destination.name + ".lock")
    flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        descriptor = os.open(lock_path, flags, PRIVATE_FILE_MODE)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.EMLINK):
            raise OSError(f"refusing symlink watchlist lock: {lock_path}") from exc
        raise
    try:
        information = os.fstat(descriptor)
        if not stat.S_ISREG(information.st_mode):
            raise OSError(f"watchlist lock is not a regular file: {lock_path}")
        os.fchmod(descriptor, PRIVATE_FILE_MODE)
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        document, warnings = load_watchlist(path, repair_private=path is None)
        updated = mutation(document)
        return write_watchlist(updated, path), warnings
    finally:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_UN)
        finally:
            os.close(descriptor)


def enabled_watch_terms(value: Dict[str, Any]) -> List[str]:
    normalized, _warnings = normalize_watchlist(value)
    return [str(rule["term"]) for rule in normalized["rules"] if rule["enabled"]]


def add_watch_terms(
    value: Dict[str, Any],
    terms: Sequence[str],
    *,
    enabled: bool = True,
) -> Tuple[Dict[str, Any], List[str], List[str]]:
    normalized, _warnings = normalize_watchlist(value)
    rules = list(normalized["rules"])
    existing = {canonical_watch_term(str(rule["term"])) for rule in rules}
    added: List[str] = []
    duplicates: List[str] = []
    new_rules: List[Dict[str, Any]] = []
    for raw_term in terms:
        term = normalize_watch_term(raw_term)
        if not term:
            continue
        folded = canonical_watch_term(term)
        if folded in existing:
            duplicates.append(term)
            continue
        if len(rules) + len(new_rules) >= MAX_WATCHLIST_RULES:
            raise ValueError("the shared watchlist is limited to 32 rules")
        existing.add(folded)
        added.append(term)
        new_rules.append(_new_rule(term, enabled=enabled))
    normalized["rules"] = new_rules + rules
    return normalized, added, duplicates


def remove_watch_terms(value: Dict[str, Any], terms: Sequence[str]) -> Tuple[Dict[str, Any], List[str]]:
    normalized, _warnings = normalize_watchlist(value)
    requested = {canonical_watch_term(term) for term in terms if normalize_watch_term(term)}
    removed = [str(rule["term"]) for rule in normalized["rules"] if canonical_watch_term(str(rule["term"])) in requested]
    normalized["rules"] = [
        rule for rule in normalized["rules"] if canonical_watch_term(str(rule["term"])) not in requested
    ]
    return normalized, removed


def set_watch_terms_enabled(
    value: Dict[str, Any],
    terms: Sequence[str],
    enabled: bool,
) -> Tuple[Dict[str, Any], List[str]]:
    normalized, _warnings = normalize_watchlist(value)
    requested = {canonical_watch_term(term) for term in terms if normalize_watch_term(term)}
    updated: List[str] = []
    for rule in normalized["rules"]:
        if canonical_watch_term(str(rule["term"])) in requested:
            rule["enabled"] = enabled
            updated.append(str(rule["term"]))
    return normalized, updated


def merge_watchlists(current: Dict[str, Any], incoming: Dict[str, Any]) -> Tuple[Dict[str, Any], List[str]]:
    normalized_current, _warnings = normalize_watchlist(current)
    normalized_incoming, _incoming_warnings = normalize_watchlist(incoming)
    rules = list(normalized_current["rules"])
    existing = {canonical_watch_term(str(rule["term"])) for rule in rules}
    added: List[str] = []
    for rule in normalized_incoming["rules"]:
        folded = canonical_watch_term(str(rule["term"]))
        if folded in existing:
            continue
        if len(rules) >= MAX_WATCHLIST_RULES:
            raise ValueError("merged watchlist would exceed the 32-rule limit")
        existing.add(folded)
        rules.append(rule)
        added.append(str(rule["term"]))
    normalized_current["rules"] = rules
    return normalized_current, added
