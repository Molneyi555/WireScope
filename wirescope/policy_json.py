"""Portable size validation without altering Python's integer conversion limit."""

from __future__ import annotations

import json
from typing import Any, Iterator, List, Set, Tuple


def encoded_policy_size(value: Any) -> int:
    try:
        return len(json.dumps(value, ensure_ascii=False, allow_nan=False).encode("utf-8"))
    except ValueError as exc:
        # Python 3.11+ can reject a very large in-memory integer before the
        # policy's field validation. Give the same useful diagnostic on all
        # interpreters without stringifying it or changing process limits.
        if "integer string conversion" not in str(exc):
            raise
        seen: Set[int] = set()
        todo: List[Iterator[Tuple[str, Any]]] = [iter([("numeric policy", value)])]
        while todo:
            try:
                where, item = next(todo[-1])
            except StopIteration:
                todo.pop()
                continue
            if isinstance(item, int) and item.bit_length() > 1024:
                raise ValueError(f"{where} must contain a finite number within the supported range") from None
            if not isinstance(item, (list, dict)) or id(item) in seen:
                continue
            seen.add(id(item))
            if isinstance(item, dict):
                todo.append(_children(where, item))
            else:
                todo.append(_items(where, item))
        raise


def _children(where: str, values: dict) -> Iterator[Tuple[str, Any]]:
    for key, child in values.items():
        yield (key if key in {"budgets", "absolute_budgets"} else where), child


def _items(where: str, values: list) -> Iterator[Tuple[str, Any]]:
    for child in values:
        yield where, child
