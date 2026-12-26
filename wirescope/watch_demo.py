"""Public, invented socket metadata for deterministic offline watch replay."""
from __future__ import annotations

from dataclasses import replace
from typing import Any, Callable, Dict, List, Optional, Sequence, Union

from .models import Connection, Endpoint
from .watch import WatchFilters, run_watch


def _row(process: str, host: str, fd: str, pid: int, port: str = "443", protocol: str = "TCP") -> Connection:
    return Connection(process, pid, "demo", fd, "IPv4", protocol,
                      Endpoint("192.0.2.10", "51000"), Endpoint(host, port),
                      "ESTABLISHED" if protocol == "TCP" else "", "direct")


class DemoAdapter:
    def __init__(self) -> None:
        browser = _row("Browser", "203.0.113.8", "9u", 101)
        editor = _row("Editor", "198.51.100.5", "10u", 102)
        new_editor = _row("Editor", "198.51.100.7", "11u", 102)
        changed_browser = replace(browser, state="CLOSE_WAIT")
        dns = _row("Resolver", "192.0.2.53", "12u", 103, "53", "UDP")
        self.frames: List[Union[List[Connection], Exception]] = [
            [browser, editor, dns],
            [changed_browser, new_editor, dns],  # appeared, disappeared, changed
            RuntimeError("invented sensor outage"),
            [editor, dns],  # no claims for changes across the outage
            [editor, browser, dns],  # new observation on adjacent visible samples
        ]
        self.index = 0

    def connections(self) -> List[Connection]:
        frame = self.frames[self.index]
        self.index += 1
        if isinstance(frame, Exception):
            raise frame
        return frame


def replay_watch(
    filters: WatchFilters, matches: Sequence[str] = (),
    *, remote_only: bool = True, max_connections: int = 500, max_events: int = 500,
    on_event: Optional[Callable[[Dict[str, Any]], None]] = None,
) -> Dict[str, Any]:
    """The real watch engine, without waiting, reading OS state, or config."""
    adapter = DemoAdapter()
    def emit(event: Dict[str, Any]) -> None:
        event["synthetic"] = True
        if on_event:
            on_event(event)

    # Synthetic timestamps advance with frame number, independent of the wall clock.
    report = run_watch(
        adapter, filters=filters, matches=matches, remote_only=remote_only,
        duration=4, interval=1, max_snapshots=len(adapter.frames),
        max_connections=max_connections, max_events=max_events,
        sleep=lambda _seconds: None, monotonic=lambda: 0.0,
        timestamp=lambda: f"2026-01-01T00:00:{max(0, adapter.index - 1):02d}.000+00:00",
        on_event=emit,
    )
    report["scope"]["synthetic"] = True
    report["scope"]["source"] = "built-in-invented-replay"
    return report
