"""Local review engine: a deliberately restricted subset, never a release runtime."""
from __future__ import annotations

from contextlib import redirect_stdout, redirect_stderr
import json
from pathlib import Path
import sys
from typing import Sequence

WATCH_ARGS = ["watch", "--demo", "--process", "Browser", "--process", "Editor",
              "--protocol", "TCP", "--port", "443", "--json"]


def allowed(arguments: Sequence[str]) -> bool:
    args = list(arguments)
    if args and args[0] in ("review-har", "review-compare"):
        count = 2 if args[0] == "review-har" else 3
        return len(args) == count and all(path.startswith("/") and Path(path).suffix.lower() == ".har"
                                           for path in args[1:])
    if len(args) >= 2 and args[0] == "--language" and args[1] in ("en", "ru"):
        args = args[2:]
    if args in (["--version"], ["--help"], WATCH_ARGS):
        return True
    # Other review records are invented. Never allow alternate configs,
    # live sensors, saved watchlists, other formats or active probes.
    return (len(args) == 3 and args[:2] == ["demo", "-o"] and bool(args[2])
            or len(args) == 5 and args[:4] == ["demo", "--format", "jsonl", "-o"] and bool(args[4]))


def offline_guard(event: str, _args: tuple) -> None:
    if (event.startswith("socket.") or event in
            {"subprocess.Popen", "os.posix_spawn", "os.exec", "os.system", "os.fork", "os.forkpty"}):
        raise RuntimeError("review engine: socket and child-process operations are disabled")


class _DiscardDiagnostics:
    """Never forward source-derived logs/diagnostics from the analyzer."""
    def write(self, text: str) -> int:
        return len(text)

    def flush(self) -> None:
        pass


def main() -> int:
    if not allowed(sys.argv[1:]):
        print("WireScope Review supports only version, help, synthetic demo, fixed watch replay and selected local HAR review/comparison. "
              "A full engine is required for investigations and monitoring.", file=sys.stderr)
        return 2
    if "--help" in sys.argv[1:] and list(sys.argv[1:]) in (
            ["--help"], ["--language", "en", "--help"], ["--language", "ru", "--help"]):
        print("usage: wirescope-engine --version | demo -o FILE | "
              "demo --format jsonl -o FILE | " + " ".join(WATCH_ARGS) + " | review-har ABSOLUTE_PATH.har | review-compare BASELINE.har CANDIDATE.har")
        print("Local review engine: synthetic demos and read-only selected HAR projection/comparison. Monitoring and other imports are disabled.")
        return 0
    sys.addaudithook(offline_guard)
    # The launcher uses isolated Python, so the bundled, reviewed source
    # directory must be selected explicitly; no user-site imports.
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    if sys.argv[1] in ("review-har", "review-compare"):
        try:
            with redirect_stdout(_DiscardDiagnostics()), redirect_stderr(_DiscardDiagnostics()):
                from review_har import ReviewCancelled, review_har
        except KeyboardInterrupt:
            print("Selected HAR operation cancelled.", file=sys.stderr)
            return 130
        except Exception:
            print("Selected HAR could not be reviewed: invalid, unavailable, linked, oversized, or changed input.",
                  file=sys.stderr)
            return 2
        try:
            # Emit exactly one bounded object, never a raw analyzer error or
            # arbitrary input strings from the original recording.
            with redirect_stdout(_DiscardDiagnostics()), redirect_stderr(_DiscardDiagnostics()):
                if sys.argv[1] == "review-har":
                    payload = review_har(sys.argv[2])
                else:
                    from review_compare import review_compare
                    payload = review_compare(sys.argv[2], sys.argv[3])
            print(json.dumps(payload, ensure_ascii=True, allow_nan=False, separators=(",", ":")))
            return 0
        except ReviewCancelled as exc:
            print("Selected HAR operation cancelled.", file=sys.stderr)
            return 128 + exc.signum
        except KeyboardInterrupt:
            print("Selected HAR operation cancelled.", file=sys.stderr)
            return 130
        except Exception:
            print("Selected HAR could not be reviewed: invalid, unavailable, linked, oversized, or changed input.",
                  file=sys.stderr)
            return 2
    from wirescope.cli import run
    run()
    return 0


if __name__ == "__main__":
    sys.exit(main())
