"""Cancellation regression with actual local engine routing and invented files."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import signal
import stat
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
HAS_HELPERS = (ROOT / "script/review_har.py").exists() and hasattr(signal, "pause")
if HAS_HELPERS:
    from script.review_har import review_har

CANARY = "invented-snapshot-cancellation-marker"

# Child-side monkeypatches create a deterministic barrier after raw snapshots
# exist, or just as the first cleanup begins. No production sleep/test hook,
# user recording, GUI, external process or network operation is involved.
CHILD = r"""
import json, os, signal, sys, tempfile
from pathlib import Path
root, route, stage, ready, command, *paths = sys.argv[1:]
sys.path.insert(0, root)
sys.path.insert(0, str(Path(root) / "script"))
import review_har as helper

def mark(directory):
    ready_path = Path(ready)
    temporary = ready_path.with_suffix(".tmp")
    temporary.write_text(json.dumps({"directory": str(directory),
        "snapshots": sorted(str(path) for path in directory.glob("*.har"))}), encoding="utf-8")
    os.replace(temporary, ready_path)
    signal.pause()
    raise AssertionError("interruption should unwind the first barrier")

if stage == "analysis":
    def pause_analysis(snapshot, comparison_index=None):
        mark(snapshot.parent)
    helper._analyze_snapshot = pause_analysis
elif stage == "cleanup":
    original = tempfile.TemporaryDirectory.cleanup
    interrupted = False
    def pause_cleanup(self):
        global interrupted
        directory = Path(self.name)
        if directory.name.startswith("wirescope-selected-har-"):
            if not interrupted:
                interrupted = True
                mark(directory)
            else:
                # A second signal to this same isolated test process must not
                # interrupt the retry. This is not a broad process-group kill.
                os.kill(os.getpid(), signal.SIGTERM)
        return original(self)
    tempfile.TemporaryDirectory.cleanup = pause_cleanup

if route == "full":
    from macapp.engine_entry import main
else:
    from review_engine import main
sys.argv = ["test-engine", command, *paths]
raise SystemExit(main())
"""


def write_invented(path: Path) -> None:
    path.write_text(json.dumps({"log": {"entries": [{
        "startedDateTime": "2026-01-01T00:00:00Z", "time": 100,
        "request": {"method": "GET", "url": f"https://{CANARY}.example.test/"},
        "response": {"status": 200, "bodySize": 70, "headersSize": 30},
        "timings": {"wait": 25},
    }]}}), encoding="utf-8")


@unittest.skipUnless(HAS_HELPERS, "selected-file review cancellation requires POSIX source checkout")
class ReviewCancellationTests(unittest.TestCase):
    def _cancel(self, route: str, stage: str, compare: bool, signum: int) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            scratch = root / "scratch"
            scratch.mkdir(mode=0o700)
            ready = root / "ready.json"
            paths = [root / f"{CANARY}-base.har"]
            if compare:
                paths.append(root / f"{CANARY}-candidate.har")
            for path in paths:
                write_invented(path)
            before = [hashlib.sha256(path.read_bytes()).hexdigest() for path in paths]
            command = "review-compare" if compare else "review-har"
            environment = {
                "HOME": str(root), "TMPDIR": str(scratch), "PATH": "/usr/bin:/bin",
                "LC_ALL": "C", "XDG_CONFIG_HOME": str(root / "absent-config"),
            }
            process = subprocess.Popen(
                [sys.executable, "-I", "-B", "-S", "-c", CHILD,
                 str(ROOT), route, stage, str(ready), command, *map(str, paths)],
                cwd=root, env=environment, stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            try:
                deadline = time.monotonic() + 25
                while not ready.is_file():
                    if process.poll() is not None:
                        out, err = process.communicate(timeout=3)
                        self.fail(f"isolated test process exited before readiness: {process.returncode}, {out!r}, {err!r}")
                    if time.monotonic() >= deadline:
                        self.fail("isolated test process never reached snapshot barrier")
                    time.sleep(0.01)
                marker = json.loads(ready.read_text(encoding="utf-8"))
                directory = Path(marker["directory"])
                snapshots = [Path(path) for path in marker["snapshots"]]
                self.assertEqual(directory.parent, scratch)
                self.assertTrue(directory.name.startswith("wirescope-selected-har-"))
                self.assertEqual(stat.S_IMODE(directory.stat().st_mode), 0o700)
                self.assertEqual(len(snapshots), len(paths))
                for snapshot in snapshots:
                    self.assertEqual(snapshot.parent, directory)
                    self.assertEqual(stat.S_IMODE(snapshot.stat().st_mode), 0o600)
                    self.assertIn(CANARY.encode(), snapshot.read_bytes())

                process.send_signal(signum)
                out, err = process.communicate(timeout=15)
                self.assertEqual(process.returncode, 128 + signum, err)
                self.assertEqual(out, "")
                self.assertEqual(err.strip(), "Selected HAR operation cancelled.")
                self.assertFalse(directory.exists(), "raw snapshot directory survived cooperative cancellation")
                self.assertEqual(list(scratch.iterdir()), [], "raw temporary files survived cancellation")
                self.assertEqual(before, [hashlib.sha256(path.read_bytes()).hexdigest() for path in paths])
                self.assertNotIn(CANARY, err)
            finally:
                if process.poll() is None:
                    # Only the exact child spawned by this test, never a
                    # process group or any unrelated running application.
                    process.kill()
                    process.communicate(timeout=5)

    def test_analysis_interrupts_both_local_and_full_routes(self):
        for route, compare, signum in (
            ("review", False, signal.SIGTERM), ("review", True, signal.SIGINT),
            ("full", False, signal.SIGINT), ("full", True, signal.SIGTERM),
        ):
            with self.subTest(route=route, compare=compare, signum=signum):
                self._cancel(route, "analysis", compare, signum)

    def test_interrupt_in_normal_cleanup_retries_even_with_second_signal(self):
        for route, compare, signum in (("review", False, signal.SIGINT), ("full", True, signal.SIGTERM)):
            with self.subTest(route=route, compare=compare, signum=signum):
                self._cancel(route, "cleanup", compare, signum)

    def test_normal_and_invalid_helpers_restore_handlers(self):
        before = {sig: signal.getsignal(sig) for sig in (signal.SIGTERM, signal.SIGINT)}
        with tempfile.TemporaryDirectory() as td:
            path = Path(td).resolve() / "invented.har"
            write_invented(path)
            result = review_har(str(path))
            self.assertEqual(result["summary"]["requests"], 1)
            self.assertEqual(before, {sig: signal.getsignal(sig) for sig in before})
            path.write_text("{broken", encoding="utf-8")
            with self.assertRaises(ValueError):
                review_har(str(path))
            self.assertEqual(before, {sig: signal.getsignal(sig) for sig in before})


if __name__ == "__main__":
    unittest.main()
