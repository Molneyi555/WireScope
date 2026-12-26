"""One consumer oracle across the SDK, a real CLI process, and a reopened WSDB."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from wirescope.sdk import review_har


# Start Python isolated from user settings; explicitly use the package under test.
# Reject external work even if a future regression catches the audit exception.
_CLI = r"""
import runpy, sys
sys.path.insert(0, sys.argv.pop(1))
attempted = []
def local_only(event, args):
    if event.startswith("socket.") or event in {
        "subprocess.Popen", "os.posix_spawn", "os.exec", "os.system", "os.fork", "os.forkpty"
    }:
        attempted.append(event)
        raise RuntimeError("offline contract attempted external work")
sys.addaudithook(local_only)
try:
    runpy.run_module("wirescope", run_name="__main__")
finally:
    if attempted:
        raise SystemExit(75)
"""
_PACKAGE_ROOT = str(Path(__file__).resolve().parents[1])
_MARKER = "CONTRACT_PRIVATE_421"


class OfflineConsumerContractTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.har = self.root / (_MARKER + ".har")
        self.output = self.root / "decision.json"
        self.env = {
            "PATH": os.defpath, "HOME": str(self.root), "TMPDIR": str(self.root),
            "XDG_CONFIG_HOME": str(self.root / "config"), "LC_ALL": "C",
        }

    def invoke(self, expected, *args):
        p = subprocess.run(
            [sys.executable, "-IB", "-c", _CLI, _PACKAGE_ROOT, *map(str, args)],
            cwd=self.root, env=self.env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            encoding="utf-8", timeout=30, stdin=subprocess.DEVNULL,
        )
        self.assertEqual(p.returncode, expected, p.stderr)
        return p

    def contract(self, *, second_size, limit, total, state, exit_code, reported, lower_bound):
        # Two same-URL requests overlap. A 503 is an HTTP error, not a failed
        # transport. Private canaries are invented and never leave the fixture.
        entries = []
        for offset, duration, status, size in [(0, 40, 200, 0), (25, 30, 503, second_size)]:
            response = {"status": status, "content": {"text": _MARKER}}
            if size is not None:
                response.update(bodySize=size, headersSize=0)
            else:
                response.update(headersSize=7)  # partial, never a complete response size
            entries.append({
                "pageref": "p", "startedDateTime": f"2026-03-04T00:00:00.{offset:03d}Z",
                "time": duration, "request": {"method": "GET", "url": "https://demo.invalid/?" + _MARKER},
                "response": response,
            })
        self.har.write_text(json.dumps({"log": {
            "pages": [{"id": "p", "title": _MARKER, "pageTimings": {"onLoad": 34}}],
            "entries": entries,
        }}), encoding="utf-8")

        sdk = review_har(self.har, budgets={"max_transfer_bytes": limit})
        self.assertEqual((sdk["kind"], sdk["schema_version"]), ("wirescope-sdk-har-review", 1))
        self.assertEqual(sdk["metrics"]["requests"], 2)
        self.assertEqual(sdk["metrics"]["page_span_ms"], 55)
        self.assertEqual(sdk["metrics"]["navigation_onload_ms"], 34)
        self.assertEqual(sdk["metrics"]["http_errors"], 1)
        self.assertEqual(sdk["metrics"]["failed"], 0)
        self.assertEqual(sdk["metrics"]["transfer_bytes"], total)
        self.assertEqual(sdk["budget"]["state"], state)
        self.assertIs(sdk["budget"]["passed"], {"pass": True, "fail": False, "unknown": None}[state])
        self.assertNotIn(_MARKER, json.dumps(sdk, allow_nan=False))

        ci = self.invoke(exit_code, "budget", self.har, "--max-transfer", limit, "--summary-json", "-o", self.output)
        self.assertNotIn(_MARKER, ci.stderr + ci.stdout)
        if state == "unknown":
            self.assertFalse(self.output.exists(), "no authoritative CI receipt for an unknown measurement")
            self.assertEqual(ci.stdout.strip(), "")
        else:
            receipt = json.loads(ci.stdout)
            self.assertEqual(receipt, json.loads(self.output.read_text(encoding="utf-8")))
            self.assertEqual((receipt["mode"], receipt["schema_version"]), ("minimized-budget-summary", 1))
            self.assertIs(receipt["passed"], state == "pass")
            self.assertEqual(receipt["metrics"], {"transfer_bytes": total})

        source_digest = hashlib.sha256(self.har.read_bytes()).hexdigest()
        db = self.root / "author.wsdb"
        self.invoke(0, "session", "import", self.har, "-o", db)
        self.assertEqual(source_digest, hashlib.sha256(self.har.read_bytes()).hexdigest())
        # Only the test's own closed DB is copied; no WAL or source accompanies it.
        copied = self.root / "reopened" / "case.wsdb"
        copied.parent.mkdir()
        shutil.copy2(db, copied)
        self.har.unlink()
        db.unlink()
        before = hashlib.sha256(copied.read_bytes()).digest()
        check = json.loads(self.invoke(0, "session", "verify", copied, "--json").stdout)
        self.assertIs(check["passed"], True)
        show = json.loads(self.invoke(0, "session", "show", copied, "--json").stdout)
        self.assertEqual(show["schema_version"], 3)
        self.assertEqual((show["counts"]["events"], show["counts"]["artifacts"]), (2, 1))
        summary = show["sessions"][0]["summary"]
        self.assertEqual(summary["artifact"]["sha256"], source_digest)
        timing = summary["har_timing"]
        self.assertEqual((timing["request_span_ms"], timing["navigation_onload_ms"]), (55, 34))
        persisted = timing["response_evidence"]["transfer_bytes"]
        self.assertEqual(persisted, sdk["coverage"]["transfer_bytes"])
        self.assertEqual((persisted["reported"], persisted["observed_sum"], persisted["complete_total"]),
                         (reported, lower_bound, total))
        self.assertEqual(hashlib.sha256(copied.read_bytes()).digest(), before)
        self.assertEqual(list(copied.parent.iterdir()), [copied])

    def test_exact_gate_pass(self):
        self.contract(second_size=29, limit=29, total=29, state="pass", exit_code=0, reported=2, lower_bound=29)

    def test_one_byte_exceeds_zero_budget(self):
        self.contract(second_size=1, limit=0, total=1, state="fail", exit_code=1, reported=2, lower_bound=1)

    def test_incomplete_measurement_is_not_zero_or_a_pass(self):
        self.contract(second_size=None, limit=1000, total=None, state="unknown", exit_code=2,
                      reported=1, lower_bound=7)
