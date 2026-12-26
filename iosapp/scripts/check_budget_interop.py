"""Reproduce synthetic CLI receipts without reading a device or recording network traffic."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
FIX = ROOT / "iosapp/Tests/BudgetFixtures"
WRITE = sys.argv[1:] == ["--write"]
assert WRITE or not sys.argv[1:]

with tempfile.TemporaryDirectory() as d:
    d = Path(d)
    entry = {"startedDateTime": "2026-01-01T00:00:00Z", "time": 100,
             "request": {"method": "GET", "url": "https://budget-private-canary.invalid/x"},
             "response": {"status": 503, "bodySize": 100, "headersSize": 20},
             "timings": {"wait": 50}}
    har = d / "input.har"
    for name, entries, limits, code in [
        ("equal", [entry], [1, 1, 120], 0), ("over", [entry], [0, 0, 120], 1),
        ("zero", [], [0, 0, None], 0),
        ("missing", [dict(entry, response={"status": 200})], [1, None, 120], 2),
    ]:
        har.write_text(json.dumps({"log": {"version": "1.2", "entries": entries}}))
        out = d / (name + ".json")
        args = [sys.executable, "-B", "-m", "wirescope", "budget", str(har), "--summary-json", "-o", str(out)]
        for flag, limit in zip(("--max-requests", "--max-http-errors", "--max-transfer"), limits):
            if limit is not None:
                args.extend((flag, str(limit)))
        proc = subprocess.run(args, cwd=ROOT, capture_output=True,
                              env={**os.environ, "HOME": str(d), "PYTHONNOUSERSITE": "1"})
        assert proc.returncode == code, (name, proc.returncode, proc.stderr)
        if code == 2:
            assert not proc.stdout and not out.exists()
        else:
            assert json.loads(proc.stdout) == json.loads(out.read_bytes())
            assert b"private-canary" not in out.read_bytes() and bytes(d) not in out.read_bytes()
            # Compact sorted golden retains every producer name, value and numeric spelling.
            golden = (json.dumps(json.loads(out.read_bytes()), sort_keys=True, separators=(",", ":")) + "\n").encode()
            if WRITE:
                (FIX / out.name).write_bytes(golden)
            assert (FIX / out.name).read_bytes() == golden
        print(name, "exit", code, "receipt", out.exists())
