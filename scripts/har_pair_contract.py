#!/usr/bin/env python3
"""Independent offline consumer gate for WireScope's v1 HAR comparison envelope."""
from __future__ import annotations

import argparse
from decimal import Decimal, InvalidOperation
import hashlib
import json
import math
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

METRICS = ("requests", "http_errors", "request_span_ms", "navigation_onload_ms",
           "response_body_bytes", "response_transfer_bytes")
BASES = ("har-components", "chromium-transfer-size", "mixed-or-unavailable")
MAX_JSON = 65536
MAX_WHEEL = 64 * 1024 * 1024


class ContractError(ValueError):
    """Diagnostics use only vocabulary owned by this checker."""


def need(ok, reason):
    if not ok:
        raise ContractError(reason)


def parse(data):
    need(len(data) <= MAX_JSON, "report-too-large")

    def mapping(pairs):
        obj = {}
        for key, value in pairs:
            need(key not in obj, "duplicate-key")
            obj[key] = value
        return obj

    def integer(s):
        need(len(s.lstrip("-")) <= 256, "integer-out-of-bounds")
        return int(s)

    def number(s):
        value = float(s)
        need(math.isfinite(value), "non-finite-number")
        need(value != 0.0 or Decimal(s).is_zero(), "numeric-underflow")
        return value

    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=mapping, parse_int=integer,
                          parse_float=number, parse_constant=number)
    except ContractError:
        raise
    except (UnicodeError, ValueError, RecursionError, OverflowError, InvalidOperation):
        raise ContractError("invalid-json") from None


def fields(obj, expected, label):
    need(type(obj) is dict and obj.keys() == set(expected), label + ":fields")


def validate(doc):
    fields(doc, ("kind", "schema_version", "workload", "transfer_basis", "metrics"), "report")
    need(type(doc["schema_version"]) is int and doc["schema_version"] == 1, "unsupported-version")
    need(doc["kind"] == "wirescope-sdk-har-comparison", "wrong-kind")
    need(doc["workload"] in ("caller-confirmed", "unconfirmed"), "workload")
    basis = doc["transfer_basis"]
    fields(basis, ("before", "after"), "transfer-basis")
    need(all(x in BASES for x in basis.values()), "unknown-transfer-basis")
    metrics = doc["metrics"]
    fields(metrics, METRICS, "metrics")
    states = {}
    for key in METRICS:
        row = metrics[key]
        fields(row, ("before", "after", "state", "delta"), key)
        a, b, d = (row[k] for k in ("before", "after", "delta"))
        for index, value in enumerate((a, b, d)):
            if value is None:
                continue
            numeric = type(value) is int or (key.endswith("_ms") and
                                             type(value) is float and math.isfinite(value))
            need(numeric, key + ":number-type")
            need(index == 2 or value >= 0, key + ":negative-endpoint")
        if key == "requests":
            need(a is not None and b is not None, "requests:missing-count")
        if a is None or b is None:
            state = "unavailable"
        elif doc["workload"] == "unconfirmed":
            state = "unconfirmed-workload"
        elif key == "response_transfer_bytes" and (basis["before"] != basis["after"]
                                                   or basis["before"] == "mixed-or-unavailable"):
            state = "incompatible-basis"
        else:
            state = "measured"
        need(state == row["state"], key + ":state")
        if state == "measured":
            need(d is not None and d == b - a, key + ":delta")
        else:
            need(d is None, key + ":delta-must-be-null")
        states[state] = states.get(state, 0) + 1
    for side in ("before", "after"):
        errors = metrics["http_errors"][side]
        need(errors is None or errors <= metrics["requests"][side], "http_errors:exceeds-requests")
        if basis[side] != "mixed-or-unavailable":
            need(metrics["requests"][side] > 0 and metrics["response_transfer_bytes"][side] is not None,
                 "transfer-basis:contradicts-evidence")
    return states


# This verifier does not import provider internals; it compares independently
# chosen scalar expectations against the public SDK from a user-pinned wheel.
def sample(variant):
    base = 2 ** 53
    entries = []
    descriptions = {
        "one": [(0, 7, 404, base, 3, None)],
        "two": [(1, 0, 200, base + 1, 3, None), (0, 8, 201, 0, 0, None)],
        "absent": [(0, None, 0, -1, -1, None)],
        "vendor": [(0, 5, 200, 21, 3, 60)],
        "mixed": [(0, 5, 200, 21, 3, 60), (0, 5, 404, 0, 2, None)],
    }
    for sec, ms, status, body, headers, vendor in descriptions[variant]:
        response = dict(status=status, bodySize=body, headersSize=headers)
        if vendor is not None:
            response["_transferSize"] = vendor
        entries.append({"startedDateTime": f"2024-01-01T00:00:0{sec}Z", "time": ms,
                        "request": {"method": "GET", "url": "https://contract-only.invalid/?private=fixture"},
                        "response": response})
    return {"log": {"entries": entries, "pages": [] if variant == "absent" else [
        {"id": "fixture", "pageTimings": {"onLoad": 0 if variant == "two" else 9}}]}}


CASE_MATRIX = (
    ("one", "two", True), ("one", "two", False), ("one", "absent", True),
    ("one", "absent", False), ("two", "vendor", True),
    ("mixed", "mixed", True), ("vendor", "vendor", True),
)


def verify_case(report, case):
    left, right, confirmed = case
    big = 2 ** 53
    expected = {
        "one": ("har-components", (1, 1, 7, 9, big, big + 3)),
        "two": ("har-components", (2, 0, 1000, 0, big + 1, big + 4)),
        "absent": ("mixed-or-unavailable", (1, None, None, None, None, None)),
        "vendor": ("chromium-transfer-size", (1, 0, 5, 9, 21, 60)),
        "mixed": ("mixed-or-unavailable", (2, 1, 5, 9, 21, 62)),
    }
    states = validate(report)
    need(report["workload"] == ("caller-confirmed" if confirmed else "unconfirmed"), "fixture:workload")
    for side, kind in (("before", left), ("after", right)):
        basis, values = expected[kind]
        need(report["transfer_basis"][side] == basis, "fixture:basis")
        for key, value in zip(METRICS, values):
            need(report["metrics"][key][side] == value, "fixture:" + key + ":" + side)
    return states


_CHILD = """
import json, os, sys
from pathlib import Path
archive = sys.argv[1]
seen = []
def guard(name, args):
    if name.startswith('socket.') or name in ('subprocess.Popen', 'sqlite3.connect',
            'os.posix_spawn', 'os.exec', 'os.system', 'os.fork', 'os.forkpty'):
        seen.append(1)
        raise RuntimeError('offline probe')
sys.addaudithook(guard)
sys.path.insert(0, archive)
from wirescope import sdk
if not sdk.__file__.startswith(archive + os.sep): raise RuntimeError('wrong provider')
matrix = json.loads(sys.argv[2])
for left, right, confirmed in matrix:
    kwargs = {'same_workload': True} if confirmed else {}
    print(json.dumps(sdk.compare_har_files(Path(left+'.har'), Path(right+'.har'), **kwargs),
                     allow_nan=False, separators=(',', ':')))
if seen: raise RuntimeError('offline probe')
"""


def probe(wheel, expected_hash):
    need(re.fullmatch(r"[a-fA-F0-9]{64}", expected_hash) is not None, "invalid-wheel-digest")
    need(wheel.is_file() and wheel.name.endswith(".whl"), "expected-trusted-wheel")
    with tempfile.TemporaryDirectory(prefix="ws-consumer-") as scratch:
        root = Path(scratch)
        archive = root / "provider.whl"
        with wheel.open("rb") as src:
            raw = src.read(MAX_WHEEL + 1)
        need(len(raw) <= MAX_WHEEL, "wheel-too-large")
        digest = hashlib.sha256(raw).hexdigest()
        need(digest == expected_hash.lower(), "wheel-digest-mismatch")
        archive.write_bytes(raw)
        del raw
        work = root / "fixtures"
        work.mkdir()
        home = root / "home"
        home.mkdir()
        for v in ("one", "two", "absent", "vendor", "mixed"):
            (work / (v + ".har")).write_text(json.dumps(sample(v)), encoding="utf-8")
        env = {"HOME": str(home), "PATH": os.defpath, "LC_ALL": "C", "TMPDIR": scratch}
        proc = subprocess.run([sys.executable, "-I", "-B", "-S", "-c", _CHILD, str(archive),
                               json.dumps(CASE_MATRIX)], capture_output=True, timeout=60, cwd=work,
                              stdin=subprocess.DEVNULL, env=env)
        need(proc.returncode == 0 and not proc.stderr, "provider-failed")
        lines = proc.stdout.splitlines()
        need(len(lines) == len(CASE_MATRIX), "fixture:count")
        states = {}
        for case, line in zip(CASE_MATRIX, lines):
            for state, count in verify_case(parse(line), case).items():
                states[state] = states.get(state, 0) + count
        return {"contract": "har-comparison-v1", "result": "pass", "fixture_pairs": len(lines),
                "metric_observations": sum(states.values()), "states": states, "wheel_sha256": digest,
                "python": ".".join(str(x) for x in sys.version_info[:3])}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("check", help="check one JSON report on stdin (64 KiB maximum)")
    wheel = sub.add_parser("probe", help="exercise a TRUSTED LOCAL pure Python WireScope wheel")
    wheel.add_argument("wheel", type=Path)
    wheel.add_argument("--sha256", required=True)
    args = parser.parse_args()
    try:
        if args.command == "check":
            states = validate(parse(sys.stdin.buffer.read(MAX_JSON + 1)))
            receipt = {"contract": "har-comparison-v1", "result": "pass", "states": states}
        else:
            receipt = probe(args.wheel, args.sha256)
    except ContractError as error:
        print("not conformant: " + str(error), file=sys.stderr)
        return 2
    except (OSError, OverflowError, subprocess.SubprocessError):
        print("verification unavailable", file=sys.stderr)
        return 2
    print(json.dumps(receipt, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
