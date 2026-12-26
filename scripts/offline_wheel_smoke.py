#!/usr/bin/env python3
"""Exercise a *trusted local* Python wheel, from outside the source checkout.

Does not download build tools or packages; venv/ensurepip must be present.
This is a regression check for our release candidates, NOT a malware sandbox.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
from typing import Any, Mapping, Optional, Sequence

SNAPSHOT_SHA = "e322e37b945bc66f6963ff43f6557bbf4aabd9b7bdd655e10c4d297fe0d38487"
WHEEL_PATTERN = re.compile(r"wirescope-([A-Za-z0-9.!+_]+)-py3-none-any\.whl")
GUARD = """import os, sys
def guard(event, args):
    if (event.startswith("socket.") or event in
            {"subprocess.Popen", "os.posix_spawn", "os.exec", "os.system", "os.fork", "os.forkpty"}):
        with open(os.environ["WIRESCOPE_SMOKE_ATTEMPTS"], "a") as out:
            out.write(event + "\\n")
        raise RuntimeError("offline wheel smoke: external operation disallowed")
sys.addaudithook(guard)
with open(os.environ["WIRESCOPE_SMOKE_READY"], "a") as out:
    out.write("ready\\n")
"""


class SmokeError(ValueError):
    pass


def require(condition: bool, message: str) -> None:
    if not condition:
        raise SmokeError(message)


def wheel_info(wheel: Path, expected_digest: Optional[str]) -> tuple[str, str]:
    match = WHEEL_PATTERN.fullmatch(wheel.name)
    require(match is not None, "expected one local wirescope-<version>-py3-none-any.whl")
    if expected_digest is not None:
        require(re.fullmatch(r"[a-fA-F0-9]{64}", expected_digest) is not None, "expected a 64-digit SHA-256")
    sha = hashlib.sha256()
    with wheel.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            sha.update(chunk)
    digest = sha.hexdigest()
    require(expected_digest is None or digest == expected_digest.lower(), "wheel SHA-256 does not match")
    assert match is not None
    return match.group(1), digest


def verify_demo(events: list, html: str) -> None:
    require(len(events) == 33, "synthetic demo must contain 33 records")
    canonical = json.dumps(events, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    require(hashlib.sha256(canonical).hexdigest() == SNAPSHOT_SHA, "synthetic snapshot-v1 digest changed")
    require("Synthetic demo (not real traffic)" in html, "HTML is missing its synthetic marker")
    require("demo-only-secret" not in html, "invented private query was exposed in share-safe HTML")


def verify_watch(report: Mapping[str, Any]) -> None:
    require(report.get("kind") == "wirescope-watch-report" and report.get("schema_version") == 2,
            "unexpected watch report schema")
    require(report["scope"].get("synthetic") is True and report["scope"].get("passive_only") is True,
            "watch replay must be synthetic and passive")
    expected = {"snapshots": 5, "unavailable_snapshots": 1, "opened": 2, "closed": 1,
                "changed": 1, "current_matches": 2}
    require(all(report["summary"].get(k) == v for k, v in expected.items()), "watch replay counts changed")


def verify_budget_summary(stdout: str, saved: str, *, max_requests: int = 8) -> None:
    require(len(stdout.encode("utf-8")) <= 8192 and len(saved.encode("utf-8")) <= 8192,
            "minimized budget summary exceeds its test bound")
    value = json.loads(stdout)
    require(value == json.loads(saved), "minimized budget stdout and file differ")
    require(max_requests in (7, 8), "reviewer oracle supports only its two fixed sample limits")
    passed = max_requests == 8
    request_check = {"policy": "max_requests", "metric": "requests", "label": "Requests",
                     "operator": "<=", "limit": max_requests, "actual": 8,
                     "overage": max(0, 8 - max_requests), "passed": passed}
    expected = {"schema_version": 1, "passed": passed, "checked": 2,
                "budgets": {"max_requests": max_requests, "max_page_span_ms": 2000},
                "metrics": {"requests": 8, "page_span_ms": 1625},
                "checks": [
                    {"policy": "max_page_span_ms", "metric": "page_span_ms", "label": "Request span",
                     "operator": "<=", "limit": 2000, "actual": 1625, "overage": 0, "passed": True},
                    request_check],
                "violations": [] if passed else [request_check],
                "source_type": "chrome-cdp", "mode": "minimized-budget-summary"}
    require(value == expected, "minimized budget values or field allowlist changed")


def _run(args: Sequence[str], label: str, cwd: Path, env: dict, *,
         expected_exit: int = 0, expected_stderr: Optional[str] = None) -> str:
    completed = subprocess.run(args, cwd=cwd, env=env, stdin=subprocess.DEVNULL, capture_output=True,
                               encoding="utf-8", errors="replace", timeout=120)
    if completed.returncode != expected_exit:
        # Keep child output and machine/user paths out of reports.
        raise SmokeError(f"{label} exited with status {completed.returncode}")
    if expected_stderr is not None:
        require(completed.stderr.strip() == expected_stderr, f"{label}: diagnostic contract changed")
    return completed.stdout


def exercise(wheel: Path, expected_digest: Optional[str] = None) -> dict:
    wheel = wheel.resolve(strict=True)
    version, digest = wheel_info(wheel, expected_digest)
    with tempfile.TemporaryDirectory(prefix="wirescope-wheel-review-") as scratch:
        root = Path(scratch)
        home, cwd, tmp, guard, venv = (root / s for s in ("home", "empty-cwd", "tmp", "guard", "venv"))
        for directory in (home, cwd, tmp, guard):
            directory.mkdir(mode=0o700)
        env = {"HOME": str(home), "PATH": os.defpath, "TMPDIR": str(tmp), "LC_ALL": "C",
               "PYTHONUTF8": "1", "PYTHONDONTWRITEBYTECODE": "1", "PYTHONNOUSERSITE": "1",
               "XDG_CONFIG_HOME": str(home / "config"), "XDG_CACHE_HOME": str(home / "cache"),
               "XDG_DATA_HOME": str(home / "data"), "PIP_CONFIG_FILE": os.devnull,
               "PIP_DISABLE_PIP_VERSION_CHECK": "1", "PIP_NO_INDEX": "1"}
        _run([sys.executable, "-I", "-m", "venv", str(venv)], "venv/ensurepip", cwd, env)
        bin_dir = venv / "bin"
        py, app, alias = (str(bin_dir / key) for key in ("python", "wirescope", "wscope"))
        _run([py, "-I", "-m", "pip", "--isolated", "--disable-pip-version-check", "install", "--no-input",
              "--no-index", "--no-deps", "--no-cache-dir", str(wheel)], "offline wheel install", cwd, env)
        probe = ("import importlib.metadata as m, json, pathlib, sysconfig, wirescope as w; "
                 "from wirescope.public_suffix import registrable_domain as dom; "
                 "print(json.dumps([m.version('wirescope'), w.__version__, "
                 "pathlib.Path(w.__file__).resolve().is_relative_to(pathlib.Path(sysconfig.get_path('purelib')).resolve()), "
                 "dom('images.project.github.io')]))")
        actual = json.loads(_run([py, "-I", "-c", probe], "installed package/PSL probe", cwd, env))
        require(actual == [version, version, True, "project.github.io"], "version, installed path or bundled PSL mismatch")

        (guard / "sitecustomize.py").write_text(GUARD, encoding="utf-8")
        ready, attempts = root / "ready", root / "attempts"
        guarded = dict(env, PYTHONPATH=str(guard), PATH=str(bin_dir),
                       WIRESCOPE_SMOKE_READY=str(ready), WIRESCOPE_SMOKE_ATTEMPTS=str(attempts))

        def cli(args: list, label: str, *, expected_exit: int = 0,
                expected_stderr: Optional[str] = None) -> str:
            if ready.exists():
                ready.unlink()
            value = _run(args, label, cwd, guarded, expected_exit=expected_exit,
                         expected_stderr=expected_stderr)
            require(ready.is_file(), f"{label}: audit hook was not loaded")
            require(not attempts.exists(), f"{label}: unexpected socket or child-process operation")
            return value

        require(cli([app, "--version"], "version").strip() == f"WireScope {version}", "wrong CLI version")
        require("usage:" in cli([alias, "--help"], "alias help").lower(), "console alias missing help")
        cli([app, "demo", "--format", "jsonl", "-o", "invented.jsonl"], "synthetic JSONL")
        cli([app, "demo", "-o", "report.html"], "synthetic HTML")
        events = [json.loads(line) for line in (cwd / "invented.jsonl").read_text(encoding="utf-8").splitlines()]
        verify_demo(events, (cwd / "report.html").read_text(encoding="utf-8"))
        report = json.loads(cli([app, "watch", "--demo", "--process", "Browser", "--process", "Editor",
                                 "--protocol", "TCP", "--port", "443", "--json"], "filtered synthetic watch"))
        verify_watch(report)
        budget_stdout = cli([app, "budget", "invented.jsonl", "--max-requests", "8",
                             "--max-page-span", "2000", "--summary-json", "-o",
                             "budget-summary.json"], "minimized synthetic budget")
        verify_budget_summary(budget_stdout, (cwd / "budget-summary.json").read_text(encoding="utf-8"))
        (cwd / "policy-v1.json").write_text(json.dumps({"schema_version": 1,
            "budgets": {"max_requests": 8, "max_page_span_ms": 2000}}), encoding="utf-8")
        versioned = cli([app, "budget", "invented.jsonl", "--policy", "policy-v1.json",
                         "--summary-json", "-o", "policy-v1-summary.json"], "versioned synthetic policy")
        require(json.loads(versioned) == json.loads(budget_stdout), "versioned policy changed budget semantics")
        verify_budget_summary(versioned, (cwd / "policy-v1-summary.json").read_text(encoding="utf-8"))
        violation = cli([app, "budget", "invented.jsonl", "--max-requests", "7",
                         "--max-page-span", "2000", "--summary-json", "-o",
                         "budget-violation.json"], "minimized synthetic violation", expected_exit=1)
        verify_budget_summary(violation, (cwd / "budget-violation.json").read_text(encoding="utf-8"),
                              max_requests=7)
        unavailable_diagnostic = ("wirescope: budget summary unavailable: invalid input, policy, output "
                                  "or missing metric; use private budget mode for details")
        unknown = cli([app, "budget", "invented.jsonl", "--max-navigation-onload", "1000",
                       "--summary-json", "-o", "budget-unknown.json"], "unavailable synthetic metric",
                      expected_exit=2, expected_stderr=unavailable_diagnostic)
        require(not unknown.strip() and not (cwd / "budget-unknown.json").exists(),
                "unavailable metric produced a misleading report")
        (cwd / "invalid-invented.jsonl").write_text("{invalid-private-marker\n", encoding="utf-8")
        invalid = cli([app, "budget", "invalid-invented.jsonl", "--max-requests", "8",
                       "--summary-json", "-o", "budget-invalid.json"], "invalid synthetic input",
                      expected_exit=2, expected_stderr=unavailable_diagnostic)
        require(not invalid.strip() and not (cwd / "budget-invalid.json").exists(),
                "invalid input produced a misleading report")
        (cwd / "policy-v2.json").write_text(json.dumps({"schema_version": 2,
            "budgets": {"max_requests": 8}}), encoding="utf-8")
        bad_policy = cli([app, "budget", "invented.jsonl", "--policy", "policy-v2.json",
                          "--max-requests", "8", "--summary-json", "-o", "policy-v2-summary.json"],
                         "unsupported policy schema", expected_exit=2, expected_stderr=unavailable_diagnostic)
        require(not bad_policy.strip() and not (cwd / "policy-v2-summary.json").exists(),
                "unsupported policy schema produced a misleading report")
        # A consumer imports the installed SDK from the empty working
        # directory, with the same audit hook as the console commands.
        entry = {"startedDateTime": "2026-01-01T00:00:00Z", "time": 100,
                 "request": {"method": "GET", "url": "https://sdk-private-canary.invalid/path"},
                 "response": {"status": 200, "bodySize": 100, "headersSize": 20},
                 "timings": {"wait": 75}}
        (cwd / "sdk-invented.har").write_text(json.dumps({"log": {"version": "1.2", "entries": [entry]}}),
                                               encoding="utf-8")
        entry["response"] = {"status": 200, "bodySize": -1, "headersSize": -1}
        (cwd / "sdk-unknown.har").write_text(json.dumps({"log": {"version": "1.2", "entries": [entry]}}),
                                              encoding="utf-8")
        sdk_probe = (
            "import json; from wirescope.sdk import review_har, SDK_SCHEMA_VERSION; "
            "p=review_har('sdk-invented.har',budgets={'max_requests':100}); "
            "u=review_har('sdk-unknown.har',budgets={'max_transfer_bytes':10**9}); "
            "assert p['kind']=='wirescope-sdk-har-review'; "
            "assert 'sdk-private-canary' not in json.dumps([p,u]); "
            "assert 'sdk-invented.har' not in json.dumps(p); "
            "print(json.dumps({'schema_version':SDK_SCHEMA_VERSION,"
            "'pass_requests':p['metrics']['requests'],'pass':p['budget']['state']=='pass',"
            "'unknown_transfer':u['budget']['state']=='unknown'}))"
        )
        sdk = json.loads(cli([py, "-c", sdk_probe], "installed read-only SDK"))
        require(sdk == {"schema_version": 1, "pass_requests": 1, "pass": True, "unknown_transfer": True},
                "installed SDK result contract changed")
        pair_probe = """import json
from pathlib import Path
from wirescope.sdk import compare_har_files
def write(name, duration, body):
    Path(name).write_text(json.dumps({'log': {'entries': [
        {'startedDateTime': '2026-01-02T00:00:00Z', 'time': duration,
         'request': {'method': 'GET', 'url': 'https://pair-canary.invalid/'},
         'response': {'status': 200, 'bodySize': body, 'headersSize': 4}}]}}))
write('pair-before.har', 20, 6)
write('pair-after.har', 40, 8)
before = Path('pair-before.har').read_bytes()
result = compare_har_files('pair-before.har', 'pair-after.har', same_workload=True)
assert result['metrics']['response_transfer_bytes'] == {'before': 10, 'after': 12, 'delta': 2, 'state': 'measured'}
assert result['metrics']['request_span_ms']['delta'] == 20
assert compare_har_files('pair-before.har', 'pair-after.har')['metrics']['requests']['delta'] is None
assert 'pair-canary' not in json.dumps(result) and 'pair-before' not in json.dumps(result)
assert Path('pair-before.har').read_bytes() == before
print(json.dumps({'schema_version': result['schema_version'], 'transfer_delta': 2, 'span_delta': 20, 'default_unknown': True}))
"""
        pair = json.loads(cli([py, "-c", pair_probe], "installed aggregate HAR pair SDK"))
        require(pair == {"schema_version": 1, "transfer_delta": 2, "span_delta": 20, "default_unknown": True},
                "installed HAR pair SDK contract changed")
        # Invent one classic Ethernet/IPv4/UDP record (documentation addresses,
        # empty UDP payload). A second record is deliberately too short for
        # Ethernet headers but is a complete physical capture record.
        ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 28, 1, 0, 64, 17, 0,
                         bytes((192, 0, 2, 1)), bytes((198, 51, 100, 2)))
        checksum = sum(struct.unpack("!10H", ip))
        checksum = (checksum & 0xFFFF) + (checksum >> 16)
        checksum = (checksum & 0xFFFF) + (checksum >> 16)
        ip = ip[:10] + struct.pack("!H", (~checksum) & 0xFFFF) + ip[12:]
        frame = bytes(12) + b"\x08\x00" + ip + struct.pack("!HHHH", 12345, 23456, 8, 0)
        fixed_header = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
        packets = b"".join(struct.pack("<IIII", 1767225600, 123456, len(row), len(row)) + row
                           for row in (frame, bytes(4)))
        (cwd / "invented.pcap").write_bytes(fixed_header + packets)
        pcap_probe = (
            "import json; from pathlib import Path; from wirescope.importers import get_importer; "
            "i=get_importer('pcap'); p=Path('invented.pcap'); v=i.validate(p); "
            "r=[x['event'] for x in i.stream_events(p)]; "
            "assert r[0]['source']['port']==12345 and r[0]['protocol']=='udp'; "
            "assert all(e['packet_owner'] is None and e['application'] is None for e in r); "
            "assert r[1]['pcap_decode_status']=='malformed-ethernet-header'; "
            "print(json.dumps({'records':v['records'],'decoded':len(r),"
            "'native':v['decoder']=='native-offline-metadata'}))"
        )
        pcap = json.loads(cli([py, "-c", pcap_probe], "installed native offline PCAP decoder"))
        require(pcap == {"records": 2, "decoded": 2, "native": True},
                "installed offline PCAP decoder contract changed")
        (cwd / "invented.pcapng").write_bytes(bytes.fromhex(
            "0a0d0d0a 1c000000 4d3c2b1a 01000000 ffffffffffffffff 1c000000 "
            "01000000 14000000 01000000 40000000 14000000 "
            "06000000 20000000 00000000 00000000 01000000 00000000 0e000000 20000000"))
        pcapng_probe = (
            "import json; from pathlib import Path; from wirescope.importers import get_importer; "
            "i=get_importer('pcap'); p=Path('invented.pcapng'); v=i.validate(p); "
            "e=next(i.stream_events(p))['event']; "
            "assert e['pcapng_interface_id']==0 and e['pcapng_block_index']==3; "
            "assert e['pcap_timestamp_ns']==1000 and e['pcap_decode_status']=='capture-truncated'; "
            "print(json.dumps({'records':v['records'],'container':v['container']}))"
        )
        pcapng = json.loads(cli([py, "-c", pcapng_probe], "installed native offline PCAPNG decoder"))
        require(pcapng == {"records": 1, "container": "pcapng-1.0"},
                "installed offline PCAPNG decoder contract changed")
        packet_sdk_probe = """import json
from wirescope.sdk import review_packet_file, SDKError
classic = review_packet_file('invented.pcap')
ng = review_packet_file('invented.pcapng')
assert classic['counts'] == {'declared': 2, 'decoded': 2, 'not_decoded': 0}
assert ng['counts'] == {'declared': 1, 'decoded': 1, 'not_decoded': 0}
assert ng['header_coverage']['capture_truncated_records'] == 1
assert ng['http_requests'] is None and ng['owning_processes'] is None
assert '192.0.2.1' not in json.dumps(classic) and 'invented.pcap' not in json.dumps(classic)
try:
    review_packet_file('invented.pcap', max_frames=1)
except SDKError as exc:
    assert exc.code == 'frame-limit'
else:
    raise AssertionError('limit did not reject')
print(json.dumps({'schema_version': ng['schema_version'], 'classic_records': 2, 'pcapng_records': 1, 'limit_checked': True}))
"""
        packet_sdk = json.loads(cli([py, "-c", packet_sdk_probe], "installed minimized packet SDK"))
        require(packet_sdk == {"schema_version": 1, "classic_records": 2, "pcapng_records": 1, "limit_checked": True},
                "installed packet SDK contract changed")
        sarif_probe = (
            "import json; from wirescope.findings_export import findings_to_sarif; "
            "m='invented-private-sarif-canary'; "
            "v=findings_to_sarif({'findings':[{'rule_id':m,'title':m,'severity':'warning',"
            "'evidence':[{'path':m}]}]}); "
            "assert m not in json.dumps(v); assert v['version']=='2.1.0'; "
            "r=v['runs'][0]['results']; assert len(r)==1 and 'locations' not in r[0]; "
            "print(json.dumps({'rule':r[0]['ruleId'],'level':r[0]['level']}))"
        )
        sarif = json.loads(cli([py, "-c", sarif_probe], "installed minimized SARIF projection"))
        require(sarif == {"rule": "wirescope.unmatched-local-finding", "level": "warning"},
                "installed SARIF privacy contract changed")
        _run([py, "-I", "-m", "pip", "--isolated", "--disable-pip-version-check", "uninstall", "-y", "wirescope"],
             "uninstall", cwd, env)
        require(not Path(app).exists() and not Path(alias).exists(), "uninstall left console scripts")
        require(_run([py, "-I", "-c", "import importlib.util; print(importlib.util.find_spec('wirescope'))"],
                     "uninstall verification", cwd, env).strip() == "None", "uninstall left importable package")
    return {"ok": True, "version": version, "wheel_sha256": digest, "installed_import_checked": True,
            "bundled_psl_checked": True, "snapshot_v1_records": len(events),
            "watch_synthetic_snapshots": report["summary"]["snapshots"], "watch_synthetic_gaps": 1,
            "guarded_cli_commands": 11, "guarded_python_probes": 6, "installed_sdk_checked": True, "installed_har_pair_sdk_checked": True, "installed_packet_sdk_checked": True,
            "installed_native_pcap_checked": True, "installed_native_pcapng_checked": True, "installed_minimized_sarif_checked": True,
            "minimized_budget_checked": True, "versioned_budget_policy_checked": True,
            "budget_exit_codes_checked": {"pass": 0, "violation": 1, "unavailable": 2, "invalid": 2},
            "uninstall_checked": True}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("wheel", type=Path)
    parser.add_argument("--sha256", help="optional SHA-256 obtained from a separate trusted source")
    args = parser.parse_args()
    try:
        result = exercise(args.wheel, args.sha256)
    except (OSError, ValueError, KeyError, TypeError, subprocess.TimeoutExpired) as exc:
        # Avoid paths/data from malformed artifacts; named checks give useful diagnostics.
        message = str(exc) if isinstance(exc, SmokeError) else type(exc).__name__
        print(json.dumps({"ok": False, "error": message}), file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
