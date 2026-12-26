"""Verify the bundled local engine on only invented data; never launch the GUI."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
# Use the same versioned synthetic oracles as the wheel gate.
sys.path.insert(0, str(ROOT))
from scripts.offline_wheel_smoke import SmokeError, require, verify_budget_summary, verify_demo, verify_watch  # noqa: E402
from script.review_engine import WATCH_ARGS  # noqa: E402


def verify_engine(engine: Path, *, review: bool, version: str, source_entry: bool = False) -> dict:
    engine = engine.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="wirescope-native-offline-smoke-") as tmp:
        root = Path(tmp)
        home, cwd, tmpdir = (root / part for part in ("home", "empty-cwd", "tmp"))
        for directory in (home, cwd, tmpdir):
            directory.mkdir(mode=0o700)
        env = {"HOME": str(home), "PATH": "/usr/bin:/bin", "TMPDIR": str(tmpdir),
               "LC_ALL": "C", "PYTHONDONTWRITEBYTECODE": "1", "PYTHONNOUSERSITE": "1",
               "XDG_CONFIG_HOME": str(home / "config"), "XDG_CACHE_HOME": str(home / "cache"),
               "XDG_DATA_HOME": str(home / "data")}

        def invoke(args: list, label: str, code: int = 0, forbidden_text: str = "") -> str:
            result = subprocess.run([str(engine), *args], env=env, cwd=cwd,
                                    capture_output=True, stdin=subprocess.DEVNULL,
                                    encoding="utf-8", errors="replace", timeout=120)
            require(result.returncode == code, f"{label} exited with status {result.returncode}")
            if forbidden_text:
                require(forbidden_text not in result.stdout and forbidden_text not in result.stderr,
                        f"{label}: private marker disclosed")
            return result.stdout

        require(invoke(["--version"], "version").strip() == f"WireScope {version}", "wrong engine version")
        require("usage:" in invoke(["--help"], "help").lower(), "missing entry point help")
        invoke(["demo", "--format", "jsonl", "-o", "invented.jsonl"], "synthetic JSONL")
        invoke(["demo", "-o", "invented.html"], "synthetic HTML")
        rows = [json.loads(line) for line in (cwd / "invented.jsonl").read_text(encoding="utf-8").splitlines()]
        verify_demo(rows, (cwd / "invented.html").read_text(encoding="utf-8"))
        report = json.loads(invoke(WATCH_ARGS, "synthetic watch"))
        verify_watch(report)
        # Exercise the bundled review HAR projection only on an invented
        # local file. No real selected recording is used during builds.
        fixture = cwd / "invented.har"
        canary = "review-only-private-marker"
        fixture.write_text(json.dumps({"log": {
            "pages": [{"pageTimings": {"onLoad": 300}}],
            "entries": [{
                "startedDateTime": "2026-01-01T00:00:00Z", "time": 250,
                "request": {"method": "GET", "url": f"https://{canary}.example.test/{canary}?token={canary}"},
                "response": {"status": 200, "bodySize": 70, "headersSize": 30,
                             "content": {"mimeType": "text/html", "text": canary}},
                "timings": {"wait": 75, "dns": 5, "connect": 20, "ssl": 15},
            }],
        }}), encoding="utf-8")
        output = invoke(["review-har", str(fixture.resolve())], "selected-HAR synthetic fixture",
                        forbidden_text=canary)
        require(canary not in output and str(fixture) not in output, "selected HAR canary leaked")
        projected = json.loads(output)
        require(projected.get("schema_version") == 1 and projected.get("source") == "selected-local-har"
                and projected.get("total_requests") == 1 and projected.get("status") == "complete",
                "selected HAR projection contract changed")
        require(projected["summary"] == {"requests": 1, "domains": 1, "transfer_bytes": 100,
                "page_span_ms": 250.0, "navigation_onload_ms": 300.0, "http_errors": 0,
                "cached": 0, "duplicate_requests": 0}, "selected HAR summary changed")
        require(projected["requests"] == [{"id": "Request 1", "domain": "Host 1",
                "resource_type": "Document", "offset_ms": 0.0, "duration_ms": 250.0,
                "waiting_ms": 75.0, "status": 200, "transfer_bytes": 100,
                "from_cache": None, "failed": False}], "selected HAR row changed")
        invalid = cwd / f"{canary}.har"
        invalid.write_text('{"log":{"entries":[{"request":{"url":"' + canary, encoding="utf-8")
        require(not invoke(["review-har", str(invalid.resolve())], "malformed HAR rejection",
                           code=2, forbidden_text=canary).strip(),
                "malformed selected HAR returned a result")
        candidate = cwd / "invented-candidate.har"
        later = json.loads(fixture.read_text(encoding="utf-8"))
        later["log"]["entries"][0]["time"] = 500
        later["log"]["entries"][0]["timings"]["wait"] = 325
        later["log"]["entries"][0]["response"]["bodySize"] = 100
        later["log"]["pages"][0]["pageTimings"]["onLoad"] = 550
        candidate.write_text(json.dumps(later), encoding="utf-8")
        output = invoke(["review-compare", str(fixture.resolve()), str(candidate.resolve())],
                        "selected-HAR comparison fixture", forbidden_text=canary)
        require(str(fixture) not in output and str(candidate) not in output,
                "selected HAR comparison path leaked")
        comparison = json.loads(output)
        require(comparison.get("schema_version") == 1
                and comparison.get("source") == "selected-local-har-comparison"
                and comparison.get("status") == "complete"
                and comparison.get("matched_pairs") == 1 and comparison.get("omitted_pairs") == 0,
                "selected HAR comparison coverage changed")
        pair = comparison["pairs"][0]
        require(pair["duration_ms"] == {"before": 250.0, "after": 500.0, "delta": 250.0}
                and pair["phase_ms"]["http_wait"] == {"before": 75.0, "after": 325.0, "delta": 250.0}
                and pair["phase_ms"]["dns"]["delta"] == pair["phase_ms"]["tls"]["delta"] == 0.0
                and pair["largest_observed_increase"] == ["http_wait"],
                "selected HAR comparison phase measurements changed")
        require(comparison["summary"]["transfer_bytes"] == {"before": 100, "after": 130, "delta": 30}
                and comparison["summary"]["navigation_onload_ms"] == {"before": 300.0, "after": 550.0, "delta": 250.0},
                "selected HAR comparison summary changed")
        require(not invoke(["review-compare", str(fixture.resolve()), str(invalid.resolve())],
                           "malformed HAR pair rejection", code=2, forbidden_text=canary).strip(),
                "malformed HAR pair returned a comparison")
        # Invalid argument lists must be rejected by the same restricted
        # entry, not passed to any unrestricted command parser.
        for arguments in (["review-har"], ["review-har", str(fixture.resolve()), "--extra"],
                          ["review-compare", str(fixture.resolve())],
                          ["review-compare", str(fixture.resolve()), str(candidate.resolve()), "--extra"]):
            require(not invoke(arguments, "invalid selected-file argument list", code=2,
                               forbidden_text=canary).strip(),
                    "invalid selected-file command returned a result")
        compare_checked = True
        har_checked = True
        packet_checked = policy_checked = baseline_checked = False
        if not review:
            # Literal independent PCAPNG example: one Ethernet record with
            # no captured bytes out of 14 reported bytes. It is not a capture.
            packet = cwd / "invented.pcapng"
            packet.write_bytes(bytes.fromhex(
                "0a0d0d0a 1c000000 4d3c2b1a 01000000 ffffffffffffffff 1c000000 "
                "01000000 14000000 01000000 40000000 14000000 "
                "06000000 20000000 00000000 00000000 01000000 00000000 0e000000 20000000"))
            packet_hash = hashlib.sha256(packet.read_bytes()).digest()
            db = cwd / "invented.wsdb"
            preview = json.loads(invoke(["session", "importers", "inspect", str(packet), "--format", "pcap"],
                                        "strict PCAPNG synthetic preview"))
            require(preview["status"] == "complete" and preview["creates_session"] is False
                    and preview["counts"] == {"declared": 1, "decoded": 1, "not_decoded": 0}
                    and preview["projection_evidence"]["container"] == "pcapng-1.0"
                    and preview["projection_evidence"]["capture_truncated_records"] == 1
                    and str(packet) not in json.dumps(preview) and not db.exists(),
                    "packet preview changed counts, leaked a path or created a session")
            invoke(["session", "import", str(packet), "-o", str(db), "--format", "pcap"],
                   "strict PCAPNG synthetic import")
            require(packet_hash == hashlib.sha256(packet.read_bytes()).digest(), "packet input changed")
            db_hash = hashlib.sha256(db.read_bytes()).digest()
            first = json.loads(invoke(["session", "verify", str(db), "--json"], "packet session verify"))
            require(first["passed"] and first["counts"]["events"] == 1, "packet event count or integrity changed")
            packet.unlink()  # remove only our invented fixture, not user data
            second = json.loads(invoke(["session", "verify", str(db), "--json"], "archived packet verify"))
            require(first == second and db_hash == hashlib.sha256(db.read_bytes()).digest(),
                    "archived packet session verification changed")
            packet_checked = True
            policy = cwd / "policy.json"
            policy.write_text(json.dumps({"schema_version": 1,
                "budgets": {"max_requests": 8, "max_page_span_ms": 2000}}), encoding="utf-8")
            budget = invoke(["budget", "invented.jsonl", "--policy", str(policy), "--summary-json",
                             "-o", "budget-summary.json"], "explicit v1 synthetic CI policy")
            verify_budget_summary(budget, (cwd / "budget-summary.json").read_text(encoding="utf-8"))
            policy.write_text(json.dumps({"schema_version": 999,
                "budgets": {"max_requests": 8}}), encoding="utf-8")
            rejected = invoke(["budget", "invented.jsonl", "--policy", str(policy), "--summary-json",
                               "-o", "rejected-summary.json"], "unsupported CI policy", code=2)
            require(not rejected.strip() and not (cwd / "rejected-summary.json").exists(),
                    "unsupported budget version produced a receipt")
            policy_checked = True
            # A response body subtotal is not a complete transfer total. Build
            # a local single-run absolute budget from our complete HAR and
            # prove that a generously bounded but incomplete HAR is unknown.
            partial = cwd / "invented-partial.har"
            incomplete = json.loads(fixture.read_text(encoding="utf-8"))
            incomplete["log"]["entries"][0]["response"].pop("headersSize")
            partial.write_text(json.dumps(incomplete), encoding="utf-8")
            reference_db, candidate_db = cwd / "reference.wsdb", cwd / "partial.wsdb"
            invoke(["session", "import", str(fixture), "-o", str(reference_db), "--format", "har"],
                   "complete transfer evidence")
            invoke(["session", "import", str(partial), "-o", str(candidate_db), "--format", "har"],
                   "incomplete transfer evidence")
            baseline = cwd / "synthetic.wsbaseline"
            invoke(["baseline", "build", str(reference_db), "--single-run", "--budget", "transfer_bytes=1000",
                    "-o", str(baseline)], "absolute synthetic transfer budget")
            full = json.loads(invoke(["baseline", "check", str(baseline), str(reference_db), "--json"],
                                    "complete baseline check"))
            missing = json.loads(invoke(["baseline", "check", str(baseline), str(candidate_db), "--json"],
                                       "unknown baseline check", code=2))
            require(full["state"] == "pass" and full["metrics"][0]["actual"] == 100
                    and missing["state"] == "unknown" and missing["metrics"][0]["actual"] is None,
                    "baseline accepted incomplete transfer or lost observed value")
            baseline_checked = True
        if review:
            # Unknown sentinel, not a sensor command. This tests that the
            # review wrapper rejects unsupported operations before CLI entry.
            invoke(["review-unsupported-sentinel"], "review rejection", code=2)
    return {"ok": True, "engine_kind": "python-full-source-test" if source_entry else ("local-source-review" if review else "frozen"),
            "version": version, "synthetic_jsonl_records": len(rows),
            "synthetic_watch_snapshots": report["summary"]["snapshots"],
            "synthetic_watch_gaps": report["summary"]["unavailable_snapshots"],
            "gui_launched": False, "live_commands_exercised": False,
            "review_har_synthetic_checked": har_checked,
            "review_compare_synthetic_checked": compare_checked,
            "native_pcapng_synthetic_checked": packet_checked,
            "native_pcapng_preview_synthetic_checked": packet_checked,
            "versioned_budget_policy_checked": policy_checked,
            "baseline_missing_transfer_checked": baseline_checked,
            "engine_entry_sha256": hashlib.sha256(engine.read_bytes()).hexdigest()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("engine", type=Path)
    parser.add_argument("--review", action="store_true")
    args = parser.parse_args()
    version = json.loads((ROOT / "packaging/release/version.json").read_text(encoding="utf-8"))["python"]
    try:
        result = verify_engine(args.engine, review=args.review, version=version)
    except (OSError, ValueError, TypeError, KeyError, subprocess.TimeoutExpired) as exc:
        # Keep child output and machine-specific paths out of the receipt.
        detail = str(exc) if isinstance(exc, SmokeError) else type(exc).__name__
        print(json.dumps({"ok": False, "error": detail}), file=sys.stderr)
        sys.exit(1)
    print(json.dumps(result, sort_keys=True))
