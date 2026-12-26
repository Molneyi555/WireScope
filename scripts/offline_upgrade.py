#!/usr/bin/env python3
"""Offline A -> B -> A compatibility rehearsal for two explicitly trusted WireScope wheels.

Each phase replaces the package in the SAME temporary environment. Only writes
invented files; no user environment, recordings, external services or backups.
A digest is an integrity pin, not a publisher signature or a malware sandbox.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys
import tempfile
import zipfile

if __package__:
    from .offline_wheel_smoke import GUARD, SmokeError, WHEEL_PATTERN, _run, require
else:
    from offline_wheel_smoke import GUARD, SmokeError, WHEEL_PATTERN, _run, require

MAX_WHEEL = 8 * 1024 * 1024
MAX_CONTENT = 32 * 1024 * 1024


def digest(data):
    return hashlib.sha256(data).hexdigest()


def stage(source, expected, directory):
    """Pin the bytes that pip will actually see, even if the input is replaced."""
    match = WHEEL_PATTERN.fullmatch(source.name)
    require(match is not None and re.fullmatch(r"[a-fA-F0-9]{64}", expected), "invalid wheel name or SHA-256 pin")
    fd = os.open(source, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        s = os.fstat(stream.fileno())
        require(stat.S_ISREG(s.st_mode) and 0 < s.st_size <= MAX_WHEEL, "invalid wheel type or size")
        data = stream.read(MAX_WHEEL + 1)
    require(len(data) == s.st_size and digest(data) == expected.lower(), "wheel does not match pin")
    directory.mkdir(mode=0o700)
    selected = directory / source.name
    with selected.open("xb") as f:
        f.write(data)
    installed = {}
    distinfo = "wirescope-" + match.group(1) + ".dist-info"
    with zipfile.ZipFile(selected) as wheel:
        entries = wheel.infolist()
        require(0 < len(entries) <= 1024 and sum(i.file_size for i in entries) <= MAX_CONTENT, "wheel exceeds inventory limits")
        seen = set()
        for i in entries:
            parts = i.orig_filename.split("/")
            require(i.orig_filename == i.filename and len(parts) >= 2 and parts[0] in {"wirescope", distinfo}
                    and all(re.fullmatch(r"[a-zA-Z0-9_+.!-]+", p) and p not in {".", ".."} for p in parts)
                    and i.filename not in seen and not stat.S_ISLNK(i.external_attr >> 16),
                    "unsupported wheel structure")
            seen.add(i.filename)
            if parts[0] == "wirescope":
                installed[str(PurePosixPath(*parts[1:]))] = digest(wheel.read(i))
    require("__init__.py" in installed, "missing wirescope package")
    return selected, match.group(1), installed


def compare_tree(folder, expected):
    require(folder.is_dir() and not folder.is_symlink(), "installed package missing or linked")
    actual = {}
    for p in folder.rglob("*"):
        require(not p.is_symlink(), "unexpected installed link")
        if not p.is_dir():
            require(p.is_file() and p.stat().st_size <= MAX_CONTENT, "unexpected installed file")
            actual[p.relative_to(folder).as_posix()] = digest(p.read_bytes())
    require(actual == expected, "installed package tree differs from the selected wheel")


def use_fixture(root, name, size, cli):
    source, db = root / (name + ".har"), root / (name + ".wsdb")
    source.write_text(json.dumps({"log": {"entries": [{
        "startedDateTime": "2026-03-04T00:00:00Z", "time": 25,
        "request": {"method": "GET", "url": "https://invented.invalid/"},
        "response": {"status": 200, "bodySize": size, "headersSize": 0}
    }]}}), encoding="utf-8")
    sha = digest(source.read_bytes())
    cli("session", "import", str(source), "-o", str(db), "--format", "har")
    require(digest(source.read_bytes()) == sha, "synthetic input changed")
    source.unlink()  # only this rehearsal's newly created fixture
    return db, digest(db.read_bytes()), sha, size


def read_back(fixture, cli):
    db, initial, sha, size = fixture
    verified = json.loads(cli("session", "verify", str(db), "--json"))
    show = json.loads(cli("session", "show", str(db), "--json"))
    s = show["sessions"][0]["summary"]
    require(verified["passed"] is True and show["counts"]["events"] == 1 and show["counts"]["artifacts"] == 1
            and s["artifact"]["sha256"] == sha and s["har_timing"]["request_span_ms"] == 25
            and s["har_timing"]["response_evidence"]["transfer_bytes"]["complete_total"] == size,
            "reopened synthetic session contract changed")
    require(digest(db.read_bytes()) == initial and not any(
        Path(str(db) + suffix).exists() for suffix in ("-wal", "-shm", "-journal")), "session state changed")


def rehearse(old, old_sha, new, new_sha):
    require(old_sha.lower() != new_sha.lower(), "upgrade requires different wheel bytes")
    with tempfile.TemporaryDirectory(prefix="wirescope-upgrade-") as tmp:
        root = Path(tmp)
        # Both wheels validated before creating the venv or running any package.
        a = stage(old, old_sha, root / "a")
        b = stage(new, new_sha, root / "b")
        home, cwd, guard, venv = [root / x for x in ("home", "empty", "guard", "venv")]
        for d in (home, cwd, guard):
            d.mkdir(mode=0o700)
        env = {"HOME": str(home), "PATH": os.defpath, "TMPDIR": str(root), "LC_ALL": "C",
               "PYTHONNOUSERSITE": "1", "PYTHONDONTWRITEBYTECODE": "1", "PIP_CONFIG_FILE": os.devnull,
               "PIP_NO_INDEX": "1", "PIP_DISABLE_PIP_VERSION_CHECK": "1"}
        _run([sys.executable, "-IB", "-m", "venv", str(venv)], "private venv", cwd, env)
        py, app = str(venv / "bin/python"), str(venv / "bin/wirescope")
        purelib = Path(_run([py, "-IB", "-c", "import sysconfig;print(sysconfig.get_path('purelib'))"],
                            "private purelib", cwd, env).strip()).resolve()
        require(purelib.is_relative_to(venv.resolve()), "unexpected virtual environment")
        (guard / "sitecustomize.py").write_text(GUARD, encoding="utf-8")
        ready, attempts = root / "ready", root / "attempts"
        guarded = dict(env, PYTHONPATH=str(guard), WIRESCOPE_SMOKE_READY=str(ready), WIRESCOPE_SMOKE_ATTEMPTS=str(attempts))

        def cli(*args):
            if ready.exists():
                ready.unlink()
            result = _run([app, *args], "guarded WireScope CLI", cwd, guarded)
            require(ready.exists() and not attempts.exists(), "missing or violated offline runtime guard")
            return result

        rows = []
        fixtures = []
        for phase, (wheel, version, expected) in (("initial", a), ("upgrade", b), ("rollback", a)):
            _run([py, "-IB", "-m", "pip", "--isolated", "install", "--no-input", "--no-index",
                  "--no-deps", "--no-cache-dir", "--no-compile", "--force-reinstall", str(wheel)],
                 "install exact selected wheel", cwd, env)
            require(cli("--version").strip() == "WireScope " + version, "installed CLI version mismatch")
            compare_tree(purelib / "wirescope", expected)
            if phase != "rollback":
                fixtures.append(use_fixture(cwd, phase, 0 if phase == "initial" else 29, cli))
            for fixture in fixtures:
                read_back(fixture, cli)
            rows.append({"phase": phase, "version": version, "matched_package_files": len(expected),
                         "read_only_synthetic_sessions": len(fixtures)})
        return {"schema_version": 1, "kind": "wirescope-offline-wheel-rehearsal", "previous_sha256": old_sha.lower(),
                "candidate_sha256": new_sha.lower(), "same_version": a[1] == b[1], "phases": rows,
                "result": "pass", "user_installation_changed": False, "native_bundle_checked": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("previous", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--previous-sha256", required=True)
    parser.add_argument("--candidate-sha256", required=True)
    args = parser.parse_args()
    try:
        result = rehearse(args.previous, args.previous_sha256, args.candidate, args.candidate_sha256)
    except (OSError, ValueError, KeyError, TypeError, zipfile.BadZipFile) as exc:
        print(json.dumps({"result": "fail", "error": str(exc) if isinstance(exc, SmokeError) else type(exc).__name__}), file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
