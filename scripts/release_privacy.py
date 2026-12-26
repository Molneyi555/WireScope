#!/usr/bin/env python3
"""Check names, modes and staged bytes of an explicitly reviewed source tree.

No working-tree evidence is opened. Results contain only (path, rule) pairs,
never credential values. This gate complements, not replaces, owner review.
"""

import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
from typing import Any, Dict, Iterable, List

ALLOW_FILE = "packaging/release/source-paths.txt"
BINARY_FILE = "packaging/release/binary-digests.txt"
EVIDENCE_SUFFIXES = (
    ".wsdb",
    ".sqlite",
    ".sqlite3",
    ".db",
    ".pcap",
    ".pcapng",
    ".har",
    ".jsonl",
    ".ndjson",
    ".qlog",
    ".netlog",
    ".html",
    ".zip",
    ".gz",
    ".tgz",
    ".tar",
    ".7z",
    ".dmg",
    ".p12",
    ".pfx",
    ".key",
    ".pem",
    ".mobileprovision",
    ".ipa",
    ".dmp",
    ".core",
    ".log",
)
ENV_TEMPLATES = {".env.example", ".env.template", ".env.sample"}
PRIVATE_NAMES = {".wirescope.json", ".netrc", ".npmrc", ".pypirc", "credentials", "id_rsa", "id_ed25519"}
PRIVATE_DIRS = {".ssh", ".aws", ".kube", ".git", ".venv", "deriveddata", "node_modules"}
CREDENTIAL_SIGNATURES = {
    "private-key": re.compile(rb"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----"),
    "github-token": re.compile(rb"\b(?:gh[pousr]_[A-Za-z0-9]{30,255}|github_pat_[A-Za-z0-9_]{40,255})\b"),
    "cloud-access-id": re.compile(rb"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
    "service-secret": re.compile(rb"\bsk-(?:(?:proj|svcacct)-)?[A-Za-z0-9_-]{32,255}\b"),
    "slack-token": re.compile(rb"\bxox[baprs]-[A-Za-z0-9-]{15,255}\b"),
}
MAX_SOURCE_FILE_BYTES = 16 * 1024 * 1024


def blocked_paths(paths: Iterable[str]) -> List[str]:
    result = []
    for path in paths:
        parsed = PurePosixPath(path)
        name = parsed.name.casefold()
        for suffix in ("-wal", "-shm", "-journal"):
            if name.endswith(suffix):
                name = name[: -len(suffix)]
                break
        if (
            not path
            or parsed.is_absolute()
            or ".." in parsed.parts
            or "\\" in path
            or any(ord(char) < 32 for char in path)
            or any(part.casefold() in PRIVATE_DIRS for part in parsed.parts)
            or name in PRIVATE_NAMES
            or name.endswith(EVIDENCE_SUFFIXES)
            or (name.startswith(".env") and name not in ENV_TEMPLATES)
        ):
            result.append(path)
    return sorted(set(result))


def secret_rules(content: bytes) -> List[str]:
    return sorted(name for name, signature in CREDENTIAL_SIGNATURES.items() if signature.search(content))


def _git(root: Path, *args: str) -> bytes:
    return subprocess.run(
        ["git", "--no-replace-objects", "-C", str(root), *args],
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ).stdout


def inspect_index(root: Path) -> Dict[str, Any]:
    index = {}
    issues: List[List[str]] = []
    for record in _git(root, "ls-files", "--stage", "-z").split(b"\0"):
        if not record:
            continue
        meta, raw = record.split(b"\t", 1)
        mode, oid, stage = meta.decode("ascii").split()
        path = raw.decode("utf-8")
        index[path] = oid
        if mode not in {"100644", "100755"} or stage != "0":
            issues.append([path, "not-regular-file"])
    issues.extend([path, "private-or-generated-path"] for path in blocked_paths(index))
    for control in (ALLOW_FILE, BINARY_FILE):
        if control not in index:
            issues.append([control, "missing-review-control"])
    # Do not open the contents of any flagged artifact or linked/unstaged file.
    if not issues:

        def blob(path: str) -> bytes:
            size = int(_git(root, "cat-file", "-s", index[path]))
            if size > MAX_SOURCE_FILE_BYTES:
                raise ValueError(f"{path}: source-file-size-limit")
            return _git(root, "cat-file", "blob", index[path])

        allow = set(blob(ALLOW_FILE).decode("utf-8").splitlines())
        binary = {}
        for line in blob(BINARY_FILE).decode("utf-8").splitlines():
            if line:
                digest, path = line.split("  ", 1)
                if not re.fullmatch(r"[a-f0-9]{64}", digest):
                    raise ValueError("invalid signature in binary digest list")
                binary[path] = digest
        issues.extend([path, "not-in-source-allowlist"] for path in sorted(set(index) - allow))
        issues.extend([path, "reviewed-path-missing"] for path in sorted(allow - set(index)))
        issues.extend([path, "binary-path-missing"] for path in sorted(set(binary) - set(index)))
        for path in sorted(set(index) & allow):
            data = blob(path)
            if path in binary:
                if hashlib.sha256(data).hexdigest() != binary[path]:
                    issues.append([path, "binary-digest-changed"])
            else:
                try:
                    data.decode("utf-8")
                    if b"\0" in data:
                        issues.append([path, "unreviewed-binary"])
                except UnicodeDecodeError:
                    issues.append([path, "unreviewed-binary"])
            issues.extend([path, code] for code in secret_rules(data))
    return {"tracked_files": len(index), "issues": sorted(issues), "passed": not issues}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    try:
        result = inspect_index(Path("."))
    except (OSError, ValueError, subprocess.CalledProcessError):
        print("Release gate unavailable: index or review controls cannot be validated.", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(result, indent=2))
    elif not result["passed"]:
        for path, code in result["issues"]:
            print(f"{path!r}: {code}", file=sys.stderr)
    else:
        print(f"Release gate passed: {result['tracked_files']} staged files. Owner review still required.")
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
