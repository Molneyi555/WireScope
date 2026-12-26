#!/usr/bin/env python3
"""Read Mach-O load commands in an explicitly selected, trusted local app.

This is a distribution-review inventory, not a license or deployability verdict.
The selected app is never launched, copied, modified or re-signed.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import subprocess
import sys

if __package__:
    from .local_candidate import CandidateError, inspect_candidate, inventory, require
else:
    from local_candidate import CandidateError, inspect_candidate, inventory, require

DYLIB_COMMANDS = {"LC_LOAD_DYLIB", "LC_LOAD_WEAK_DYLIB", "LC_REEXPORT_DYLIB",
                  "LC_LOAD_UPWARD_DYLIB", "LC_LAZY_LOAD_DYLIB"}
MAX_MACHO_FILES = 128
MAX_TOOL_OUTPUT = 4 * 1024 * 1024
ARM64_HEADER = bytes.fromhex("cffaedfe0c000001")
OTHER_MACHO_MAGICS = {bytes.fromhex(value) for value in (
    "feedface", "cefaedfe", "feedfacf", "cffaedfe", "cafebabe", "bebafeca", "cafebabf", "bfbafeca")}


def location(value: str) -> dict:
    if value.startswith(("/System/Library/", "/usr/lib/")) or value == "/usr/lib":
        return {"kind": "system", "reference": value}
    if value.startswith(("@rpath/", "@loader_path/", "@executable_path/")):
        return {"kind": "relative-load-token", "reference": value}
    # No absolute local filesystem paths in a receipt. A compiler search path
    # outside the system SDK is not automatically an actual runtime dependency.
    if value.startswith("/") and "/Developer/Toolchains/" in value:
        return {"kind": "developer-toolchain-path", "reference": None}
    return {"kind": "unresolved-non-system-reference", "reference": None}


def parse_load_commands(output: str) -> dict:
    if len(output) > MAX_TOOL_OUTPUT:
        raise CandidateError("Mach-O load command output exceeds the inventory bound")
    groups = re.split(r"(?m)^Load command [0-9]+\s*$", output)
    require(len(groups) > 1, "Mach-O load commands missing")
    dependencies, rpaths, install_names = [], [], []
    for group in groups[1:]:
        command = re.search(r"(?m)^\s*cmd (LC_[A-Z0-9_]+)\s*$", group)
        require(command is not None, "unrecognized Mach-O load command structure")
        kind = command.group(1)
        if kind not in DYLIB_COMMANDS | {"LC_RPATH", "LC_ID_DYLIB"}:
            continue
        label = "path" if kind == "LC_RPATH" else "name"
        target = re.search(r"(?m)^\s*" + label + r" ([^\r\n]+) \(offset [0-9]+\)\s*$", group)
        require(target is not None and 0 < len(target.group(1)) <= 4096,
                "invalid Mach-O library or search-path field")
        value = target.group(1)
        require(not any(ord(c) < 32 or ord(c) == 127 for c in value), "invalid Mach-O reference")
        entry = {"command": kind, **location(value)}
        if kind == "LC_RPATH":
            rpaths.append(entry)
        elif kind == "LC_ID_DYLIB":
            install_names.append(entry)
        else:
            version = re.search(r"(?m)^\s*current version ([0-9.]+)\s*$", group)
            entry["declared_current_version"] = version.group(1) if version else None
            dependencies.append(entry)
    return {"dependencies": dependencies, "search_paths": rpaths, "install_names": install_names}


def inspect_runtime(app: Path) -> dict:
    require(sys.platform == "darwin", "native load-command inventory requires macOS")
    evidence = inspect_candidate(app)
    before, entries = inventory(app)
    require(before == evidence["inventory"], "bundle changed before runtime inventory")
    objects = []
    for rel, item in sorted(entries.items()):
        if item["kind"] != "file":
            continue
        path = app / rel
        with path.open("rb") as stream:
            magic = stream.read(8)
        if magic[:4] not in OTHER_MACHO_MAGICS:
            continue
        require(magic == ARM64_HEADER, "only thin arm64 Mach-O is within this inventory scope")
        require(len(objects) < MAX_MACHO_FILES, "Mach-O file limit exceeded")
        result = subprocess.run(["/usr/bin/otool", "-l", str(path)],
                                env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
                                capture_output=True, stdin=subprocess.DEVNULL, timeout=30)
        require(result.returncode == 0 and len(result.stdout) <= MAX_TOOL_OUTPUT,
                "Mach-O load command inspection failed")
        parsed = parse_load_commands(result.stdout.decode("utf-8", errors="strict"))
        objects.append({"bundle_relative_file": rel, **parsed})
    require(bool(objects) and inventory(app)[0] == before, "bundle changed during runtime inventory")
    refs = [row for obj in objects for row in obj["dependencies"]]
    search = [row for obj in objects for row in obj["search_paths"]]
    return {"schema_version": 1, "kind": "wirescope-local-runtime-inventory",
            "tree_sha256": before["tree_sha256"], "architecture": "arm64",
            "objects": objects, "mach_o_count": len(objects),
            "non_system_dependency_reference_count": sum(x["kind"] != "system" for x in refs),
            "non_system_search_path_count": sum(x["kind"] != "system" for x in search),
            "distribution_clearance": False,
            "limitations": ["Only direct Mach-O load commands in this selected local bundle were inspected.",
                            "Relative references are not resolved; static libraries, Python archive modules and dlopen are outside scope.",
                            "Search paths do not prove that dependencies were loaded. No licenses, notarization or deployment claims."]}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("app", type=Path)
    args = parser.parse_args()
    try:
        result = inspect_runtime(args.app)
    except (CandidateError, OSError, UnicodeError, subprocess.TimeoutExpired):
        print(json.dumps({"ok": False, "error": "local runtime inventory failed"}), file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
