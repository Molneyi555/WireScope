"""Preserve local Python/build-tool licenses; not a distribution audit."""
from __future__ import annotations

import argparse
import hashlib
from importlib import metadata
import json
from pathlib import Path, PurePath
import platform
import re
import shutil
import sys
import sysconfig
from typing import Dict, List, Mapping

MAX_NOTICE_BYTES = 1024 * 1024
PACKAGE_NAMES = ("PyInstaller", "pyinstaller-hooks-contrib", "altgraph",
                 "macholib", "packaging", "setuptools")
SAFE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")


def publish_notices(destination: Path, *, python_version: str,
                    packages: Mapping[str, str], sources: Mapping[str, Path],
                    missing: List[str]) -> None:
    if destination.exists() or destination.is_symlink():
        raise FileExistsError("notice destination already exists")
    if len(sources) > 64:
        raise ValueError("too many notice files")
    contents: Dict[str, bytes] = {}
    for name, path in sorted(sources.items()):
        if not SAFE_NAME.fullmatch(name) or name == "runtime-notices.json":
            raise ValueError("invalid notice name")
        if path.is_symlink() or not path.is_file():
            raise ValueError("license source is not a regular non-linked file")
        with path.open("rb") as stream:
            value = stream.read(MAX_NOTICE_BYTES + 1)
        if not value or len(value) > MAX_NOTICE_BYTES:
            raise ValueError("license source is empty or too large")
        contents[name] = value
    destination.mkdir(mode=0o700, exist_ok=False)
    try:
        for name, value in contents.items():
            (destination / name).write_bytes(value)
        manifest = {
            "schema_version": 1,
            "status": "partial-inventory-not-distribution-clearance",
            "python": python_version,
            "build_packages": dict(sorted(packages.items())),
            "files": [{"name": name, "bytes": len(value), "sha256": hashlib.sha256(value).hexdigest()}
                      for name, value in contents.items()],
            "missing": sorted(missing),
            "limitations": [
                "Installed Python and build-tool notices are collected; build tools are not necessarily embedded.",
                "Additional embedded Python-runtime library licenses, distribution rights, and release review remain independent.",
            ],
        }
        (destination / "runtime-notices.json").write_text(json.dumps(manifest, indent=2) + "\n",
                                                           encoding="utf-8")
    except BaseException:
        shutil.rmtree(destination)
        raise


def verify_notices(directory: Path) -> dict:
    if directory.is_symlink() or not directory.is_dir():
        raise ValueError("invalid notice directory")
    manifest = directory / "runtime-notices.json"
    if manifest.is_symlink() or not manifest.is_file():
        raise ValueError("missing notice manifest")
    with manifest.open("rb") as stream:
        raw = stream.read(256 * 1024 + 1)
    if len(raw) > 256 * 1024:
        raise ValueError("notice manifest exceeds size limit")
    value = json.loads(raw)
    if (not isinstance(value, dict) or value.get("schema_version") != 1
            or value.get("status") != "partial-inventory-not-distribution-clearance"
            or not isinstance(value.get("files"), list) or len(value["files"]) > 64):
        raise ValueError("invalid notice manifest")
    expected = {"runtime-notices.json"}
    for record in value["files"]:
        if not isinstance(record, dict):
            raise ValueError("invalid notice record")
        name, size, digest = record.get("name"), record.get("bytes"), record.get("sha256")
        if (not isinstance(name, str) or not SAFE_NAME.fullmatch(name) or name in expected
                or type(size) is not int or not 1 <= size <= MAX_NOTICE_BYTES
                or not isinstance(digest, str) or not re.fullmatch(r"[a-f0-9]{64}", digest)):
            raise ValueError("invalid notice identity, length or hash")
        path = directory / name
        if path.is_symlink() or not path.is_file():
            raise ValueError("notice is missing or linked")
        with path.open("rb") as stream:
            content = stream.read(size + 1)
        if len(content) != size or hashlib.sha256(content).hexdigest() != digest:
            raise ValueError("notice integrity mismatch")
        expected.add(name)
    if {p.name for p in directory.iterdir()} != expected:
        raise ValueError("unexpected notice files")
    return value


def license_record_path(file: PurePath) -> bool:
    parts = file.parts
    if (file.is_absolute() or len(parts) < 2 or len(parts) > 4
            or not parts[0].endswith(".dist-info")
            or any(not SAFE_NAME.fullmatch(part) or part in (".", "..") for part in parts)):
        return False
    if len(parts) > 2 and parts[1] != "licenses":
        return False
    return re.fullmatch(r"(LICENSE|COPYING|NOTICE)(?:[._-][A-Za-z0-9_.-]+)?", file.name,
                        flags=re.IGNORECASE) is not None


def collect(destination: Path) -> None:
    sources: Dict[str, Path] = {}
    packages: Dict[str, str] = {}
    missing: List[str] = []
    stdlib = Path(sysconfig.get_path("stdlib"))
    license_candidates = (stdlib / "LICENSE.txt", Path(sys.base_prefix) / "LICENSE.txt",
                          Path(sys.base_prefix) / "LICENSE")
    python_license = next((p for p in license_candidates if p.is_file()), None)
    if python_license is None:
        missing.append("CPython-LICENSE")
    else:
        sources["CPython-LICENSE.txt"] = python_license
    for name in PACKAGE_NAMES:
        try:
            dist = metadata.distribution(name)
        except metadata.PackageNotFoundError:
            missing.append(name + "-distribution")
            continue
        packages[name] = dist.version
        added = False
        for file in sorted(dist.files or [], key=str):
            if not license_record_path(file):
                continue
            key = f"{name}-{file.name}"
            if key in sources or not SAFE_NAME.fullmatch(key):
                continue
            root = Path(dist.locate_file(file.parts[0]))
            local = root.joinpath(*file.parts[1:])
            if root.is_symlink() or not root.is_dir():
                continue
            if any(root.joinpath(*file.parts[1:i]).is_symlink() for i in range(2, len(file.parts) + 1)):
                continue
            if local.is_file() and local.resolve().is_relative_to(root.resolve()):
                sources[key] = local
                added = True
        if not added:
            missing.append(name + "-license")
    publish_notices(destination, python_version=platform.python_version(), packages=packages,
                    sources=sources, missing=missing)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path)
    parser.add_argument("--verify", action="store_true")
    args = parser.parse_args()
    if args.verify:
        verify_notices(args.destination)
    else:
        collect(args.destination)
        verify_notices(args.destination)
