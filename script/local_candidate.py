#!/usr/bin/env python3
"""Verify/copy a trusted ad-hoc local full app; never install or launch it."""
from __future__ import annotations

import argparse
from collections import deque
import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import secrets
import stat
import subprocess
import sys
from typing import Any, Callable, Dict, Optional, Tuple

if __package__:
    from .collect_engine_notices import verify_notices
else:
    from collect_engine_notices import verify_notices


BUNDLE_ID = "com.molneyi.WireScope.local"
APP_NAME = "WireScope.app"
RECEIPT_NAME = "copy-verification.json"
MAX_ENTRIES = 100_000
MAX_TREE_BYTES = 2 * 1024 * 1024 * 1024
MAX_FILE_BYTES = 1024 * 1024 * 1024
MAX_PATH_BYTES = 4096
MAX_RECEIPT_BYTES = 64 * 1024
DIR_FLAGS = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)


class CandidateError(ValueError):
    """Fixed diagnostic for candidate validation, never source contents."""


def require(condition: bool, message: str) -> None:
    if not condition:
        raise CandidateError(message)


def _path_parts(path: Path) -> Tuple[str, ...]:
    require(path.is_absolute() and ".." not in path.parts, "use a canonical absolute path")
    require(getattr(os, "O_NOFOLLOW", 0) != 0 and getattr(os, "O_DIRECTORY", 0) != 0,
            "safe directory traversal is unavailable")
    return path.parts[1:]


def _directory(path: Path) -> int:
    parts = _path_parts(path)
    fd = os.open("/", DIR_FLAGS)
    try:
        for part in parts:
            child = os.open(part, DIR_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = child
        return fd
    except BaseException:
        os.close(fd)
        raise


def _fingerprint(info: os.stat_result) -> tuple:
    return info.st_dev, info.st_ino, info.st_mode, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _safe_text(value: str) -> bool:
    return (len(value.encode("utf-8")) <= MAX_PATH_BYTES and
            not any(ord(ch) < 32 or ord(ch) == 127 for ch in value))


def _open_regular(parent: int, name: str) -> int:
    return os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)


def _read_file(path: Path, limit: int, *, private: bool = False) -> bytes:
    parent = _directory(path.parent)
    try:
        fd = _open_regular(parent, path.name)
    finally:
        os.close(parent)
    with os.fdopen(fd, "rb") as stream:
        initial = os.fstat(stream.fileno())
        require(stat.S_ISREG(initial.st_mode) and 1 <= initial.st_size <= limit,
                "metadata is not a bounded regular file")
        if private:
            require(initial.st_uid == os.geteuid() and stat.S_IMODE(initial.st_mode) == 0o600,
                    "copy receipt is not a private owner-only file")
        data = stream.read(limit + 1)
        require(len(data) == initial.st_size and _fingerprint(os.fstat(stream.fileno())) == _fingerprint(initial),
                "metadata changed while reading")
        return data


def _validate_links(entries: Dict[str, dict]) -> None:
    # Resolve using only the captured inventory. Never follow a link on the
    # filesystem or open its target. Process '..' after link expansion, as
    # POSIX does, so a link through another link cannot escape the app.
    for rel, record in entries.items():
        if record["kind"] != "link":
            continue
        pending = deque(rel.split("/")[:-1] + record["target"].split("/"))
        resolved: list[str] = []
        hops = 0
        while pending:
            part = pending.popleft()
            if part in ("", "."):
                continue
            if part == "..":
                require(bool(resolved), "bundle symbolic link escapes its root")
                resolved.pop()
                continue
            candidate = "/".join([*resolved, part])
            item = entries.get(candidate)
            if item is None:
                raise CandidateError("bundle symbolic link is dangling")
            if item["kind"] == "link":
                hops += 1
                require(hops <= 64, "bundle symbolic link cycle or excessive depth")
                pending.extendleft(reversed(item["target"].split("/")))
            else:
                require(not pending or item["kind"] == "directory",
                        "bundle symbolic link traverses a non-directory")
                resolved.append(part)
        require(bool(resolved), "bundle symbolic link points to its root")


def inventory(app: Path) -> Tuple[dict, Dict[str, dict]]:
    """Bounded byte/relative-path/type/mode digest, including internal links."""
    entries: Dict[str, dict] = {}
    counts = {"files": 0, "directories": 0, "links": 0, "bytes": 0}
    root = _directory(app)
    try:
        def scan(fd: int, prefix: str, depth: int) -> None:
            require(depth <= 128, "bundle directory depth exceeds limit")
            start = os.fstat(fd)
            with os.scandir(fd) as iterator:
                for entry in iterator:
                    name = entry.name
                    rel = prefix + name
                    require(_safe_text(rel) and len(entries) < MAX_ENTRIES,
                            "bundle path or entry count exceeds limit")
                    initial = os.stat(name, dir_fd=fd, follow_symlinks=False)
                    mode = stat.S_IMODE(initial.st_mode)
                    require(mode & 0o7000 == 0, "bundle contains privileged file mode")
                    record: dict = {"mode": mode}
                    if stat.S_ISDIR(initial.st_mode):
                        record["kind"] = "directory"
                        entries[rel] = record
                        counts["directories"] += 1
                        child = os.open(name, DIR_FLAGS, dir_fd=fd)
                        try:
                            require(_fingerprint(os.fstat(child)) == _fingerprint(initial),
                                    "bundle directory changed while opening")
                            scan(child, rel + "/", depth + 1)
                        finally:
                            os.close(child)
                    elif stat.S_ISREG(initial.st_mode):
                        require(initial.st_size <= MAX_FILE_BYTES and counts["bytes"] + initial.st_size <= MAX_TREE_BYTES,
                                "bundle file or total size exceeds limit")
                        file_fd = _open_regular(fd, name)
                        with os.fdopen(file_fd, "rb") as stream:
                            require(_fingerprint(os.fstat(stream.fileno())) == _fingerprint(initial),
                                    "bundle file changed while opening")
                            digest = hashlib.sha256()
                            count = 0
                            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                                count += len(chunk)
                                require(count <= initial.st_size, "bundle file grew while reading")
                                digest.update(chunk)
                            require(count == initial.st_size and
                                    _fingerprint(os.fstat(stream.fileno())) == _fingerprint(initial),
                                    "bundle file changed while reading")
                        record.update(kind="file", size=count, sha256=digest.hexdigest())
                        entries[rel] = record
                        counts["files"] += 1
                        counts["bytes"] += count
                    elif stat.S_ISLNK(initial.st_mode):
                        target = os.readlink(name, dir_fd=fd)
                        require(bool(target) and not target.startswith("/") and _safe_text(target),
                                "bundle symbolic link target is not a bounded relative path")
                        require(_fingerprint(os.stat(name, dir_fd=fd, follow_symlinks=False)) ==
                                _fingerprint(initial), "bundle symbolic link changed")
                        record.update(kind="link", target=target)
                        entries[rel] = record
                        counts["links"] += 1
                    else:
                        raise CandidateError("bundle contains special file")
            require(_fingerprint(os.fstat(fd)) == _fingerprint(start), "bundle directory changed during scan")

        root_info = os.fstat(root)
        root_mode = stat.S_IMODE(root_info.st_mode)
        require(root_mode & 0o7000 == 0, "bundle root contains privileged mode")
        scan(root, "", 0)
    finally:
        os.close(root)
    _validate_links(entries)
    digest = hashlib.sha256()
    digest.update(json.dumps({"root_mode": root_mode}, sort_keys=True).encode("utf-8") + b"\n")
    for path, record in sorted(entries.items()):
        digest.update(json.dumps({"path": path, **record}, sort_keys=True,
                                 ensure_ascii=True, separators=(",", ":")).encode("utf-8") + b"\n")
    return {"tree_sha256": digest.hexdigest(), "root_mode": root_mode, **counts}, entries


def _identity(app: Path, entries: Dict[str, dict]) -> dict:
    require(app.suffix.lower() == ".app", "expected a local full .app")
    info = plistlib.loads(_read_file(app / "Contents/Info.plist", 1024 * 1024))
    require(isinstance(info, dict) and info.get("CFBundleIdentifier") == BUNDLE_ID and
            info.get("CFBundleExecutable") == "WireScope" and info.get("CFBundlePackageType") == "APPL" and
            "CFBundleDocumentTypes" not in info and "UTExportedTypeDeclarations" not in info,
            "candidate is not the isolated local full app")
    marketing, build = info.get("CFBundleShortVersionString"), info.get("CFBundleVersion")
    require(isinstance(marketing, str) and re.fullmatch(r"[0-9]{1,6}(?:\.[0-9]{1,6}){1,2}", marketing) is not None
            and isinstance(build, str) and re.fullmatch(r"[0-9]{1,9}", build) is not None,
            "invalid candidate version")
    engine = "Contents/Resources/wirescope-engine"
    require(engine + "/REVIEW-ONLY.txt" not in entries, "review-only engine is not a full candidate")
    for executable in ("Contents/MacOS/WireScope", engine + "/wirescope-engine"):
        item = entries.get(executable, {})
        require(item.get("kind") == "file" and bool(item.get("mode", 0) & 0o100),
                "candidate executable missing")
    for directory in ("Contents", "Contents/Resources", engine, engine + "/Notices"):
        require(entries.get(directory, {}).get("kind") == "directory", "candidate resource directory missing")
    notices = verify_notices(app / engine / "Notices")
    return {"bundle_id": BUNDLE_ID, "marketing_version": marketing, "build": build,
            "runtime_notices": notices["status"]}


def _mac_signature(app: Path) -> dict:
    require(sys.platform == "darwin", "native signature validation requires macOS")
    env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}
    for args in (["--verify", "--deep", "--strict"],
                 ["-d", "--verbose=4"]):
        result = subprocess.run(["/usr/bin/codesign", *args, str(app)], env=env,
                                stdin=subprocess.DEVNULL, capture_output=True, timeout=120)
        require(result.returncode == 0, "candidate code signature verification failed")
    fields = result.stderr.decode("utf-8", errors="replace").splitlines()
    hashes = sorted(set(line.split("=", 1)[1] for line in fields if line.startswith("CDHash=")))
    require("Identifier=" + BUNDLE_ID in fields and "Signature=adhoc" in fields and
            "TeamIdentifier=not set" in fields and bool(hashes) and
            all(re.fullmatch(r"[a-fA-F0-9]{40}", value) for value in hashes),
            "candidate does not have the expected local ad-hoc signature")
    return {"kind": "macos-local-ad-hoc", "cdhashes": hashes, "strict_deep_verified": True}


def inspect_candidate(app: Path, signature_probe: Callable[[Path], dict] = _mac_signature) -> dict:
    tree, entries = inventory(app)
    identity = _identity(app, entries)
    signature = signature_probe(app)
    after, _ = inventory(app)
    require(after == tree, "candidate changed while verifying")
    return {"identity": identity, "inventory": tree, "signature": signature}


def _copy_mac(source: Path, destination: Path) -> None:
    require(sys.platform == "darwin", "native copy verification requires macOS")
    result = subprocess.run(["/usr/bin/ditto", str(source), str(destination)],
                            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
                            stdin=subprocess.DEVNULL, capture_output=True, timeout=180)
    require(result.returncode == 0, "candidate copy failed")


def _dir_token(info: os.stat_result) -> tuple:
    # Creation changes directory timestamps, so use identity and access bits.
    return info.st_dev, info.st_ino, info.st_uid, stat.S_IMODE(info.st_mode)


def _path_token(directory: Path) -> tuple:
    fd = _directory(directory)
    try:
        return _dir_token(os.fstat(fd))
    finally:
        os.close(fd)


def _check_destination(folder: Path, parent_token: tuple, folder_token: tuple) -> int:
    parent = _directory(folder.parent)
    try:
        require(_dir_token(os.fstat(parent)) == parent_token,
                "destination parent changed during copy")
        fd = os.open(folder.name, DIR_FLAGS, dir_fd=parent)
        try:
            require(_dir_token(os.fstat(fd)) == folder_token,
                    "fresh candidate folder changed during copy")
        except BaseException:
            os.close(fd)
            raise
        return fd
    finally:
        os.close(parent)


def _exclude_source_ancestor(parent_fd: int, source_token: tuple) -> None:
    # POSIX spelling is not identity on case-insensitive macOS volumes or
    # aliased Data-volume paths. Check the directory already opened, then its
    # actual ancestors, before mkdir/ditto can modify the selected bundle.
    current = os.dup(parent_fd)
    try:
        for _ in range(512):
            here = _dir_token(os.fstat(current))[:2]
            require(here != source_token[:2], "destination cannot be inside source bundle")
            above = os.open("..", DIR_FLAGS, dir_fd=current)
            os.close(current)
            current = above
            if _dir_token(os.fstat(current))[:2] == here:
                return
        raise CandidateError("destination ancestry exceeds verification limit")
    finally:
        os.close(current)


def _new_folder(parent: Path, source: Path, source_token: tuple) -> Tuple[Path, tuple, tuple]:
    # Also refuse case variants and Data-volume spellings of Applications
    # (macOS volumes are commonly case-insensitive).
    require(not any(part.casefold() == "applications" for part in parent.parts),
            "copy-only mode refuses Applications folders")
    require(parent != source and source not in parent.parents, "destination cannot be inside source bundle")
    fd = _directory(parent)
    try:
        info = os.fstat(fd)
        # ditto receives paths. Do not copy into a parent that a different
        # UID can normally rename entries in, or that isn't ours to protect.
        # This is not a comprehensive ACL/hostile-same-UID guarantee.
        require(info.st_uid == os.geteuid() and not (stat.S_IMODE(info.st_mode) & 0o022),
                "destination parent must be owned by this user and not shared-writable")
        _exclude_source_ancestor(fd, source_token)
        require(not any(part.casefold().endswith(".app") for part in parent.parts),
                "destination cannot be inside another app bundle")
        parent_token = _dir_token(info)
        for _attempt in range(10):
            name = "WireScope-Local-" + secrets.token_hex(8)
            try:
                os.mkdir(name, 0o700, dir_fd=fd)
            except FileExistsError:
                continue
            folder = parent / name
            created = os.open(name, DIR_FLAGS, dir_fd=fd)
            try:
                child = os.fstat(created)
                require(child.st_uid == os.geteuid() and stat.S_IMODE(child.st_mode) == 0o700,
                        "fresh candidate folder is not private")
                folder_token = _dir_token(child)
            finally:
                os.close(created)
            # Check through the same absolute path the macOS copier uses,
            # also retaining inode identity for subsequent verification.
            confirmed = _check_destination(folder, parent_token, folder_token)
            os.close(confirmed)
            return folder, parent_token, folder_token
        raise CandidateError("could not create a fresh candidate folder")
    finally:
        os.close(fd)


def _receipt(evidence: dict) -> dict:
    return {"schema_version": 1, "format": "wirescope-local-copy-verification",
            "result": "copy-matches-selected-source", "evidence": evidence,
            "installation_performed": False, "gui_launched": False,
            "runtime_exercised": False, "notarization_checked": False,
            "distribution_clearance": False}


def copy_candidate(source: Path, parent: Path, signature_probe: Callable[[Path], dict] = _mac_signature,
                   copier: Callable[[Path, Path], None] = _copy_mac) -> Tuple[Path, dict]:
    # The source candidate is always checked before touching the destination.
    source_token = _path_token(source)
    before = inspect_candidate(source, signature_probe)
    require(_path_token(source) == source_token, "selected source folder changed before copy")
    folder, parent_token, folder_token = _new_folder(parent, source, source_token)
    destination = folder / APP_NAME
    fd = _check_destination(folder, parent_token, folder_token)
    os.close(fd)
    require(not destination.exists() and not destination.is_symlink(), "fresh candidate destination occupied")
    require(_path_token(source) == source_token, "selected source folder changed before copy")
    copier(source, destination)
    fd = _check_destination(folder, parent_token, folder_token)
    os.close(fd)
    require(_path_token(source) == source_token, "selected source folder changed during copy")
    copied = inspect_candidate(destination, signature_probe)
    after = inspect_candidate(source, signature_probe)
    require(_path_token(source) == source_token and before == copied == after,
            "copied candidate differs from selected source")
    receipt = _receipt(copied)
    # No receipt exists until the complete verification passes. No paths or
    # user data are stored in the receipt. Existing files are never replaced.
    fd = _check_destination(folder, parent_token, folder_token)
    try:
        stream_fd = os.open(RECEIPT_NAME, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                            0o600, dir_fd=fd)
        with os.fdopen(stream_fd, "w", encoding="utf-8") as stream:
            json.dump(receipt, stream, indent=2, sort_keys=True)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
    finally:
        os.close(fd)
    return folder, receipt


def _unique_pairs(pairs: list) -> dict:
    result: dict = {}
    for key, value in pairs:
        require(key not in result, "copy receipt contains duplicate fields")
        result[key] = value
    return result


def _reject_constant(_value: str) -> None:
    raise CandidateError("copy receipt contains an invalid numeric constant")


def verify_copy(folder: Path, signature_probe: Callable[[Path], dict] = _mac_signature) -> dict:
    token = _path_token(folder)
    require(token[2:] == (os.geteuid(), 0o700), "copy folder is not a private owner-only directory")
    raw = json.loads(_read_file(folder / RECEIPT_NAME, MAX_RECEIPT_BYTES, private=True),
                     object_pairs_hook=_unique_pairs, parse_constant=_reject_constant)
    actual = _receipt(inspect_candidate(folder / APP_NAME, signature_probe))
    # Python equality treats True and 1 (and False and 0) as equal. Compare
    # canonical JSON types too, so a mutated receipt cannot masquerade as
    # the exact versioned contract.
    require(json.dumps(raw, sort_keys=True, separators=(",", ":"), allow_nan=False) ==
            json.dumps(actual, sort_keys=True, separators=(",", ":"), allow_nan=False),
            "copy no longer matches the verification receipt")
    require(_path_token(folder) == token, "copy folder changed while verifying")
    return actual


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    check = commands.add_parser("check", help="inspect a trusted .app without copying")
    check.add_argument("app", type=Path)
    copy = commands.add_parser("copy", help="copy into a fresh private folder")
    copy.add_argument("app", type=Path)
    copy.add_argument("--parent", type=Path, required=True)
    verify = commands.add_parser("verify-copy", help="recheck a previously verified copy")
    verify.add_argument("folder", type=Path)
    args = parser.parse_args()
    try:
        require(sys.platform == "darwin", "native signature validation requires macOS")
        if args.command == "check":
            result: Any = {"schema_version": 1, "evidence": inspect_candidate(args.app),
                           "installation_performed": False, "distribution_clearance": False}
        elif args.command == "copy":
            folder, result = copy_candidate(args.app, args.parent)
            print("Local verified copy: " + str(folder))
        else:
            result = verify_copy(args.folder)
    except CandidateError as exc:
        print("Local verification failed: " + str(exc), file=sys.stderr)
        return 2
    except Exception:
        print("Local verification failed: invalid, unavailable or changed candidate. "
              "A failed fresh folder is unverified; do not launch it.", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
