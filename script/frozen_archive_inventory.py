"""List aggregate evidence from a trusted local WireScope frozen build, without loading bytecode.

Supports only the pinned 3.12 / PyInstaller 6.17 one-dir layout. No marshal.loads,
zip member extraction, disassembly, imports from the candidate, or dynamic execution.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
from pathlib import Path
import re
import struct
import sys
import zipfile

if __package__:
    from .local_candidate import CandidateError, _read_file, inspect_candidate, require
    from .collect_engine_notices import verify_notices
else:
    from local_candidate import CandidateError, _read_file, inspect_candidate, require
    from collect_engine_notices import verify_notices

MAX_NAMES = 4096
MAX_INDEX = 1024 * 1024
MAX_ENGINE = 32 * 1024 * 1024
MAX_ZIP = 4 * 1024 * 1024
MAGIC = bytes.fromhex("4d45490c0b0a0b0e")
COOKIE = struct.Struct("!8sIIII64s")
ENTRY = struct.Struct("!IIIIBc")
NAME = re.compile(rb"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*")
BAD = "unsupported or invalid frozen archive index"


def project_names(names):
    """No free-form names in receipt. Stable digest describes the logical name set only."""
    items = sorted(names)
    require(len(items) <= MAX_NAMES and len(set(items)) == len(items), BAD)
    for name in items:
        require(0 < len(name) <= 255 and NAME.fullmatch(name) is not None, BAD)
    project = sum(n.split(b".")[0] in {b"wirescope", b"review_compare", b"review_engine",
                                      b"review_har", b"engine_entry"} for n in items)
    return {"count": len(items), "known_project_namespace_names": project,
            "other_names": len(items) - project,
            "sorted_names_sha256": hashlib.sha256(b"\n".join(items)).hexdigest()}


class Index:
    """Parser for just the flat list[(ASCII name, (int, int, int))] marshal subset.

    Do not use Python's general-purpose marshal reader on bytecode or archive data.
    Mutable object refs, nested arbitrary objects and code objects are not accepted.
    """
    def __init__(self, data):
        require(0 < len(data) <= MAX_INDEX, BAD)
        self.data = data
        self.pos = 0
        self.refs = []

    def take(self, n):
        require(0 <= n <= len(self.data) - self.pos, BAD)
        value = self.data[self.pos:self.pos + n]
        self.pos += n
        return value

    def i32(self):
        return int.from_bytes(self.take(4), "little", signed=True)

    def tag(self, allowed):
        value = self.take(1)[0]
        code = value & 127
        require(code in allowed, BAD)
        ref = None
        if value & 128:
            ref = len(self.refs)
            self.refs.append(None)
        return code, ref

    def sequence(self, count):
        self.tag(b")")
        require(self.take(1)[0] == count, BAD)

    def integer(self):
        code, ref = self.tag(b"ir")
        value = self.i32()
        if code == ord("r"):
            require(ref is None and 0 <= value < len(self.refs)
                    and type(self.refs[value]) is int, BAD)
            return self.refs[value]
        if ref is not None:
            self.refs[ref] = value
        return value

    def parse(self, payload_end):
        self.tag(b"[")
        count = self.i32()
        require(0 <= count <= MAX_NAMES, BAD)
        names = []
        end = 17
        for _ in range(count):
            self.sequence(2)
            self.tag(b"zZ")
            names.append(self.take(self.take(1)[0]))
            self.sequence(3)
            kind, offset, length = self.integer(), self.integer(), self.integer()
            require(kind in (0, 1, 3) and offset >= end and 0 <= length <= payload_end - offset, BAD)
            end = offset + length
        require(self.pos == len(self.data), BAD)
        return project_names(names)


def pyz_index(raw):
    require(17 <= len(raw) <= MAX_ENGINE and raw[:8] == b"PYZ\0\xcb\r\r\n", BAD)
    offset = int.from_bytes(raw[8:12], "big")
    require(17 <= offset < len(raw) and len(raw) - offset <= MAX_INDEX, BAD)
    return Index(raw[offset:]).parse(offset)


def engine_index(raw):
    require(0 < len(raw) <= MAX_ENGINE, BAD)
    cookie = raw.rfind(MAGIC)
    require(0 <= cookie <= len(raw) - COOKIE.size, BAD)
    _, length, toc, size, version, library = COOKIE.unpack_from(raw, cookie)
    start = cookie + COOKIE.size - length
    require(version == 312 and library.rstrip(b"\0") == b"libpython3.12.dylib"
            and start >= 0 and start + toc + size == cookie and 0 < size <= MAX_INDEX, BAD)
    pos = start + toc
    names, inner = [], None
    entries = 0
    while pos < cookie:
        require(entries < MAX_NAMES and cookie - pos >= ENTRY.size, BAD)
        entries += 1
        n, offset, packed, unpacked, compressed, code = ENTRY.unpack_from(raw, pos)
        require(ENTRY.size < n <= min(cookie - pos, 512) and offset + packed <= toc
                and compressed in (0, 1) and code in (b"m", b"s", b"M", b"z", b"o"), BAD)
        name = raw[pos + ENTRY.size:pos + n].rstrip(b"\0")
        pos += n
        if code in (b"m", b"M", b"s"):
            names.append(name)
        elif code == b"z":
            require(inner is None and name == b"PYZ.pyz" and not compressed and packed == unpacked, BAD)
            inner = pyz_index(raw[start + offset:start + offset + packed])
    require(inner is not None, BAD)
    return {"bootstrap_modules_and_scripts": project_names(names), "pyz_modules_and_packages": inner}


def base_index(raw):
    require(0 < len(raw) <= MAX_ZIP, BAD)
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        records = z.infolist()
        require(0 < len(records) <= MAX_NAMES, BAD)
        names = []
        for record in records:
            name = record.orig_filename.encode("ascii")
            require(name.endswith(b".pyc") and b"." not in name[:-4], BAD)
            module = name[:-4].replace(b"/", b".")
            if module.endswith(b".__init__"):
                module = module[:-9]
            names.append(module)
        return project_names(names)


def inspect(app):
    before = inspect_candidate(app)
    root = app / "Contents/Resources/wirescope-engine"
    notices = verify_notices(root / "Notices")
    require(notices.get("build_packages", {}).get("PyInstaller") == "6.17.0", BAD)
    result = engine_index(_read_file(root / "wirescope-engine", MAX_ENGINE))
    result["base_library_pyc_modules_and_packages"] = base_index(
        _read_file(root / "_internal/base_library.zip", MAX_ZIP))
    require(inspect_candidate(app) == before, "candidate changed during inspection")
    return {"schema_version": 1, "kind": "wirescope-local-frozen-index",
            "tree_sha256": before["inventory"]["tree_sha256"], "signature": before["signature"],
            "declared_pyinstaller": "6.17.0", "python_cookie_version": 312,
            "integrity_checked_notice_files": len(notices["files"]), "indexes": result,
            "distribution_clearance": False,
            "limitations": ["Names in indexes do not prove execution, origin, licenses or bytecode validity.",
                            "Static native dependencies, dynamically imported modules and obligations remain unverified.",
                            "Source package and bootstrap names can overlap between indexes; counts are separate."]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("app", type=Path, help="trusted local full app (absolute path)")
    try:
        result = inspect(parser.parse_args().app)
    except (CandidateError, ValueError, OSError, TypeError, zipfile.BadZipFile):
        print('{"ok":false,"error":"frozen archive inspection failed"}', file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
