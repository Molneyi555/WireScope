"""Inert table-of-contents fixtures. No module payload is executed or extracted."""
import hashlib
import io
import json
from pathlib import Path
import struct
import unittest
from unittest.mock import patch
import zipfile

ROOT = Path(__file__).resolve().parents[1]
AVAILABLE = (ROOT / "script/frozen_archive_inventory.py").is_file()
if AVAILABLE:
    from script import frozen_archive_inventory as fi


def integer(i):
    return b"i" + i.to_bytes(4, "little", signed=True)


def row(name, offset):
    return (b")\x02z" + bytes([len(name)]) + name + b")\x03" + integer(0)
            + integer(offset) + integer(1))


def inner(table, n=2):
    return b"PYZ\0\xcb\r\r\n" + (17 + n).to_bytes(4, "big") + bytes(5 + n) + table


def entry(offset, payload, kind, name):
    return fi.ENTRY.pack(fi.ENTRY.size + len(name) + 1, offset, len(payload),
                         len(payload), 0, kind) + name + b"\0"


def container(pyz):
    toc = entry(0, b"x", b"s", b"engine_entry") + entry(1, pyz, b"z", b"PYZ.pyz")
    body = b"x" + pyz
    return (b"prefix" + body + toc + fi.COOKIE.pack(
        fi.MAGIC, len(body + toc) + fi.COOKIE.size, len(body), len(toc), 312,
        b"libpython3.12.dylib") + b"suffix")


def base(names):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name in names:
            z.writestr(name, b"not bytecode")
    return buf.getvalue()


@unittest.skipUnless(AVAILABLE, "source-only frozen archive inspector")
class FrozenArchiveTests(unittest.TestCase):
    def test_nested_index_matches_independent_digest_without_disclosing_names(self):
        names = [b"privateFixtureCanary", b"wirescope.example"]
        rows = b"[\x02\0\0\0" + row(names[0], 17) + row(names[1], 18)
        result = fi.engine_index(container(inner(rows)))
        self.assertEqual(result["pyz_modules_and_packages"], {
            "count": 2, "known_project_namespace_names": 1, "other_names": 1,
            "sorted_names_sha256": hashlib.sha256(b"\n".join(sorted(names))).hexdigest()})
        self.assertEqual(result["bootstrap_modules_and_scripts"]["count"], 1)
        self.assertNotIn(names[0].decode(), json.dumps(result))

    def test_invalid_or_unhandled_data_is_not_counted(self):
        head = b"[\x01\0\0\0"
        valid = row(b"a", 17)
        for table in (head + valid + b"!", head + valid[:-1], head + row(b"../X", 17),
                      head + row(b"a", 19), head + b"c", head + valid.replace(integer(0), b"r\0\0\0\0", 1),
                      b"[\x02\0\0\0" + valid + row(b"a", 18), b"[\xff\xff\xff\x7f"):
            with self.subTest(table=table), self.assertRaises(ValueError):
                fi.engine_index(container(inner(table)))

    def test_zip_counts_package_and_never_opens_members(self):
        sample = base(["encodings/__init__.pyc", "encodings/xyz.pyc"])
        with patch.object(zipfile.ZipFile, "open", side_effect=AssertionError):
            result = fi.base_index(sample)
        self.assertEqual(result["count"], 2)
        self.assertEqual(result["sorted_names_sha256"],
                         hashlib.sha256(b"encodings\nencodings.xyz").hexdigest())

    def test_zip_alias_paths_and_duplicate_module_rejected(self):
        for names in (["pkg.pyc", "pkg/__init__.pyc"], ["/bad.pyc"], ["pkg/data.bin"],
                      ["private.name.pyc"], ["pkg/../other.pyc"]):
            with self.subTest(names=names), self.assertRaises(ValueError):
                fi.base_index(base(names))

    def test_invalid_cookie_truncation_or_version_fails(self):
        raw = container(inner(b"[\0\0\0\0"))
        for bad in (raw[:10], raw[:-80], raw.replace(b"libpython3.12", b"libpython3.13"),
                    raw.replace(struct.pack("!I", 312), struct.pack("!I", 311))):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                fi.engine_index(bad)
