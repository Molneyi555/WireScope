"""Offline release rehearsal checks, using only invented local bytes."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from scripts.offline_upgrade import SmokeError, compare_tree, digest, read_back, rehearse, stage


class UpgradeRehearsalTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.wheel = self.root / "wirescope-0.1-py3-none-any.whl"
        with zipfile.ZipFile(self.wheel, "w") as archive:
            archive.writestr("wirescope/__init__.py", "previous")
        self.sha = digest(self.wheel.read_bytes())

    def test_bad_second_pin_or_same_artifact_never_starts_venv(self):
        with patch("scripts.offline_upgrade._run") as process:
            for other_hash in (self.sha, "0"*64, "bogus"):
                with self.assertRaises(SmokeError):
                    rehearse(self.wheel, self.sha, self.wheel, other_hash)
            process.assert_not_called()

    def test_snapshot_identity_and_package_contents(self):
        staged, version, manifest = stage(self.wheel, self.sha, self.root / "ready")
        self.wheel.write_bytes(b"replaced")
        self.assertEqual(digest(staged.read_bytes()), self.sha)
        self.assertEqual(version, "0.1")
        self.assertEqual(manifest, {"__init__.py": digest(b"previous")})

    def test_no_link_or_outside_archive_member(self):
        linked = self.root / "wirescope-0.2-py3-none-any.whl"
        linked.symlink_to(self.wheel)
        with self.assertRaises(OSError):
            stage(linked, self.sha, self.root / "link")
        with zipfile.ZipFile(self.wheel, "a") as archive:
            archive.writestr("wirescope/../outside", "no")
        with self.assertRaises(SmokeError):
            stage(self.wheel, digest(self.wheel.read_bytes()), self.root / "outside")

    def test_mixed_version_leftover_and_missing_file_detected(self):
        module = self.root / "pkg"
        module.mkdir()
        (module/"one.py").write_bytes(b"original")
        expected = {"one.py": digest(b"original")}
        compare_tree(module, expected)
        (module/"leftover.py").write_bytes(b"new")
        with self.assertRaises(SmokeError):
            compare_tree(module, expected)
        (module/"leftover.py").unlink()
        (module/"one.py").write_bytes(b"wrong")
        with self.assertRaises(SmokeError):
            compare_tree(module, expected)
        (module/"one.py").unlink()
        with self.assertRaises(SmokeError):
            compare_tree(module, expected)

    def test_db_read_verdict_does_not_hide_changed_storage_or_semantics(self):
        db = self.root / "synthetic.wsdb"
        db.write_bytes(b"synthetic-state")
        fixture = (db, digest(db.read_bytes()), "fixture-digest", 0)
        show = {"counts":{"events":1,"artifacts":1}, "sessions":[{"summary":{
            "artifact":{"sha256":"fixture-digest"}, "har_timing":{"request_span_ms":25,
            "response_evidence":{"transfer_bytes":{"complete_total":0}}}}}]}
        def cli(_session, subcommand, *_):
            return json.dumps({"passed": True} if subcommand == "verify" else show)
        read_back(fixture, cli)
        for msg in ("companion", "bytes", "value"):
            with self.subTest(msg=msg):
                companion = Path(str(db) + "-wal")
                if msg == "companion":
                    companion.write_bytes(b"uncommitted")
                elif msg == "bytes":
                    db.write_bytes(b"new")
                else:
                    show["sessions"][0]["summary"]["har_timing"]["request_span_ms"] = 0
                with self.assertRaises(SmokeError):
                    read_back(fixture, cli)
                if companion.exists():
                    companion.unlink()
                db.write_bytes(b"synthetic-state")
