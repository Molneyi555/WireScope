"""Cross-platform synthetic copy/rollback tests; no actual macOS signature claim."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import plistlib
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
HAS_HELPERS = (ROOT / "script/local_candidate.py").is_file()
if HAS_HELPERS:
    from script.collect_engine_notices import publish_notices
    from script.local_candidate import (APP_NAME, BUNDLE_ID, CandidateError, RECEIPT_NAME,
                                        copy_candidate, inventory, verify_copy)


def invented_app(parent: Path, version: str = "0.11.1") -> Path:
    app = parent / APP_NAME
    engine = app / "Contents/Resources/wirescope-engine"
    ui = app / "Contents/MacOS/WireScope"
    engine.mkdir(parents=True)
    ui.parent.mkdir()
    ui.write_bytes(b"synthetic executable not runnable")
    (engine / "wirescope-engine").write_bytes(b"synthetic engine not runnable")
    ui.chmod(0o700)
    (engine / "wirescope-engine").chmod(0o700)
    (app / "Contents/Info.plist").write_bytes(plistlib.dumps({
        "CFBundleIdentifier": BUNDLE_ID,
        "CFBundleExecutable": "WireScope",
        "CFBundlePackageType": "APPL",
        "CFBundleShortVersionString": version,
        "CFBundleVersion": "1",
    }))
    library = engine / "Framework" / "Versions" / "3.12"
    library.mkdir(parents=True)
    (library / "Python").write_bytes(b"invented-runtime")
    (library.parent / "Current").symlink_to("3.12", target_is_directory=True)
    (engine / "Python").symlink_to("Framework/Versions/Current/Python")
    notice = parent / "synthetic-license-source.txt"
    notice.write_text("invented notice", encoding="utf-8")
    publish_notices(engine / "Notices", python_version="synthetic", packages={},
                    sources={"CPython-LICENSE.txt": notice}, missing=["synthetic-runtime-license"])
    return app


def synthetic_signature(_app: Path) -> dict:
    # Explicit fixture evidence, NOT an assertion of a native signature.
    return {"kind": "synthetic-test-only", "cdhashes": ["0" * 40], "strict_deep_verified": False}


def synthetic_copy(source: Path, destination: Path) -> None:
    shutil.copytree(source, destination, symlinks=True)


@unittest.skipUnless(HAS_HELPERS and hasattr(os, "O_NOFOLLOW"), "source helper with POSIX descriptor support required")
class LocalCandidateCopyTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        source_dir = self.root / "source"
        source_dir.mkdir()
        self.source = invented_app(source_dir)
        self.parent = self.root / "copies"
        self.parent.mkdir()
        self.previous = invented_app(self.root / "previous", version="0.11.0")
        # A previous candidate and invented user evidence neighboring the
        # destination must remain intact through copy/check/failed attempts.
        self.sessions = self.root / "sessions"
        self.sessions.mkdir()
        self.notes = self.sessions / "notes.json"
        self.database = self.sessions / "session.wsdb"
        self.notes.write_bytes(b'{"note":"synthetic"}')
        self.database.write_bytes(b"synthetic session")
        self.before_user = self._user_hashes()

    def _user_hashes(self):
        return [hashlib.sha256(path.read_bytes()).hexdigest() for path in (self.notes, self.database)]

    def test_copy_and_reverify_without_overwriting_previous_candidate(self):
        previous_digest, _ = inventory(self.previous)
        original_digest, _ = inventory(self.source)
        calls = []
        def probe(app):
            calls.append(app)
            return synthetic_signature(app)
        first, receipt = copy_candidate(self.source, self.parent, probe, synthetic_copy)
        self.assertEqual(calls, [self.source, first / APP_NAME, self.source])
        self.assertEqual(stat.S_IMODE(first.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE((first / RECEIPT_NAME).stat().st_mode), 0o600)
        self.assertEqual(receipt["evidence"]["inventory"], original_digest)
        self.assertEqual(receipt["evidence"]["signature"]["kind"], "synthetic-test-only")
        for field in ("installation_performed", "gui_launched", "runtime_exercised",
                      "notarization_checked", "distribution_clearance"):
            self.assertIs(receipt[field], False)
        self.assertNotIn(str(self.root), json.dumps(receipt))
        self.assertEqual(verify_copy(first, probe), receipt)
        second, _ = copy_candidate(self.source, self.parent, probe, synthetic_copy)
        self.assertNotEqual(first, second)
        self.assertEqual(inventory(self.previous)[0], previous_digest)
        self.assertEqual(inventory(self.source)[0], original_digest)
        self.assertEqual(self._user_hashes(), self.before_user)
        self.assertEqual(verify_copy(first, probe), receipt)

    def test_different_copy_signature_fails_without_verified_receipt(self):
        def probe(app):
            result = synthetic_signature(app)
            if self.parent in app.parents:
                result["cdhashes"] = ["1" * 40]
            return result
        with self.assertRaisesRegex(CandidateError, "differs"):
            copy_candidate(self.source, self.parent, probe, synthetic_copy)
        for folder in self.parent.iterdir():
            self.assertFalse((folder / RECEIPT_NAME).exists())
        self.assertEqual(self._user_hashes(), self.before_user)

    def test_changed_copy_and_source_are_detected(self):
        def corrupt(source, destination):
            synthetic_copy(source, destination)
            (destination / "Contents/MacOS/WireScope").write_bytes(b"changed")
        with self.assertRaisesRegex(CandidateError, "differs"):
            copy_candidate(self.source, self.parent, synthetic_signature, corrupt)
        def race(source, destination):
            synthetic_copy(source, destination)
            (source / "Contents/MacOS/WireScope").write_bytes(b"changed only by test")
        with self.assertRaisesRegex(CandidateError, "differs"):
            copy_candidate(self.source, self.parent, synthetic_signature, race)
        self.assertTrue(all(not (folder / RECEIPT_NAME).exists() for folder in self.parent.iterdir()))
        self.assertEqual(self._user_hashes(), self.before_user)

    def test_reverify_rejects_mutated_receipt_and_private_candidate_bytes(self):
        folder, receipt = copy_candidate(self.source, self.parent, synthetic_signature, synthetic_copy)
        path = folder / RECEIPT_NAME
        changed = dict(receipt, installation_performed=0)
        path.write_text(json.dumps(changed), encoding="utf-8")
        with self.assertRaisesRegex(CandidateError, "receipt"):
            verify_copy(folder, synthetic_signature)
        path.write_text(json.dumps(receipt).replace('"schema_version": 1', '"schema_version": 1, "schema_version": 1'), encoding="utf-8")
        with self.assertRaisesRegex(CandidateError, "duplicate"):
            verify_copy(folder, synthetic_signature)
        path.write_text(json.dumps(receipt), encoding="utf-8")
        (folder / APP_NAME / "Contents/MacOS/WireScope").write_bytes(b"tamper")
        with self.assertRaisesRegex(CandidateError, "receipt"):
            verify_copy(folder, synthetic_signature)
        self.assertEqual(self._user_hashes(), self.before_user)

    def test_escaping_links_cycles_special_files_and_bounds_rejected(self):
        part = self.source / "Contents/Resources/unsafe"
        part.symlink_to("../../../../sessions/notes.json")
        with self.assertRaisesRegex(CandidateError, "escapes"):
            inventory(self.source)
        part.unlink()
        part.symlink_to("unsafe")
        with self.assertRaisesRegex(CandidateError, "cycle"):
            inventory(self.source)
        part.unlink()
        os.mkfifo(part)
        with self.assertRaisesRegex(CandidateError, "special"):
            inventory(self.source)
        part.unlink()
        with patch("script.local_candidate.MAX_ENTRIES", 1):
            with self.assertRaisesRegex(CandidateError, "limit"):
                inventory(self.source)
        with patch("script.local_candidate.MAX_TREE_BYTES", 1):
            with self.assertRaisesRegex(CandidateError, "limit"):
                inventory(self.source)
        self.assertEqual(self._user_hashes(), self.before_user)

    def test_wrong_identity_destination_link_and_applications_refused(self):
        linked = self.root / "linked"
        linked.symlink_to(self.parent, target_is_directory=True)
        with self.assertRaises(OSError):
            copy_candidate(self.source, linked, synthetic_signature, synthetic_copy)
        applications = self.root / "aPpLiCaTiOnS"
        applications.mkdir()
        with self.assertRaisesRegex(CandidateError, "Applications"):
            copy_candidate(self.source, applications, synthetic_signature, synthetic_copy)
        self.assertEqual(list(applications.iterdir()), [])
        info = self.source / "Contents/Info.plist"
        value = plistlib.loads(info.read_bytes())
        value["CFBundleIdentifier"] = "com.molneyi.WireScope"
        info.write_bytes(plistlib.dumps(value))
        with self.assertRaisesRegex(CandidateError, "isolated local full"):
            copy_candidate(self.source, self.parent, synthetic_signature, synthetic_copy)
        self.assertEqual(list(self.parent.iterdir()), [])

    def test_shared_writable_or_other_owner_parent_refused_before_copy(self):
        for mode in (0o770, 0o777, 0o757):
            self.parent.chmod(mode)
            with self.assertRaisesRegex(CandidateError, "not shared-writable"):
                copy_candidate(self.source, self.parent, synthetic_signature, synthetic_copy)
            self.assertEqual(list(self.parent.iterdir()), [])
        self.parent.chmod(0o700)
        with patch("script.local_candidate.os.geteuid", return_value=os.geteuid() + 1):
            with self.assertRaisesRegex(CandidateError, "owned by this user"):
                copy_candidate(self.source, self.parent, synthetic_signature, synthetic_copy)
        self.assertEqual(list(self.parent.iterdir()), [])

    def test_case_alias_inside_source_refused_before_any_new_folder(self):
        alias = self.source.with_name(self.source.name.swapcase())
        if not alias.exists() or not alias.samefile(self.source):
            self.skipTest("requires a case-insensitive test volume")
        parent = alias / "Contents" / "Resources"
        before = set(parent.iterdir())
        def forbidden(*_args):
            self.fail("copier reached a destination inside the selected bundle")
        with self.assertRaisesRegex(CandidateError, "inside source bundle"):
            copy_candidate(self.source, parent, synthetic_signature, forbidden)
        self.assertEqual(set(parent.iterdir()), before)

    def test_destination_inside_previous_app_refused_without_writes(self):
        before, _ = inventory(self.previous)
        with self.assertRaisesRegex(CandidateError, "another app bundle"):
            copy_candidate(self.source, self.previous / "Contents", synthetic_signature, synthetic_copy)
        self.assertEqual(inventory(self.previous)[0], before)

    def test_reverify_requires_private_copy_folder_and_receipt(self):
        folder, receipt = copy_candidate(self.source, self.parent, synthetic_signature, synthetic_copy)
        folder.chmod(0o750)
        with self.assertRaisesRegex(CandidateError, "private"):
            verify_copy(folder, synthetic_signature)
        folder.chmod(0o700)
        marker = folder / RECEIPT_NAME
        marker.chmod(0o644)
        with self.assertRaisesRegex(CandidateError, "private"):
            verify_copy(folder, synthetic_signature)
        marker.chmod(0o600)
        self.assertEqual(verify_copy(folder, synthetic_signature), receipt)

    def test_equivalent_bytes_in_replaced_destination_folder_refused(self):
        def replace_folder(source, destination):
            synthetic_copy(source, destination)
            folder = destination.parent
            held = folder.with_name(folder.name + "-held")
            folder.rename(held)
            folder.mkdir(mode=0o700)
            synthetic_copy(held / APP_NAME, destination)
        with self.assertRaisesRegex(CandidateError, "folder changed"):
            copy_candidate(self.source, self.parent, synthetic_signature, replace_folder)
        self.assertEqual(len(list(self.parent.iterdir())), 2)
        self.assertTrue(all(not (folder / RECEIPT_NAME).exists() for folder in self.parent.iterdir()))
        self.assertEqual(self._user_hashes(), self.before_user)

    @unittest.skipIf(sys.platform == "darwin", "Linux-only fail-closed check")
    def test_public_cli_cannot_claim_native_verification_on_linux(self):
        result = subprocess.run([sys.executable, "-B", str(ROOT / "script/local_candidate.py"),
                                 "copy", str(self.source), "--parent", str(self.parent)],
                                capture_output=True, timeout=15)
        self.assertEqual(result.returncode, 2)
        self.assertIn(b"requires macOS", result.stderr)
        self.assertEqual(result.stdout, b"")
        self.assertEqual(list(self.parent.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
