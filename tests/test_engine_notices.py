"""Reproducible, source-only frozen-runtime notice collection contracts."""
from pathlib import Path
import hashlib
import json
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
HAS_HELPER = (ROOT / "script/build_engine.sh").is_file()


@unittest.skipUnless(HAS_HELPER, "native engine tooling is source-only")
class EngineNoticesTests(unittest.TestCase):
    def test_notice_manifest_is_bounded_and_path_free(self):
        from script.collect_engine_notices import publish_notices
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            src = p / "sensitive-local-path.txt"
            src.write_bytes(b"Invented license text")
            out = p / "notices"
            publish_notices(out, python_version="3.12.test",
                            packages={"PyInstaller": "6.17.0"},
                            sources={"CPython-LICENSE.txt": src}, missing=["PyInstaller-COPYING.txt"])
            result = json.loads((out / "runtime-notices.json").read_text())
            self.assertEqual(result["status"], "partial-inventory-not-distribution-clearance")
            self.assertEqual(result["missing"], ["PyInstaller-COPYING.txt"])
            self.assertNotIn(td, json.dumps(result))
            self.assertEqual((out / "CPython-LICENSE.txt").read_bytes(), src.read_bytes())
            self.assertEqual(result["files"][0]["sha256"], hashlib.sha256(src.read_bytes()).hexdigest())
            with self.assertRaises(FileExistsError):
                publish_notices(out, python_version="3.12.test", packages={}, sources={}, missing=[])
            self.assertEqual((out / "CPython-LICENSE.txt").read_bytes(), src.read_bytes())

    def test_invalid_or_large_source_is_rejected_without_new_artifact(self):
        from script.collect_engine_notices import publish_notices, MAX_NOTICE_BYTES
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            src = p / "input.txt"
            src.write_bytes(b"sample")
            for name in ("../outside.txt", "/absolute.txt"):
                dest = p / "notices"
                with self.assertRaises(ValueError):
                    publish_notices(dest, python_version="x", packages={}, sources={name: src}, missing=[])
                self.assertFalse(dest.exists())
            with src.open("wb") as stream:
                stream.truncate(MAX_NOTICE_BYTES+1)
            with self.assertRaises(ValueError):
                publish_notices(p / "notices", python_version="x", packages={},
                                sources={"CPython-LICENSE.txt": src}, missing=[])
            self.assertFalse((p / "notices").exists())

    def test_frozen_engine_build_collects_notices_and_locked_requirements_exist(self):
        build = (ROOT / "script/build_engine.sh").read_text()
        self.assertIn("collect_engine_notices.py", build)
        lock = (ROOT / "packaging/release/macos-arm64-py312-build.txt").read_text()
        self.assertIn("pyinstaller==6.17.0", lock)
        self.assertIn("--hash=sha256:", lock)
        self.assertNotIn("/Users/", lock)
        self.assertNotIn("file://", lock)

    def test_notice_verification_rejects_tampered_or_extra_files(self):
        from script.collect_engine_notices import publish_notices, verify_notices
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            src = p / "license.txt"
            src.write_bytes(b"Invented license")
            out = p / "notices"
            publish_notices(out, python_version="x", packages={}, sources={"CPython-LICENSE.txt": src}, missing=[])
            self.assertEqual(verify_notices(out)["files"][0]["bytes"], 16)
            (out / "extra.txt").write_text("extra")
            with self.assertRaises(ValueError):
                verify_notices(out)
            (out / "extra.txt").unlink()
            (out / "CPython-LICENSE.txt").write_bytes(b"tamper")
            with self.assertRaises(ValueError):
                verify_notices(out)

    def test_explicit_local_full_build_does_not_launch_or_overwrite(self):
        build = (ROOT / "script/build_and_run.sh").read_text()
        branch = build.split("--verify-local)", 1)[1].split(";;", 1)[0]
        self.assertIn("LOCAL_FULL=1", branch)
        self.assertIn("build_app", branch)
        self.assertNotIn("launch_app", branch)
        self.assertIn('mktemp -d "$HOME/WireScope-Full.XXXXXX"', build)
        self.assertIn('collect_engine_notices.py" --verify', build)
        self.assertIn("com.molneyi.WireScope.local", build)
        self.assertIn("Local full candidate must not register session files", build)

    @unittest.skipUnless(Path("/bin/zsh").exists(), "macOS shell required")
    def test_bundle_verification_fails_even_as_conditional_function(self):
        # zsh deliberately suppresses errexit in a function tested by if/!.
        # The real verifier must fail immediately even if the final smoke
        # executable (an inert true stub here) would return success.
        script = (ROOT / "script/build_and_run.sh").read_text()
        function = "verify_bundle() {" + script.split("verify_bundle() {", 1)[1].split("\nbuild_app() {", 1)[0]
        with tempfile.TemporaryDirectory() as td:
            prelude = 'set -e\nAPP_NAME=WireScope\nREVIEW=0\nLOCAL_FULL=0\nPYTHON=/usr/bin/true\n'
            prelude += 'PROJECT_ROOT="$1"\nICON_SOURCE="$1/no-icon"\n'
            result = subprocess.run(["/bin/zsh", "-c",
                prelude+function+'\nif verify_bundle "$1/missing.app"; then exit 0; else exit 65; fi',
                "fixture", td], capture_output=True, timeout=10)
            self.assertEqual(result.returncode, 65)

    def test_notice_metadata_rejects_traversal_and_linked_sources(self):
        from script.collect_engine_notices import publish_notices, license_record_path
        from pathlib import PurePosixPath
        for path in ("/tmp/lic.dist-info/LICENSE", "../foo.dist-info/LICENSE",
                     "foo.dist-info/../outside/LICENSE", "other/foo.dist-info/LICENSE"):
            self.assertFalse(license_record_path(PurePosixPath(path)))
        self.assertTrue(license_record_path(PurePosixPath("foo.dist-info/licenses/LICENSE.txt")))
        self.assertTrue(license_record_path(PurePosixPath("foo.dist-info/COPYING.txt")))
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            src = p / "license.txt"
            src.write_bytes(b"Invented license")
            link = p / "linked"
            link.symlink_to(src)
            with self.assertRaises(ValueError):
                publish_notices(p / "notices", python_version="x", packages={},
                                sources={"CPython-LICENSE.txt": link}, missing=[])
            self.assertFalse((p / "notices").exists())
