"""Review-package contracts without a GUI, sensor, or downloaded dependency."""
from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SOURCE_TREE = (ROOT / "script/build_and_run.sh").exists()
if SOURCE_TREE:
    from script.native_offline_smoke import verify_engine
    from script.prepare_review_engine import prepare, reviewed_sources
    from script.review_engine import WATCH_ARGS, allowed, offline_guard



@unittest.skipUnless(SOURCE_TREE, "native packaging helpers are source-checkout only")
class NativeOfflinePackageTests(unittest.TestCase):
    def test_review_allowlist_is_closed(self):
        for args in (["--version"], ["--help"], ["--language", "ru", "--version"],
                     ["demo", "-o", "invented.html"],
                     ["demo", "--format", "jsonl", "-o", "invented.jsonl"], WATCH_ARGS):
            with self.subTest(args=args):
                self.assertTrue(allowed(args))
        for args in ([], ["live"], ["check", "--json"], ["doctor"], ["record"], ["session", "list"],
                     ["watch", "--saved"], ["watch", "--demo"],
                     [*WATCH_ARGS, "--saved"], ["--config", "whatever", "--version"],
                     ["demo", "-o", "created.html", "--open"], ["--language", "unknown", "--help"]):
            with self.subTest(args=args):
                self.assertFalse(allowed(args))

    def test_review_guard_rejects_external_operations(self):
        # Only inert audit-event names, never actual network or process work.
        for event in ("socket.connect", "socket.getaddrinfo", "subprocess.Popen",
                      "os.exec", "os.posix_spawn", "os.system"):
            with self.assertRaises(RuntimeError):
                offline_guard(event, tuple())
        offline_guard("open", tuple())

    def test_sources_are_allowlisted_and_links_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "packaging/release").mkdir(parents=True)
            allow = root / "packaging/release/source-paths.txt"
            paths = ["wirescope/__init__.py", "wirescope/cli.py",
                     "wirescope/data/public_suffix_list.dat"]
            for name in paths + ["wirescope/unreviewed.py"]:
                item = root / name
                item.parent.mkdir(parents=True, exist_ok=True)
                item.write_text("invented fixture", encoding="utf-8")
            allow.write_text("\n".join(paths), encoding="utf-8")
            self.assertEqual([str(item) for item in reviewed_sources(root)], paths)
            (root / paths[1]).unlink()
            (root / paths[1]).symlink_to(root / "wirescope/unreviewed.py")
            with self.assertRaisesRegex(ValueError, "linked"):
                reviewed_sources(root)
            allow.write_text("\n".join([*paths, "wirescope/../hidden.py"]), encoding="utf-8")
            with self.assertRaises(ValueError):
                reviewed_sources(root)

    def test_prepared_review_engine_runs_the_frozen_contract_on_synthetic_data(self):
        import sys
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "path with spaces"
            prepare(ROOT, output, Path(sys.executable))
            version = json.loads((ROOT / "packaging/release/version.json").read_text())["python"]
            result = verify_engine(output / "wirescope-engine", review=True, version=version)
            self.assertEqual(result["engine_kind"], "local-source-review")
            self.assertFalse(result["native_pcapng_synthetic_checked"])
            self.assertFalse(result["versioned_budget_policy_checked"])
            self.assertEqual(result["synthetic_jsonl_records"], 33)
            self.assertEqual(result["synthetic_watch_snapshots"], 5)
            self.assertFalse(result["gui_launched"])
            self.assertFalse(result["live_commands_exercised"])
            self.assertTrue(result["review_har_synthetic_checked"])
            self.assertTrue(result["review_compare_synthetic_checked"])
            self.assertTrue((output / "REVIEW-ONLY.txt").is_file())
            with self.assertRaises(FileExistsError):
                prepare(ROOT, output, Path(sys.executable))


    def test_full_source_entry_runs_synthetic_contract_in_isolated_python(self):
        import shlex
        import sys
        with tempfile.TemporaryDirectory() as tmp:
            launcher = Path(tmp) / "full source engine"
            interpreter = shlex.quote(str(Path(sys.executable).resolve()))
            entry = shlex.quote(str(ROOT / "macapp/engine_entry.py"))
            launcher.write_text(
                f'#!/bin/sh\nexec {interpreter} -I -B -S {entry} "$@"\n', encoding="utf-8")
            launcher.chmod(0o700)
            version = json.loads((ROOT / "packaging/release/version.json").read_text())["python"]
            result = verify_engine(launcher, review=False, version=version, source_entry=True)
            self.assertTrue(result["ok"])
            self.assertEqual(result["engine_kind"], "python-full-source-test")
            self.assertTrue(result["native_pcapng_synthetic_checked"])
            self.assertTrue(result["native_pcapng_preview_synthetic_checked"])
            self.assertTrue(result["versioned_budget_policy_checked"])
            self.assertTrue(result["baseline_missing_transfer_checked"])
            self.assertTrue(result["review_har_synthetic_checked"])
            self.assertTrue(result["review_compare_synthetic_checked"])
            self.assertEqual(result["synthetic_jsonl_records"], 33)
            self.assertEqual(result["synthetic_watch_snapshots"], 5)
            self.assertFalse(result["gui_launched"])
            self.assertFalse(result["live_commands_exercised"])

    def test_regular_entry_does_not_install_review_audit_guard(self):
        import sys
        from unittest.mock import patch
        from macapp.engine_entry import main
        with patch.object(sys, "path", list(sys.path)), \
                patch.object(sys, "argv", ["engine", "--language", "ru", "--version"]), \
                patch.object(sys, "addaudithook") as audit, \
                patch("wirescope.cli.run") as ordinary:
            self.assertEqual(main(), 0)
            ordinary.assert_called_once_with()
            audit.assert_not_called()

    def test_frozen_engine_build_includes_statically_named_review_helpers(self):
        # Check the build declaration without requiring PyInstaller/downloads.
        import ast
        source = (ROOT / "macapp/engine_entry.py").read_text(encoding="utf-8")
        imports = {node.module for node in ast.walk(ast.parse(source)) if isinstance(node, ast.ImportFrom)}
        self.assertIn("review_engine", imports)
        self.assertIn("wirescope.cli", imports)
        build = (ROOT / "script/build_engine.sh").read_text(encoding="utf-8")
        self.assertIn('--paths "$PROJECT_ROOT/script"', build)
        for module in ("review_engine", "review_har", "review_compare"):
            self.assertIn(f"--hidden-import {module}", build)


if __name__ == "__main__":
    unittest.main()
