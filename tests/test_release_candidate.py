"""Public release boundary checks using only synthetic contents."""

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from scripts import release_privacy as gate
from wirescope import cli
from wirescope.session import SessionStore


class CandidateChecks(unittest.TestCase):
    def test_compressed_artifacts_sidecars_and_local_settings(self):
        names = [
            "reports/run.har.gz",
            "private/thing.sqlite3-wal",
            "cache/example.wsdb-journal",
            "profile/.aws/config",
            "private/.wirescope.json",
            "tmp/demo-support.zip",
            "Demo-REPORT.HTML",
        ]
        self.assertEqual(gate.blocked_paths(names), sorted(names))
        self.assertEqual(gate.blocked_paths(["docs/HAR.md", "wirescope/report.py", ".env.example"]), [])

    def test_credentials_are_detected_without_exposing_a_value(self):
        fake = b"gh" + b"p_" + b"A" * 36
        self.assertEqual(gate.secret_rules(b"token=" + fake), ["github-token"])
        self.assertIn("private-key", gate.secret_rules(b"-----BEGIN " + b"PRIVATE KEY-----"))
        self.assertEqual(gate.secret_rules(b'https://example.test/guide and SECRET_TOKEN = os.getenv("TOKEN")'), [])

    def test_index_not_worktree_is_scanned_and_unknown_files_are_blocked(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            subprocess.run(["git", "init", "--quiet", "--template=", tmp], check=True)
            allow = root / gate.ALLOW_FILE
            allow.parent.mkdir(parents=True)
            binary = root / gate.BINARY_FILE
            binary.write_text("")
            allow.write_text("\n".join(sorted([gate.ALLOW_FILE, gate.BINARY_FILE, "app.py"])) + "\n")
            app = root / "app.py"
            token = "gh" + "p_" + "Z" * 36
            app.write_text('note = "' + token + '"')
            subprocess.run(["git", "-C", tmp, "add", "."], check=True)
            app.write_text("# cleaned but not staged")
            result = gate.inspect_index(root)
            self.assertIn(["app.py", "github-token"], result["issues"])
            self.assertNotIn(token, json.dumps(result))
            subprocess.run(["git", "-C", tmp, "add", "app.py"], check=True)
            self.assertEqual(gate.inspect_index(root)["issues"], [])
            (root / "new.py").write_text("# not reviewed")
            subprocess.run(["git", "-C", tmp, "add", "new.py"], check=True)
            self.assertIn(["new.py", "not-in-source-allowlist"], gate.inspect_index(root)["issues"])

    def test_unlisted_binary_and_symlink_are_rejected_without_following(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            subprocess.run(["git", "init", "--quiet", "--template=", tmp], check=True)
            allow = root / gate.ALLOW_FILE
            allow.parent.mkdir(parents=True)
            (root / gate.BINARY_FILE).write_text("")
            allow.write_text("\n".join([gate.ALLOW_FILE, gate.BINARY_FILE, "icon.png", "link"]))
            (root / "icon.png").write_bytes(b"\0thumbnail")
            subprocess.run(["git", "-C", tmp, "add", "."], check=True)
            self.assertIn(["icon.png", "unreviewed-binary"], gate.inspect_index(root)["issues"])
            (root / "link").symlink_to("unused-target")
            subprocess.run(["git", "-C", tmp, "add", "link"], check=True)
            self.assertIn(["link", "not-regular-file"], gate.inspect_index(root)["issues"])

    def test_implicit_session_import_uses_private_data_dir_without_network(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wd = root / "repo"
            wd.mkdir()
            source = wd / "input.har"
            source.write_text('{"log":{"entries":[]}}')
            prev = Path.cwd()
            try:
                os.chdir(wd)
                with (
                    patch.dict(os.environ, {"HOME": str(root / "home"), "XDG_DATA_HOME": str(root / "data")}),
                    redirect_stdout(io.StringIO()),
                ):
                    cli.main(["session", "import", str(source)])
                    cli.main(["session", "import", str(source)])
                files = list(root.rglob("*.wsdb"))
                self.assertEqual(len(files), 2)
                for file in files:
                    self.assertNotEqual(file.parent, wd)
                    self.assertEqual(file.stat().st_mode & 0o777, 0o600)
                    self.assertEqual(file.parent.stat().st_mode & 0o777, 0o700)
                    with SessionStore(str(file), read_only=True) as db:
                        self.assertEqual(db.connection.execute("select count(*) from events").fetchone()[0], 0)
            finally:
                os.chdir(prev)
