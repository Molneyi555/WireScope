from __future__ import annotations

import argparse
import io
import json
import unittest
from collections import deque
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

from wirescope import cli
from wirescope.live_stream import stream_live


class CLIRuntimeTests(unittest.TestCase):
    def test_zsh_completion_defines_function_and_registers_both_commands(self):
        output = io.StringIO()

        with redirect_stdout(output):
            cli.command_completion(argparse.Namespace(shell="zsh"))

        script = output.getvalue()
        self.assertIn("_wirescope() {", script)
        self.assertIn("  _arguments ", script)
        self.assertIn("compdef _wirescope wirescope wscope", script)
        self.assertIn("watchlist wl", script)
        self.assertLess(script.index("_wirescope() {"), script.index("  _arguments "))

    def test_unhandled_keyboard_interrupt_exits_with_shell_code_130(self):
        stderr = io.StringIO()

        with mock.patch("wirescope.cli.command_config", side_effect=KeyboardInterrupt):
            with redirect_stderr(stderr):
                with self.assertRaises(SystemExit) as caught:
                    cli.main(["config", "show"])

        self.assertEqual(caught.exception.code, 130)
        self.assertIn("Stopped.", stderr.getvalue())

    def test_live_stream_handles_keyboard_interrupt_gracefully(self):
        monitor = mock.Mock()
        monitor.events = deque()
        monitor.refresh.side_effect = KeyboardInterrupt
        output = io.StringIO()

        with mock.patch("wirescope.live_stream.LiveMonitor", return_value=monitor):
            stream_live(object(), output=output)

        records = [json.loads(line) for line in output.getvalue().splitlines()]
        self.assertEqual([record["kind"] for record in records], ["hello", "end"])
        self.assertEqual(records[-1]["reason"], "interrupted")

    def test_entrypoint_silences_broken_pipe(self):
        with mock.patch("wirescope.cli.main", side_effect=BrokenPipeError):
            with mock.patch("wirescope.cli._silence_broken_pipe") as silence:
                with self.assertRaises(SystemExit) as caught:
                    cli.run([])

        self.assertEqual(caught.exception.code, 0)
        silence.assert_called_once_with()

    def test_unknown_root_command_suggests_the_nearest_workflow(self):
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            with self.assertRaises(SystemExit) as caught:
                cli.main(["chek"])
        self.assertEqual(caught.exception.code, 2)
        self.assertIn("did you mean 'check'?", stderr.getvalue())

    def test_watch_rejects_unbounded_limits_before_collection(self):
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            with self.assertRaises(SystemExit) as caught:
                cli.main(["watch", "--max-events", "0"])
        self.assertEqual(caught.exception.code, 2)
        self.assertIn("--max-events must be between 1 and 500", stderr.getvalue())

    def test_nested_watch_help_uses_the_selected_language(self):
        stdout = io.StringIO()
        try:
            with redirect_stdout(stdout):
                with self.assertRaises(SystemExit) as caught:
                    cli.main(["--language", "ru", "watch", "--help"])
            self.assertEqual(caught.exception.code, 0)
            self.assertIn("повторяемое условие без учёта регистра", stdout.getvalue())
            self.assertNotIn("repeatable case-insensitive term", stdout.getvalue())
        finally:
            cli.set_language("en")


if __name__ == "__main__":
    unittest.main()
