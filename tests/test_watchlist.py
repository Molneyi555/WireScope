from __future__ import annotations

import json
import io
import os
import stat
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from wirescope import cli
from wirescope.watchlist import (
    MAX_WATCHLIST_BYTES,
    add_watch_terms,
    canonical_watch_term,
    default_watchlist_path,
    empty_watchlist,
    enabled_watch_terms,
    load_watchlist,
    merge_watchlists,
    mutate_watchlist,
    normalize_watchlist,
    remove_watch_terms,
    set_watch_terms_enabled,
    write_watchlist,
)


class WatchlistTests(unittest.TestCase):
    def test_default_path_can_be_overridden_for_shared_clients(self):
        with mock.patch.dict(os.environ, {"WIRESCOPE_WATCHLIST": "/private/tmp/shared-watchlist.json"}):
            self.assertEqual(default_watchlist_path(), Path("/private/tmp/shared-watchlist.json"))

    def test_add_toggle_remove_and_private_round_trip(self):
        value, added, duplicates = add_watch_terms(empty_watchlist(), ["  API   Gateway  ", "api gateway", ":443"])
        self.assertEqual(added, ["API Gateway", ":443"])
        self.assertEqual(duplicates, ["api gateway"])
        value, updated = set_watch_terms_enabled(value, [":443"], False)
        self.assertEqual(updated, [":443"])
        self.assertEqual(enabled_watch_terms(value), ["API Gateway"])

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "watchlist.json"
            write_watchlist(value, path)
            loaded, warnings = load_watchlist(path)
            self.assertFalse(warnings)
            self.assertEqual([rule["term"] for rule in loaded["rules"]], ["API Gateway", ":443"])
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode) & 0o077, 0)

        value, removed = remove_watch_terms(value, ["api gateway"])
        self.assertEqual(removed, ["API Gateway"])
        self.assertEqual([rule["term"] for rule in value["rules"]], [":443"])

    def test_normalization_reports_invalid_and_duplicate_rules(self):
        value, warnings = normalize_watchlist({
            "schema_version": 1,
            "kind": "wirescope-watchlist",
            "rules": [
                {"id": "invalid", "term": " Browser ", "enabled": "yes"},
                {"term": "browser"},
                {"term": ""},
                "not-an-object",
            ],
        })
        self.assertEqual(len(value["rules"]), 1)
        self.assertEqual(value["rules"][0]["term"], "Browser")
        self.assertTrue(value["rules"][0]["enabled"])
        self.assertGreaterEqual(len(warnings), 4)

    def test_canonical_keys_are_locale_independent_and_match_native_client(self):
        self.assertEqual(canonical_watch_term("ＣＡＦÉ"), "café")
        self.assertEqual(canonical_watch_term("Straße"), canonical_watch_term("STRASSE"))
        self.assertNotEqual(canonical_watch_term("Café"), canonical_watch_term("CAFE"))
        value, added, duplicates = add_watch_terms(empty_watchlist(), ["Straße", "STRASSE", "Café", "CAFE"])
        self.assertEqual(added, ["Straße", "Café", "CAFE"])
        self.assertEqual(duplicates, ["STRASSE"])
        self.assertEqual(len(value["rules"]), 3)

    def test_merge_preserves_current_rule_state_and_adds_new_terms(self):
        current, _, _ = add_watch_terms(empty_watchlist(), ["Browser"])
        incoming, _, _ = add_watch_terms(empty_watchlist(), ["browser", "VPN"], enabled=False)
        merged, added = merge_watchlists(current, incoming)
        self.assertEqual(added, ["VPN"])
        self.assertEqual([rule["term"] for rule in merged["rules"]], ["Browser", "VPN"])
        self.assertEqual(enabled_watch_terms(merged), ["Browser"])

    def test_transactional_mutations_preserve_changes_from_other_clients(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "watchlist.json"

            def add(term):
                def mutation(current):
                    updated, _added, _duplicates = add_watch_terms(current, [term])
                    return updated

                mutate_watchlist(mutation, path)

            add("App")
            stale, _warnings = load_watchlist(path)
            add("CLI")

            def disable_app(current):
                updated, _changed = set_watch_terms_enabled(current, ["App"], False)
                return updated

            mutate_watchlist(disable_app, path)
            loaded, warnings = load_watchlist(path)
            self.assertFalse(warnings)
            self.assertEqual({rule["term"] for rule in loaded["rules"]}, {"App", "CLI"})
            self.assertEqual(enabled_watch_terms(loaded), ["CLI"])
            self.assertEqual([rule["term"] for rule in stale["rules"]], ["App"])

    def test_invalid_json_and_symlinks_fail_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            malformed = root / "malformed.json"
            malformed.write_text("{", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "invalid watchlist JSON"):
                load_watchlist(malformed)

            target = root / "target.json"
            target.write_text(json.dumps(empty_watchlist()), encoding="utf-8")
            link = root / "link.json"
            link.symlink_to(target)
            with self.assertRaisesRegex(OSError, "refusing symlink"):
                load_watchlist(link)

            oversized = root / "oversized.json"
            with oversized.open("wb") as stream:
                stream.truncate(MAX_WATCHLIST_BYTES + 1)
            with self.assertRaisesRegex(ValueError, "byte limit"):
                load_watchlist(oversized)

    def test_cli_alias_add_disable_and_list_share_one_private_file(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "watchlist.json"
            environment = {"WIRESCOPE_WATCHLIST": str(path), "WIRESCOPE_LANGUAGE": "en"}
            with mock.patch.dict(os.environ, environment):
                stdout = io.StringIO()
                with redirect_stdout(stdout), self.assertRaises(SystemExit) as added:
                    cli.main(["watchlist", "add", "Browser", ":443", "--json"])
                self.assertEqual(added.exception.code, 0)
                self.assertEqual(json.loads(stdout.getvalue())["summary"]["enabled"], 2)

                with redirect_stdout(io.StringIO()), self.assertRaises(SystemExit) as disabled:
                    cli.main(["wl", "disable", ":443"])
                self.assertEqual(disabled.exception.code, 0)

                stdout = io.StringIO()
                with redirect_stdout(stdout), self.assertRaises(SystemExit) as listed:
                    cli.main(["watchlist", "--json", "list"])
                self.assertEqual(listed.exception.code, 0)
                self.assertEqual(json.loads(stdout.getvalue())["summary"]["paused"], 1)

            loaded, warnings = load_watchlist(path)
            self.assertFalse(warnings)
            self.assertEqual(enabled_watch_terms(loaded), ["Browser"])
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode) & 0o077, 0)


if __name__ == "__main__":
    unittest.main()
