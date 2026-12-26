"""Real offline artifact boundary, using only invented rows."""
import json
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch

from wirescope.session import SessionError, SessionStore
from wirescope.session_report import generate_session_html


class HTMLByteBudgetTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.db = self.root / "example.wsdb"
        self.out = self.root / "example.html"
        with SessionStore(str(self.db)) as store:
            sid = store.start_session(title="Invented <scene> 😺")
            store.finish_session(sid)
        self.db_bytes = self.db.read_bytes()

    def test_exact_utf8_boundary_and_atomic_rejection(self):
        for safe in (False, True):
            with self.subTest(safe=safe):
                title = "Тест <&> 😺"
                expected = generate_session_html(str(self.db), str(self.out), title=title, share_safe=safe)
                actual = self.out.read_bytes()
                text = actual.decode("utf-8")
                self.assertGreater(len(actual), len(text))
                self.assertIn("Тест &lt;&amp;&gt; 😺", text)
                raw = text.split('<script id="wirescope-session-data" type="application/json">', 1)[1].split('</script>', 1)[0]
                self.assertEqual(raw, json.dumps(expected, ensure_ascii=False, separators=(",", ":")).replace("<", "\\u003c"))
                self.assertEqual(json.loads(raw), expected)
                generate_session_html(str(self.db), str(self.out), title=title, share_safe=safe,
                                      max_output_bytes=len(actual))
                self.assertEqual(self.out.read_bytes(), actual)
                self.out.write_bytes(b"keep this existing report")
                before = set(self.root.iterdir())
                with self.assertRaisesRegex(SessionError, "UTF-8 byte limit"):
                    generate_session_html(str(self.db), str(self.out), title=title, share_safe=safe,
                                          max_output_bytes=len(actual) - 1)
                self.assertEqual(self.out.read_bytes(), b"keep this existing report")
                self.assertEqual(set(self.root.iterdir()), before)
                self.assertEqual(self.db.read_bytes(), self.db_bytes)
                self.assertEqual(stat.S_IMODE(self.out.stat().st_mode), 0o600)

    def test_bad_limit_rejected_before_selecting_data(self):
        for limit in (True, False, 0, -1, 1.5, 1 << 40):
            with self.subTest(limit=limit), patch("wirescope.session_report.build_session_report_data",
                                                  side_effect=AssertionError):
                with self.assertRaisesRegex(SessionError, "byte limit"):
                    generate_session_html(str(self.db), str(self.out), max_output_bytes=limit)
        self.assertFalse(self.out.exists())

    def test_late_escaping_growth_rolls_back_without_partial_artifact(self):
        with patch("wirescope.session_report.build_session_report_data", return_value={"x": ["<" * 80000]}):
            before = set(self.root.iterdir())
            with self.assertRaisesRegex(SessionError, "UTF-8 byte limit"):
                generate_session_html(str(self.db), str(self.out), max_output_bytes=400000)
            self.assertEqual(set(self.root.iterdir()), before)
            self.assertFalse(self.out.exists())

    def test_invalid_unicode_or_nonfinite_json_never_replaces_output(self):
        for value in (float("nan"), "\ud800"):
            with self.subTest(value=repr(value)), patch(
                "wirescope.session_report.build_session_report_data", return_value={"timeline": [value]}
            ):
                self.out.write_bytes(b"unchanged")
                with self.assertRaisesRegex(SessionError, "valid UTF-8 JSON"):
                    generate_session_html(str(self.db), str(self.out))
                self.assertEqual(self.out.read_bytes(), b"unchanged")

    def test_escaped_title_is_counted_even_if_source_characters_fit(self):
        title = "&" * 80000
        before = set(self.root.iterdir())
        with self.assertRaisesRegex(SessionError, "UTF-8 byte limit"):
            generate_session_html(str(self.db), str(self.out), title=title, max_output_bytes=200000)
        self.assertEqual(set(self.root.iterdir()), before)
