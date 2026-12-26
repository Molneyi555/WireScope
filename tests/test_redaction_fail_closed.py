"""Regression cases for safe export, using invented data only."""
import unittest
from wirescope.redact import (
    DEFAULT_REDACTION_RULES, SHARE_SAFE_REDACTION_RULES, redact_text, redact_url,
    redact_structure,
)


class RedactionFailureTests(unittest.TestCase):
    def test_malformed_url_does_not_recurse_or_disclose(self):
        for url in (
            "https://[broken-host/private?account=synthetic-secret",
            "https://192.0.2.1:invalid/private?account=synthetic-secret",
        ):
            with self.subTest(url=url):
                self.assertEqual(redact_url(url, rules=SHARE_SAFE_REDACTION_RULES),
                                 "[REDACTED INVALID URL]")
                self.assertNotIn("synthetic-secret", redact_text("error " + url, SHARE_SAFE_REDACTION_RULES))

    def test_default_malformed_url_fails_closed(self):
        url = "https://[broken-host/private?account=synthetic-secret"
        self.assertEqual(redact_url(url), "[REDACTED INVALID URL]")
        self.assertEqual(redact_url(url, show_sensitive=True), url)

    def test_oversized_scalar_does_not_retain_partial_private_key(self):
        policy = DEFAULT_REDACTION_RULES.extend(max_value_chars=40)
        text = ("-----BEGIN " + "PRIVATE KEY-----\nshortsecret\n") + "x" * 100
        self.assertEqual(redact_text(text, policy), "[TRUNCATED FOR PRIVACY]")

    def test_share_safe_query_name_redacts_identifiers(self):
        result = redact_url("https://example.test/?person%40example.test=1", rules=SHARE_SAFE_REDACTION_RULES)
        self.assertNotIn("person%40example.test", result)

    def test_nested_query_in_share_safe_export(self):
        from urllib.parse import quote
        value = "https://[malformed"
        for _ in range(80):
            value = "https://example.test/?q=" + quote(value, safe="")
        result = redact_structure({"url": value}, SHARE_SAFE_REDACTION_RULES)
        self.assertEqual(result["url"], "https://example.test/?q=%5BREDACTED%5D")


if __name__ == "__main__":
    unittest.main()
