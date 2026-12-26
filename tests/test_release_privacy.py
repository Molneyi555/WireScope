"""The release gate inspects filenames, never network evidence contents."""
import unittest
from scripts.release_privacy import blocked_paths


class ReleasePrivacyTests(unittest.TestCase):
    def test_artifacts_blocked(self):
        names = ["investigation.wsdb", "investigation.wsdb-wal",
                 "logs/network.jsonl", "Capture.PCAPNG", "reports/session.har",
                 "private/report.html", ".env", "sub/.env.local"]
        self.assertEqual(blocked_paths(names), sorted(names))

    def test_code_docs_and_explicit_env_template_allowed(self):
        names = ["wirescope/report.py", "docs/ARCHITECTURE.md", "README.md",
                 ".env.example", "tests/fixtures/macos/socket.txt"]
        self.assertEqual(blocked_paths(names), [])

    def test_capture_inside_fixture_is_not_implicitly_trusted(self):
        self.assertEqual(blocked_paths(["tests/fixtures/something.pcap"]),
                         ["tests/fixtures/something.pcap"])

if __name__ == "__main__":
    unittest.main()
