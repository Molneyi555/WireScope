import argparse
import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from wirescope.cli import command_compare

class HARCompareCLITests(unittest.TestCase):
    def test_exact_request_and_phase_in_text_comparison(self):
        def row(wait):
            return {"startedDateTime":"2026-01-02T00:00:00Z","time":wait+5,
                    "request":{"method":"GET","url":"https://demo.invalid/data?token=private-test-marker"},
                    "response":{"status":200,"bodySize":10,"headersSize":5},
                    "timings":{"dns":0,"connect":-1,"ssl":-1,"send":1,"wait":wait,"receive":4}}
        with tempfile.TemporaryDirectory() as td:
            a,b=Path(td)/"a.har",Path(td)/"b.har"
            for p, r in ((a,row(10)),(b,row(260))):
                p.write_text(json.dumps({"log":{"entries":[r]}}),encoding="utf-8")
            buf=io.StringIO()
            with contextlib.redirect_stdout(buf):
                command_compare(argparse.Namespace(before=str(a),after=str(b),output=None,json=False,share_safe=False))
        visible=buf.getvalue()
        self.assertIn("Request-level HAR comparison",visible)
        self.assertIn("#1",visible)
        self.assertIn("http_wait +250",visible)
        self.assertNotIn("private-test-marker",visible)
