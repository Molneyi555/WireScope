import argparse
import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from wirescope import cli
from wirescope.analyzer import analyze_recording, compare_recordings
from wirescope.budget import evaluate_budgets

class HARBudgetDisplayTests(unittest.TestCase):
    def write(self, path, responses):
        rows=[{"startedDateTime":f"2026-01-02T00:00:0{i}Z","time":10,
               "request":{"method":"GET","url":f"https://demo.invalid/{i}"},
               "response":{"status":200,**response},**extra}
              for i,(response,extra) in enumerate(responses)]
        path.write_text(json.dumps({"log":{"entries":rows}}))
        return str(path)

    def test_partial_transfer_and_cache_cannot_pass_or_look_complete(self):
        with tempfile.TemporaryDirectory() as td:
            a=self.write(Path(td)/"a.har",[({"bodySize":10,"headersSize":5},{}),({"bodySize":2},{})])
            b=self.write(Path(td)/"b.har",[({"bodySize":10,"headersSize":5},{"_fromCache":"memory"}),({"bodySize":2,"headersSize":3},{"_fromCache":"disk"})])
            report=analyze_recording(a)
            for rules in ({"max_transfer_bytes":1000},{"min_cache_percent":0}):
                with self.assertRaises(ValueError):
                    evaluate_budgets(report,rules)
            self.assertTrue(evaluate_budgets(analyze_recording(b),{"max_transfer_bytes":20,"min_cache_percent":100})["passed"])
            comp=compare_recordings(a,b)["deltas"]["transfer_bytes"]
            self.assertEqual((comp["before"],comp["after"],comp["delta"]),(None,20,None))
            output=io.StringIO()
            with contextlib.redirect_stdout(output):
                cli.print_analysis(report)
                cli.command_har(argparse.Namespace(file=a,show_sensitive=False,json=False,limit=25))
            visible=output.getvalue()
            self.assertIn("observed subtotal",visible)
            self.assertIn("Cache hit rate unavailable",visible)
