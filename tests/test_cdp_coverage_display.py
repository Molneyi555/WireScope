import contextlib
import io
import tempfile
import unittest
from pathlib import Path
from wirescope import cli
from wirescope.analyzer import analyze_cdp_events
from wirescope.report import generate_html_report

class CDPCoverageDisplayTests(unittest.TestCase):
    def test_incomplete_transfer_is_not_presented_as_complete(self):
        events = [
            {"type":"cdp_event","method":"Network.requestWillBeSent","params":{"requestId":"one","timestamp":1,"request":{"url":"https://demo.invalid/one","method":"GET"}}},
            {"type":"cdp_event","method":"Network.loadingFinished","params":{"requestId":"one","timestamp":1.1,"encodedDataLength":120}},
            {"type":"cdp_event","method":"Network.requestWillBeSent","params":{"requestId":"two","timestamp":2,"request":{"url":"https://demo.invalid/two","method":"GET"}}},
        ]
        report=analyze_cdp_events(events)
        self.assertIsNone(report["summary"]["cdp_request_evidence"]["transfer_bytes"]["complete_total"])
        out=io.StringIO()
        with contextlib.redirect_stdout(out):
            cli.print_analysis(report)
        self.assertIn("observed subtotal",out.getvalue())
        self.assertIn("1/2 reported",out.getvalue())
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"report.html"
            generate_html_report(report,str(p))
            doc=p.read_text()
        self.assertIn("observed subtotal",doc)
        self.assertIn("1/2 reported",doc)

    def test_compare_does_not_treat_partial_subtotal_as_measured(self):
        import json
        from wirescope.analyzer import compare_recordings
        from wirescope.budget import evaluate_budgets
        events = [
            {"type":"cdp_event","method":"Network.requestWillBeSent","params":{"requestId":"one","timestamp":1,"request":{"url":"https://demo.invalid/one","method":"GET"}}},
            {"type":"cdp_event","method":"Network.loadingFinished","params":{"requestId":"one","timestamp":1.1,"encodedDataLength":120}},
            {"type":"cdp_event","method":"Network.requestWillBeSent","params":{"requestId":"two","timestamp":2,"request":{"url":"https://demo.invalid/two","method":"GET"}}},
        ]
        complete=events+[{"type":"cdp_event","method":"Network.loadingFinished","params":{"requestId":"two","timestamp":2.1,"encodedDataLength":50}}]
        with tempfile.TemporaryDirectory() as d:
            before,after=Path(d)/"before.jsonl",Path(d)/"after.jsonl"
            for p,rows in ((before,events),(after,complete)):
                p.write_text("".join(json.dumps(row)+"\n" for row in rows))
            result=compare_recordings(str(before),str(after))["deltas"]["transfer_bytes"]
        self.assertEqual((result["before"],result["after"],result["delta"]),(None,170,None))
        with self.assertRaises(ValueError):
            evaluate_budgets(analyze_cdp_events(events),{"max_transfer_bytes":1000})
