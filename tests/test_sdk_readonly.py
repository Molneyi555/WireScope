"""Public SDK contract tested on invented local inputs only."""
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from wirescope.sdk import SDKError, SDK_SCHEMA_VERSION, review_har


def row(number, ms, body=None, headers=None, status=200):
    response = {"status": status, "content": {"mimeType": "text/plain", "text": "DONT_EXPORT_BODY"}}
    if body is not None:
        response["bodySize"] = body
    if headers is not None:
        response["headersSize"] = headers
    return {"startedDateTime": f"2026-01-02T00:00:0{number}Z", "time": ms,
            "request": {"method": "GET", "url": f"https://secret.invalid/private?token=DONT_EXPORT_TOKEN"},
            "response": response}


class SDKReadOnlyTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.path = self.root / "DONT_EXPORT_FILENAME.har"

    def write(self, rows):
        self.path.write_text(json.dumps({"log": {"entries": rows,
                                                "pages": [{"id":"DONT_EXPORT_PAGE","pageTimings":{"onLoad":50}}]}}),
                             encoding="utf-8")

    def test_actual_synthetic_qa_budget_pass_and_fail_with_redaction(self):
        self.write([row(0,20,100,10), row(1,30,200,20,404)])
        original = self.path.read_bytes()
        with patch("socket.socket", side_effect=AssertionError("network not allowed")), \
                patch("subprocess.Popen", side_effect=AssertionError("external command not allowed")), \
                patch("tempfile.TemporaryDirectory", side_effect=AssertionError("no temporary output")), \
                patch("wirescope.config.load_config", side_effect=AssertionError("no config")):
            passed = review_har(self.path, budgets={"max_requests":2,"max_transfer_bytes":330,
                                                    "max_page_span_ms":1100})
            failed = review_har(self.path, budgets={"max_http_errors":0})
        self.assertEqual(passed["schema_version"], SDK_SCHEMA_VERSION)
        self.assertEqual(passed["budget"]["state"],"pass")
        self.assertTrue(passed["budget"]["passed"])
        self.assertEqual(failed["budget"]["state"],"fail")
        self.assertFalse(failed["budget"]["passed"])
        self.assertEqual(passed["metrics"]["transfer_bytes"],330)
        self.assertEqual(passed["metrics"]["requests"],2)
        self.assertEqual(passed["metrics"]["navigation_onload_ms"],50)
        self.assertEqual(passed["metrics"]["http_errors"],1)
        self.assertEqual(self.path.read_bytes(),original)
        self.assertEqual(list(self.root.iterdir()),[self.path])
        encoded = json.dumps(passed, allow_nan=False)
        for marker in ("DONT_EXPORT_BODY","DONT_EXPORT_TOKEN","secret.invalid","DONT_EXPORT_FILENAME","DONT_EXPORT_PAGE", str(self.root)):
            self.assertNotIn(marker,encoded)

    def test_unknown_is_not_pass_and_valid_zero_is_known(self):
        self.write([row(0,20,None,7),row(1,None,0,0)])
        data = review_har(self.path,budgets={"max_transfer_bytes":100,"max_page_span_ms":5000,
                                            "max_requests":1})
        self.assertIsNone(data["metrics"]["transfer_bytes"])
        self.assertIsNone(data["metrics"]["page_span_ms"])
        self.assertEqual(data["coverage"]["transfer_bytes"]["observed_sum"],7)
        self.assertEqual(data["coverage"]["transfer_bytes"]["reported"],1)
        checks = {x["policy"]:x for x in data["budget"]["checks"]}
        self.assertEqual(checks["max_transfer_bytes"]["state"],"unknown")
        self.assertIsNone(checks["max_transfer_bytes"]["passed"])
        self.assertEqual(data["budget"]["state"],"fail") # known failure cannot vanish
        self.assertEqual(review_har(self.path,budgets={"max_transfer_bytes":100})["budget"]["state"],"unknown")
        self.write([row(0,0,0,0)])
        data = review_har(self.path,budgets={"max_transfer_bytes":0,"max_page_span_ms":0})
        self.assertEqual(data["metrics"]["transfer_bytes"],0)
        self.assertTrue(data["budget"]["passed"])

    def test_no_policy_and_empty_source_distinguish_unknown(self):
        self.write([])
        result = review_har(self.path)
        self.assertIsNone(result["budget"])
        self.assertEqual(result["metrics"]["requests"],0)
        self.assertIsNone(result["metrics"]["transfer_bytes"])
        self.assertIsNone(result["metrics"]["page_span_ms"])

    def test_invalid_budget_and_input_errors_are_safe(self):
        self.write([row(0,10,1,1)])
        for kwargs in ({"budgets":{"DONT_EXPORT_BAD_KEY":1}},
                       {"budgets":{"max_requests":True}}, {"budgets":{}},
                       {"max_source_bytes":True},{"max_requests":0}):
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(SDKError) as caught:
                    review_har(self.path,**kwargs)
                self.assertNotIn("DONT_EXPORT",str(caught.exception))
        self.path.write_text('{"log":{"entries":[{"request":{"url":"DONT_EXPORT_PRIVATE"},"response":[]} ]}}')
        with self.assertRaises(SDKError) as caught:
            review_har(self.path)
        self.assertEqual(caught.exception.code,"invalid-input")
        self.assertNotIn("DONT_EXPORT",str(caught.exception))

    def test_review_agrees_with_offline_analysis_and_does_not_expose_findings(self):
        from wirescope.analyzer import analyze_recording
        from wirescope.budget import report_metrics
        self.write([row(0,20,1,2),row(1,None,None,4)])
        cli_metrics = report_metrics(analyze_recording(str(self.path)))
        result = review_har(self.path)
        self.assertEqual({key:value for key,value in result["metrics"].items() if value is not None},
                         cli_metrics)
        self.assertNotIn("findings",result)
        self.assertNotIn("requests",result)
        self.assertNotIn("source_metadata",result)

    def test_limit_symlink_fifo_missing_and_bad_suffix(self):
        self.write([row(0,10,1,1),row(1,10,1,1)])
        with self.assertRaises(SDKError) as caught:
            review_har(self.path,max_source_bytes=2)
        self.assertEqual(caught.exception.code,"source-limit")
        with self.assertRaises(SDKError) as caught:
            review_har(self.path,max_requests=1)
        self.assertEqual(caught.exception.code,"request-limit")
        link=self.root/"link.har"
        link.symlink_to(self.path)
        with self.assertRaises(SDKError):
            review_har(link)
        if hasattr(os,"mkfifo"):
            fifo=self.root/"fifo.har"
            os.mkfifo(fifo)
            with self.assertRaises(SDKError):
                review_har(fifo)
        for path in (self.root/"missing.har",self.root/"not-har.json", "https://example.invalid/a.har"):
            with self.assertRaises(SDKError) as caught:
                review_har(path)
            self.assertNotIn(str(path),str(caught.exception))
