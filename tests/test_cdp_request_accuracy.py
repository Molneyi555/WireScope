"""Golden synthetic Chrome DevTools events. No browsers or sockets are used."""
import unittest

from wirescope.analyzer import analyze_cdp_events, timing_delta


def e(name, rid="id", *, session=None, **params):
    result = {"type": "cdp_event", "method": "Network." + name,
              "params": {"requestId": rid, **params}}
    if session is not None:
        result["sessionId"] = session
    return result


def start(url="https://a.example.invalid/", t=1, rid="id", session=None, **params):
    return e("requestWillBeSent", rid, session=session, timestamp=t,
             request={"method": "GET", "url": url}, **params)


class CDPRequestAccuracyTests(unittest.TestCase):
    def test_redirect_chain_preserves_intervals_and_encoded_sizes(self):
        a, b, c = ("https://" + x + ".example.invalid/" for x in ("a", "b", "c"))
        events = [
            start(a, 1),
            start(b, 1.03, redirectResponse={"url": a, "status": 301, "encodedDataLength": 120}),
            start(c, 1.08, redirectResponse={"url": b, "status": 302, "encodedDataLength": 80}),
            e("responseReceived", response={"url": c, "status": 200}),
            e("dataReceived", dataLength=1000),
            e("loadingFinished", timestamp=1.5, encodedDataLength=650),
            e("loadingFinished", timestamp=99, encodedDataLength=9000),
        ]
        report = analyze_cdp_events(events)
        rows = report["requests"]
        self.assertEqual([(r["url"], r["redirect_index"], r["duration_ms"], r["cdp_state"])
                          for r in rows],
                         [(a, 0, 30, "redirected"), (b, 1, 50, "redirected"), (c, 2, 420, "finished")])
        self.assertEqual([r["request_occurrence"] for r in rows], [0, 1, 2])
        self.assertEqual([r["transfer_bytes"] for r in rows], [120, 80, 650])
        self.assertEqual(report["summary"]["transfer_bytes"], 850)
        self.assertEqual(report["summary"]["page_span_ms"], 500)
        self.assertEqual(report["summary"]["redirects"], 2)

    def test_id_reuse_and_stale_events_do_not_overwrite(self):
        a, b = "https://a.example.invalid/", "https://b.example.invalid/"
        events = [
            start(a, 1), e("loadingFailed", timestamp=1.1, errorText="synthetic failure", canceled=True),
            start(b, 2), e("loadingFinished", timestamp=1.2, encodedDataLength=100),
            e("responseReceived", response={"url": a, "status": 404}),
            e("responseReceived", response={"url": b, "status": 200}),
            e("loadingFinished", timestamp=2.2, encodedDataLength=0),
            e("loadingFailed", timestamp=2.3, errorText="stale"),
        ]
        report = analyze_cdp_events(events)
        rows = report["requests"]
        self.assertEqual([(r["redirect_index"], r["request_occurrence"], r["duration_ms"], r["status"])
                          for r in rows], [(0, 0, 100, 0), (0, 1, 200, 200)])
        self.assertTrue(rows[0]["failed"])
        self.assertFalse(rows[1]["failed"])
        self.assertEqual(rows[1]["transfer_bytes"], 0)

    def test_cache_marker_is_sticky_and_headers_not_cross_linked(self):
        events = [
            e("requestWillBeSentExtraInfo", headers={"x-detail": "only-single"}, rid="one"),
            start(rid="one"), e("requestServedFromCache", rid="one"),
            e("responseReceived", rid="one", response={"status": 200, "headers": {"x-core": "base"}}),
            e("loadingFinished", rid="one", timestamp=1.3, encodedDataLength=0),
            e("responseReceivedExtraInfo", rid="one", headers={"x-detail": "late-single"}),
            start(t=2), e("responseReceivedExtraInfo", headers={"x-detail": "ambiguous-first"}),
            start(t=2.1, redirectResponse={"status": 302, "headers": {"x-core": "redirect"}}),
            e("responseReceived", response={"status": 200, "headers": {"x-core": "final"}}),
            e("responseReceivedExtraInfo", headers={"x-detail": "ambiguous-second"}),
        ]
        report = analyze_cdp_events(events)
        rows = report["requests"]
        self.assertTrue(rows[0]["from_cache"])
        self.assertEqual(rows[0]["request_headers"]["x-detail"], "only-single")
        self.assertEqual(rows[0]["response_headers"]["x-detail"], "late-single")
        self.assertEqual(rows[1]["response_headers"], {"x-core": "redirect"})
        self.assertEqual(rows[2]["response_headers"], {"x-core": "final"})
        self.assertEqual(report["summary"]["cdp_request_evidence"]["unassigned_extra_info"], 2)

    def test_multiscope_distinct_requests_and_unclosed_coverage(self):
        events = [
            start(session="A", t=1), start(session="B", t=1.1),
            e("loadingFinished", session="A", timestamp=1.2, encodedDataLength=10),
            e("loadingFinished", session="B", timestamp=1.4, encodedDataLength=20),
            start(rid="unclosed", t=2), e("dataReceived", rid="unclosed", dataLength=7),
            start(rid="missing", t=None),
        ]
        report = analyze_cdp_events(events)
        rows = report["requests"]
        self.assertEqual([(r["duration_ms"], r["transfer_bytes"]) for r in rows[:2]], [(200, 10), (300, 20)])
        self.assertIsNone(report["summary"]["page_span_ms"])
        self.assertEqual(report["summary"]["cdp_request_evidence"]["observed_span_ms"], 400)
        self.assertEqual(report["summary"]["cdp_request_evidence"]["transfer_bytes"]["observed_sum"], 30)
        self.assertEqual(report["summary"]["cdp_request_evidence"]["transfer_bytes"]["unavailable"], 2)
        self.assertIsNone(rows[-1]["offset_ms"])
        self.assertIsNone(rows[-2]["duration_ms"])

    def test_malformed_timings_never_turn_into_zero(self):
        for a,b in [(False, 1), (float("nan"), 1), (1, float("inf")), (2,1), (0,-1), (None,1)]:
            self.assertIsNone(timing_delta({"a": a, "b": b}, "a", "b"))
        self.assertEqual(timing_delta({"a": 0, "b": 0}, "a", "b"), 0)
        rows = analyze_cdp_events([start(t=True), e("loadingFinished", timestamp=4)])["requests"]
        self.assertIsNone(rows[0]["offset_ms"])
        self.assertIsNone(rows[0]["duration_ms"])

    def test_document_context_is_local_and_inference_explicit(self):
        events = [
            start("https://cdn.a.invalid/", rid="A", documentURL="https://a.invalid/"),
            start("https://cdn.b.invalid/", rid="B", documentURL="https://b.invalid/"),
            start("https://external.invalid/", rid="C"),
        ]
        rows = analyze_cdp_events(events)["requests"]
        self.assertEqual([r["third_party"] for r in rows], [False,False,True])
        self.assertEqual([r["primary_registrable_domain"] for r in rows], ["a.invalid", "b.invalid", "a.invalid"])
        self.assertEqual([r["primary_domain_source"] for r in rows], ["document_url","document_url","first_request_inference"])
        self.assertEqual([r["third_party_confidence"] for r in rows], ["high","high","low"])
