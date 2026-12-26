"""Golden source-clock checks using invented observations and reopened sessions."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from wirescope.session import (EventEnvelope, SessionStore, correlate_session,
                               import_recording, ingest_session)

T0 = "2026-01-02T00:00:00Z"
T1 = "2026-01-02T00:00:01Z"
T2 = "2026-01-02T00:00:02Z"


def conn(host, fd, stamp):
    return {"type":"connection_open", "timestamp":stamp, "connection":{
        "process":"Synthetic", "pid":42, "user":"", "fd":str(fd), "family":"IPv4",
        "protocol":"TCP", "local":{"host":"198.51.100.10","port":40001+fd},
        "remote":{"host":host,"port":443}, "state":"ESTABLISHED"}}


def dns(domain, host, serial, stamp):
    return {"type":"dns_packet","timestamp":stamp,"domain":domain,
            "answers":[host],"transaction_id":serial}


def request(host, serial, stamp):
    return {"type":"imported_request","timestamp":stamp,"id":serial,
            "url":"https://demo.invalid/","remote_ip":host,"method":"GET","status":200}


class SourceClockCorrelationTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.db = self.root / "sample.wsdb"

    def jsonl(self, rows, name="source.jsonl"):
        path = self.root / name
        path.write_text("\n".join(map(json.dumps, rows)), encoding="utf-8")
        return path

    def reopened(self, sid=None):
        report = correlate_session(str(self.db), session_id=sid)
        with SessionStore(str(self.db), read_only=True) as store:
            events = store.timeline(limit=100)
            relations = store.relations(limit=200)
            v3 = [r for r in relations if str(r.get("rule_id")).startswith("correlate-v3-")]
        return report, events, v3

    def test_imported_missing_assumed_and_boolean_timestamps_not_joined(self):
        host1,host2 = "192.0.2.1","192.0.2.2"
        rows = [dns("known.invalid",host1,"known-dns",T0),
                conn(host1,1,T1), request(host1,"known-http",T2),
                dns("unknown.invalid",host2,"unknown-dns",None),
                conn(host2,2,T1), request(host1,"naive-http","2026-01-02T00:00:02"),
                request(host1,"missing-http",None), request(host1,"invalid-http","not-time"),
                request(host1,"boolean-http",True),
                conn(host1,4,None), conn(host1,5,"2026-01-02T00:00:02"),
                conn(host1,6,"not-time")]
        source = self.jsonl(rows)
        with patch("wirescope.session.utc_now",return_value=T1):
            import_recording(str(source),str(self.db))
        source.unlink()
        report,events,links = self.reopened()
        temporal = {r["relation"]:r for r in links if "window" in r["rule_id"]}
        self.assertEqual(len([r for r in links if r["relation"]=="CONNECTION_RESOLVED_DOMAIN"]),1)
        self.assertIn("CONNECTION_RESOLVED_DOMAIN",temporal)
        by_index = {e["source_index"]: e for e in events}
        for idx,basis in ((1,"source-timezone"),(2,"source-timezone"),(3,"source-timezone"),
                          (4,"ingest-time"),(6,"assumed-utc"),(7,"ingest-time"),
                          (8,"unparseable-source-time"),(9,"unparseable-source-time")):
            self.assertEqual(by_index[idx]["payload"]["clock"]["normalization"],basis)
        self.assertGreaterEqual(report["skipped_events"],5)

    def test_har_valid_wall_time_only_and_no_cross_archive_id_collision(self):
        source = self.jsonl([conn("192.0.2.3",3,T1)])
        initial = import_recording(str(source),str(self.db))
        sid = initial["session_id"]
        files = []
        for i,stamp in enumerate((T2,"2026-01-02T00:00:02",None)):
            har = self.root / f"{i}.har"
            har.write_text(json.dumps({"log":{"entries":[{
                "startedDateTime":stamp, "time":5,
                "request":{"method":"GET","url":f"https://demo.invalid/{i}"},
                "response":{"status":200},"serverIPAddress":"192.0.2.3"}]}}))
            ingest_session(str(self.db),str(har),session_id=sid)
            files.append(har)
        source.unlink()
        for file in files:
            file.unlink()
        _,events,relations = self.reopened(sid)
        har_rows = [e for e in events if e["source"]=="browser.har"]
        self.assertEqual([e["payload"]["clock"]["normalization"] for e in har_rows],
                         ["source-timezone","assumed-utc","ingest-time"])
        self.assertEqual(len([r for r in relations if r["relation"]=="HTTP_CORRELATED_SOCKET"]),1)
        self.assertFalse(any(r["relation"]=="CORRELATED_BY_SOURCE_ID" for r in relations))

    def test_unaligned_estimates_and_invalid_time_do_not_prevent_exact_ids(self):
        remote = "192.0.2.5"
        with SessionStore(str(self.db)) as store:
            sid = store.start_session(source="fixture")
            source_id = store.upsert_entity("connection","socket",session_id=sid)
            target_id = store.upsert_entity("http_request","request",session_id=sid)
            domain_id = store.upsert_entity("domain","a.invalid",session_id=sid)
            def add(kind, key, payload, stamp, correlation=None):
                store.add_event(EventEnvelope(event_type=kind, source="fixture",entity_id=key,
                                              timestamp=stamp,payload=payload,correlation_id=correlation),
                                session_id=sid)
            add("dns.observed",domain_id,{"domain":"a.invalid","answers":[remote],
                   "clock":{"timestamp_is_event_time":True,"storage_timestamp_basis":"source-wall-clock-estimate",
                            "wall_time_utc":T0,"cross_sensor_time_comparable":False}},T0)
            add("connection.opened",source_id,{"connection":{"remote":{"host":remote}}},T1,"shared")
            add("http.request.observed",target_id,{"request":{"remote_ip":remote},
                   "clock":{"normalization":"ingest-time"}},"not-time","shared")
            store.finish_session(sid)
        _,_,links = self.reopened(sid)
        self.assertEqual([r["relation"] for r in links],["CORRELATED_BY_SOURCE_ID"])
        self.assertEqual(links[0]["confidence"],1.0)

    def test_dns_zero_id_is_not_replaced_by_synthetic_source_index(self):
        path = self.jsonl([dns("zero.invalid","192.0.2.8",0,T0),
                           dns("absent.invalid","192.0.2.9",None,T1)])
        import_recording(str(path),str(self.db))
        _, events, _ = self.reopened()
        self.assertEqual(events[0]["correlation_id"], "0")
        self.assertIsNone(events[1]["correlation_id"])

    def test_source_clock_explicit_false_survives_generic_import(self):
        rows = [conn("192.0.2.7",7,T1),
                {**request("192.0.2.7","false-clock",T2),
                 "clock":{"timestamp_is_event_time":False,"storage_timestamp_basis":"ingest-time-index-only"}}]
        path = self.jsonl(rows)
        import_recording(str(path),str(self.db))
        _,events,links = self.reopened()
        self.assertFalse(any(r["relation"]=="HTTP_CORRELATED_SOCKET" for r in links))
        self.assertIs(events[-1]["payload"]["clock"]["timestamp_is_event_time"],False)
