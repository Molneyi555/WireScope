"""Parity of indexed correlation against exhaustive scans with synthetic observations."""
import json
import random
import sqlite3
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from wirescope import session as sm
from wirescope.session import EventEnvelope, SessionError, SessionStore, correlate_session


def exhaustive(conn, sid, dns_window, request_window):
    """Independent, intentionally quadratic reference for these two v3 rules."""
    dns = []
    sockets = []
    expected = {}
    created = ambiguous = skipped = 0
    events = conn.execute("SELECT * FROM events WHERE session_id=? ORDER BY timestamp,sequence", (sid,)).fetchall()
    domains = dict(conn.execute("SELECT entity_key,id FROM entities WHERE entity_type='domain' AND session_id=?", (sid,)))
    for row in events:
        try:
            now = datetime.fromisoformat(row["timestamp"].replace("Z", "+00:00")).timestamp()
        except ValueError:
            skipped += 1
            continue
        p = json.loads(row["payload_json"])
        eid = row["event_id"]
        key = row["entity_id"]
        typ = row["event_type"]
        if typ == "dns.observed":
            if p["domain"] in domains:
                for address in p["answers"]:
                    dns.append((now, p["domain"], address, eid))
        elif typ in ("connection.opened", "connection.closed"):
            host = p["connection"]["remote"]["host"]
            sockets.append((now, key, host, eid))
            candidates = [(t,d,a,ev) for t,d,a,ev in dns if a == host and 0 <= now-t <= dns_window]
            names = {item[1] for item in candidates}
            if len(names) == 1:
                name = next(iter(names))
                expected[(key,"CONNECTION_RESOLVED_DOMAIN",domains[name])] = {
                    "event_id": eid, "evidence_ids": sorted({item[3] for item in candidates}),
                    "time_window_seconds": dns_window,
                }
                created += 1
            elif len(names) > 1:
                ambiguous += 1
        elif typ == "http.request.observed":
            host = p["request"]["remote_ip"]
            candidates = [(t,k,a,ev) for t,k,a,ev in sockets if a == host and abs(now-t) <= request_window]
            keys = {item[1] for item in candidates}
            if len(keys) == 1:
                name = next(iter(keys))
                nearest = min(candidates, key=lambda x: abs(now-x[0]))
                expected[(key,"HTTP_CORRELATED_SOCKET",name)] = {
                    "event_id": eid,
                    "evidence_event_id": nearest[3],
                    "time_delta_ms": round(abs(now-nearest[0])*1000,3),
                }
                created += 1
            elif len(keys) > 1:
                ambiguous += 1
    return expected, (created, ambiguous, skipped)


class CorrelationWindowTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "fixture.wsdb"
        self.origin = datetime(2026,1,1,0,0,tzinfo=timezone.utc)

    def seed(self):
        rng = random.Random(93871)
        with SessionStore(str(self.path)) as store:
            sid = store.start_session(source="fixture")
            domains = {name:store.upsert_entity("domain",name,session_id=sid)
                       for name in ("left.example.test","right.example.test")}
            sockets = [store.upsert_entity("connection",str(i),session_id=sid) for i in range(4)]
            def append(kind, stamp, key, payload):
                store.add_event(EventEnvelope(event_type=kind, source="fixture", timestamp=stamp,
                                              entity_id=key, payload=payload),session_id=sid)
            def stamp(seconds, offset=0):
                return (self.origin + timedelta(seconds=seconds)).astimezone(timezone(timedelta(hours=offset))).isoformat()
            # Equal distance socket tie, duplicate DNS evidence, and exact boundary.
            address = "192.0.2.1"
            domain = "left.example.test"
            append("dns.observed",stamp(0),domains[domain],{"domain":domain,"answers":[address,address]})
            append("connection.opened",stamp(30),sockets[0],{"connection":{"remote":{"host":address}}})
            append("connection.closed",stamp(30),sockets[0],{"connection":{"remote":{"host":address}}})
            request=store.upsert_entity("http_request","tie",session_id=sid)
            append("http.request.observed",stamp(40),request,{"request":{"remote_ip":address}})
            # Distinct text order versus instant ordering (mixed UTC offsets).
            # Other tests cover persisted canonical UTC format; stored events may be offsetful.
            for i in range(470):
                event = rng.randrange(3)
                second = rng.randrange(50,6000)
                offset = rng.choice((-2,-1,0,0,0,1,2))
                host = f"192.0.2.{2+rng.randrange(5)}"
                if event == 0:
                    d = rng.choice(tuple(domains))
                    append("dns.observed",stamp(second,offset),domains[d],{"domain":d,"answers":[host]})
                elif event == 1:
                    k = rng.choice(sockets)
                    append("connection.opened",stamp(second,offset),k,{"connection":{"remote":{"host":host}}})
                else:
                    k = store.upsert_entity("http_request",str(i),session_id=sid)
                    append("http.request.observed",stamp(second,offset),k,{"request":{"remote_ip":host}})
            append("fixture.invalid","invalid-time",None,{})
            store.finish_session(sid)
        return sid

    def snapshot(self):
        conn = sqlite3.connect(self.path.as_uri()+"?mode=ro",uri=True)
        try:
            return tuple(conn.iterdump())
        finally:
            conn.close()

    def compare(self, sid, dns_window, request_window):
        report = correlate_session(str(self.path), session_id=sid,
                                   dns_window_seconds=dns_window,request_window_seconds=request_window)
        conn = sqlite3.connect(self.path.as_uri()+"?mode=ro",uri=True)
        try:
            conn.row_factory = sqlite3.Row
            expected, metrics = exhaustive(conn,sid,dns_window,request_window)
            actual = {
                (r["source_id"],r["relation_type"],r["target_id"]):json.loads(r["evidence_json"])
                for r in conn.execute("SELECT * FROM relations WHERE session_id=? AND rule_id LIKE 'correlate-v3-%'",(sid,))
            }
            self.assertEqual(expected,actual)
            self.assertEqual(metrics,(report["relations_created"],report["ambiguous_matches"],report["skipped_events"]))
            self.assertEqual(conn.execute("PRAGMA integrity_check").fetchone()[0],"ok")
            self.assertEqual(conn.execute("PRAGMA foreign_key_check").fetchall(),[])
        finally:
            conn.close()
        return report

    def test_exact_parity_with_exhaustive_scan_offsets_boundaries_and_ties(self):
        sid = self.seed()
        first = self.compare(sid,30,10)
        self.assertEqual(first,self.compare(sid,30,10))
        self.compare(sid,3600,3600)
        self.compare(sid,0.125,0.125)

    def test_rebuild_limit_and_mid_transaction_failure_leave_database_unchanged(self):
        sid = self.seed()
        self.compare(sid,30,10)
        before = self.snapshot()
        with patch.object(sm,"MAX_INGEST_EVENTS",2):
            with self.assertRaisesRegex(SessionError,"event limit"):
                correlate_session(str(self.path),session_id=sid)
        self.assertEqual(before,self.snapshot())
        original=SessionStore.link
        def fail(store,*args,**kwargs):
            original(store,*args,**kwargs)
            raise RuntimeError("synthetic transaction failure")
        with patch.object(SessionStore,"link",new=fail):
            with self.assertRaisesRegex(RuntimeError,"transaction failure"):
                correlate_session(str(self.path),session_id=sid)
        self.assertEqual(before,self.snapshot())
