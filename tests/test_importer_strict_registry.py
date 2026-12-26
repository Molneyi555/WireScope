"""Bounded, race-safe registry decoding and conservative sensor projections."""
from __future__ import annotations

import json
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from wirescope import importers as im
from wirescope.import_preview import inspect_import
from wirescope.session import SessionStore, SessionError, import_recording


class StrictImporterTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)

    def put(self,name,value):
        path=self.root/name
        path.write_text(json.dumps(value),encoding="utf-8")
        return path

    def jsonl(self,name,records):
        path=self.root/name
        path.write_text("".join(json.dumps(row)+"\n" for row in records),encoding="utf-8")
        return path

    def test_strict_jsonl_rejects_lone_surrogate_keys_values_and_long_integer(self):
        records=[b'{"secret_\\ud800":1}',b'{"type":"fixture","value":"\\udc00"}',
                 b'{"value":'+b'9'*1500+b'}']
        path=self.root/"fixture.jsonl"
        for record in records:
            with self.subTest(length=len(record)):
                path.write_bytes(b'{"type":"ok"}\n'+record+b'\n')
                report=inspect_import(str(path),"jsonl")
                self.assertEqual(report["status"],"invalid")
                self.assertEqual(report["error"]["line"],2)
                self.assertNotIn("secret_",json.dumps(report))
        path.write_bytes(b'{"value":"\\ud83d\\ude00"}\n')
        self.assertEqual(inspect_import(str(path),"jsonl")["status"],"complete")

    def test_flat_scalar_values_have_bounded_shape(self):
        path=self.put("fixture.netlog",{"events":[{"type":3,"params":{"samples":list(range(100))}}]})
        with patch.object(im,"MAX_JSON_VALUES",25):
            self.assertEqual(inspect_import(str(path),"netlog")["status"],"invalid")

    def test_descriptor_open_rejects_swapped_symlink_before_read(self):
        path=self.put("fixture.netlog",{"events":[{"type":1}]})
        other=self.put("other.netlog",{"events":[{"type":2}]})
        original=im.os.open
        swapped=False
        def swap(candidate,flags,*args,**kwargs):
            nonlocal swapped
            if Path(candidate)==path and not swapped:
                swapped=True
                path.rename(self.root/"original.netlog")
                path.symlink_to(other)
            return original(candidate,flags,*args,**kwargs)
        with patch.object(im.os,"open",new=swap):
            report=inspect_import(str(path),"netlog")
        self.assertTrue(swapped)
        self.assertEqual(report["status"],"invalid")
        self.assertTrue(path.is_symlink())
        self.assertEqual(json.loads(other.read_text())["events"][0]["type"],2)

    @unittest.skipUnless(hasattr(os,"mkfifo") and hasattr(os,"O_NONBLOCK"),"POSIX FIFOs only")
    def test_swapped_fifo_rejected_with_nonblocking_open(self):
        path=self.put("fixture.netlog",{"events":[]})
        original=im.os.open
        swapped=False
        def swap(candidate,flags,*args,**kwargs):
            nonlocal swapped
            if Path(candidate)==path and not swapped:
                self.assertTrue(flags & os.O_NONBLOCK)
                swapped=True
                path.rename(self.root/"original.netlog")
                os.mkfifo(path)
            return original(candidate,flags,*args,**kwargs)
        with patch.object(im.os,"open",new=swap):
            report=inspect_import(str(path),"netlog")
        self.assertTrue(swapped)
        self.assertEqual(report["status"],"invalid")
        self.assertTrue(stat.S_ISFIFO(path.lstat().st_mode))

    def test_blank_lines_count_against_physical_line_budget(self):
        path=self.root/"fixture.jsonl"
        path.write_bytes(b'\n\n\n{"type":"fixture"}\n')
        with patch.object(im,"MAX_JSONL_PHYSICAL_LINES",3):
            self.assertEqual(inspect_import(str(path),"jsonl")["status"],"invalid")

    def test_midstream_growth_detected_before_new_records_emitted(self):
        path=self.jsonl("fixture.jsonl",[{"type":"one"},{"type":"two"}])
        importer=im.get_importer("jsonl")
        stream=importer.stream_events(path)
        self.assertEqual(next(stream)["source_index"],1)
        with path.open("ab") as out:
            out.write(b'{"type":"injected"}\n')
        with self.assertRaises(im.ImporterError):
            list(stream)

    def test_restored_bytes_mtime_detected_by_ctime(self):
        path=self.jsonl("fixture.jsonl",[{"type":"one"},{"type":"two"}])
        initial=path.read_bytes()
        info=path.stat()
        stream=im.get_importer("jsonl").stream_events(path)
        next(stream)
        path.write_bytes(initial.replace(b"two",b"new"))
        path.write_bytes(initial)
        os.utime(path,ns=(info.st_atime_ns,info.st_mtime_ns))
        with self.assertRaises(im.ImporterError):
            list(stream)

    def test_qlog_ambiguous_containers_never_claim_complete(self):
        path=self.put("fixture.qlog",{"traces":[{"events":[[1,"quic","packet_sent",{}]]}],
                                       "events":[[2,"quic","packet_lost",{}]]})
        self.assertEqual(inspect_import(str(path),"qlog")["status"],"invalid")
        with self.assertRaises(im.ImporterError):
            list(im.get_importer("qlog").stream_events(path))

    def test_qlog_field_table_limit_is_checked_before_decode(self):
        path=self.put("fixture.qlog",{"traces":[{"event_fields":["time","category","name","data"],
                                                "events":[[1,"quic","packet_sent",{}]]}]})
        with patch.object(im,"MAX_QLOG_EVENT_FIELDS",3):
            self.assertEqual(inspect_import(str(path),"qlog")["status"],"invalid")

    def test_netlog_code_zero_and_ambiguous_mapping_no_arbitrary_fallback(self):
        path=self.put("fixture.netlog",{"events":[{"time":0,"type":0},{"time":1,"type":7}],
            "constants":{"logEventTypes":{"QUIC_FALLBACK":7,"SSL_ERROR":"7"}}})
        events=[row["event"] for row in im.get_importer("netlog").stream_events(path)]
        self.assertEqual([row["netlog_type"] for row in events],["0","7"])
        self.assertEqual(events[1]["netlog_type_resolution"],"ambiguous")

    def test_preview_has_counts_of_known_estimated_and_unmapped_clock_without_payload(self):
        path=self.put("fixture.netlog",{"constants":{"timeTickOffset":"1767225600000"},
            "events":[{"type":1,"time":1,"params":{"secret":"PRIVATE_VALUE"}},
                      {"type":1,"time":"invalid"}]})
        report=inspect_import(str(path),"netlog")
        self.assertEqual(report["status"],"complete")
        self.assertEqual(report["clock_counts"],{"wall_time":0,"estimated_wall_time":1,
                                                 "unknown_wall_time":1,"not_normalized_by_preview":0})
        self.assertNotIn("PRIVATE_VALUE",json.dumps(report))

    def test_suricata_malformed_nested_alert_rejected_with_line_and_no_graph(self):
        path=self.jsonl("fixture.eve.jsonl",[{"event_type":"flow","flow_id":1},
                   {"event_type":"alert","flow_id":1,"alert":["PRIVATE_ALERT"]}])
        report=inspect_import(str(path),"suricata-eve")
        self.assertEqual(report["status"],"invalid")
        self.assertEqual(report["error"]["line"],2)
        self.assertNotIn("PRIVATE_ALERT",json.dumps(report))
        db=self.root/"out.wsdb"
        with self.assertRaises((SessionError,im.ImporterError)):
            import_recording(str(path),str(db),importer_format="suricata-eve")
        with SessionStore(str(db),read_only=True) as store:
            self.assertEqual(store.summary()["counts"]["events"],0)
            self.assertEqual(store.summary()["counts"]["entities"],0)

    def test_suricata_v3_dns_owner_and_answer_type_conservative(self):
        one={"event_type":"dns","flow_id":7,"timestamp":"2026-01-01T00:00:00Z",
             "dns":{"version":3,"id":0,"type":"response",
                 "queries":[{"rrname":"one.example.test","rrtype":"A"}],
                 "answers":[{"rrname":"one.example.test","rrtype":"A","rdata":"192.0.2.1","ttl":0},
                            {"rrname":"other.example.test","rrtype":"A","rdata":"192.0.2.2","ttl":30},
                            {"rrname":"one.example.test","rrtype":"CNAME","rdata":"192.0.2.3"},
                            {"rrname":"one.example.test","rrtype":"AAAA","rdata":"192.0.2.4"}]}}
        multiple={"event_type":"dns","flow_id":8,
                  "dns":{"version":3,"queries":[{"rrname":"first.example.test","rrtype":"A"},
                                               {"rrname":"second.example.test","rrtype":"A"}],
                         "answers":[{"rrname":"first.example.test","rrtype":"A","rdata":"192.0.2.5"}]}}
        path=self.jsonl("fixture.eve.jsonl",[one,multiple])
        events=[row["event"] for row in im.get_importer("suricata-eve").stream_events(path)]
        self.assertEqual(events[0]["transaction_id"],0)
        self.assertEqual(events[0]["domain"],"one.example.test")
        self.assertEqual(events[0]["answers"],[{"address":"192.0.2.1","rrname":"one.example.test","rrtype":"A","ttl":0}])
        self.assertEqual(events[0]["answer_association"]["not_associated_rows"],3)
        self.assertIsNone(events[1]["domain"])
        self.assertEqual(events[1]["answers"],[])
        self.assertEqual(events[1]["answer_association"]["not_associated_rows"],1)
        self.assertEqual(events[1]["suricata"],multiple)
        evidence=inspect_import(str(path),"suricata-eve")["projection_evidence"]
        self.assertEqual(evidence["dns_single_name_records"],1)
        self.assertEqual(evidence["dns_ambiguous_or_unavailable_records"],1)
        self.assertEqual(evidence["dns_reported_answer_rows"],5)
        self.assertEqual(evidence["dns_associated_address_rows"],1)
        self.assertEqual(evidence["dns_not_associated_rows"],4)
        db=self.root/"out.wsdb"
        import_recording(str(path),str(db),importer_format="suricata-eve")
        with SessionStore(str(db),read_only=True) as store:
            domains=[row["label"] for row in store.entities(entity_type="domain",limit=100)]
            ip_addresses=[row["label"] for row in store.entities(entity_type="ip",limit=100)]
        self.assertEqual(domains,["one.example.test"])
        self.assertEqual(ip_addresses,["192.0.2.1"])

    def test_grouped_and_request_answers_do_not_create_associations_or_invent_details(self):
        rows=[{"event_type":"dns","dns":{"version":3,"queries":[{"rrname":"grouped.example.test","rrtype":"A"}],
                                        "grouped":{"A":["192.0.2.1"]}}},
              {"event_type":"dns","dns":{"version":3,"type":"request","queries":[{"rrname":"query.example.test","rrtype":"A"}],
                                        "answers":[{"rrname":"query.example.test","rrtype":"A","rdata":"192.0.2.2"}]}},
              {"event_type":"alert","flow_id":1},{"event_type":"http","http":{"hostname":"host.example.test"}}]
        path=self.jsonl("fixture.eve.jsonl",rows)
        events=[row["event"] for row in im.get_importer("suricata-eve").stream_events(path)]
        self.assertEqual(events[0]["answers"],[])
        self.assertTrue(events[0]["answer_association"]["grouped_answers_present"])
        self.assertEqual(events[1]["answers"],[])
        self.assertFalse(events[1]["answer_association"]["answer_message_eligible"])
        self.assertEqual(events[2]["type"],"network.suricata.observed")
        self.assertEqual(events[2]["projection_status"],"component-unavailable")
        self.assertIsNone(events[3]["url"])
        projection=inspect_import(str(path),"suricata-eve")["projection_evidence"]
        self.assertEqual(projection["component_unavailable_records"],1)
        self.assertEqual(projection["dns_grouped_records"],1)
