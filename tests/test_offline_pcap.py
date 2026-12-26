"""Invented Ethernet PCAP bytes only. No sockets, interfaces or live capture."""
from __future__ import annotations

import ipaddress
import json
import shutil
import sqlite3
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from wirescope import importers as im
from wirescope.import_preview import inspect_import
from wirescope.session import SessionStore, SessionError, import_recording, ingest_session


def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack("!"+"H"*(len(data)//2), data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def ethernet(payload: bytes, kind: int = 0x0800) -> bytes:
    # Fictional locally administered MAC values; never shown by decoder.
    return bytes.fromhex("020000000002020000000001") + struct.pack("!H",kind)+payload


def ipv4(payload: bytes, protocol: int, src: str = "192.0.2.10", dst: str = "198.51.100.53",
         fragment: int = 0) -> bytes:
    hdr=struct.pack("!BBHHHBBH4s4s",0x45,0,20+len(payload),123,fragment,64,protocol,0,
                    ipaddress.ip_address(src).packed,ipaddress.ip_address(dst).packed)
    hdr=hdr[:10]+struct.pack("!H",checksum(hdr))+hdr[12:]
    return ethernet(hdr+payload)


def tcp() -> bytes:
    src,dst="192.0.2.10","198.51.100.20"
    header=struct.pack("!HHIIBBHHH",41000,443,123,456,0x50,0x10,4096,0,0)
    pseudo=ipaddress.ip_address(src).packed+ipaddress.ip_address(dst).packed+struct.pack("!BBH",0,6,len(header))
    header=header[:16]+struct.pack("!H",checksum(pseudo+header))+header[18:]
    return ipv4(header,6,src,dst)


def udp(data: bytes, src_port: int = 40000, dst_port: int = 53, *,
        src: str = "192.0.2.10", dst: str = "198.51.100.53") -> bytes:
    length=8+len(data)
    datagram=struct.pack("!HHHH",src_port,dst_port,length,0)+data
    pseudo=ipaddress.ip_address(src).packed+ipaddress.ip_address(dst).packed+struct.pack("!BBH",0,17,length)
    datagram=datagram[:6]+struct.pack("!H",checksum(pseudo+datagram) or 0xffff)+datagram[8:]
    return ipv4(datagram,17,src,dst)


def ipv6_udp() -> bytes:
    src=ipaddress.ip_address("2001:db8::1").packed
    dst=ipaddress.ip_address("2001:db8::2").packed
    payload=b"fixture"
    length=len(payload)+8
    datagram=struct.pack("!HHHH",51000,12345,length,0)+payload
    pseudo=src+dst+struct.pack("!I3xB",length,17)
    datagram=datagram[:6]+struct.pack("!H",checksum(pseudo+datagram) or 0xffff)+datagram[8:]
    return ethernet(struct.pack("!IHBB16s16s",0x60000000,length,17,64,src,dst)+datagram,0x86DD)


def dns_name(name: str) -> bytes:
    return b"".join(bytes((len(part),))+part.encode("ascii") for part in name.split("."))+b"\0"


def dns_query(name: str = "fixture.example", ident: int = 0) -> bytes:
    return struct.pack("!6H",ident,0x0100,1,0,0,0)+dns_name(name)+struct.pack("!HH",1,1)


def dns_response() -> bytes:
    # The second independently named A record is not an answer for the query owner.
    question=dns_name("fixture.example")+struct.pack("!HH",1,1)
    first=b"\xc0\x0c"+struct.pack("!HHIH",1,1,0,4)+ipaddress.ip_address("203.0.113.7").packed
    other=dns_name("other.example")+struct.pack("!HHIH",1,1,30,4)+ipaddress.ip_address("203.0.113.8").packed
    message=struct.pack("!6H",0,0x8180,1,2,0,0)+question+first+other
    return udp(message,53,40000,src="198.51.100.53",dst="192.0.2.10")


def file_header(order="<", nano=False, snaplen=65535, linktype=1, version=(2,4)) -> bytes:
    magic=0xA1B23C4D if nano else 0xA1B2C3D4
    return struct.pack(order+"IHHIIII",magic,*version,0,0,snaplen,linktype)


def record_bytes(frame: bytes, order="<", fraction=123456, original=None, captured=None) -> bytes:
    return struct.pack(order+"IIII",1767225600,fraction,len(frame) if captured is None else captured,
                       len(frame) if original is None else original)+frame


def fixture(order="<", nano=False) -> bytes:
    frames=[udp(dns_query()),dns_response(),tcp(),ipv6_udp(),udp(b"fixture",44000,12345)]
    frac=123456789 if nano else 123456
    return file_header(order,nano)+b"".join(record_bytes(frame,order,frac) for frame in frames)


class OfflinePcapTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root=Path(temp.name)
        self.path=self.root/"fixture.pcap"
        self.importer=im.get_importer("pcap")

    def events(self,data):
        self.path.write_bytes(data)
        return [item["event"] for item in self.importer.stream_events(self.path)]

    def test_native_decoder_real_container_all_four_endian_precision_variants(self):
        for order in ("<",">"):
            for nano in (False,True):
                with self.subTest(order=order,nano=nano):
                    self.path.write_bytes(fixture(order,nano))
                    # An ordinary offline import needs neither tcpdump nor sockets.
                    with patch("wirescope.importers.subprocess.Popen",side_effect=AssertionError("no child")), \
                         patch("socket.socket",side_effect=AssertionError("no socket")):
                        self.assertIs(self.importer,im.detect_importer(str(self.path)))
                        summary=self.importer.validate(self.path)
                        rows=list(self.importer.stream_events(self.path))
                    self.assertEqual(summary["records"],5)
                    self.assertEqual(summary["byte_order"],"little" if order=="<" else "big")
                    self.assertEqual(summary["timestamp_precision"],"nanoseconds" if nano else "microseconds")
                    self.assertEqual([row["source_index"] for row in rows],list(range(1,6)))
                    query,response,tcp_event,v6,plain=[row["event"] for row in rows]
                    self.assertEqual(query["domain"],"fixture.example")
                    self.assertEqual(query["dns_transaction_id"],0)
                    self.assertIsNone(query["transaction_id"])
                    self.assertEqual(query["source"],{"host":"192.0.2.10","port":40000})
                    self.assertEqual(response["answers"],[{"address":"203.0.113.7","ttl":0,
                        "rrname":"fixture.example","rrtype":"A"}])
                    self.assertEqual(response["dns_reported_answer_rows"],2)
                    self.assertEqual(tcp_event["protocol"],"tcp")
                    self.assertEqual(tcp_event["destination"],{"host":"198.51.100.20","port":443})
                    self.assertEqual(v6["source"],{"host":"2001:db8::1","port":51000})
                    self.assertEqual(plain["protocol"],"udp")
                    self.assertNotIn("dns_decode_status",plain)
                    for row in rows:
                        event=row["event"]
                        self.assertEqual(event["pcap_decode_status"],"headers-decoded")
                        self.assertIsNone(event["packet_owner"])
                        self.assertIsNone(event["application"])
                        self.assertFalse(event["clock"]["cross_sensor_time_comparable"])
                        self.assertEqual(event["pcap_timestamp_ns"],
                                         1767225600*10**9+(123456789 if nano else 123456000))
                        self.assertNotIn("raw",event)
                        self.assertNotIn("frame",event)

    def test_file_record_truncation_unsupported_container_lengths_and_timestamp_rejected(self):
        packet=tcp()
        cases=[
            b"\xd4\xc3\xb2\xa1",
            file_header()+b"\0"*15,
            file_header()+record_bytes(packet,captured=len(packet)+1,original=len(packet)+1),
            file_header()+record_bytes(packet,original=len(packet)-1),
            file_header(snaplen=20)+record_bytes(packet),
            file_header()+record_bytes(packet,fraction=1_000_000),
            file_header(nano=True)+record_bytes(packet,fraction=1_000_000_000),
            file_header(linktype=113)+record_bytes(packet),
            file_header(linktype=0x40000001)+record_bytes(packet),
            file_header(version=(2,3)),
            b"\x0a\x0d\x0d\x0a"+b"\0"*24,
        ]
        for data in cases:
            with self.subTest(length=len(data)):
                self.path.write_bytes(data)
                with self.assertRaises(im.ImporterError):
                    self.importer.validate(self.path)
                with self.assertRaises(im.ImporterError):
                    list(self.importer.stream_events(self.path))

    def test_capture_truncated_and_unknown_packet_still_have_records(self):
        full=udp(dns_query())
        partial=full[:42]
        events=self.events(file_header(snaplen=42)+record_bytes(partial,original=len(full)))
        self.assertTrue(events[0]["capture_truncated"])
        self.assertEqual(events[0]["pcap_decode_status"],"capture-truncated-header-only")
        self.assertEqual(events[0]["destination"]["port"],53)
        self.assertEqual(events[0]["type"],"packet.observed")
        self.assertEqual(self.importer.validate(self.path)["capture_truncated_records"],1)
        events=self.events(file_header()+record_bytes(ethernet(b"",0x0806))+
                          record_bytes(ethernet(b"\0"*3))+record_bytes(ipv4(b"\0"*12,17,fragment=0x2000)))
        self.assertEqual([e["pcap_decode_status"] for e in events],
                         ["unsupported-ethernet-protocol","malformed-ipv4-header","fragmented-no-reassembly"])
        self.assertEqual(len(events),3)
        self.assertTrue(all(e["type"]=="packet.observed" for e in events))

    def test_non_dns_port_53_and_malformed_dns_do_not_infer_application(self):
        # A non-DNS byte sequence and an invalid forward pointer on port 53.
        invalid_name=struct.pack("!6H",0,0x0100,1,0,0,0)+b"\xc0\x20"+struct.pack("!HH",1,1)
        events=self.events(file_header()+record_bytes(udp(b"benign fixture"))+
                           record_bytes(udp(invalid_name)))
        self.assertEqual([event["type"] for event in events],["packet.observed","packet.observed"])
        self.assertEqual(events[1]["dns_decode_status"],"unavailable-or-unsupported")
        self.assertIsNone(events[0]["application"])
        self.assertNotIn("domain",events[1])

    def test_dns_pointer_to_unparsed_txt_bytes_never_creates_domain_ip_link(self):
        question=dns_name("fixture.example")+struct.pack("!HH",1,1)
        txt_bytes=dns_name("fixture.example")
        txt_header=b"\xc0\x0c"+struct.pack("!HHIH",16,1,1,len(txt_bytes))
        # TXT contents happen to resemble an encoded domain, but are not an
        # observed DNS-name boundary. Don't treat a later RR pointer as proof.
        unparsed=12+len(question)+len(txt_header)
        other=struct.pack("!H",0xc000|unparsed)+struct.pack("!HHIH",1,1,1,4)+ipaddress.ip_address("203.0.113.9").packed
        response=struct.pack("!6H",1,0x8180,1,2,0,0)+question+txt_header+txt_bytes+other
        row=self.events(file_header()+record_bytes(udp(response,53,40000)))[0]
        self.assertEqual(row["type"],"packet.observed")
        self.assertEqual(row["dns_decode_status"],"unavailable-or-unsupported")
        self.assertNotIn("answers",row)

    def test_size_packet_count_and_time_limits(self):
        self.path.write_bytes(fixture())
        with patch.object(im,"MAX_PCAP_BYTES",24):
            with self.assertRaisesRegex(im.ImporterError,"byte limit"):
                self.importer.validate(self.path)
        with patch.object(im,"MAX_PCAP_PACKETS",1):
            with self.assertRaisesRegex(im.ImporterError,"packet limit"):
                self.importer.validate(self.path)
            with self.assertRaisesRegex(im.ImporterError,"packet limit"):
                list(self.importer.stream_events(self.path))
        with patch.object(im,"MAX_PCAP_SECONDS",-1.0):
            with self.assertRaisesRegex(im.ImporterError,"seconds"):
                self.importer.validate(self.path)

    def test_invalid_archive_cannot_commit_partial_records_or_modify_existing_session(self):
        self.path.write_bytes(fixture())
        db=self.root/"existing.wsdb"
        result=import_recording(str(self.path),str(db),importer_format="pcap")
        self.assertEqual(result["imported_events"],5)
        with SessionStore(str(db),read_only=True) as store:
            events=store.timeline(limit=100)
            self.assertEqual(len(events),5)
            self.assertTrue(all(e["payload"].get("packet_owner") is None for e in events))
            self.assertFalse([e for e in store.entities(limit=100) if e["entity_type"]=="process"])
            relations={r["relation"] for r in store.relations(limit=100)}
            self.assertIn("DNS_RESOLVED_TO_IP",relations)
            self.assertNotIn("CORRELATED_BY_SOURCE_ID",relations)
            self.assertFalse(any(row["label"]=="203.0.113.8" for row in store.entities(entity_type="ip",limit=100)))
        with sqlite3.connect(db.as_uri()+"?mode=ro",uri=True) as conn:
            before=tuple(conn.iterdump())
        bad=self.root/"bad.pcap"
        bad.write_bytes(fixture()+b"\0"*3)
        with self.assertRaises((SessionError,im.ImporterError)):
            ingest_session(str(db),str(bad),importer_format="pcap")
        with SessionStore(str(db),read_only=True) as store:
            self.assertEqual(store.summary()["counts"]["events"],5)
            self.assertEqual(store.summary()["counts"]["artifacts"],1)
        with sqlite3.connect(db.as_uri()+"?mode=ro",uri=True) as conn:
            self.assertEqual(tuple(conn.iterdump()),before)
            self.assertEqual(conn.execute("PRAGMA integrity_check").fetchone()[0],"ok")
            self.assertEqual(conn.execute("PRAGMA foreign_key_check").fetchall(),[])
        failed=self.root/"failed.wsdb"
        with self.assertRaises((SessionError,im.ImporterError)):
            import_recording(str(bad),str(failed),importer_format="pcap")
        with SessionStore(str(failed),read_only=True) as store:
            self.assertEqual(store.summary()["counts"]["events"],0)
            self.assertEqual(store.summary()["counts"]["artifacts"],0)

    def test_growing_stream_and_symlink_path_rejected(self):
        self.path.write_bytes(fixture())
        stream=self.importer.stream_events(self.path)
        next(stream)
        with self.path.open("ab") as output:
            output.write(record_bytes(tcp()))
        with self.assertRaises(im.ImporterError):
            list(stream)
        symlink=self.root/"link.pcap"
        symlink.symlink_to(self.path)
        with self.assertRaises(im.ImporterError):
            self.importer.validate(symlink)

    @unittest.skipUnless(shutil.which("tcpdump"),"tcpdump not installed; native fixture tests independent")
    def test_installed_tcpdump_reads_only_invented_fixture_as_independent_cross_check(self):
        self.path.write_bytes(fixture())
        result=subprocess.run([shutil.which("tcpdump"),"-nn","-r",str(self.path)],capture_output=True,
                              text=True,timeout=10,check=True)
        self.assertIn("fixture.example",result.stdout)
        self.assertIn("198.51.100.20.443",result.stdout)
        self.assertEqual(len(result.stdout.splitlines()),5)

    def test_pcap_preview_counts_packet_observations(self):
        self.path.write_bytes(fixture())
        report=inspect_import(str(self.path),"pcap")
        self.assertEqual(report["status"],"complete")
        self.assertEqual(report["counts"]["decoded"], 5)
