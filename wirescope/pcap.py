"""Bounded offline classic-PCAP Ethernet metadata decoding.

This module accepts a verified, already-open binary stream. It never opens a
socket, interface, external decoder, or packet payload export. Packet records
are counted even when network headers are unavailable. Container corruption
is an error; a captured packet without enough usable headers is evidence of a
record, not evidence of an owning process or application.

Container layout: IETF draft-ietf-opsawg-pcap-09, File Header / Packet Record.
The intentionally supported subset is classic PCAP 2.4, Ethernet LINKTYPE 1,
without additional link-type flags. PCAPNG has a different block/interface
model implemented separately in pcapng.py.
"""
from __future__ import annotations

import ipaddress
import re
import struct
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, BinaryIO, Dict, Iterator, Optional, Set, Tuple


class PcapFormatError(ValueError):
    """Static, payload-free offline container error."""


class PcapRecordLimit(PcapFormatError):
    """The next packet record would exceed the reader's explicit budget."""


class UnsupportedPcapFeature(PcapFormatError):
    """Recognized packet format uses a feature outside the bounded decoder."""


PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", 1_000_000),
    b"\xa1\xb2\xc3\xd4": (">", 1_000_000),
    b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000),
    b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000),
}
PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"
MAX_SNAPLEN = 16 * 1024 * 1024
_UNIX_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
_DNS_TYPES = {1: "A", 5: "CNAME", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA",
              64: "SVCB", 65: "HTTPS", 255: "ANY"}
_DNS_LABEL = re.compile(rb"[A-Za-z0-9_-]{1,63}\Z")


@dataclass(frozen=True)
class PcapHeader:
    byte_order: str
    scale: int
    snaplen: int

    @property
    def precision(self) -> str:
        return "nanoseconds" if self.scale == 1_000_000_000 else "microseconds"


@dataclass(frozen=True)
class PcapRecord:
    seconds: int
    fraction: int
    captured_length: int
    original_length: int
    frame: bytes


def read_header(stream: BinaryIO, source_size: int, maximum_bytes: int) -> PcapHeader:
    if source_size > maximum_bytes:
        raise PcapFormatError(f"PCAP exceeds the {maximum_bytes}-byte limit")
    magic = stream.read(4)
    if magic == PCAPNG_MAGIC:
        raise PcapFormatError("expected a classic PCAP header; PCAPNG has a separate reader")
    if magic not in PCAP_MAGICS:
        raise PcapFormatError("unsupported or truncated PCAP magic")
    if source_size < 24:
        raise PcapFormatError("truncated PCAP file header")
    rest = stream.read(20)
    if len(rest) != 20:
        raise PcapFormatError("truncated PCAP file header")
    order, scale = PCAP_MAGICS[magic]
    major, minor, _reserved1, _reserved2, snaplen, link_type = struct.unpack(order + "HHIIII", rest)
    if (major, minor) != (2, 4):
        raise UnsupportedPcapFeature("unsupported PCAP version; classic version 2.4 is required")
    if not 0 < snaplen <= MAX_SNAPLEN:
        raise PcapFormatError("unsupported PCAP snapshot length")
    # Reject flagged variants rather than misinterpreting FCS or additional link
    # type information as a plain Ethernet frame.
    if link_type != 1:
        raise UnsupportedPcapFeature("unsupported PCAP link type; unflagged Ethernet LINKTYPE 1 is required")
    return PcapHeader(order, scale, snaplen)


def records(
    stream: BinaryIO, header: PcapHeader, source_size: int, maximum_packets: int,
    maximum_seconds: float,
) -> Iterator[PcapRecord]:
    remaining = source_size - 24
    count = 0
    started = time.monotonic()
    unpack = struct.Struct(header.byte_order + "IIII")
    while remaining:
        if time.monotonic() - started > maximum_seconds:
            raise PcapFormatError(f"PCAP processing exceeded {maximum_seconds:g} seconds")
        count += 1
        if count > maximum_packets:
            raise PcapRecordLimit(f"PCAP exceeds the {maximum_packets}-packet limit")
        if remaining < 16:
            raise PcapFormatError(f"PCAP record {count} has a truncated header")
        record_header = stream.read(16)
        if len(record_header) != 16:
            raise PcapFormatError(f"PCAP record {count} has a truncated header")
        remaining -= 16
        seconds, fraction, captured, original = unpack.unpack(record_header)
        if fraction >= header.scale:
            raise PcapFormatError(f"PCAP record {count} has an invalid timestamp fraction")
        if captured > original or captured > header.snaplen:
            raise PcapFormatError(f"PCAP record {count} has inconsistent packet lengths")
        if captured > remaining:
            raise PcapFormatError(f"PCAP record {count} has truncated packet data")
        frame = stream.read(captured)
        if len(frame) != captured:
            raise PcapFormatError(f"PCAP record {count} has truncated packet data")
        remaining -= captured
        yield PcapRecord(seconds, fraction, captured, original, frame)
    # A growing input is not a new unbounded stream of packets.
    if stream.read(1):
        raise PcapFormatError("PCAP input changed while it was being read")


def _word(data: bytes, offset: int) -> int:
    return struct.unpack_from("!H", data, offset)[0]


class _UnsupportedDNS(ValueError):
    pass


def _dns_name(message: bytes, offset: int, known_offsets: Set[int]) -> Tuple[str, int]:
    """Ordinary ASCII names; pointers only to previously parsed label boundaries."""
    labels = []
    observed_offsets: Set[int] = set()
    end = None
    wire_length = 1  # root terminator
    for _step in range(128):
        if offset >= len(message):
            raise _UnsupportedDNS()
        observed_offsets.add(offset)
        length = message[offset]
        if length == 0:
            known_offsets.update(observed_offsets)
            return ".".join(labels), end if end is not None else offset + 1
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(message):
                raise _UnsupportedDNS()
            pointer = ((length & 0x3F) << 8) | message[offset + 1]
            # A lower offset alone doesn't establish a valid name: opaque RR
            # data can contain bytes resembling a label. Only follow boundaries
            # of previously decoded names; unparsed name-bearing RDATA remains
            # unsupported rather than being guessed.
            if pointer < 12 or pointer >= offset or pointer not in known_offsets:
                raise _UnsupportedDNS()
            if end is None:
                end = offset + 2
            offset = pointer
            continue
        if length > 63 or offset + 1 + length > len(message):
            raise _UnsupportedDNS()
        label = message[offset + 1:offset + 1 + length]
        if _DNS_LABEL.fullmatch(label) is None:
            raise _UnsupportedDNS()
        wire_length += length + 1
        if wire_length > 255:
            raise _UnsupportedDNS()
        labels.append(label.decode("ascii").casefold())
        offset += length + 1
    raise _UnsupportedDNS()


def _dns_observation(message: bytes) -> Optional[Dict[str, Any]]:
    """One explicit IN question and same-owner explicit A/AAAA answers only."""
    if len(message) < 12:
        return None
    ident, flags, questions, answers, authority, additional = struct.unpack_from("!6H", message)
    response = bool(flags & 0x8000)
    # No reassembly, nonstandard opcodes, truncated DNS message, or large
    # record lists. Port 53 by itself never establishes a decoded DNS event.
    if (flags & 0x7800 or flags & 0x0200 or questions != 1
            or answers + authority + additional > 128 or (not response and answers)):
        return None
    try:
        known_offsets: Set[int] = set()
        domain, offset = _dns_name(message, 12, known_offsets)
        if not domain or offset + 4 > len(message):
            return None
        query_type, query_class = struct.unpack_from("!HH", message, offset)
        offset += 4
        if query_class != 1 or query_type not in _DNS_TYPES:
            return None
        resolved = []
        for index in range(answers + authority + additional):
            owner, offset = _dns_name(message, offset, known_offsets)
            if offset + 10 > len(message):
                return None
            rr_type, rr_class, ttl, length = struct.unpack_from("!HHIH", message, offset)
            offset += 10
            if offset + length > len(message):
                return None
            if (response and flags & 15 == 0 and index < answers and rr_class == 1
                    and owner == domain and ((rr_type == 1 and length == 4) or (rr_type == 28 and length == 16))):
                resolved.append({"address": str(ipaddress.ip_address(message[offset:offset + length])),
                                 "ttl": ttl, "rrname": owner, "rrtype": _DNS_TYPES[rr_type]})
            offset += length
        if offset != len(message):
            return None
        return {
            "type": "dns_packet", "direction": "response" if response else "query",
            # A 16-bit wire ID can recur across unrelated DNS flows even in
            # one capture. Preserve it without promoting it to a cross-event ID.
            "transaction_id": None, "dns_transaction_id": ident,
            "dns_transaction_id_scope": "wire-header-only; no query/response pairing",
            "query_type": _DNS_TYPES[query_type], "domain": domain,
            "rcode": flags & 15, "answers": resolved,
            "dns_reported_answer_rows": answers, "dns_associated_address_rows": len(resolved),
            "dns_answer_association": "single IN question, explicit same-owner A/AAAA only",
        }
    except (_UnsupportedDNS, struct.error, ValueError):
        return None


def decode_record(header: PcapHeader, record: PcapRecord) -> Dict[str, Any]:
    """Return one observation with explicit unavailable metadata, never raw bytes."""
    ns = record.fraction if header.scale == 1_000_000_000 else record.fraction * 1000
    instant = (_UNIX_EPOCH + timedelta(seconds=record.seconds, microseconds=ns // 1000)).isoformat(
        timespec="microseconds"
    )
    truncated = record.captured_length < record.original_length
    event: Dict[str, Any] = {
        "type": "packet.observed", "timestamp": instant,
        "clock": {"normalization": "pcap-capture-epoch", "clock_type": "system",
                  "wall_time_utc": instant, "timestamp_is_event_time": True,
                  "storage_timestamp_basis": "source-wall-clock",
                  "cross_sensor_time_comparable": False, "source_unit": header.precision,
                  "source_time": record.seconds * header.scale + record.fraction},
        "pcap_timestamp_ns": record.seconds * 1_000_000_000 + ns,
        "timestamp_precision": header.precision,
        "capture_truncated": truncated, "captured_length": record.captured_length,
        "original_length": record.original_length, "length": record.original_length,
        "link_type": "ethernet", "packet_owner": None, "application": None,
        "protocol": None, "source": None, "destination": None,
        "pcap_decode_status": "unavailable",
    }
    data = record.frame
    def missing(reason: str) -> Dict[str, Any]:
        event["pcap_decode_status"] = ("capture-truncated" if truncated else reason)
        return event
    if len(data) < 14:
        return missing("malformed-ethernet-header")
    ether_type = _word(data, 12)
    start = 14
    # At most two ordinary VLAN tags; they aren't process or route evidence.
    for _ in range(2):
        if ether_type not in (0x8100, 0x88A8):
            break
        if len(data) < start + 4:
            return missing("malformed-vlan-header")
        ether_type = _word(data, start + 2)
        start += 4
    if ether_type == 0x0800:
        if len(data) < start + 20 or data[start] >> 4 != 4:
            return missing("malformed-ipv4-header")
        ihl = (data[start] & 15) * 4
        total = _word(data, start + 2)
        if ihl < 20 or total < ihl or len(data) < start + ihl:
            return missing("malformed-ipv4-header")
        next_header = data[start + 9]
        source = str(ipaddress.ip_address(data[start + 12:start + 16]))
        destination = str(ipaddress.ip_address(data[start + 16:start + 20]))
        transport_start = start + ihl
        declared_end = start + total
        fragment = bool(_word(data, start + 6) & 0x3FFF)
        family = "ipv4"
    elif ether_type == 0x86DD:
        if len(data) < start + 40 or data[start] >> 4 != 6:
            return missing("malformed-ipv6-header")
        length = _word(data, start + 4)
        next_header = data[start + 6]
        source = str(ipaddress.ip_address(data[start + 8:start + 24]))
        destination = str(ipaddress.ip_address(data[start + 24:start + 40]))
        transport_start = start + 40
        declared_end = transport_start + length
        fragment = False
        family = "ipv6"
    else:
        event["ether_type"] = ether_type
        event["pcap_decode_status"] = "unsupported-ethernet-protocol"
        return event
    if declared_end > record.original_length:
        return missing("invalid-network-length")
    event.update(ip_family=family, ip_protocol=next_header,
                 source={"host": source, "port": None}, destination={"host": destination, "port": None},
                 protocol={6:"tcp",17:"udp",1:"icmp",58:"icmpv6"}.get(next_header))
    if fragment or (family == "ipv6" and next_header == 44):
        event["pcap_decode_status"] = "fragmented-no-reassembly"
        return event
    end = min(declared_end,len(data))
    network_complete = declared_end <= len(data)
    if next_header == 6:
        if end - transport_start < 20:
            return missing("malformed-tcp-header")
        header_length = (data[transport_start + 12] >> 4) * 4
        if header_length < 20 or transport_start + header_length > end:
            return missing("malformed-tcp-header")
        src_port, dst_port = struct.unpack_from("!HH",data,transport_start)
        event["source"]["port"],event["destination"]["port"] = src_port,dst_port
    elif next_header == 17:
        if end - transport_start < 8:
            return missing("malformed-udp-header")
        src_port,dst_port,udp_length = struct.unpack_from("!HHH",data,transport_start)
        if udp_length < 8 or transport_start + udp_length > declared_end:
            return missing("invalid-udp-length")
        event["source"]["port"],event["destination"]["port"] = src_port,dst_port
        udp_end = transport_start + udp_length
        if (src_port == 53 or dst_port == 53) and udp_end <= end and network_complete:
            dns = _dns_observation(data[transport_start + 8:udp_end])
            if dns is not None:
                event.update(dns)
                event["dns_decode_status"] = "decoded"
            else:
                event["dns_decode_status"] = "unavailable-or-unsupported"
    else:
        event["pcap_decode_status"] = "unsupported-ip-transport"
        return event
    event["pcap_decode_status"] = "headers-decoded" if network_complete else "capture-truncated-header-only"
    return event
