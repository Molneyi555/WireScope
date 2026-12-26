"""Read-only PCAPNG 1.0 SHB/IDB/EPB/ISB subset. Never exports packet bytes.

Byte orders are selected from the section's byte-order magic, never the host.
Only one section is supported. Packet ordinals are distinct from physical
block ordinals and interface IDs are scoped to this file's section.
"""
from __future__ import annotations

import struct
import time
from dataclasses import dataclass
from typing import BinaryIO, Dict, Iterator, List

from .pcap import MAX_SNAPLEN, PCAPNG_MAGIC, PcapFormatError, PcapHeader, PcapRecord, PcapRecordLimit, UnsupportedPcapFeature

MAX_METADATA = 64 * 1024
MAX_INTERFACES = 64
MAX_CONTROL_BLOCKS = 8192
MAX_OPTIONS = 256


def is_pcapng(stream: BinaryIO) -> bool:
    magic = stream.read(4)
    stream.seek(0)
    return magic == PCAPNG_MAGIC


def _options(body: bytes, order: str, kind: int) -> int:
    """Return timestamp scale (for IDBs). Never retain option strings."""
    scale = 1_000_000
    if not body:
        return scale
    if len(body) > MAX_METADATA:
        raise PcapFormatError("PCAPNG options exceed metadata limit")
    offset = 0
    seen = set()
    for _ in range(MAX_OPTIONS):
        if offset + 4 > len(body):
            raise PcapFormatError("PCAPNG options missing end marker")
        code, size = struct.unpack_from(order + "HH", body, offset)
        offset += 4
        if code == 0:
            if size or offset != len(body):
                raise PcapFormatError("invalid PCAPNG end-of-options marker")
            return scale
        padded = (size + 3) & ~3
        if offset + padded > len(body):
            raise PcapFormatError("truncated PCAPNG option")
        if code in seen and code != 1:
            raise PcapFormatError("unsupported repeated PCAPNG option")
        seen.add(code)
        if code == 1 or (kind == 0 and code in (2, 3, 4)) or (kind == 1 and code in (2, 3, 12)):
            pass  # comments / descriptive strings, discarded as opaque bytes
        elif kind == 1 and code == 9:
            if size != 1:
                raise PcapFormatError("invalid PCAPNG timestamp resolution size")
            if body[offset] not in (6, 9):
                raise UnsupportedPcapFeature("unsupported PCAPNG timestamp resolution")
            scale = 10 ** body[offset]
        elif kind == 5 and 2 <= code <= 8:
            if size != 8:
                raise PcapFormatError("invalid PCAPNG statistics option size")
            # Statistics are not captured packets; counters are never inferred.
        else:
            raise UnsupportedPcapFeature("unsupported PCAPNG block option")
        offset += padded
    raise PcapFormatError("PCAPNG options exceed count limit")


@dataclass(frozen=True)
class PacketBlock:
    block_index: int   # one-based, includes section header
    interface_id: int  # zero-based, section local
    header: PcapHeader
    record: PcapRecord


class CaptureReader:
    def __init__(self, stream: BinaryIO, source_size: int, maximum_bytes: int):
        if source_size > maximum_bytes:
            raise PcapFormatError(f"PCAPNG exceeds the {maximum_bytes}-byte limit")
        prefix = stream.read(12)
        orders = {b"\x1a\x2b\x3c\x4d": ">", b"\x4d\x3c\x2b\x1a": "<"}
        if len(prefix) != 12 or prefix[:4] != PCAPNG_MAGIC or prefix[8:] not in orders:
            raise PcapFormatError("invalid PCAPNG section header or byte-order magic")
        self.order = orders[prefix[8:]]
        self.stream = stream
        total = struct.unpack_from(self.order + "I", prefix, 4)[0]
        if total < 28 or total % 4 or total > source_size or total > 28 + MAX_METADATA:
            raise PcapFormatError("invalid PCAPNG section block length")
        data = self._body(total, consumed=12)
        major, minor, section_length = struct.unpack_from(self.order + "HHq", data)
        if (major, minor) != (1, 0):
            raise UnsupportedPcapFeature("unsupported PCAPNG section version")
        self.remaining = source_size - total
        if section_length not in (-1, self.remaining):
            raise PcapFormatError("unsupported multiple sections or incorrect PCAPNG section length")
        _options(data[12:], self.order, 0)
        self.interfaces: List[PcapHeader] = []
        self.block_count = 1
        self.statistics_blocks = 0

    def _body(self, total: int, consumed: int) -> bytes:
        body = self.stream.read(total - consumed - 4)
        trailer = self.stream.read(4)
        if len(body) != total - consumed - 4 or trailer != struct.pack(self.order + "I", total):
            raise PcapFormatError("truncated PCAPNG block or mismatched trailing length")
        return body

    def packets(self, maximum_packets: int, maximum_seconds: float) -> Iterator[PacketBlock]:
        deadline = time.monotonic() + maximum_seconds
        packet_count = 0
        while self.remaining:
            if time.monotonic() > deadline:
                raise PcapFormatError(f"PCAPNG processing exceeded {maximum_seconds:g} seconds")
            head = self.stream.read(8)
            if self.remaining < 12 or len(head) != 8:
                raise PcapFormatError("truncated PCAPNG block header")
            if head[:4] == PCAPNG_MAGIC:
                raise UnsupportedPcapFeature("multiple PCAPNG sections are unsupported")
            kind, total = struct.unpack(self.order + "II", head)
            if kind not in (1, 5, 6):
                raise UnsupportedPcapFeature("unsupported PCAPNG block type")
            max_block = (MAX_SNAPLEN + 32 if kind == 6 else 24) + MAX_METADATA
            minimum = {1: 20, 5: 24, 6: 32}[kind]
            if total < minimum or total % 4 or total > max_block or total > self.remaining:
                raise PcapFormatError("invalid PCAPNG block length")
            self.block_count += 1
            if kind == 6:
                packet_count += 1
                if packet_count > maximum_packets:
                    raise PcapRecordLimit(f"PCAPNG exceeds the {maximum_packets}-packet limit")
            elif self.block_count - packet_count > MAX_CONTROL_BLOCKS:
                raise PcapFormatError("PCAPNG exceeds metadata block limit")
            body = self._body(total, consumed=8)
            self.remaining -= total
            if kind == 1:
                link, reserved, snaplen = struct.unpack_from(self.order + "HHI", body)
                if reserved or snaplen > MAX_SNAPLEN:
                    raise PcapFormatError("invalid PCAPNG interface reserved field or unsupported snaplen")
                if link != 1:
                    raise UnsupportedPcapFeature("unsupported PCAPNG interface link type")
                if len(self.interfaces) >= MAX_INTERFACES:
                    raise PcapFormatError("PCAPNG exceeds interface limit")
                self.interfaces.append(PcapHeader(self.order, _options(body[8:], self.order, 1), snaplen))
                continue
            interface_id, high, low = struct.unpack_from(self.order + "III", body)
            if interface_id >= len(self.interfaces):
                raise PcapFormatError("undeclared PCAPNG interface")
            if kind == 5:
                _options(body[12:], self.order, kind)
                self.statistics_blocks += 1
                continue
            header = self.interfaces[interface_id]
            captured, original = struct.unpack_from(self.order + "II", body, 12)
            padded = (captured + 3) & ~3
            if (captured > original or captured > (header.snaplen or MAX_SNAPLEN)
                    or padded > len(body) - 20):
                raise PcapFormatError("inconsistent PCAPNG packet lengths")
            _options(body[20 + padded:], self.order, kind)
            seconds, fraction = divmod((high << 32) | low, header.scale)
            # Same timeline domain as classic PCAP. Refuse rather than wrap or
            # invent a time for a source outside the supported range.
            if seconds > 0xFFFFFFFF:
                raise UnsupportedPcapFeature("PCAPNG packet timestamp outside supported epoch range")
            record = PcapRecord(seconds, fraction, captured, original, body[20:20 + captured])
            yield PacketBlock(self.block_count, interface_id, header, record)
        if self.stream.read(1):
            raise PcapFormatError("PCAPNG input changed while it was being read")

    def summary(self, count: int, truncated: int) -> Dict[str, object]:
        return {
            "records": count, "format": "pcap", "container": "pcapng-1.0",
            "byte_order": "little" if self.order == "<" else "big", "sections": 1,
            "interfaces": [{"id": i, "link_type": "ethernet", "timestamp_precision": h.precision,
                            "snaplen": h.snaplen} for i, h in enumerate(self.interfaces)],
            "physical_blocks": self.block_count, "statistics_blocks": self.statistics_blocks,
            "capture_truncated_records": truncated, "decoder": "native-offline-metadata",
        }
