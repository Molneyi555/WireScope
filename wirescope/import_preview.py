"""Offline diagnostic preview for structured files, never a session or payload export."""
from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from .importers import (ImporterError, PacketImportLimit, PcapImporter, UnsupportedImporterFeature, detect_importer, get_importer,
                        _file_fingerprint, _regular)


_PACKET_HEADER_BUCKETS = {
    "headers-decoded": "headers_decoded_records",
    "capture-truncated-header-only": "capture_truncated_header_only_records",
}


def _fingerprint(path: Path) -> tuple:
    info = _regular(path)
    return _file_fingerprint(info)


def inspect_import(filename: str, fmt: Optional[str] = None) -> Dict[str, Any]:
    """Report only format, counts, limits and static source capabilities.

    Completeness is relative to the selected decoder, not a guarantee of
    capture completeness, event semantics, or a successful database ingest.
    """
    return _inspect_import(filename, fmt)


def _inspect_import(filename: str, fmt: Optional[str], *,
                    packet_limits: Optional[Tuple[int, int]] = None) -> Dict[str, Any]:
    """With SDK packet limits use a private decoder, never mutate the registry."""
    result: Dict[str, Any] = {
        "schema_version": 1, "format": None, "importer_version": None,
        "status": "invalid", "creates_session": False, "source_bytes": None,
        "counts": {"declared": None, "decoded": None, "not_decoded": None},
        "clock_counts": None,
        "projection_evidence": None,
        "visibility_limitations": [],
        "scope": "decoder preview only; not a database import or capture completeness guarantee",
        "error": None,
    }
    source = Path(os.path.abspath(os.path.expanduser(filename)))
    try:
        original = _fingerprint(source)
        result["source_bytes"] = original[2]
        if packet_limits is not None:
            if fmt != "pcap":
                raise ValueError("packet bounds require explicitly selected packet format")
            importer = PcapImporter(byte_limit=packet_limits[0], frame_limit=packet_limits[1])
        else:
            importer = get_importer(fmt) if fmt else detect_importer(str(source))
        descriptor = importer.descriptor
        result.update(format=descriptor.id, importer_version=descriptor.version,
                      visibility_limitations=list(descriptor.visibility_limitations))
        validation = importer.validate(source)
        declared = validation["records"]
        packet: Optional[Dict[str, Any]] = None
        if descriptor.id == "pcap":
            container = validation["container"]
            if container not in ("classic-pcap-2.4", "pcapng-1.0"):
                raise UnsupportedImporterFeature("unknown packet container")
            packet = {
                "container": container, "capture_truncated_records": 0,
                "headers_decoded_records": 0, "capture_truncated_header_only_records": 0,
                "other_header_status_records": 0,
            }
        if type(declared) is not int or declared < 0:
            raise ImporterError("importer returned invalid declared count")
        if _fingerprint(source) != original:
            raise ImporterError("input changed")
        decoded = 0
        previous_index = 0
        clocks = {
            "wall_time": 0, "estimated_wall_time": 0, "unknown_wall_time": 0,
            "not_normalized_by_preview": 0,
        }
        projection = ({
            "component_unavailable_records": 0, "dns_single_name_records": 0,
            "dns_ambiguous_or_unavailable_records": 0, "dns_reported_answer_rows": 0,
            "dns_associated_address_rows": 0, "dns_not_associated_rows": 0,
            "dns_grouped_records": 0,
        } if descriptor.id == "suricata-eve" else None)
        stream = importer.stream_events(source)
        try:
            for item in stream:
                if not isinstance(item, dict) or not isinstance(item.get("event"), dict):
                    raise ImporterError("importer returned an invalid decoded event")
                source_index = item.get("source_index")
                if type(source_index) is not int or source_index <= previous_index:
                    raise ImporterError("importer returned an invalid source position")
                previous_index = source_index
                decoded += 1
                if decoded > declared:
                    raise ImporterError("importer exceeded its declared count")
                # Only trust clock metadata emitted by the reviewed clock decoders,
                # not an arbitrary user-supplied JSONL field named "clock".
                clock = item["event"].get("clock")
                if descriptor.id not in ("netlog", "qlog", "pcap") or not isinstance(clock, dict):
                    clocks["not_normalized_by_preview"] += 1
                elif clock.get("timestamp_is_event_time") is True and isinstance(clock.get("wall_time_utc"), str):
                    key = "estimated_wall_time" if clock.get("storage_timestamp_basis") == "source-wall-clock-estimate" else "wall_time"
                    clocks[key] += 1
                else:
                    clocks["unknown_wall_time"] += 1
                if packet is not None:
                    event = item["event"]
                    bucket = _PACKET_HEADER_BUCKETS.get(event["pcap_decode_status"], "other_header_status_records")
                    packet[bucket] += 1
                    packet["capture_truncated_records"] += int(event["capture_truncated"])
                if projection is not None:
                    event = item["event"]
                    if event.get("projection_status") == "component-unavailable":
                        projection["component_unavailable_records"] += 1
                    association = event.get("answer_association")
                    if isinstance(association, dict):
                        if association["query_status"] == "single-name":
                            projection["dns_single_name_records"] += 1
                        else:
                            projection["dns_ambiguous_or_unavailable_records"] += 1
                        for metric in ("reported_answer_rows", "associated_address_rows", "not_associated_rows"):
                            projection["dns_" + metric] += association[metric]
                        projection["dns_grouped_records"] += int(association["grouped_answers_present"])
        finally:
            close_stream = getattr(stream, "close", None)
            if callable(close_stream):
                close_stream()
        if _fingerprint(source) != original:
            raise ImporterError("input changed")
        if packet is not None and packet["capture_truncated_records"] != validation["capture_truncated_records"]:
            raise ImporterError("packet truncation counts differ between passes")
        result["counts"] = {
            "declared": declared, "decoded": decoded,
            "not_decoded": max(0, declared - decoded) if isinstance(declared, int) else None,
        }
        result["clock_counts"] = clocks
        result["projection_evidence"] = packet if packet is not None else projection
        # Only the reviewed fixed-vocabulary importers may surface a type histogram.
        histogram_name = {"zeek-json": "log_types", "suricata-eve": "event_types"}.get(descriptor.id)
        if histogram_name is not None:
            result["source_kind_counts"] = {
                "basis": validation["kind_count_basis"], "counts": validation[histogram_name],
            }
        result["status"] = "complete" if declared == decoded else "incomplete"
    except PacketImportLimit as exc:
        # Keep the existing CLI error schema; only the SDK requests typed limits.
        code = exc.code if packet_limits is not None else "invalid_or_unreadable_input"
        result.update(status="invalid", error={"code": code, "line": None})
    except UnsupportedImporterFeature:
        result.update(status="unsupported", error={"code": "unsupported_packet_variant", "line": None})
    except (ValueError, OSError, RecursionError, KeyError, TypeError, OverflowError) as exc:
        # Never echo arbitrary source fields, file paths or values.
        match = re.match(r"(?:invalid JSONL record|JSONL record|Suricata EVE record|Zeek JSON record) (\d+)\b", str(exc))
        result["error"] = {"code": "invalid_or_unreadable_input", "line": int(match[1]) if match else None}
    return result
