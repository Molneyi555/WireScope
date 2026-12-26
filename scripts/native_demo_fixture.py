"""Generate/check a small offline native projection of the existing synthetic demo."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict

from wirescope.analyzer import analyze_cdp_events
from wirescope.demo import demo_events
from wirescope.report import prepare_share_safe_report

FIXTURE = Path(__file__).resolve().parents[1] / "macapp/Sources/WireScopeMac/Resources/OfflineDemo.v1.json"


def native_demo_bytes() -> bytes:
    raw = analyze_cdp_events(demo_events())
    raw["source_type"] = "synthetic-demo"
    report = prepare_share_safe_report(raw)

    def fields(item: Dict[str, Any], keys: str) -> Dict[str, Any]:
        return {key: item[key] for key in keys.split()}

    example = next(item for item in raw["requests"] if item["resource_type"] == "Script")
    cleaned = next(item for item in report["requests"] if item["id"] == example["id"])
    payload = {
        "schema_version": 1,
        "source": "synthetic-demo",
        "summary": fields(
            report["summary"], "requests domains transfer_bytes page_span_ms http_errors cached duplicate_requests"
        ),
        "requests": [
            fields(item, "id domain resource_type offset_ms duration_ms status transfer_bytes from_cache failed")
            for item in report["requests"]
        ],
        "findings": [fields(item, "code severity title recommendation") for item in report["findings"]],
        # Harmless values from an invented request; no private artifact.
        "privacy_example": {
            "domain": example["domain"],
            "private_path": example["path"],
            "share_safe_path": cleaned["path"],
            "private_ip": example["remote_ip"],
            "share_safe_ip": cleaned["remote_ip"],
        },
    }
    return (json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False, allow_nan=False) + "\n").encode()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Check the checked-in version without modifying it")
    arguments = parser.parse_args()
    data = native_demo_bytes()
    if arguments.check:
        if FIXTURE.read_bytes() != data:
            print("Offline demo fixture differs; review the regenerated synthetic data.", file=sys.stderr)
            return 1
        print("Offline demo fixture matches Python demo.")
    else:
        sys.stdout.buffer.write(data)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
