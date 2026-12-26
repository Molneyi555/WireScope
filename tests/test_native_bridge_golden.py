"""The deterministic event serialized here is also consumed by native Swift tests."""
import io
import unittest
from pathlib import Path
from unittest.mock import patch

from wirescope.live_stream import LiveStreamWriter, _event_envelope
from wirescope.tui import LiveEvent

GOLDEN = Path(__file__).parent / "fixtures" / "native" / "live-wire-event-v1.json"


def synthetic_wire_bytes():
    stamp = "2001-02-03T04:05:06.000Z"
    event = LiveEvent(timestamp=stamp, kind="fixture", process="Example Fixture",
                      target="sample.invalid", event_id="evt_golden",
                      event_type="fixture.changed", source="fixture.generator",
                      summary="Образец", details={"synthetic": True})
    output = io.StringIO()
    with patch("wirescope.live_stream.utc_now", return_value=stamp):
        LiveStreamWriter(output, 4096).emit(
            "event", {"event": _event_envelope(event, "session_golden"),
                      "future_optional_field": {"ignored": True}})
    return output.getvalue().encode("utf-8")


class NativeBridgeGoldenTest(unittest.TestCase):
    def test_python_writer_matches_native_contract_fixture(self):
        self.assertEqual(synthetic_wire_bytes(), GOLDEN.read_bytes())
