import contextlib
import io
import unittest
from wirescope.cli import _print_session_timeline

class ClockCLIDisplayTests(unittest.TestCase):
    def test_ingest_index_never_displayed_as_event_time(self):
        rows=[{"sequence":1,"timestamp":"2026-01-02T03:04:05.001Z","source":"qlog","event_type":"network.quic.packet",
               "payload":{"clock":{"timestamp_is_event_time":False,"wall_time_utc":None,"storage_timestamp_basis":"ingest-time-index-only"}}},
              {"sequence":2,"timestamp":"2026-01-02T03:04:06.001Z","source":"netlog","event_type":"network.browser",
               "payload":{"clock":{"timestamp_is_event_time":True,"wall_time_utc":"2026-01-02T03:04:06.001Z"}}}]
        out=io.StringIO()
        with contextlib.redirect_stdout(out):
            _print_session_timeline(rows)
        visible=out.getvalue()
        self.assertIn("event time unavailable",visible)
        self.assertNotIn("03:04:05",visible)
        self.assertIn("03:04:06",visible)
