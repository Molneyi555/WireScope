import unittest

from wirescope.tui import LiveEvent, LiveState, matches_live_filter, parse_live_filter, resolve_tui_action
from wirescope.models import Connection, Endpoint


class TerminalFilterTests(unittest.TestCase):
    def test_combined_fields_negation_and_exact_numbers(self):
        fields = {"process": "Google Chrome", "pid": 142, "port": "443 51443", "state": "ESTABLISHED"}
        terms = parse_live_filter('process:"Google Chrome" port:443 -state:LISTEN')
        self.assertTrue(matches_live_filter(terms, fields, "Google Chrome"))
        self.assertFalse(matches_live_filter(parse_live_filter("pid:42"), fields, ""))
        self.assertFalse(matches_live_filter(parse_live_filter("port:44"), fields, ""))

    def test_ipv6_is_literal_and_quotes_are_validated(self):
        self.assertTrue(matches_live_filter(parse_live_filter("2001:db8::1"), {}, "2001:db8::1"))
        for query in ('process:"Chrome', 'port:'):
            with self.assertRaises(ValueError):
                parse_live_filter(query)

    def test_connection_filter_and_timeline_filter(self):
        state = LiveState(adapter=None)
        state.connections = [Connection(process="Browser", pid=42, user="test", fd="1", family="IPv4",
                                        protocol="TCP", local=Endpoint("127.0.0.1", "5000"),
                                        remote=Endpoint("203.0.113.1", "443"), state="ESTABLISHED")]
        state.query = "process:browser port:443 -protocol:udp"
        self.assertEqual(len(state.filtered_connections()), 1)
        state.query = "port:80"
        self.assertEqual(state.filtered_connections(), [])
        state.events.append(LiveEvent("now", "changed", "Browser", "server", severity="warning"))
        state.query = "severity:warning process:browser"
        self.assertEqual(len(state.filtered_events()), 1)
        state.query = "-severity:warning"
        self.assertEqual(state.filtered_events(), [])

    def test_palette_navigation_and_new_actions(self):
        for query, key in (("соединения", "2"), ("open timeline", "0"), ("проблемы", "!"),
                           ("сбросить фильтры", "F"), ("details", "d"), ("sort", "s")):
            self.assertEqual(resolve_tui_action(query), ord(key))
        self.assertIsNone(resolve_tui_action("export"))


if __name__ == "__main__":
    unittest.main()
