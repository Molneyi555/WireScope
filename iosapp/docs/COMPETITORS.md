# iPhone diagnostics: research and implemented changes

Reviewed 2026-09-26 using the products' official pages.

| Product | Relevant advertised features | WireScope decision |
| --- | --- | --- |
| [Network Analyzer](https://techet.net/netanalyzer) | DNS, TCP ports, ping/traceroute, speed test, LAN and service discovery | Add focused DNS and TCP workflows reachable from both the overview and tools catalog. |
| [HE.NET Network Tools](https://networktools.he.net/) | DNS, IP calculator, ports, ICMP, TLS, iperf | Add a fully local IPv4 calculator with correct /0, /31, /32 handling. Clearly distinguish TCP timing from ICMP and bandwidth. |
| [Fing Mobile](https://www.fing.com/app/) | Mobile network scanning and connected network management | Make the overview actionable; keep diagnostics local and account-free. Do not imply cloud monitoring or inventory capabilities that this app does not implement. |

## Implemented

- Three primary tabs: Now, Tools, Journal; capabilities accessible from the overview toolbar.
- Network hero with a clear HTTPS action, question-based shortcuts, adaptive system surfaces, network parameters and recent events.
- System DNS A/AAAA queries, independent family results, cancellation and six-second timeouts. Partial failures remain visible.
- Single TCP connection to an explicit host/port, or six attempts with one-second pauses and five-second per-attempt timeouts. Graph, successful-sample mean/range, failure counts and individual errors.
- IPv4 subnet calculator with mask, wildcard, network, usable range, count and broadcast semantics.
- Local bounded tool history, search, details, deletion and text sharing, alongside the existing HTTPS history.
- Bare domain input accepted by HTTPS, actionable network error descriptions, and an error symbol in the completed Live Activity.
- Minimum deployment target lowered from iOS 27 to iOS 18, matching the existing Tab APIs.

## Explicit limits

This increment does not implement LAN discovery, ICMP/traceroute, bandwidth tests, other-app traffic inspection, certificate inventory, a VPN, or a Mac remote client. The six samples describe only the chosen TCP endpoint during that short run. DNS can return cached results. A timeout does not prove a port is closed. New network tools stop when leaving their screen or when the app becomes inactive; HTTPS retains its existing short background completion window.
