# Reading a PCAPNG file locally

Use `wirescope session import example.pcapng --output example.wsdb --format pcap`
with a local file you are authorized to analyze. This is the strict session
importer (version 2.1.0), not the separate tcpdump-based `pcap` command.
No socket, capture device, resolver, external decoder or subprocess is needed.
To preview without creating a database, run
`wirescope session importers inspect example.pcapng --format pcap`.
For a supported file, declared is the number of packet records (EPBs here),
decoded is the number of observations the decoder produced, not the number
of fully understood packets. Three mutually exclusive header-status counts
separate decoded headers, truncated records with transport headers only, and
all other statuses. The separate capture-truncated counter can overlap any
bucket. The clock counters report available capture times, not synchronization.
Only counts and a fixed container label are reported: no endpoints, domains,
times, packet content, interface labels, or source filename. Unsupported
variants, malformed files, and safety-limit failures do not return partial counts.
“Unsupported” reports the first unsupported feature encountered; it does not
certify that the rest of the capture is valid.

## Exactly what is read

* One PCAPNG 1.0 Section Header (SHB), little or big endian. Its length
  may be unspecified (-1) or equal the exact remaining file size.
* Up to 64 Interface Description Blocks (IDB), plain Ethernet link type 1,
  snaplen up to 16 MiB. A zero snaplen means the file declares no snapshot
  limit; the decoder still caps the captured bytes at 16 MiB per packet.
  Per-interface timestamp resolution defaults to decimal microseconds;
  explicit decimal microseconds (6) and nanoseconds (9) are supported.
* Enhanced Packet Blocks (EPB) must reference an earlier IDB. One EPB becomes
  one row, even when captured bytes are truncated or cannot be decoded. Packet
  ordinals (`source_index`) and physical block indices (`pcapng_block_index`)
  start at 1; section and interface IDs start at 0. Interface IDs have no
  meaning across artifacts. The high/low timestamp words count ticks in the
  referenced interface's timebase. For parity with classic PCAP the supported
  epoch range in whole seconds is 0 through 4294967295. Integer nanoseconds are
  retained even when the displayed UTC time truncates submicrosecond digits.
  Clocks are not asserted synchronized across interfaces or sources.
* Interface Statistics Blocks (ISB) require an earlier interface. Their
  timestamps and counters are **not** turned into packet events, loss rates or
  inferred traffic. Reported counts describe this file, not network completeness.
* Block leading/trailing lengths, alignment, packet lengths, and option framing
  are validated. Absent option lists are fine; present lists require the final
  zero-length end marker. Options are limited to 64 KiB and 256 entries
  including the end marker. Comments and basic SHB/IDB descriptive strings are
  discarded; interface timestamp resolution is interpreted; ISB options 2–8
  must be 8 bytes. No other options are accepted. Multiple interfaces need not
  have the same resolution. The metadata-block cap is 8192 (including SHB).
  Existing file, packet and processing-time caps apply.

Classic PCAP's metadata projection is reused: IPv4/IPv6 and supported TCP/UDP
headers, narrowly supported plaintext DNS; truncated or unsupported headers
produce explicit unavailable metadata. IPs, ports and observed DNS names can
be sensitive. Raw frames, interface names, comments and payload strings are
not returned. There is no process attribution, decryption or traffic capture.

Multiple sections, Simple/obsolete Packet Blocks, Name Resolution, secrets,
unknown blocks, flagged/non-Ethernet links, binary resolutions, time offsets,
unrecognized options and inconsistent lengths are **not** silently skipped.
A session import rejects unsupported input rather than reporting partial
success; previous rows survive a failed append. Classic PCAP behavior is
unchanged. This is not a general Wireshark-compatible decoder.
