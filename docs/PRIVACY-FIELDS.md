# Local evidence: read this before sharing

| Input | Why the data is used | What can be visible in the private source |
|---|---|---|
| macOS live connections and system snapshots | Link processes to routes, peers and interfaces | Process name/PID, app path, local and remote IP/port, interface, time |
| HAR and browser/CDP JSONL | Time browser requests and group destinations | Domains, full URLs and queries, request/response headers, network addresses, identifiers; exporter may retain content |
| Local proxy JSONL | Attribute recorded HTTP exchanges or encrypted tunnels | Host, port, URL/headers when observed, sizes and times; not every tunnel exposes payload |
| PCAP/PCAPNG | Describe packets and endpoints | IP/MAC addresses, ports, identifiers and potentially contents of unencrypted traffic |
| Chromium NetLog, QLOG | Explain connection and transport events | Origin, endpoint, connection IDs, protocol, timestamps and producer-specific details |
| Zeek and Suricata EVE JSON | Import observations or alerts made by another tool | Host names, addresses, flows, timestamps, alert IDs and rule text |
| SQLite sessions, attachments and support bundles | Correlate and retain local observations | Original event fields, source names/paths, labels, hashes, host metadata and attachments when deliberately included |
| iOS diagnostics | Record a user's chosen network check | Entered target, resolver results, interface, status and times; not evidence for other apps |

**Visibility and retention:** these local files are visible to the user's account
and to anyone they share them with; file permissions are not encryption. A
source export's producer and storage location determine access. Closing the
app, uninstalling the CLI or creating a report does not delete source files.
Without an explicitly applied retention/cleanup action, assume evidence remains.
A session database may index references, not copies of all external sources.
Deleting an exported report does not delete the underlying evidence.

**Redaction boundary:** full/private exports retain evidence. Use the explicitly
share-safe mode, which applies strict URL/header/path and common identifier
redaction to supported report outputs. Summaries, domains, times, counts and
unfamiliar free-text details can still identify a session. Inspect the result
before sending it. Raw captures, input JSONL/HAR/PCAP, SQLite and attachments
are not retroactively made share-safe; do not attach them to public issues.


**Preview before saving:** use `wirescope export FILE --format json --share-safe --preview`
or `wirescope session export FILE --format html --preview`. It shows intended
field-level policy and residual visibility without reading the file or
validating it. Append `--json` for automation or see
[the invented-data comparison](SAFE-REPRODUCTION.md). Preview is not an
inspection of concrete secrets and never makes a file safe to publish.
