# Reading Zeek and Suricata type counts

Offline import inspection exposes `source_kind_counts` on successful validation and decoding for Zeek JSON / Suricata EVE. The `counts` map describes source records (not unique flows, threats, or successfully extracted typed entities). Missing keys mean zero. Source record indices, private event observations and normal import behavior are unchanged.

- **Zeek**: recognizes `conn`, `dns`, `http`, `ssl`, `tls` using the existing path/shape classifier. Other or unclassified records share `other`; at most six histogram keys.
- **EVE**: recognizes `alert`, `dns`, `flow`, `http`, `netflow`, `ssl`, `tls`; at most eight keys including `other`. A known label does not guarantee its event component was supplied. See `projection_evidence` to distinguish missing components.
- Only observed buckets are emitted. The basis `recognized-types-or-other-v1` also appears as `kind_count_basis` beside `log_types` or `event_types` in the artifact validation metadata. Older artifacts without a basis can contain exact source-defined labels. They are not retroactively altered.
- This bounds only the aggregate key set; per-record input size, the cost of scanning all records, and event-store size are separate. The underlying private session retains source data, including plugin names. Do not treat it as an anonymized report.
