# Recording and comparison policy receipts (v2)

When a share-safe recording or comparison is generated, its JSON metadata
is also embedded in its HTML output. Version 1 receipts listed the matching
patterns themselves. These could disclose internal names even in an empty
report. Version 2 omits the three lists and exposes only
`redactions.additional_pattern_counts` (`keys`, `headers`, `paths`).
Counts are distinct case-insensitive patterns beyond the mandatory baseline,
not the number of matches or evidence that a rule successfully hid a value.
A private receipt continues to identify its mode without reporting the policy.

The change applies to newly generated derivatives, not older files already
shared. Regenerate from the source rather than editing only visible HTML;
policy data can reside in an embedded JSON block. Source reports are unchanged.
These counts and the policy do not certify anonymity: observed domains,
header and field names, and free text may independently disclose identifiers.
Review the complete derivative before sharing. Session report formats, HAR/CSV
formats and the policy preview have separate contracts and are unchanged here.
