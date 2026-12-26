# Independent consumer for a recording/comparison policy receipt

From the source checkout, feed **only** the raw, UTF-8 JSON object named
`sharing_safety` to this standard-library checker on stdin. The input is not
a whole HTML page, whole JSON report, session/TUI receipt, or HAR evidence
receipt; each is a different contract.

    python3 -I scripts/report_policy_contract.py < receipt.json

If the independently known additional policy contains 1 distinct key pattern,
2 header patterns and 0 path patterns beyond the mandatory baseline, verify
those counts too:

    python3 -I scripts/report_policy_contract.py --expect-counts 1 2 0 < receipt.json

Only `v2_policy_only` exits 0. Exit 2 means private, legacy (regenerate a
derivative from its trusted source), unsupported, invalid, or unequal expected
counts. Legacy classification recognizes the integer version tag; it is **not**
validation of the rest of the legacy document. Input strings, paths, policy
patterns and counts are not repeated on stdout or stderr. No source file
is changed. Do not copy forward legacy selectors or log them.

The checker pins exact fields and policy text for this particular producer;
extra properties, nonmandatory modes, missing/disabled required flags, and
malformed counts cannot silently pass. Input is capped at 16 KiB, counts at
2^53−1 for interoperable JSON; counts must be nonnegative integers. Repeated
JSON names (including nested names) are rejected when present in the bytes
submitted. Extraction from a larger document must itself reject duplicate
properties: parsing and serializing with a last-key-wins parser first would
lose that evidence. The checker cannot attest to extraction or file origin.

**A successful check is not clearance to publish.** Without independent
expected counts, the checker verifies only their shape, not that they match
your configuration. Even with them, they describe distinct case-insensitive
nonbaseline selectors, not hits or proof that data was removed. An untrusted
producer can forge all the fields. Review the entire derivative, including
embedded data, domains, field names and free text. No anonymization is claimed.
