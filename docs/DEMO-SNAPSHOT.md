# Synthetic snapshot v1

The generator lives in `wirescope/demo.py` and uses fixed specifications, a
fixed epoch and deterministic lifecycle ordering, not a random seed or capture.
`demo --format jsonl` emits 33 events: one synthetic provenance record
(`synthetic: true`, `snapshot_version: 1`) plus 32 lifecycle events for 8
requests. The source is intentionally unredacted invented material with a fake
query value `demo-only-secret`; do not mix it with real recordings.

Canonical digest: SHA-256 over `json.dumps(demo_events(), sort_keys=True,
separators=(",", ":"), ensure_ascii=False).encode("utf-8")` is
`e322e37b945bc66f6963ff43f6557bbf4aabd9b7bdd655e10c4d297fe0d38487`.

| Metric | Expected |
|---|---:|
| Requests | 8 |
| Domains | 2 |
| Transferred bytes | 2,344,440 |
| Page span (ms) | 1,625 |
| HTTP error responses / transport failures | 1 / 0 |
| Extra duplicate requests | 1 |
| Slow requests / large requests | 1 / 1 |
| Cache hits | 1 |

Expected findings include large-resources, slow-requests, duplicate-requests,
request-errors. Synthetic HTML is generated through the real share-safe report
renderer; creation time and user-selected destination can vary, so its HTML
bytes are not a reproducibility oracle. Session IDs from import can also vary.
The versioned contract is the invented event list and metrics.

Run `python3 -m unittest discover -s tests -p test_stage_b.py -v` and
`python3 -m unittest discover -s tests -p test_demo.py -v`.
If the event data changes intentionally, increment snapshot_version, update
the digest and metrics, and explain the compatibility change. Do not update
expected metrics just to hide a regression.
