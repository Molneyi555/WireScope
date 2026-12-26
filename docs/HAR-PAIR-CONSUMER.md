# Verifying a HAR comparison as a consumer

A chart, CI job or another app may receive JSON from the Python SDK
`compare_har_files()`. Check the envelope before drawing a graph or reporting
a change. This **developer tool** is independent of WireScope imports and uses
only the Python 3.9+ standard library:

```sh
python3 scripts/har_pair_contract.py check < comparison.json
```

On success it prints only the contract ID and counts of metric states (exit 0).
On a malformed or incompatible document it writes a short diagnostic to stderr,
prints no receipt and exits 2. A pass certifies this envelope, **not** that two
captures really describe the same workload or that the network got faster.

## Reading the result

- This strict, privacy-minimized consumer accepts exactly the v1 envelope and
  six named metrics. An extra field or new schema is rejected rather than being
  silently exported. This is a conservative consumer policy, not a promise that
  other SDK consumers must reject additive changes.
- Read `before` and `after` as recorded aggregates. Timestamps contribute a
  request span, not a navigation load measurement. Status errors must not
  exceed request count. A legitimate measured zero is different from null.
- Show a delta **only** for `measured`, equal to `after - before` (it can be
  negative). An unavailable endpoint wins over all other states. Without an
  assertion of the same workload, available endpoints are
  `unconfirmed-workload`. For transfer bytes with a confirmed workload, mixed
  or different accounting bases produce `incompatible-basis`. All three
  non-measured states must have a null delta; do not turn null into zero.
- Because byte counts may exceed the exact integer range of binary64, do not
  implement the integer part of this contract with JavaScript Number or similar
  floating-point conversions. Pass original UTF-8 JSON to the checker before
  any lossy decode. The checker uses integer subtraction for counts/bytes;
  finite binary floating point is permitted only for timings.
- Input policy: one UTF-8 object without BOM; 64 KiB maximum, no duplicate keys,
  no non-finite numbers, nonzero floating underflow or integer tokens over
  256 digits. These are explicit consumer limits, not HAR size limits.

## Testing a local provider wheel against fixed expectations

Use a **trusted**, pure Python WireScope wheel and pin its SHA-256 from the
candidate's build receipt. Run this from an unpacked source tree:

```sh
python3 -I -B scripts/har_pair_contract.py probe /path/to/wirescope-VERSION-py3-none-any.whl --sha256 EXPECTED_64_HEX
python3 -B -m unittest discover -s tests -p test_har_pair_contract.py
```

`probe` copies the wheel (at most 64 MiB) into a private temporary directory,
verifies its digest, and starts an isolated Python interpreter without site
packages. The public SDK is loaded directly from that wheel, not the checkout.
Five invented HAR files produce seven pairs covering exact large integers, a
measured zero, a decreased duration, unknown HTTP status/timing/bytes, missing
workload evidence, and incompatible transfer definitions. All six endpoints on
both sides of every pair are checked against hand-derived expectations.
A successful receipt includes Python version, wheel digest and state counts;
it contains no HAR paths, URLs or header values. No installation, build tool,
network, session database, or real traffic is needed. A Python audit hook
rejects ordinary socket, child-process and SQLite-connect operations during SDK
execution; it **does not sandbox malicious code**. Do not feed untrusted
wheels to this check.

The gate does not validate `review_har()`, raw HAR inputs from a user, PCAP,
policy/SARIF, UI charts, native signing, or machine-level network measurements.
It is a reviewed fixture baseline for this SDK surface, not 1.0 certification.
