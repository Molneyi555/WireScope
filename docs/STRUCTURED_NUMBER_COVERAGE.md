# Structured JSON: a nonzero measurement is never an observed zero

The built-in NetLog and QLOG readers, and readers using the strict JSONL decoder,
store JSON fractional/exponent numbers as binary64. A nonzero JSON number that
would round all the way to zero is outside this projection's supported range.
The decoder rejects the recording rather than treating the rounded value as a
valid zero-duration, zero clock tick, or zero delta. It does not claim that the
source is invalid JSON. Other finite binary64 rounding is unchanged.

- An actual `0`, `-0.00`, or `0e-400` remains a valid zero.
- A numeric token `1e-400` fails the strict reader. For a failed pre-database
  inspection, clock and record counts are unavailable, not zero.
- A quoted string `"1e-400"` is not a JSON number. In a QLOG/NetLog clock field
  this remains an unknown time, without losing the otherwise decodable event.
- A representable subnormal, for example `5e-324`, is not rejected by the
  JSON decoder. The clock layer still has its own stricter normalization range.

Synthetic tests include the exact half-smallest-subnormal tie and its two
decimal neighbors, both signs, and independent source → preview → SQLite checks.
Normal malformed imports keep the existing empty, failed diagnostic database.
This change does not revise previously persisted sessions or alter standalone
HAR, PCAP, capture behavior, or binary64 precision for ordinary finite numbers.
