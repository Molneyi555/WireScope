# QLOG system-epoch calendar precision

The QLOG importer (1.2.1) preserves the fractional second of an eligible
RFC3339 system epoch until the event offset has been added. The emitted
calendar timestamp is UTC with six decimal places, rounded once to the
nearest microsecond; an exact half goes to the even microsecond. The raw
epoch string and the source time field remain available as before.

Example: an epoch ending in 00.0000009 plus 0.0002 milliseconds is
1.1 microseconds past the whole second. Store 00.000001, not 00.000000.
For 00.000001 plus 0.0005 milliseconds, 1.5 microseconds rounds to 2.

This does not increase instrument accuracy or synchronize sensors. If a
calendar value cannot be represented, leave wall time unknown; a storage
index is not a fallback measurement. Monotonic hints still do not supply a
calendar clock. Consumers needing sub-microsecond data must not infer it
from the timestamp column. This change is specific to the final UTC
projection: source JSON numeric decoding, elapsed/delta calculations,
source-clock fields and NetLog behavior are unchanged. Existing session
databases are not rewritten; re-import the source to get new timestamps.
