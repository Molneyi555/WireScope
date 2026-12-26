# What a rule decision means

A mixed recording can contain HTTP timing rows and unrelated rows without timing. A
core slow-request rule that needs **at least one** observed slow request should still
match when an HTTP row took 1,400 ms and a DNS row has no duration. A rule asking
for **exactly one** such row cannot settle that question from those two rows.

For a top-level count predicate the private analysis report includes
`count_coverage`. For that example it contains
`{"rows":2,"matched":1,"not_matched":0,"unknown":1,"minimum":1,"maximum":2}`.
The interval is over **recorded rows in the selected source**, not all traffic; it
says nothing about packets or events a sensor missed. A rule is matched or
not matched only when every integer count in that interval gives the same answer.
Otherwise it remains unevaluable. Nested counts use the same logic without emitting
a trace. Durations still require complete matching timestamps.
When a required source is unavailable, the built-in pack's visibility gate takes
precedence: no made-up bounds are returned. The pack's confidence number is
an author-supplied rating, not a probability computed from this interval.

For a top-level ratio, `ratio_coverage` reports just `rows`,
`numerator_minimum`, `numerator_maximum`, `denominator_minimum`, and
`denominator_maximum`. Numerator and denominator count their own selectors on the
same recorded rows; the numerator is **not** implicitly restricted to the
denominator, so ratios greater than one can be valid. Without a denominator
selector the denominator is the number of recorded rows. A denominator that is
or could be zero makes the rule unevaluable, even for an otherwise trivial test.
With identical selectors and a definitely positive denominator the ratio is one.

Example: four recorded rows, one confirmed match, one confirmed nonmatch and two
unknowns, with no denominator selector: the possible ratios are ¼, ½ and ¾.
“At least ¼” matches, “exactly ½” remains unevaluable and “exactly 0.3” does not
match. Equality respects the same rounded division used for fully observed rules
(e.g. a configured value of `0.3333333333333333` can match one third).
Different selectors can depend on the same missing field. WireScope conservatively
considers all integer numerator/denominator combinations in their separate
ranges, without assuming joint realizability; this can leave a decision unknown
but cannot manufacture a match. Nested ratios use the same evaluation without
emitting coverage; coverage itself adds no row IDs, labels, fields or payloads.

Each selected `packs[]` entry (also `rules show` pack metadata) carries
`definition_sha256` for the validated JSON using sorted object keys, compact
separators, UTF-8 without ASCII escaping. Whitespace and object-key reordering in
a local file do not change this digest. Array ordering matters. The hash identifies
the normalized definition **in this result**, not the original file bytes, author,
a signature, safety certificate, or a historical digest stored in the session.
`bundled-definition` means it matches an exact definition shipped with the running
engine, even if supplied as a local copy. Other definitions are `custom`; give a
modified copy its own ID or version. Reusing an exact shipped ID/version with
different content is rejected before altering findings. Historical sessions are
unchanged. Compare definition hashes, not just version labels, when comparing
results from different custom packs.

Rule-pack files are local regular files (no final symlink), UTF-8 with optional BOM,
up to the configured two-MiB limit, with strict JSON, field and depth validation.
There is no code execution or network fetch of a rule pack. Analysis still writes
the selected rules' findings to the explicitly selected session as before; the
existing private report may contain evidence identities and custom rule text.
