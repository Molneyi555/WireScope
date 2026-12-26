# Baseline math: decimal interpolation

New baselines and retained snapshots include `baseline_math_version: 1`.
Request duration and TTFB p90 use rank `(n-1)*9/10` in sorted observed
timings. WireScope computes the fractional rank and interpolation exactly over
the decimal spellings of its parsed numbers. For 0.1 and 0.4 ms, p90 is 0.37
ms, so a 0.37 ms limit is met. Missing timings still yield an unknown p90.

Across a cohort, WireScope computes the median, p90 and median absolute
deviation over the stored sample metrics. Deviations use the *unrounded*
median. Summary values keep the existing six-decimal-place output, with
decimal ties to even. Rank arithmetic is exact; stored JSON numbers are not
arbitrary-precision measurements. Input has already been parsed, and
within-session percentiles are converted to binary64 once for serialization.
The rule does not change timestamps, budgets, or unrelated report/analyze
metrics.

An existing v1 aggregate or v2 cohort without the marker retains the original
binary-float behavior, including when comparing another session or adding a
new sample. Loading never upgrades it in place. Rebuild from source sessions
to opt in to decimal statistics; rounded stored summaries cannot recover lost
precision. Within one cohort, mixed or unsupported math versions are rejected.
Older WireScope releases that reject unrecognized fields cannot read a newly
marked baseline. Keep the original archive when switching releases.
