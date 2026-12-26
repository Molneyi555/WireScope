# Upgrading an offline consumer

For a pipeline that reviews an explicitly selected HAR, identify **which
interface** produced a result before reading its version. The package version
is not the format version. Two objects can both say `schema_version: 1` and
have different meanings.

| Surface in this candidate | Identify it | Decision or boundary |
|---|---|---|
| Python SDK | `kind: wirescope-sdk-har-review`, schema 1 | `budget.state` is pass, fail or unknown; omitted policy gives `budget: null`. A concrete failure is retained even when a different check is unknown. |
| Minimized CLI receipt | `mode: minimized-budget-summary`, schema 1 | For a single required metric: exit 0 = pass, 1 = measured violation; both produce a result. Exit 2 = unavailable/invalid/error, not a pass. With multiple criteria do not expect a partial receipt if a required metric is missing. |
| Archived local session | WireScope SQLite identity, session version, event version | This writer produces session v3 / event v2. `session show --json` is a **private** view, not a minimized receipt. Source hash helps identify the imported bytes; verification is not proof of authenticity, completeness, or safety to publish. |

| SDK HAR pair | `kind: wirescope-sdk-har-comparison`, schema 1 | Six aggregate endpoints; delta is null unless workload is caller-confirmed and the metric is comparable. Integers (including bytes beyond 2^53) must retain exact integer semantics. See [consumer checker](HAR-PAIR-CONSUMER.md). |
| SDK packet summary | `kind: wirescope-sdk-packet-review`, schema 1 | Counts describe captured frame records, not HTTP requests or owning processes; both latter fields remain null. See [SDK](PYTHON-SDK.md). |
| Report sharing metadata | nested `sharing_safety`, schema 2 | Counts-only additional selectors; flags describe policy, not successful anonymization. Old v1 may expose configured selector strings; regenerate before sharing. See [report policy privacy](REPORT-POLICY-PRIVACY.md) and [receipt checker](RECORDING-POLICY-CONSUMER.md). |
| Baseline archives | schema 1 aggregate / schema 2 retained cohorts, optional `baseline_math_version: 1` | Unmarked files keep the historical arithmetic on read/compare/update. New marked files use decimal-represented quantile arithmetic and may not open in old clients. Rebuild from source to opt in; never edit markers to downgrade. See [decimal statistics](BASELINE-DECIMAL-STATS.md). |

**Units and missingness are part of the contract.** Request span and page
navigation onLoad are separate timings in milliseconds. Transferred bytes
are recorded response sizes, not decoded body length or a wire packet total.
An observed subtotal can be positive while the complete total is null.
A measured zero is valid. Never use `value or 0` for a required metric or
infer success from an empty or old output file. Give each CI run a fresh
destination, then inspect the process exit code. For diagnostic purposes a
known failure and an unavailable measurement can be different outcomes;
for a release gate either should block promotion.

## Change rules for the candidate

- Maintain meaning, type, unit, missingness and privacy classification within
  a documented output schema. Consumers read supported fields by name rather
  than JSON property order. Treat unknown format versions as unsupported.
- Adding optional non-sensitive output fields requires a compatibility test
  with old readers and an explicit privacy review for minimized outputs. Do
  not silently widen an export to include paths, raw identifiers or bodies.
  Adding fields to *inputs* is separate: an unknown policy field must not
  be treated as an applied limit.
- Removing/renaming a required field, changing a unit, interpreting unknown as
  zero, or changing the meaning of an exit code is a breaking change. Before
  shipment, document the replacement, update the appropriate schema or
  command contract, provide old/new fixture results and migration notes, and
  make the supported reading range explicit. Deprecate the old interface
  before removing it where feasible. There is **no current 1.0 freeze or
  promise** of indefinite compatibility or a fixed support period.
- Corrections to numerical results can be necessary without a shape change.
  Keep a before/after invented input and expected values, document the affected
  conditions, and test the CLI, SDK and persisted session whenever they expose
  the same quantity. Do not compare heuristic scores across versions without
  checking their definitions.

## Source format corrections in this candidate

- Zeek 1.1 and EVE 1.2 use the bounded `recognized-types-or-other-v1`
  histogram basis. Counts do not mean unique flows or detected threats.
- QLOG 1.2.1 combines a fractional system epoch and event offset before
  rounding to stored microseconds. The previous importer may have rounded
  differently; reimport the original into a separate session rather than
  rewriting evidence.
- Strict structured JSON rejects a nonzero number underflowing to binary64
  zero. Actual zero remains valid. An unavailable clock stays unavailable.

These are compatibility notes for the public source preview, not a signed
binary release or a claim that every consumer was tested. The mobile viewer currently supports explicitly bounded subsets of
these minimized outputs; see [iOS documentation](../iosapp/README.md).

## Upgrade without losing the previous workspace

Keep the previous binary/venv and the original recordings. Try the candidate in
a separate directory first. Session schemas 1 and 2 can be opened read-only
within the documented supported range; writing requires the current schema.
For a supported old DB, choose a **new path** (do not use `--overwrite`):

```sh
wirescope session verify OLD.wsdb --json
wirescope session migrate OLD.wsdb -o NEW.wsdb
wirescope session verify NEW.wsdb --json
```

Check exit status at each step. A migrated DB is separate; validate its counts
and known evidence against the old session before switching. Do not copy only
a live SQLite main file; outstanding transactions may be in its WAL. Do not
change version fields manually to force an older reader to accept newer data.
If the candidate fails, use the previous binary with the preserved original
or its consistent backup. No downgrade of new data is promised. Verification
reports themselves can contain local paths: keep them private.

## Repeat the consumer check

From a clean source tree with the package's Python requirements:

```sh
python3 -m unittest discover -s tests -p 'test_offline_consumer_contract.py' -v
```

Each case starts with a new invented HAR. A local QA client evaluates it via
the Python SDK; a separate CLI process emits a CI decision; a reviewer imports
it into a private session, closes it, copies the closed DB, removes the invented
source and original DB, and checks the recovered evidence. The checked cases
are an exact 29-byte limit, one byte over a zero budget, and a 7-byte known
subtotal with missing response size. All ZIP/package, native macOS, signing,
notarization, browser and live sensor checks are separate. Passing this test
does not establish performance, production accuracy, external user adoption,
physical device support, or compatibility with every historical release.

See [SDK](PYTHON-SDK.md), [offline CI](CI-OFFLINE.md), [data formats](DATA_FORMAT.md),
and [release boundaries](RELEASE-BOUNDARY.md) for the corresponding contracts.
