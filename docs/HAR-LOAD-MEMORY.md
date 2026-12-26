# HAR normalized-report lifetime

`load_har` owns the decoded JSON it reads. It now releases the list's reference to each raw entry as it projects that entry. Retained fields (e.g. exporter cache metadata), comparison indexes and public raw iterator values are not cleared. The shared private row iterator is non-consuming unless the owner explicitly opts in. Limits, sorting, chronology, validation and error reporting are unchanged.

## Paired offline benchmark

Use the same candidate benchmark script for both input revisions, in two clean Python processes. Set `PYTHONPATH` to the corresponding absolute source root; make sure both roots contain `benchmarks/benchmark_har_ingest.py`:

```sh
PYTHONPATH="$OLD" python3.12 "$NEW/benchmarks/benchmark_har_load.py" --count 10000 --repeats 5
PYTHONPATH="$NEW" python3.12 "$NEW/benchmarks/benchmark_har_load.py" --count 10000 --repeats 5
```

Cloud Linux x86_64; immutable source ZIP SHA-256 `2c5c3e3828f4a94237888ea5dfa3c6b55e991c1276bbedc74fef960b4510bcbf`. Same 10,000 synthetic HAR rows and 4,788,040 input bytes. Full normalized report digest matched on both Python versions, including every public field after only normalizing the temporary filename; token canary absent.

| CPython | Original peak traced bytes | New peak traced bytes | Original / new median untraced wall ms |
| --- | ---: | ---: | ---: |
| 3.12.16 | 31,109,258 | 20,618,935 | 413.333 / 387.531 |
| 3.13.5 | 31,110,194 | 20,618,895 | 409.363 / 370.008 |

Fixture SHA-256 `a55b93cd3f6f9eb928ffe09ad4a4b1551a386ce3b40f8020e6e0d85de39facd9`; normalized report SHA-256 `4f74d7d3eaed90d0710a1c70fa6257afba83b3d0747b1e409b70bfd4db9855ea`. Peak was ~33.7% lower for this fixture. Timings are descriptive; these five runs on shared hardware do not establish a general speed improvement.

**Verification:** 114 tests matching `*har*.py` passed on each interpreter, including four new ownership/semantics checks. Twelve additional paired cases per interpreter covering empty/mixed/late-corrupt archives, both sort modes and both sensitive modes produced equal reports or errors and equal comparison indexes.

**Limits:** Full JSON decoding is still required: loading is neither streaming nor constant-memory. The byte limit, structural walk and JSON decoder can dominate on other input shapes. These are traced Python allocations during public `load_har`, not peak process RSS, later `analyze_recording`/database import, SDK review, macOS GUI or real-world traffic.
