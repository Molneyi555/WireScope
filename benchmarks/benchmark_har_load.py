"""Synthetic load_har (not session import) benchmark. Compare the same script
from both revisions using PYTHONPATH set to the revision under test. Example:
PYTHONPATH=/path/to/revision python /path/to/this/script.py
Digest covers every report field except the random temporary path, standardized
as fixture.har. Traced Python heap is not RSS. Timing excludes hashing and I/O
for fixture generation, but includes reading, JSON parsing and the public report.
"""
import argparse
import gc
import hashlib
import json
import platform
import statistics
import tempfile
import time
import tracemalloc
from pathlib import Path
from urllib.parse import urlsplit

from benchmarks.benchmark_har_ingest import make_fixture, SECRET
from wirescope.har import load_har


def run(count, repeats):
    if not 10 <= count <= 20000 or not 1 <= repeats <= 9:
        raise ValueError("use 10–20000 synthetic requests and 1–9 repetitions")
    with tempfile.TemporaryDirectory() as root:
        path = Path(root) / "fixture.har"
        make_fixture(path, count)
        timings = []
        digests = set()
        for i in range(repeats + 2):  # warmup, untraced samples, then traced sample
            gc.collect()
            urlsplit.cache_clear()
            trace = i == repeats + 1
            if trace:
                tracemalloc.start()
            try:
                start = time.perf_counter()
                report = load_har(str(path))
                elapsed = (time.perf_counter() - start) * 1000
                if trace:
                    peak = tracemalloc.get_traced_memory()[1]
            finally:
                if trace:
                    tracemalloc.stop()
            if 1 <= i <= repeats:
                timings.append(elapsed)
            if len(report["requests"]) != count:
                raise RuntimeError("lost requests")
            report["source"] = "fixture.har"
            encoded = json.dumps(report, sort_keys=True, separators=(",", ":")).encode()
            if SECRET.encode() in encoded:
                raise RuntimeError("synthetic canary leaked")
            digests.add(hashlib.sha256(encoded).hexdigest())
            del encoded, report
        if len(digests) != 1:
            raise RuntimeError("nondeterministic projection")
        return {"python": platform.python_version(), "system": platform.system(),
                "requests": count, "har_bytes": path.stat().st_size,
                "fixture_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                "projected_sha256": digests.pop(), "peak_traced_python_bytes": peak,
                "samples_ms": [round(x, 3) for x in timings],
                "p50_ms": round(statistics.median(timings), 3)}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--count", type=int, default=10000)
    parser.add_argument("--repeats", type=int, default=5)
    options = parser.parse_args()
    print(json.dumps(run(options.count, options.repeats), sort_keys=True))
