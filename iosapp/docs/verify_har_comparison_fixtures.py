"""Regenerate six minimized iOS fixtures from invented HARs using the real local SDK.
Run from the repo root, PYTHONPATH=. python3 iosapp/docs/verify_har_comparison_fixtures.py [--write].
Default is a read-only comparison with checked-in fixtures; no network or optional dependencies.
"""
import argparse
import json
import tempfile
from pathlib import Path
from wirescope.sdk import compare_har_files

def row(t, ms, status, body, headers, **extra):
    return {"startedDateTime": f"2026-01-02T00:00:0{t}Z", "time": ms,
            "request": {"method": "GET", "url": "https://REDACTION-CANARY.invalid/secret"},
            "response": {"status": status, "bodySize": body, "headersSize": headers, **extra}}

def har(rows, loads):
    return {"log": {"entries": rows, "pages": [{"title":"REDACTION-CANARY", "id":"page",
            "pageTimings":{"onLoad":n}} for n in loads]}}

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    write = parser.parse_args().write
    directory = Path(__file__).resolve().parents[1] / "Tests/HARCompareFixtures"
    valued = har([row(3, 5, 404, 10, 5), row(2, 0, 200, 30, 2)], [32.375])
    zeros = har([row(0, 0, 204, 0, 0)], [0])
    missing = har([row(1, None, 0, 13, None)], [1,2])
    different = har([row(1, 50, 201, 3, 2, _transferSize=20)], [20])
    def large(n): return har([row(0, 10, 200, 2**53+n, 0)], [1])
    with tempfile.TemporaryDirectory() as tmp:
        a, b = [Path(tmp)/name for name in ('before.har','after.har')]
        for name, old, new, confirmed in (
            ('confirmed', valued, zeros, True), ('unconfirmed', valued, zeros, False),
            ('missing', missing, zeros, True), ('different', different, zeros, True),
            ('large', large(0), large(1), True), ('empty', har([],[]), har([],[]), True)):
            a.write_text(json.dumps(old))
            b.write_text(json.dumps(new))
            text = json.dumps(compare_har_files(a, b, same_workload=confirmed),
                              sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n'
            assert 'CANARY' not in text
            path = directory / (name+'.json')
            if write:
                path.write_text(text, encoding='utf-8')
            elif text != path.read_text(encoding='utf-8'):
                raise SystemExit(f'fixture mismatch: {name}')
            print(name, 'OK')
if __name__ == '__main__':
    main()
