"""Contract consumers must reject plausible-looking but misleading pair reports."""
import copy
import json
from pathlib import Path
import subprocess
import sys
import unittest

from scripts import har_pair_contract as gate


def report():
    def row(a, b):
        return {"before": a, "after": b, "delta": b - a, "state": "measured"}
    return {
        "kind": "wirescope-sdk-har-comparison", "schema_version": 1, "workload": "caller-confirmed",
        "transfer_basis": {"before": "har-components", "after": "har-components"},
        "metrics": {"requests": row(2, 1), "http_errors": row(2, 0), "request_span_ms": row(80.25, 30.75),
                    "navigation_onload_ms": row(10, 0), "response_body_bytes": row(2**53, 2**53 + 1),
                    "response_transfer_bytes": row(2**53, 2**53 + 1)}}


def changed(base, path, value):
    out = copy.deepcopy(base)
    ref = out
    for part in path[:-1]:
        ref = ref[part]
    ref[path[-1]] = value
    return out


class HARPairConsumerTests(unittest.TestCase):
    def test_exact_int_and_negative_fractional_delta(self):
        self.assertEqual(gate.validate(gate.parse(json.dumps(report()).encode())), {"measured": 6})
        self.assertEqual(report()["metrics"]["response_transfer_bytes"]["delta"], 1)

    def test_shape_and_redacted_diagnostics(self):
        for path, value in [(("schema_version",), True), (("schema_version",), 1.0), (("schema_version",), 2),
                            (("CANARY-secret",), 99), (("metrics", "CANARY-secret"), 1),
                            (("metrics", "requests", "url"), "CANARY-secret"), (("workload",), []),
                            (("transfer_basis", "after"), "CANARY-secret"), (("transfer_basis", "after"), {}),
                            (("metrics", "navigation_onload_ms"), None)]:
            with self.subTest(path=path, value=value):
                with self.assertRaises(gate.ContractError) as err:
                    gate.validate(changed(report(), path, value))
                self.assertNotIn("CANARY", str(err.exception))
        doc = report()
        doc["metrics"].pop("requests")
        with self.assertRaisesRegex(gate.ContractError, "metrics:fields"):
            gate.validate(doc)

    def test_numeric_type_sign_math_and_evidence(self):
        for metric, field, value in [("requests", "before", -1), ("requests", "before", None),
                                     ("response_body_bytes", "before", 1.0), ("http_errors", "before", True),
                                     ("http_errors", "before", 3), ("request_span_ms", "before", "8"),
                                     ("request_span_ms", "delta", float("nan")), ("request_span_ms", "delta", 49.5),
                                     ("response_body_bytes", "delta", 1.0), ("response_body_bytes", "delta", 0),
                                     ("requests", "after", None), ("navigation_onload_ms", "delta", False)]:
            with self.subTest(metric=metric, field=field, value=value), self.assertRaises(gate.ContractError):
                gate.validate(changed(report(), ("metrics", metric, field), value))
        doc = report()
        doc["metrics"]["http_errors"].update(before=3, delta=-3)
        with self.assertRaisesRegex(gate.ContractError, "exceeds-requests"):
            gate.validate(doc)

    def test_all_null_states_and_precedence(self):
        doc = report()
        doc["workload"] = "unconfirmed"
        for row in doc["metrics"].values():
            row.update(delta=None, state="unconfirmed-workload")
        doc["transfer_basis"]["after"] = "mixed-or-unavailable"
        doc["metrics"]["http_errors"].update(before=None, state="unavailable")
        self.assertEqual(gate.validate(doc), {"unavailable": 1, "unconfirmed-workload": 5})
        for metric, field, value in [("http_errors", "state", "unconfirmed-workload"),
                                     ("response_transfer_bytes", "state", "incompatible-basis"),
                                     ("http_errors", "delta", 0), ("navigation_onload_ms", "delta", 0)]:
            with self.subTest(metric=metric, field=field), self.assertRaises(gate.ContractError):
                gate.validate(changed(doc, ("metrics", metric, field), value))

    def test_mixed_and_mismatched_basis_never_delta(self):
        for before, after in [("har-components", "chromium-transfer-size"),
                              ("mixed-or-unavailable", "mixed-or-unavailable")]:
            doc = report()
            doc["transfer_basis"] = {"before": before, "after": after}
            with self.assertRaisesRegex(gate.ContractError, "state"):
                gate.validate(doc)
            doc["metrics"]["response_transfer_bytes"].update(state="incompatible-basis", delta=None)
            self.assertEqual(gate.validate(doc), {"measured": 5, "incompatible-basis": 1})

    def test_basis_must_have_measurements(self):
        doc = report()
        doc["metrics"]["response_transfer_bytes"].update(after=None, state="unavailable", delta=None)
        with self.assertRaisesRegex(gate.ContractError, "contradicts-evidence"):
            gate.validate(doc)
        doc["transfer_basis"]["after"] = "mixed-or-unavailable"
        self.assertEqual(gate.validate(doc), {"measured": 5, "unavailable": 1})

    def test_wire_json_edge_cases(self):
        for bad in (b'{"x":{"a":1,"a":2}}', b'NaN', b'-Infinity', b'1e400', b'1e-4000', b'9' * 257,
                    b'\xff', b'\xef\xbb\xbf{}', b'{}{}', b'[' * 2000, b' ' * (gate.MAX_JSON + 1)):
            with self.subTest(first=bad[:12]), self.assertRaises(gate.ContractError):
                gate.parse(bad)
        self.assertEqual(gate.parse(b"0e-5000"), 0.0)

    def test_independent_fixture_oracle_rejects_consistently_wrong_values(self):
        doc = report()
        # Structurally and arithmetically fine, but not the advertised provider fixture.
        self.assertEqual(gate.validate(doc), {"measured": 6})
        with self.assertRaisesRegex(gate.ContractError, "fixture:"):
            gate.verify_case(doc, ("one", "two", True))

    def test_stdin_contract_exit_status_no_input_echo(self):
        tool = Path(__file__).resolve().parents[1] / "scripts" / "har_pair_contract.py"
        for data, code in [(json.dumps(report()).encode(), 0), (b'{"SECRET-HEADER":false}', 2)]:
            proc = subprocess.run([sys.executable, "-I", "-B", str(tool), "check"], input=data,
                                  capture_output=True, timeout=15)
            self.assertEqual(proc.returncode, code)
            if code:
                self.assertEqual(proc.stdout, b"")
                self.assertNotIn(b"SECRET-HEADER", proc.stderr)
            else:
                self.assertEqual(json.loads(proc.stdout)["states"], {"measured": 6})
                self.assertNotIn(b"metrics", proc.stdout)


if __name__ == "__main__":
    unittest.main()
