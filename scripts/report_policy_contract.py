"""Offline v2 recording/comparison policy receipt checker (stdin, no producer imports)."""
import json
import sys

LIMIT = 16 * 1024
MAX_COUNT = (1 << 53) - 1
COUNTS = ("keys", "headers", "paths")
FLAGS = frozenset(("all_header_values", "all_query_values", "url_paths",
                   "url_fragments_removed", "known_secret_formats", "high_entropy_candidates",
                   "ip_addresses", "email_addresses", "hardware_addresses", "local_paths"))
VISIBLE = [
    "domain names", "HTTP methods and statuses", "resource types and protocols",
    "timings, byte counts, findings, and aggregate metrics",
]
LIMITATIONS = [
    "Share-safe mode minimizes common secrets and identifiers but cannot prove that arbitrary free-form text is non-sensitive.",
    "Domain names and findings remain visible because they are needed to interpret the network analysis.",
    "Review the generated artifact before publishing it outside your trust boundary.",
]
PRIVATE = {"schema_version", "mode", "share_safe", "review_recommended", "message"}
V2 = {"schema_version", "mode", "share_safe", "review_recommended",
      "redactions", "remaining_visible", "limitations"}


def reject(_token):
    raise ValueError


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError
        result[key] = value
    return result


def outcome(status):
    return {"status": status, "safe_to_publish_without_review": False}


def check(raw, expected=None):
    """Check receipt syntax/semantics and optional independently expected counts."""
    if len(raw) > LIMIT:
        return outcome("invalid")
    try:
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=unique,
                          parse_float=reject, parse_constant=reject)
    except (ValueError, RecursionError):
        return outcome("invalid")
    if type(data) is not dict or type(data.get("schema_version")) is not int:
        return outcome("invalid")
    if data["schema_version"] == 1:
        # Never normalize, forward, or log legacy fields or individual patterns.
        return outcome("legacy_regenerate")
    if data["schema_version"] != 2:
        return outcome("unsupported_version")
    if data.get("mode") == "private":
        if (set(data) == PRIVATE and data["share_safe"] is False
                and data["review_recommended"] is True
                and data["message"] == "This report was not prepared for external sharing."):
            return outcome("private")
        return outcome("invalid")
    if (set(data) != V2 or data["mode"] != "share-safe" or data["share_safe"] is not True
            or data["review_recommended"] is not True or data["remaining_visible"] != VISIBLE
            or data["limitations"] != LIMITATIONS):
        return outcome("invalid")
    rules = data["redactions"]
    if (type(rules) is not dict or set(rules) != FLAGS | {"additional_pattern_counts"}
            or any(rules[key] is not True for key in FLAGS)):
        return outcome("invalid")
    counts = rules["additional_pattern_counts"]
    if (type(counts) is not dict or set(counts) != set(COUNTS)
            or any(type(n) is not int or not 0 <= n <= MAX_COUNT for n in counts.values())):
        return outcome("invalid")
    if expected is not None and tuple(counts[k] for k in COUNTS) != expected:
        return outcome("unexpected_counts")
    return outcome("v2_policy_only")


def main(argv):
    expected = None
    if argv:
        if (len(argv) != 4 or argv[0] != "--expect-counts" or
                any(not s.isascii() or not s.isdigit() or len(s) > 16 for s in argv[1:])):
            print(json.dumps(outcome("invalid_arguments")))
            return 2
        expected = tuple(map(int, argv[1:]))
        if max(expected) > MAX_COUNT:
            print(json.dumps(outcome("invalid_arguments")))
            return 2
    try:
        result = check(sys.stdin.buffer.read(LIMIT + 1), expected)
    except OSError:
        result = outcome("input_error")
    print(json.dumps(result, sort_keys=True))
    return 0 if result["status"] == "v2_policy_only" else 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
