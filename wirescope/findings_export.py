from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from . import __version__
from .artifacts import atomic_write_text
from .rules import builtin_rule_pack, list_builtin_packs
from .session import SessionStore, _load_json


FINDINGS_RESULT_SCHEMA_VERSION = 1
SARIF_VERSION = "2.1.0"
SARIF_SCHEMA_URI = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
SARIF_EXPORT_PROFILE = "bundled-rule-summary-v1"
SARIF_LEVELS = {"critical": "error", "error": "error", "warning": "warning", "notice": "note", "info": "note"}
_UNMATCHED_RULE_ID = "wirescope.unmatched-local-finding"
MAX_FINDINGS_EXPORT = 50_000
SEVERITY_ORDER = {"info": 0, "warning": 1, "error": 2, "critical": 3}


def _threshold(value: str) -> int:
    normalized = value.casefold()
    if normalized not in SEVERITY_ORDER:
        raise ValueError("finding severity must be one of: info, warning, error, critical")
    return SEVERITY_ORDER[normalized]


def export_findings(
    path: str,
    *,
    session_id: Optional[str] = None,
    minimum_severity: str = "info",
    statuses: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    minimum = _threshold(minimum_severity)
    requested_statuses = sorted(set(statuses or []))
    if any(not isinstance(item, str) or not item or len(item) > 64 for item in requested_statuses):
        raise ValueError("finding statuses must be bounded non-empty strings")
    with SessionStore(path, read_only=True) as store:
        # Keep selection, lookahead and hydration on one SQLite snapshot.
        conn = store.connection
        conn.execute("BEGIN")
        active = store._require_session_id(session_id)
        total = int(conn.execute("SELECT COUNT(*) FROM findings WHERE session_id=?", (active,)).fetchone()[0])
        predicates = ["session_id=?"]
        params: List[Any] = [active]
        if minimum:
            accepted = [key for key, rank in SEVERITY_ORDER.items() if rank >= minimum]
            predicates.append("typeof(severity)='text' AND lower(severity) IN (" + ",".join("?" for _ in accepted) + ")")
            params.extend(accepted)
        if requested_statuses:
            columns = {row[1] for row in conn.execute("PRAGMA table_info(findings)")}
            if "status" not in columns:
                # The earlier Python filter treated a missing legacy status as str(None).
                if "None" not in requested_statuses:
                    predicates.append("0")
            elif len(requested_statuses) <= 64:
                predicates.append("status COLLATE BINARY IN (" + ",".join("?" for _ in requested_statuses) + ")")
                params.extend(requested_statuses)
            else:
                # Don't depend on SQLite's build-time host parameter limit.
                allowed = frozenset(requested_statuses)
                conn.create_function("ws_selected_status", 1, lambda value: str(value) in allowed)
                predicates.append("ws_selected_status(status)")
        # Sort only narrow keys; don't move private evidence JSON for rows
        # rejected by the filter, tie break, cap, or one-row lookahead.
        keys = [row[0] for row in conn.execute(
            "SELECT rowid FROM findings WHERE " + " AND ".join(predicates)
            + " ORDER BY timestamp DESC, id ASC, rowid ASC LIMIT ?",
            (*params, MAX_FINDINGS_EXPORT + 1),
        )]
        truncated = len(keys) > MAX_FINDINGS_EXPORT
        keys = keys[:MAX_FINDINGS_EXPORT]
        selected = []
        for offset in range(0, len(keys), 128):
            batch = keys[offset:offset + 128]
            rows = {row[0]: row for row in conn.execute(
                "SELECT rowid AS _ws_export_rowid, * FROM findings WHERE rowid IN ("
                + ",".join("?" for _ in batch) + ")", batch,
            )}
            for key in batch:
                item = dict(rows.pop(key))
                del item["_ws_export_rowid"]
                item["evidence"] = _load_json(item.pop("evidence_json"), [])
                item["limitations"] = _load_json(item.pop("limitations_json", None), [])
                selected.append(item)
    counts = {severity: 0 for severity in SEVERITY_ORDER}
    for item in selected:
        severity = str(item.get("severity") or "info").casefold()
        counts[severity if severity in counts else "info"] += 1
    return {
        "schema_version": FINDINGS_RESULT_SCHEMA_VERSION,
        "kind": "wirescope-findings",
        "session_id": active,
        "filters": {"minimum_severity": minimum_severity.casefold(), "statuses": requested_statuses},
        "counts": {"total": total, "selected": len(selected), "by_severity": counts},
        "truncated": truncated,
        "findings": selected,
    }


def _bundled_sarif_rules() -> Dict[tuple, Dict[str, Any]]:
    """Only public definitions installed with this version qualify for export.

    A stored pack/version/rule tuple identifies a candidate, not proof that the
    bundled rule actually executed. Match the stored public metadata as well,
    and never copy any instance-specific fields from a session into SARIF.
    """
    reviewed: Dict[tuple, Dict[str, Any]] = {}
    for entry in list_builtin_packs():
        pack = builtin_rule_pack(entry["name"])
        for rule in pack["rules"]:
            identity = (pack["id"], pack["version"], rule["id"])
            title = rule["title"]
            description = rule["explanation"]
            remediation = rule["remediation"]
            static_severity = rule["severity"]
            reviewed[identity] = {
                "expected": {
                    "title": title,
                    "category": rule["category"],
                    "explanation": description,
                    "recommendation": remediation,
                    "limitations": list(rule["limitations"]),
                },
                "descriptor": {
                    "id": f"{pack['id']}/{rule['id']}@{pack['version']}",
                    "name": title,
                    "shortDescription": {"text": title},
                    "fullDescription": {"text": description},
                    "help": {"text": "\n".join([remediation, *rule["limitations"]])},
                    "defaultConfiguration": {"level": SARIF_LEVELS[static_severity]},
                    "properties": {
                        "wireScopeRulePackId": pack["id"],
                        "wireScopeRulePackVersion": pack["version"],
                        "wireScopeRuleId": rule["id"],
                        "wireScopeRuleCategory": rule["category"],
                        "wireScopeDefaultSeverity": static_severity,
                        "wireScopeRuleMetadata": "bundled-definition-match",
                    },
                },
                "message": description,
            }
    return reviewed


def _matching_bundled_rule(finding: Dict[str, Any], reviewed: Dict[tuple, Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    identity = tuple(finding.get(key) for key in ("pack_id", "pack_version", "rule_id"))
    if not all(isinstance(item, str) for item in identity):
        return None
    candidate = reviewed.get(identity)
    if candidate is None:
        return None
    # Public text must match the installed rule, not just its claimed ID.
    # This still does not establish execution integrity; see run properties.
    if any(finding.get(key) != expected for key, expected in candidate["expected"].items()):
        return None
    return candidate


def findings_to_sarif(result: Dict[str, Any]) -> Dict[str, Any]:
    """Project findings to share-oriented SARIF without copying local evidence.

    Records are network observations, not source-code locations. Do not copy
    session IDs, finding IDs/fingerprints, entity IDs, raw evidence, free text,
    paths, URIs or coordinates from input data. Unknown/custom rule identities
    are grouped in one generic descriptor instead of hashed or redacted IDs.
    The original JSON/human exports remain explicitly private evidence views.
    """
    if not isinstance(result, dict) or not isinstance(result.get("findings"), list):
        raise ValueError("SARIF export requires a findings array")
    findings = result["findings"]
    if len(findings) > MAX_FINDINGS_EXPORT:
        raise ValueError("SARIF findings array exceeds the export limit")

    reviewed = _bundled_sarif_rules()
    rules: Dict[str, Dict[str, Any]] = {}
    sarif_results: List[Dict[str, Any]] = []
    unknown_descriptor = {
        "id": _UNMATCHED_RULE_ID,
        "name": "Local finding (unmatched rule)",
        "shortDescription": {"text": "Stored local finding with rule metadata withheld"},
        "fullDescription": {
            "text": "The stored rule did not match a bundled public definition. Review the private session for its rule and evidence."
        },
        "properties": {"wireScopeRuleMetadata": "withheld-unmatched-rule"},
    }
    for finding in findings:
        if not isinstance(finding, dict):
            raise ValueError("SARIF findings array contains a non-object")
        known = _matching_bundled_rule(finding, reviewed)
        descriptor = known["descriptor"] if known else unknown_descriptor
        rule_id = descriptor["id"]
        rules.setdefault(rule_id, descriptor)
        raw_severity = finding.get("severity")
        severity = raw_severity.casefold() if isinstance(raw_severity, str) else None
        level = SARIF_LEVELS.get(severity)
        properties = {
            "wireScopeRuleMetadata": "bundled-definition-match" if known else "withheld-unmatched-rule",
        }
        if level is not None:
            properties["wireScopeRecordedSeverity"] = severity
        else:
            properties["wireScopeSeverityUnavailable"] = True
        sarif_results.append(
            {
                "ruleId": rule_id,
                # SARIF defaults an unspecified failing result to warning.
                # Explicit review/none avoids inventing severity for unknowns.
                "kind": "fail" if level is not None else "review",
                "level": level if level is not None else "none",
                "message": {
                    "text": known["message"] if known else
                    "A local WireScope finding was recorded. Rule metadata and local evidence are withheld; review the private recording."
                },
                "properties": properties,
            }
        )

    ordered_rules = [rules[key] for key in sorted(rules)]
    rule_indexes = {rule["id"]: index for index, rule in enumerate(ordered_rules)}
    for finding in sarif_results:
        finding["ruleIndex"] = rule_indexes[finding["ruleId"]]
    # Sorting by projected values, not hidden identifiers, makes repeat
    # exports deterministic without exposing storage order or stable IDs.
    sarif_results.sort(key=lambda item: (
        item["ruleId"], item["level"], item["properties"].get("wireScopeRecordedSeverity", "")
    ))
    run_properties = {
        "wireScopeExportProfile": SARIF_EXPORT_PROFILE,
        "wireScopeLocalEvidenceOmitted": True,
        "wireScopeSourceLocationsOmitted": True,
        "wireScopeRuleExecutionVerified": False,
        "wireScopeFindingCount": len(sarif_results),
    }
    if type(result.get("schema_version")) is int and result["schema_version"] == FINDINGS_RESULT_SCHEMA_VERSION:
        run_properties["wirescopeFindingsSchemaVersion"] = FINDINGS_RESULT_SCHEMA_VERSION
    if isinstance(result.get("truncated"), bool):
        run_properties["truncated"] = result["truncated"]

    return {
        "$schema": SARIF_SCHEMA_URI,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "WireScope",
                        "version": __version__,
                        "informationUri": "https://github.com/Molneyi555/WireScope",
                        "rules": ordered_rules,
                    }
                },
                "results": sarif_results,
                "properties": run_properties,
            }
        ],
    }


def _reject_source_collision(source_path: str, output: str) -> None:
    source = Path(source_path).expanduser().absolute()
    destination = Path(output).expanduser().absolute()
    try:
        if os.path.samefile(source, destination):
            raise ValueError("findings output must not replace its source database")
    except FileNotFoundError:
        pass
    if os.path.normcase(os.path.realpath(source)) == os.path.normcase(os.path.realpath(destination)):
        raise ValueError("findings output must not replace its source database")


def write_findings(
    value: Dict[str, Any], output: str, *, output_format: str, source_path: Optional[str] = None
) -> None:
    if source_path is not None:
        _reject_source_collision(source_path, output)
    if output_format == "human":
        lines = [
            f"WireScope Findings · {value['counts']['selected']} selected · {value['counts']['total']} total"
        ]
        lines.extend(
            f"[{str(item['severity']).upper()}] {item['title']} · {item['rule_id']}"
            for item in value["findings"]
        )
        atomic_write_text(Path(output), "\n".join(lines) + "\n")
        return
    if output_format not in ("json", "sarif"):
        raise ValueError("findings output format must be human, json or sarif")
    payload = findings_to_sarif(value) if output_format == "sarif" else value
    atomic_write_text(Path(output), json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True, allow_nan=output_format != "sarif") + "\n")
