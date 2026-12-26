import Foundation
import Testing
@testable import WireScopeMac

private func workflowFinding(id: String = "finding", severity: String = "warning", evidence: [[String: String]]? = nil) throws -> Finding {
    var value: [String: Any] = [
        "id": id, "rule_id": "dns-failure", "title": "DNS failure observed",
        "category": "dns", "severity": severity, "confidence": 0.9,
        "explanation": "Observed failure", "recommendation": "Check DNS",
        "status": "open", "limitations": []
    ]
    if let evidence { value["evidence"] = evidence }
    return try JSONDecoder().decode(Finding.self, from: JSONSerialization.data(withJSONObject: value))
}

private func workflowEvent(id: String, type: String = "dns.failed") throws -> TimelineEvent {
    try JSONDecoder().decode(TimelineEvent.self, from: JSONSerialization.data(withJSONObject: [
        "event_id": id, "sequence": 1, "timestamp": "2026-10-26T10:00:00Z",
        "event_type": type, "source": "fixture"
    ]))
}

@Test("Finding navigation uses exact references instead of the first matching event type")
func findingNavigationUsesExactEvidence() throws {
    let finding = try workflowFinding(evidence: [["event_id": "actual", "event_type": "dns.failed"]])
    let timeline = try [workflowEvent(id: "unrelated"), workflowEvent(id: "actual")]
    #expect(FindingEvidenceSelection.event(for: finding, in: timeline)?.id == "actual")
    #expect(finding.evidence?.first?.eventType == "dns.failed")
}

@Test("Missing and out-of-window finding references never select unrelated evidence")
func missingFindingEvidenceHasNoFallback() throws {
    let timeline = try [workflowEvent(id: "unrelated")]
    let missing = try workflowFinding(evidence: [["event_id": "outside-window"]])
    let legacy = try workflowFinding()
    #expect(FindingEvidenceSelection.event(for: missing, in: timeline) == nil)
    #expect(FindingEvidenceSelection.event(for: legacy, in: timeline) == nil)
    #expect(legacy.evidence == nil)
}

@Test("Entity-only and session-level evidence remain decodable without inventing events")
func nonEventFindingEvidence() throws {
    let finding = try workflowFinding(evidence: [["entity_id": "entity"], ["session_id": "session"]])
    #expect(finding.evidence?.first?.entityID == "entity")
    #expect(FindingEvidenceSelection.event(for: finding, in: []) == nil)
}

@Test("Findings are ordered by severity with a stable tie-break")
func findingPriorityIsStable() throws {
    let values = try [
        workflowFinding(id: "z", severity: "info"), workflowFinding(id: "b", severity: "error"),
        workflowFinding(id: "a", severity: "error"), workflowFinding(id: "w", severity: "warning"),
        workflowFinding(id: "c", severity: "critical")
    ]
    #expect(values.sorted(by: FindingPriority.precedes).map(\.id) == ["c", "a", "b", "w", "z"])
}
