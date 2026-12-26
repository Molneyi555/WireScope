import Foundation

struct SessionSummary: Decodable, Sendable {
    let schemaVersion: Int
    let path: String
    let sessions: [SessionRecord]
    let counts: SessionCounts
    let eventsByType: [String: Int]
    let entitiesByType: [String: Int]

    enum CodingKeys: String, CodingKey {
        case schemaVersion = "schema_version"
        case path, sessions, counts
        case eventsByType = "events_by_type"
        case entitiesByType = "entities_by_type"
    }
}

struct SessionRecord: Decodable, Sendable, Identifiable {
    let id: String
    let title: String
    let source: String
    let status: String
    let startedAt: String
    let endedAt: String?
    let forensicChain: Int?

    enum CodingKeys: String, CodingKey {
        case id, title, source, status
        case startedAt = "started_at"
        case endedAt = "ended_at"
        case forensicChain = "forensic_chain"
    }
}

struct SessionCounts: Decodable, Sendable {
    let events: Int
    let entities: Int
    let relations: Int
    let findings: Int
    let artifacts: Int
    let attachments: Int?
}

struct SessionComparisonResult: Decodable, Sendable {
    let schemaVersion: Int
    let kind: String
    let before: ComparisonSessionReference
    let after: ComparisonSessionReference
    let metrics: [String: ComparisonMetric]
    let changes: [String: ComparisonSetChange]
    let compatibility: ComparisonCompatibility
    let summary: ComparisonSummary
    let truncated: Bool

    enum CodingKeys: String, CodingKey {
        case kind, before, after, metrics, changes, compatibility, summary, truncated
        case schemaVersion = "schema_version"
    }
}

struct ComparisonSessionReference: Decodable, Sendable {
    let fingerprint: String
    let sessionID: String

    enum CodingKeys: String, CodingKey {
        case fingerprint
        case sessionID = "session_id"
    }
}

struct ComparisonMetric: Decodable, Sendable {
    let before: Double?
    let after: Double?
    let delta: Double?
    let status: String
}

struct ComparisonSetChange: Decodable, Sendable {
    let added: [String]
    let removed: [String]
    let addedCount: Int
    let removedCount: Int
    let truncated: Bool

    enum CodingKeys: String, CodingKey {
        case added, removed, truncated
        case addedCount = "added_count"
        case removedCount = "removed_count"
    }
}

struct ComparisonCompatibility: Decodable, Sendable {
    let sessionSchema: Bool
    let capabilities: Bool
    let rulePacks: Bool
    let importers: Bool
    let compatible: Bool

    enum CodingKeys: String, CodingKey {
        case capabilities, importers, compatible
        case sessionSchema = "session_schema"
        case rulePacks = "rule_packs"
    }
}

struct ComparisonSummary: Decodable, Sendable {
    let changedMetrics: Int
    let setChanges: Int
    let returnedChanges: Int

    enum CodingKeys: String, CodingKey {
        case returnedChanges = "returned_changes"
        case changedMetrics = "changed_metrics"
        case setChanges = "set_changes"
    }
}

struct TimelineEvent: Decodable, Sendable, Identifiable, Hashable {
    let id: String
    let schemaVersion: Int?
    let sessionID: String?
    let sequence: Int
    let timestamp: String
    let eventType: String
    let source: String
    let severity: String?
    let confidence: Double?
    let entityID: String?
    let correlationID: String?
    let artifactID: String?
    let sourceIndex: Int?
    let originalTimestamp: String?
    let previousHash: String?
    let eventHash: String?
    let payload: JSONValue?

    enum CodingKeys: String, CodingKey {
        case sequence, timestamp, source, severity, confidence, payload
        case id = "event_id"
        case schemaVersion = "schema_version"
        case sessionID = "session_id"
        case eventType = "event_type"
        case entityID = "entity_id"
        case correlationID = "correlation_id"
        case artifactID = "artifact_id"
        case sourceIndex = "source_index"
        case originalTimestamp = "original_timestamp"
        case previousHash = "previous_hash"
        case eventHash = "event_hash"
    }
}

struct FindingEnvelope: Decodable, Sendable {
    let schemaVersion: Int
    let sessionID: String
    let counts: FindingCounts
    let truncated: Bool
    let findings: [Finding]

    enum CodingKeys: String, CodingKey {
        case schemaVersion = "schema_version"
        case sessionID = "session_id"
        case counts, truncated, findings
    }
}

struct FindingCounts: Decodable, Sendable {
    let total: Int
    let selected: Int
    let bySeverity: [String: Int]

    enum CodingKeys: String, CodingKey {
        case total, selected
        case bySeverity = "by_severity"
    }
}

struct Finding: Decodable, Sendable, Identifiable, Hashable {
    let id: String
    let ruleID: String
    let title: String
    let category: String
    let severity: String
    let confidence: Double?
    let explanation: String
    let recommendation: String
    let status: String
    let packID: String?
    let packVersion: String?
    let limitations: [String]
    var evidence: [FindingEvidence]? = nil
    var entityID: String? = nil

    enum CodingKeys: String, CodingKey {
        case id, title, category, severity, confidence, explanation, recommendation, status, limitations, evidence
        case entityID = "entity_id"
        case ruleID = "rule_id"
        case packID = "pack_id"
        case packVersion = "pack_version"
    }
}

/// Keep the engine's references intact, including references outside the loaded
/// timeline window. Missing references must never select an unrelated event.
struct FindingEvidence: Decodable, Sendable, Hashable {
    let raw: JSONValue

    init(from decoder: Decoder) throws {
        raw = try JSONValue(from: decoder)
    }

    var eventID: String? { string("event_id") }
    var eventType: String? { string("event_type") }
    var timestamp: String? { string("timestamp") }
    var entityID: String? { string("entity_id") }

    private func string(_ key: String) -> String? {
        guard case .object(let object) = raw, case .string(let value) = object[key] else { return nil }
        return value
    }
}

struct FindingExplanation: Decodable, Sendable {
    let events: [TimelineEvent]
}

struct VerificationResult: Decodable, Sendable {
    let passed: Bool
    let checks: [VerificationCheck]
}

struct VerificationCheck: Decodable, Sendable, Identifiable {
    let name: String
    let passed: Bool
    let detail: String
    var id: String { name }
}

struct DoctorResult: Decodable, Sendable {
    let state: String
    let checks: [DoctorCheck]
    let coverage: [CoverageItem]
}

struct DoctorCheck: Decodable, Sendable, Identifiable {
    let id: String
    let title: String
    let status: String
    let detail: String
}

struct CoverageItem: Decodable, Sendable, Identifiable {
    let id: String
    let title: String
    let status: String
    let remediation: String?
}
