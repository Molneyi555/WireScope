import Foundation

enum FindingReviewStatus: String, CaseIterable, Codable, Identifiable, Sendable {
    case open
    case reviewing
    case resolved

    var id: String { rawValue }

    var title: String {
        switch self {
        case .open: AppLocalization.string("Open")
        case .reviewing: AppLocalization.string("Reviewing")
        case .resolved: AppLocalization.string("Resolved")
        }
    }

    var systemImage: String {
        switch self {
        case .open: "circle"
        case .reviewing: "hourglass.circle"
        case .resolved: "checkmark.circle.fill"
        }
    }
}

struct FindingReviewRecord: Codable, Identifiable, Equatable, Sendable {
    let id: String
    var status: FindingReviewStatus
    var note: String
    var updatedAt: Date

    static func empty(id: String) -> FindingReviewRecord {
        FindingReviewRecord(id: id, status: .open, note: "", updatedAt: .distantPast)
    }
}

enum FindingEvidenceSelection {
    static func event(for finding: Finding, in timeline: [TimelineEvent]) -> TimelineEvent? {
        let byID = Dictionary(timeline.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        return (finding.evidence ?? []).lazy.compactMap { reference in
            reference.eventID.flatMap { byID[$0] }
        }.first
    }
}

enum FindingPriority {
    static func precedes(_ lhs: Finding, _ rhs: Finding) -> Bool {
        let ranks = ["critical": 0, "error": 1, "warning": 2, "notice": 3, "info": 4]
        let left = ranks[lhs.severity.lowercased()] ?? 5
        let right = ranks[rhs.severity.lowercased()] ?? 5
        if left != right { return left < right }
        if lhs.confidence != rhs.confidence { return (lhs.confidence ?? -1) > (rhs.confidence ?? -1) }
        return lhs.id < rhs.id
    }
}

struct FindingRecheck: Sendable {
    let findingKey: String
    let requestID: UUID
    let startedAt: Date
    var phase: Phase

    enum Phase: Sendable {
        case checking
        case completed(NetworkCheckResult, previous: NetworkCheckResult?)
        case failed(String)
    }
}
