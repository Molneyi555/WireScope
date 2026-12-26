import Foundation

struct IncidentRecord: Codable, Hashable, Identifiable, Sendable {
    let id: String
    var title: String
    var note: String
    let createdAt: String
    let sessionPath: String
    let networkStatus: String
    let applicationCount: Int?
    let remoteConnectionCount: Int?
    let warningCount: Int?
    let destinations: [String]
    /// Nil for historical live-capture records. Saved investigation notes
    /// contain the exact opened session IDs; they do not represent a new capture.
    let referencedSessionIDs: [String]?
    var isSavedSessionNote: Bool { referencedSessionIDs != nil }

    var createdDate: Date? { ISO8601DateFormatter().date(from: createdAt) }
    var sessionURL: URL { URL(fileURLWithPath: sessionPath) }

    static func make(
        title: String,
        note: String,
        destination: URL,
        snapshot: LiveSnapshot?
    ) -> IncidentRecord {
        let cleanedTitle = title.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanedNote = note.trimmingCharacters(in: .whitespacesAndNewlines)
        let destinations = (snapshot?.connectionGroups ?? [])
            .map(\.destination)
            .filter { !$0.isEmpty }
        return IncidentRecord(
            id: "incident_\(UUID().uuidString.lowercased())",
            title: cleanedTitle.isEmpty ? AppLocalization.string("Untitled incident") : cleanedTitle,
            note: cleanedNote,
            createdAt: ISO8601DateFormatter().string(from: Date()),
            sessionPath: destination.path,
            networkStatus: snapshot?.status ?? "unknown",
            applicationCount: snapshot?.connectionSummary.applications,
            remoteConnectionCount: snapshot?.connectionSummary.remote,
            warningCount: snapshot?.warnings.count,
            destinations: Array(Set(destinations)).sorted().prefix(5).map { $0 },
            referencedSessionIDs: nil
        )
    }

    static func makeSessionNote(title: String, note: String, target: IncidentNoteTarget) throws -> IncidentRecord {
        let cleanedTitle = title.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanedNote = note.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanedTitle.isEmpty || !cleanedNote.isEmpty else { throw IncidentJournalError.emptyNote }
        guard cleanedTitle.count <= 120, cleanedNote.count <= 2_000 else { throw IncidentJournalError.noteTooLong }
        return IncidentRecord(id:"incident_\(UUID().uuidString.lowercased())",
            title:cleanedTitle.isEmpty ? AppLocalization.string("Session note") : cleanedTitle,
            note:cleanedNote, createdAt:ISO8601DateFormatter().string(from:Date()),
            sessionPath:target.url.path, networkStatus:"unknown",
            applicationCount:nil, remoteConnectionCount:nil, warningCount:nil,
            destinations:[], referencedSessionIDs:target.sessionIDs)
    }
}

/// A snapshot of the investigation actually opened before showing the note
/// editor. The path and IDs are rechecked when the editor submits.
struct IncidentNoteTarget: Hashable, Identifiable, Sendable {
    let url: URL
    let sessionIDs: [String]
    var id: String { url.path }
    init?(url: URL, sessionIDs: [String]) {
        guard url.isFileURL, url.path.hasPrefix("/"), !url.hasDirectoryPath,
              url.pathExtension.lowercased() == "wsdb", !sessionIDs.isEmpty,
              sessionIDs.count <= 1_024,
              sessionIDs.allSatisfy({ !$0.isEmpty && $0.utf8.count <= 256 }),
              Set(sessionIDs).count == sessionIDs.count else { return nil }
        self.url = url.standardizedFileURL
        self.sessionIDs = sessionIDs.sorted()
    }
    static func verified(url: URL?, summaryPath: String?, sessionIDs: [String],
                         verificationPassed: Bool?, isLoading: Bool) -> Self? {
        guard !isLoading, verificationPassed == true, let url, let summaryPath,
              summaryPath.hasPrefix("/"),
              URL(fileURLWithPath: summaryPath).standardizedFileURL == url.standardizedFileURL else { return nil }
        return Self(url: url, sessionIDs: sessionIDs)
    }
    func matches(url: URL, sessionIDs: [String]) -> Bool {
        guard let current = Self(url:url,sessionIDs:sessionIDs) else { return false }
        return self == current
    }
}

struct LiveChangeSummary: Hashable, Sendable {
    let kind: Kind
    let headline: String
    let detail: String
    let newConnections: Int
    let closedConnections: Int
    let newWarnings: Int

    enum Kind: String, Hashable, Sendable {
        case status
        case warning
        case activity
        case stable
    }

    static func make(previous: LiveSnapshot, current: LiveSnapshot) -> LiveChangeSummary {
        let previousIDs = Set(previous.connections.map(\.id))
        let currentIDs = Set(current.connections.map(\.id))
        let added = max(0, currentIDs.subtracting(previousIDs).count)
        let removed = max(0, previousIDs.subtracting(currentIDs).count)
        let previousWarningCodes = Set(previous.warnings.map(\.code))
        let newWarnings = current.warnings.filter { !previousWarningCodes.contains($0.code) }.count

        if previous.status != current.status {
            return LiveChangeSummary(
                kind: .status,
                headline: AppLocalization.string("Network status changed"),
                detail: AppLocalization.string("The observed path moved from \(previous.status) to \(current.status)."),
                newConnections: added,
                closedConnections: removed,
                newWarnings: newWarnings
            )
        }
        if newWarnings > 0 {
            return LiveChangeSummary(
                kind: .warning,
                headline: AppLocalization.string("A new warning appeared"),
                detail: AppLocalization.string("WireScope observed \(newWarnings) new warning\(newWarnings == 1 ? "" : "s") in the latest snapshot."),
                newConnections: added,
                closedConnections: removed,
                newWarnings: newWarnings
            )
        }
        if added > 0 || removed > 0 {
            return LiveChangeSummary(
                kind: .activity,
                headline: AppLocalization.string("Network activity changed"),
                detail: AppLocalization.string("\(added) new connection\(added == 1 ? "" : "s") and \(removed) closed connection\(removed == 1 ? "" : "s") since the previous snapshot."),
                newConnections: added,
                closedConnections: removed,
                newWarnings: newWarnings
            )
        }
        return LiveChangeSummary(
            kind: .stable,
            headline: AppLocalization.string("Network activity is stable"),
            detail: AppLocalization.string("No visible route, warning or connection change in the latest snapshot."),
            newConnections: 0,
            closedConnections: 0,
            newWarnings: 0
        )
    }
}
