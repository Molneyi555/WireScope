import Foundation

enum IncidentJournalError: Error, LocalizedError, Equatable, Sendable {
    case unreadable, full, emptyNote, noteTooLong, staleSelection, evidenceChanged

    var errorDescription: String? {
        switch self {
        case .unreadable: AppLocalization.string("The local incident journal could not be decoded. It was not overwritten.")
        case .full: AppLocalization.string("The journal is full. Remove an entry before adding another; evidence files are kept.")
        case .emptyNote: AppLocalization.string("Enter a title or a note.")
        case .noteTooLong: AppLocalization.string("The title or note exceeds its length limit. Shorten it before saving.")
        case .staleSelection: AppLocalization.string("The opened investigation changed. Choose it again before adding the note.")
        case .evidenceChanged: AppLocalization.string("This path no longer contains the investigation referenced by the note.")
        }
    }
}

/// Preserves legacy JSON-array storage. Read the latest value before every
/// mutation on the main actor, so stale windows cannot discard one another's
/// notes. The journal stores metadata only, never modifies recorded evidence,
/// and does not silently discard entries merely because a file was moved.
/// Cross-process multi-writer consistency is not claimed for UserDefaults.
@MainActor
struct IncidentJournalStore {
    let defaults: UserDefaults
    static let key = "incidentRecords"
    static let maximumEntries = 200
    static let maximumEncodedBytes = 2 * 1_024 * 1_024

    init(defaults: UserDefaults = .standard) { self.defaults = defaults }

    func load() throws -> [IncidentRecord] {
        guard let raw = defaults.object(forKey:Self.key) else { return [] }
        guard let data = raw as? Data, data.count <= Self.maximumEncodedBytes,
              let rows = try? JSONDecoder().decode([IncidentRecord].self,from:data),
              Set(rows.map(\.id)).count == rows.count
        else { throw IncidentJournalError.unreadable }
        return rows
    }

    func checkRoom() throws {
        guard try load().count < Self.maximumEntries else { throw IncidentJournalError.full }
    }

    /// Re-read before committing, including after an asynchronous live save.
    func insert(_ record: IncidentRecord) throws -> [IncidentRecord] {
        var rows = try load()
        guard rows.count < Self.maximumEntries else { throw IncidentJournalError.full }
        guard !rows.contains(where:{ $0.id == record.id }) else { throw IncidentJournalError.unreadable }
        rows.insert(record,at:0)
        return try persist(rows)
    }

    func remove(id: String) throws -> [IncidentRecord] {
        let rows = try load()
        let next = rows.filter { $0.id != id }
        if next.count == rows.count { return rows }
        return try persist(next)
    }

    private func persist(_ rows: [IncidentRecord]) throws -> [IncidentRecord] {
        guard let data = try? JSONEncoder().encode(rows), data.count <= Self.maximumEncodedBytes
        else { throw IncidentJournalError.unreadable }
        defaults.set(data,forKey:Self.key)
        return rows
    }
}
