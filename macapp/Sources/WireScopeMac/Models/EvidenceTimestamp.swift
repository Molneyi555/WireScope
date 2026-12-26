import Foundation

enum EvidenceTimestamp {
    static func parse(_ value: String) -> Date? {
        (try? Date.ISO8601FormatStyle(includingFractionalSeconds: true).parse(value))
            ?? (try? Date.ISO8601FormatStyle().parse(value))
    }

    static func areWithin(_ lhs: String, _ rhs: String, seconds: TimeInterval) -> Bool {
        guard let first = parse(lhs), let second = parse(rhs) else { return false }
        return abs(first.timeIntervalSince(second)) <= seconds
    }

    static func recent(_ events: [TimelineEvent], seconds: TimeInterval) -> [TimelineEvent] {
        let dated = events.map { ($0, parse($0.timestamp)) }
        guard let newest = dated.compactMap(\.1).max() else { return [] }
        let cutoff = newest.addingTimeInterval(-seconds)
        return dated.compactMap { event, date in
            guard let date, date >= cutoff else { return nil }
            return event
        }
    }
}
