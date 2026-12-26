import Foundation

/// Pure search over caller-supplied URLs and already-loaded event metadata. Never reads files or payloads.
enum WorkspaceSearch {
    static func sessions(_ urls: [URL], matching query: String) -> [URL] {
        let terms = terms(query)
        guard !terms.isEmpty else { return urls }
        return urls.filter { url in
            terms.allSatisfy { url.path.localizedStandardContains($0) }
        }
    }

    static func terms(_ query: String) -> [String] {
        query.split(whereSeparator: \.isWhitespace).map(String.init)
    }

    static func matches(_ terms: [String], in fields: [String]) -> Bool {
        terms.allSatisfy { term in fields.contains { $0.localizedStandardContains(term) } }
    }

    static func events(_ rows: [TimelineEvent], focus: String?, matching query: String) -> [TimelineEvent] {
        let terms = terms(query)
        guard focus != nil || !terms.isEmpty else { return rows }
        return rows.filter { event in
            let fields = [event.eventType, event.source, event.entityID ?? ""]
            if let focus, !matches([focus], in: fields) { return false }
            return matches(terms, in: fields + [event.id])
        }
    }
}
