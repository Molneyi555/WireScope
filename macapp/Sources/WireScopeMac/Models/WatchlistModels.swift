import Foundation

struct WatchlistRule: Codable, Identifiable, Hashable, Sendable {
    let id: UUID
    let term: String
    let createdAt: Date
    let enabled: Bool

    init(id: UUID = UUID(), term: String, createdAt: Date = Date(), enabled: Bool = true) {
        self.id = id
        self.term = Self.normalized(term)
        self.createdAt = createdAt
        self.enabled = enabled
    }

    private enum CodingKeys: String, CodingKey {
        case id, term, createdAt, enabled
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        id = try container.decode(UUID.self, forKey: .id)
        term = Self.normalized(try container.decode(String.self, forKey: .term))
        createdAt = try container.decode(Date.self, forKey: .createdAt)
        enabled = try container.decodeIfPresent(Bool.self, forKey: .enabled) ?? true
    }

    func settingEnabled(_ value: Bool) -> WatchlistRule {
        WatchlistRule(id: id, term: term, createdAt: createdAt, enabled: value)
    }

    static func normalized(_ value: String) -> String {
        String(value.split(whereSeparator: { $0.isWhitespace }).joined(separator: " ").prefix(128))
    }

    static func canonical(_ value: String) -> String {
        canonicalText(normalized(value))
    }

    static func canonicalText(_ value: String) -> String {
        value.precomposedStringWithCompatibilityMapping.folding(
            options: [.caseInsensitive],
            locale: Locale(identifier: "en_US_POSIX")
        )
    }

    fileprivate static func haystack(_ activity: LiveConnectionGroup, localActivity: String) -> String {
        let destination: String
        if let domain = activity.domain, !domain.isEmpty { destination = domain }
        else if let endpoint = activity.endpoint {
            destination = endpoint.port.isEmpty ? endpoint.host : "\(endpoint.host):\(endpoint.port)"
        } else { destination = localActivity }
        return canonicalText([
            activity.application,
            destination,
            activity.domain ?? "",
            activity.endpoint?.host ?? "",
            activity.endpoint?.port ?? "",
            activity.endpoint.map { "\($0.host):\($0.port)" } ?? "",
            activity.endpoint.map { ":\($0.port)" } ?? "",
            activity.classification,
            activity.protocols.joined(separator: " "),
            activity.states.joined(separator: " ")
        ].joined(separator: " "))
    }

    func matches(_ activity: LiveConnectionGroup) -> Bool {
        let needle = Self.canonical(term)
        return !needle.isEmpty && Self.haystack(activity, localActivity: AppLocalization.string("Local activity")).contains(needle)
    }

}

struct WatchlistMatch: Identifiable, Hashable, Sendable {
    let activity: LiveConnectionGroup
    let rules: [WatchlistRule]

    var id: String { activity.id }
}

/// Evaluate each retained group once for a set of rules, then reuse the results for
/// the badge, activity table and watchlist. The cache owns only the current frame
/// and rules, never a history, and performs no additional data collection.
struct WatchlistEvaluation {
    private let rules: [(rule: WatchlistRule, needle: String)]
    private let groups: [LiveConnectionGroup]
    private let localActivity: String
    private var byID: [String: [Entry]] = [:]
    private var counts: [String: Int] = [:]
    let matches: [WatchlistMatch]

    private struct Entry {
        let group: LiveConnectionGroup
        let rules: [WatchlistRule]
    }

    init(groups: [LiveConnectionGroup], rules allRules: [WatchlistRule], localActivity: String) {
        self.groups = groups
        self.localActivity = localActivity
        self.rules = allRules.compactMap { rule in
            guard rule.enabled else { return nil }
            let needle = WatchlistRule.canonical(rule.term)
            return needle.isEmpty ? nil : (rule, needle)
        }
        let prepared = self.rules
        var results: [WatchlistMatch] = []
        guard !prepared.isEmpty else { matches = []; return }
        for group in groups {
            let haystack = WatchlistRule.haystack(group, localActivity: localActivity)
            let matched = prepared.filter { haystack.contains($0.needle) }
            let accepted = matched.map(\.rule)
            byID[group.id, default: []].append(Entry(group: group, rules: accepted))
            // A duplicate supplied rule can appear twice in the row's rule list;
            // it must not count that row twice in the per-rule group count.
            for needle in Set(matched.map(\.needle)) { counts[needle, default: 0] += 1 }
            if !accepted.isEmpty {
                results.append(WatchlistMatch(activity: group, rules: accepted))
            }
        }
        matches = results.sorted {
            if $0.rules.count != $1.rules.count { return $0.rules.count > $1.rules.count }
            if $0.activity.connectionCount != $1.activity.connectionCount {
                return $0.activity.connectionCount > $1.activity.connectionCount
            }
            return $0.activity.application.localizedCaseInsensitiveCompare($1.activity.application) == .orderedAscending
        }
    }

    func matching(_ group: LiveConnectionGroup) -> [WatchlistRule] {
        // Imported/malformed input can contain duplicate IDs. Match the exact
        // row; an out-of-frame/stale row is evaluated independently, not by ID.
        if let entry = byID[group.id]?.first(where: { $0.group == group }) { return entry.rules }
        guard !rules.isEmpty else { return [] }
        let haystack = WatchlistRule.haystack(group, localActivity: localActivity)
        return rules.filter { haystack.contains($0.needle) }.map(\.rule)
    }

    func matchCount(_ rule: WatchlistRule) -> Int {
        guard rule.enabled else { return 0 }
        let needle = WatchlistRule.canonical(rule.term)
        guard !needle.isEmpty else { return 0 }
        if rules.contains(where: { $0.needle == needle }) { return counts[needle, default: 0] }
        // Public helper has always accepted a rule not present in the watchlist.
        return groups.lazy.filter { WatchlistRule.haystack($0, localActivity: localActivity).contains(needle) }.count
    }
}

/// Value-semantic inputs include the whole row/rule, never just a sequence number:
/// reconnects and paused views may reuse IDs or counters with different metadata.
/// Sorting depends on the system locale and local-only rows use translated labels.
struct WatchlistEvaluationCache {
    private var groups: [LiveConnectionGroup] = []
    private var rules: [WatchlistRule] = []
    private var localActivity = ""
    private var locale: Locale?
    private var result: WatchlistEvaluation?
    private(set) var evaluationCount = 0

    mutating func evaluate(groups: [LiveConnectionGroup], rules: [WatchlistRule],
                           localActivity: String, locale: Locale) -> WatchlistEvaluation {
        if let result, self.groups == groups, self.rules == rules,
           self.localActivity == localActivity, self.locale == locale { return result }
        let value = WatchlistEvaluation(groups: groups, rules: rules, localActivity: localActivity)
        self.groups = groups
        self.rules = rules
        self.localActivity = localActivity
        self.locale = locale
        self.result = value
        evaluationCount += 1
        return value
    }
}

enum WatchlistCLI {
    static func command(for rules: [WatchlistRule], duration: Int = 60) -> String {
        var values = ["wirescope", "watch"]
        for rule in rules where rule.enabled {
            values += ["--match", shellQuote(rule.term)]
        }
        values += ["--duration", String(max(0, duration))]
        return values.joined(separator: " ")
    }

    static func savedCommand(duration: Int = 60) -> String {
        "wirescope watch --saved --duration \(max(0, duration))"
    }

    private static func shellQuote(_ value: String) -> String {
        "'" + value.replacingOccurrences(of: "'", with: "'\"'\"'") + "'"
    }
}
