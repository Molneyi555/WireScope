import Foundation
import Testing
@testable import WireScopeMac

// Frozen reference of the original production algorithm (including Unicode folding).
private func oldMatching(_ rule: WatchlistRule, _ activity: LiveConnectionGroup, local: String) -> Bool {
    let needle = WatchlistRule.canonical(rule.term)
    guard !needle.isEmpty else { return false }
    let destination: String
    if let domain = activity.domain, !domain.isEmpty { destination = domain }
    else if let ep = activity.endpoint { destination = ep.port.isEmpty ? ep.host : "\(ep.host):\(ep.port)" }
    else { destination = local }
    let haystack = [
        activity.application, destination, activity.domain ?? "", activity.endpoint?.host ?? "",
        activity.endpoint?.port ?? "", activity.endpoint.map { "\($0.host):\($0.port)" } ?? "",
        activity.endpoint.map { ":\($0.port)" } ?? "", activity.classification,
        activity.protocols.joined(separator: " "), activity.states.joined(separator: " ")
    ].joined(separator: " ").precomposedStringWithCompatibilityMapping
        .folding(options: [.caseInsensitive], locale: Locale(identifier: "en_US_POSIX"))
    return haystack.contains(needle)
}

private func syntheticGroup(_ i: Int, id: String? = nil, localOnly: Bool = false) -> LiveConnectionGroup {
    LiveConnectionGroup(id: id ?? "demo-\(i)", appID: "app-\(i % 40)",
                        application: i % 2 == 0 ? "Browser \(i % 40)" : "Straße Café \(i % 40)",
                        pid: 100 + i, domain: localOnly ? nil : "service\(i % 27).example.test",
                        endpoint: localOnly ? nil : .init(host:"192.0.2.\(i % 250 + 1)",port:i % 3 == 0 ? "443" : "53"),
                        classification: i % 2 == 0 ? "vpn" : "direct", protocols:["TCP"], states:["ESTABLISHED"],
                        connectionIDs:["row-\(i)"], connectionCount: i % 5 + 1,
                        confidence:nil, visibilityLimitations:[])
}

private func workload() -> (groups:[LiveConnectionGroup], rules:[WatchlistRule]) {
    (groups:(0..<500).map { syntheticGroup($0, localOnly:$0 % 10 == 0) },
     rules:(["Browser","STRASSE","ＣＡＦÉ",":443","vpn","ESTABLISHED","local activity","Service1.example.test"]
        + (0..<24).map { "192.0.2.\($0 + 1)" }).enumerated().map { i, term in
            WatchlistRule(term:term,createdAt:Date(timeIntervalSince1970:0),enabled:i % 7 != 0)
        })
}

private func baseline(_ groups: [LiveConnectionGroup], _ rules:[WatchlistRule], rounds: Int) -> Int {
    var count = 0
    for _ in 0..<rounds {
        // Original sidebar count, activity badges and per-rule counts use three independent traversals.
        count += groups.filter { g in rules.contains { $0.enabled && oldMatching($0,g,local:"Local activity") } }.count
        count += groups.map { g in rules.filter { $0.enabled && oldMatching($0,g,local:"Local activity") }.count }.reduce(0,+)
        count += rules.map { r in r.enabled ? groups.filter { oldMatching(r,$0,local:"Local activity") }.count : 0 }.reduce(0,+)
    }
    return count
}

@Test("Baseline benchmark uses invented bounded rows only")
func watchlistBaselineBenchmark() {
    guard ProcessInfo.processInfo.environment["WIRESCOPE_WATCH_BENCH"] == "1" else { return }
    let fixture = workload()
    for _ in 0..<3 {
        let start = ContinuousClock.now
        let count = baseline(fixture.groups,fixture.rules,rounds:4)
        print("WATCH_BASELINE \(start.duration(to:.now)), checksum \(count)")
        #expect(count > 0)
    }
}

private func indexed(_ groups: [LiveConnectionGroup], _ rules:[WatchlistRule], rounds: Int) -> Int {
    var count = 0
    var cache = WatchlistEvaluationCache()
    let locale = Locale(identifier: "en_US_POSIX")
    for _ in 0..<rounds {
        count += cache.evaluate(groups:groups,rules:rules,localActivity:"Local activity",locale:locale).matches.count
        for group in groups {
            count += cache.evaluate(groups:groups,rules:rules,localActivity:"Local activity",locale:locale).matching(group).count
        }
        for rule in rules {
            count += cache.evaluate(groups:groups,rules:rules,localActivity:"Local activity",locale:locale).matchCount(rule)
        }
    }
    return count
}

@Test("Watchlist index agrees with the original rule-by-row calculation")
func indexedWatchlistParity() {
    let (groups,rules) = workload()
    let index = WatchlistEvaluation(groups:groups,rules:rules,localActivity:"Local activity")
    let old = groups.compactMap { g -> WatchlistMatch? in
        let matched = rules.filter { $0.enabled && oldMatching($0,g,local:"Local activity") }
        return matched.isEmpty ? nil : WatchlistMatch(activity:g,rules:matched)
    }.sorted {
        if $0.rules.count != $1.rules.count { return $0.rules.count > $1.rules.count }
        if $0.activity.connectionCount != $1.activity.connectionCount { return $0.activity.connectionCount > $1.activity.connectionCount }
        return $0.activity.application.localizedCaseInsensitiveCompare($1.activity.application) == .orderedAscending
    }
    #expect(index.matches == old)
    for group in groups {
        #expect(index.matching(group) == rules.filter { $0.enabled && oldMatching($0,group,local:"Local activity") })
    }
    for rule in rules + [WatchlistRule(term:"UDP"),WatchlistRule(term:"TCP"),WatchlistRule(term:""),WatchlistRule(term:"TCP",enabled:false)] {
        #expect(index.matchCount(rule) == (rule.enabled ? groups.filter { oldMatching(rule,$0,local:"Local activity") }.count : 0))
    }
    #expect(indexed(groups,rules,rounds:1) == baseline(groups,rules,rounds:1))
}

@Test("Cache invalidates on metadata reuse, rule edits, language and locale; duplicate group IDs remain independent")
func indexedWatchlistInvalidation() {
    let browser = syntheticGroup(2,id:"same",localOnly:true)
    let street = syntheticGroup(3,id:"same",localOnly:true)
    let dual = [browser,street]
    let broad = WatchlistRule(term:"activity")
    let exact = WatchlistRule(term:"browser")
    let disabled = exact.settingEnabled(false)
    let rules = [broad,exact,exact] // duplicate rules count each group once, not twice
    var cache = WatchlistEvaluationCache()
    let en = Locale(identifier:"en"), tr = Locale(identifier:"tr")
    let first = cache.evaluate(groups:dual,rules:rules,localActivity:"Local activity",locale:en)
    #expect(first.matching(browser) == [broad,exact,exact])
    #expect(first.matching(street) == [broad])
    #expect(first.matchCount(exact) == 1)
    #expect(first.matchCount(disabled) == 0)
    #expect(cache.evaluationCount == 1)
    _ = cache.evaluate(groups:dual,rules:rules,localActivity:"Local activity",locale:en)
    #expect(cache.evaluationCount == 1)
    let previous = cache.evaluate(groups:[street],rules:rules,localActivity:"Local activity",locale:en)
    #expect(previous.matchCount(exact) == 0 && previous.matching(browser) == [broad,exact,exact])
    #expect(cache.evaluationCount == 2)
    let ruleEdit = cache.evaluate(groups:dual,rules:[disabled,broad],localActivity:"Local activity",locale:en)
    #expect(ruleEdit.matching(browser) == [broad] && cache.evaluationCount == 3)
    let localeEdit = cache.evaluate(groups:dual,rules:[disabled,broad],localActivity:"Локальная активность",locale:en)
    #expect(localeEdit.matches.isEmpty && cache.evaluationCount == 4)
    _ = cache.evaluate(groups:dual,rules:[disabled,broad],localActivity:"Локальная активность",locale:tr)
    #expect(cache.evaluationCount == 5)
    let empty = cache.evaluate(groups:[],rules:rules,localActivity:"Local activity",locale:en)
    #expect(empty.matches.isEmpty && empty.matchCount(exact) == 0)
}

@Test("Indexed benchmark measures all lookups including a cold index")
func watchlistIndexedBenchmark() {
    guard ProcessInfo.processInfo.environment["WIRESCOPE_WATCH_BENCH"] == "1" else { return }
    let fixture = workload()
    let expected = 19_104
    for _ in 0..<3 {
        let start = ContinuousClock.now
        let count = indexed(fixture.groups,fixture.rules,rounds:4)
        print("WATCH_INDEXED \(start.duration(to:.now)), checksum \(count)")
        #expect(count == expected)
    }
}

@MainActor
private final class NoWatchlistCollector: LiveEngineControlling {
    func start(arguments:[String], onRecord:@escaping (Data)->Void, onDiagnostic:@escaping (String)->Void,
               onFailure:@escaping (Error)->Void) throws { Issue.record("Collector unexpectedly started") }
    func stop() { Issue.record("Collector unexpectedly stopped") }
}

@MainActor
@Test("Live watchlist evaluation uses the frozen frame while paused and clears all results on reset")
func indexedLiveStore() throws {
    let store = LiveStore(engine:NoWatchlistCollector(),configuredInterval:{1})
    func ingest(_ sequence:Int,_ groups:[LiveConnectionGroup]) throws {
        let connections = try JSONSerialization.jsonObject(with: JSONEncoder().encode(groups))
        let frame:[String:Any] = ["schema_version":1,"kind":"snapshot","sequence":sequence,
            "timestamp":ISO8601DateFormatter().string(from:Date()), "status":"connected","collection_ms":1,
            "connections":[],"connection_groups":connections,"connection_summary":["visible":0,"total":0,
            "remote":0,"applications":groups.count,"opened":0,"closed":0],"rates":["rx_bytes_per_second":0,"tx_bytes_per_second":0],
            "history":["rx_bytes_per_second":[],"tx_bytes_per_second":[]],"interfaces":[],"routes":[],"dns":[],
            "vpn":[:],"proxy":[:],"warnings":[],"truncated":false]
        store.ingestForTesting(try JSONSerialization.data(withJSONObject:frame))
    }
    let rules = [WatchlistRule(term:"browser")]
    let browser = syntheticGroup(2,id:"same"), street = syntheticGroup(3,id:"same")
    try ingest(1,[browser])
    #expect(store.evaluateWatchlist(rules).matches.map(\.activity) == [browser])
    store.toggleViewPause()
    try ingest(1,[street])
    #expect(store.evaluateWatchlist(rules).matches.map(\.activity) == [browser])
    store.toggleViewPause()
    #expect(store.evaluateWatchlist(rules).matches.isEmpty)
    try ingest(1,[browser])
    #expect(store.evaluateWatchlist(rules).matches.count == 1)
    store.clear()
    #expect(store.evaluateWatchlist(rules).matches.isEmpty && store.snapshots.isEmpty && store.rawRecords.isEmpty)
}
