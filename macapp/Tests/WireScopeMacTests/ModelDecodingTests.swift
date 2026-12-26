import Foundation
import SwiftUI
import Testing
@testable import WireScopeMac

@MainActor
@Test("Glass cards can be measured while the first window is created")
func glassCardInitialLayout() {
    let host = NSHostingView(rootView: GlassCard(prominent: true) {
        Text("WireScope")
    })
    let size = host.fittingSize
    #expect(size.width > 0)
    #expect(size.height > 0)
}

@Test("Primary navigation stays intent-based and stable")
func primaryNavigationContract() {
    #expect(AppSection.allCases.map(\.rawValue) == [
        "home", "live", "timeline", "explore", "issues", "watchlist", "sessions", "incidents", "compare", "health",
        "overview", "networkDetails", "findings", "queryLab", "automation"
    ])
    #expect(AppMode.allCases.map(\.rawValue) == ["standard", "expert"])
    #expect(AppSection.sections(for: .standard).map(\.rawValue) == [
        "home", "live", "timeline", "explore", "issues", "watchlist", "sessions", "incidents", "compare", "health"
    ])
    #expect(AppSection.sections(for: .expert) == AppSection.allCases)
    #expect(AppSection.timeline.requiresSession)
    #expect(AppSection.compare.requiresSession)
    #expect(AppSection.overview.requiresSession)
    #expect(AppSection.findings.requiresSession)
    #expect(!AppSection.networkDetails.requiresSession)
    #expect(!AppSection.live.requiresSession)
}

@Test("Watchlist rules normalize, match visible metadata, and produce a safely quoted CLI handoff")
func watchlistContract() {
    let rule = WatchlistRule(term: "  API   Gateway  ")
    let quoted = WatchlistRule(term: "team's host")
    let activity = LiveConnectionGroup(
        id: "group-1",
        appID: "app-1",
        application: "Browser",
        pid: 42,
        domain: "api gateway.example",
        endpoint: LiveEndpoint(host: "203.0.113.8", port: "443"),
        classification: "vpn",
        protocols: ["TCP"],
        states: ["ESTABLISHED"],
        connectionIDs: ["connection-1"],
        connectionCount: 1,
        confidence: 1,
        visibilityLimitations: []
    )

    #expect(rule.term == "API Gateway")
    #expect(rule.matches(activity))
    #expect(WatchlistRule(term: "vpn").matches(activity))
    #expect(WatchlistRule(term: ":443").matches(activity))
    let command = WatchlistCLI.command(for: [rule, quoted], duration: 90)
    #expect(command.contains("wirescope watch"))
    #expect(command.contains("--match 'API Gateway'"))
    #expect(command.contains("'team'\"'\"'s host'"))
    #expect(command.hasSuffix("--duration 90"))
    #expect(WatchlistCLI.command(for: [quoted], duration: 1_000).hasSuffix("--duration 1000"))
    #expect(WatchlistCLI.savedCommand(duration: 15) == "wirescope watch --saved --duration 15")
    #expect(WatchlistRule.canonical("ＣＡＦÉ") == "café")
    #expect(WatchlistRule.canonical("Straße") == WatchlistRule.canonical("STRASSE"))
    #expect(WatchlistRule.canonical("Café") != WatchlistRule.canonical("CAFE"))
}

@Test("Shared Watchlist round-trips CLI-compatible JSON with private permissions")
func sharedWatchlistContract() throws {
    let root = FileManager.default.temporaryDirectory
        .appendingPathComponent("wirescope-watchlist-test-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: root) }
    let url = root.appendingPathComponent("watchlist.json")
    let enabled = WatchlistRule(term: "Browser")
    let paused = WatchlistRule(term: ":443", enabled: false)

    try SharedWatchlistStore.save([enabled, paused], to: url)
    let loaded = try SharedWatchlistStore.load(from: url)
    let attributes = try FileManager.default.attributesOfItem(atPath: url.path)
    let permissions = attributes[.posixPermissions] as? NSNumber

    #expect(loaded.exists)
    #expect(loaded.rules.map(\.term) == ["Browser", ":443"])
    #expect(loaded.rules.map(\.enabled) == [true, false])
    #expect(permissions?.intValue == 0o600)
    #expect(String(decoding: try Data(contentsOf: url), as: UTF8.self).contains("\"schema_version\" : 1"))
}

@Test("Shared Watchlist transactional mutations preserve newer client changes")
func sharedWatchlistTransactionalMutation() throws {
    let root = FileManager.default.temporaryDirectory
        .appendingPathComponent("wirescope-watchlist-mutation-test-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: root) }
    let url = root.appendingPathComponent("watchlist.json")
    try SharedWatchlistStore.save([WatchlistRule(term: "App")], to: url)

    _ = try SharedWatchlistStore.mutate({ rules in
        rules + [WatchlistRule(term: "CLI")]
    }, at: url)
    let result = try SharedWatchlistStore.mutate({ rules in
        rules.map { $0.term == "App" ? $0.settingEnabled(false) : $0 }
    }, at: url)

    #expect(Set(result.rules.map(\.term)) == Set(["App", "CLI"]))
    #expect(result.rules.first(where: { $0.term == "App" })?.enabled == false)
    #expect(result.rules.first(where: { $0.term == "CLI" })?.enabled == true)
    let lockAttributes = try FileManager.default.attributesOfItem(atPath: url.path + ".lock")
    #expect((lockAttributes[.posixPermissions] as? NSNumber)?.intValue == 0o600)
}

@Test("macOS reads the exact Watchlist JSON emitted by the CLI")
func cliWatchlistCompatibility() throws {
    let root = FileManager.default.temporaryDirectory
        .appendingPathComponent("wirescope-watchlist-cli-test-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: root) }
    let url = root.appendingPathComponent("watchlist.json")
    let json = #"{"schema_version":1,"kind":"wirescope-watchlist","updated_at":"2026-08-30T00:00:00.000+00:00","rules":[{"id":"9b947838-ebe8-4d1c-aa66-6b56918053d0","term":"Browser","created_at":"2026-08-30T00:00:00.000+00:00","enabled":true},{"id":"f9949af9-6b90-4461-8f9c-4a8c5bcf805d","term":":443","created_at":"2026-08-30T00:00:00.000+00:00","enabled":false}]}"#
    try Data(json.utf8).write(to: url)

    let loaded = try SharedWatchlistStore.load(from: url)
    #expect(loaded.rules.map(\.term) == ["Browser", ":443"])
    #expect(loaded.rules.map(\.enabled) == [true, false])
    #expect(loaded.warnings.isEmpty)
}

@Test("Legacy app Watchlist rules default to enabled")
func legacyWatchlistRuleDecoding() throws {
    let rule = WatchlistRule(term: "Browser")
    var value = try JSONSerialization.jsonObject(with: JSONEncoder().encode(rule)) as! [String: Any]
    value.removeValue(forKey: "enabled")
    let decoded = try JSONDecoder().decode(
        WatchlistRule.self,
        from: JSONSerialization.data(withJSONObject: value)
    )
    #expect(decoded.enabled)
}

@Test("Live change summary explains status, warning and connection deltas")
func liveChangeSummaryContract() throws {
    let decoder = JSONDecoder()
    let first = #"{"schema_version":1,"kind":"snapshot","sequence":1,"timestamp":"2026-08-15T10:00:00Z","status":"connected","last_updated":"now","collection_ms":1,"connections":[],"connection_summary":{"visible":0,"total":0,"remote":0,"applications":0,"opened":0,"closed":0},"rates":{"rx_bytes_per_second":0,"tx_bytes_per_second":0},"history":{"rx_bytes_per_second":[],"tx_bytes_per_second":[]},"interfaces":[],"routes":[],"dns":[],"vpn":{},"proxy":{},"warnings":[],"truncated":false}"#
    let second = #"{"schema_version":1,"kind":"snapshot","sequence":2,"timestamp":"2026-08-15T10:00:01Z","status":"offline","last_updated":"now","collection_ms":1,"connections":[],"connection_summary":{"visible":0,"total":0,"remote":0,"applications":0,"opened":0,"closed":0},"rates":{"rx_bytes_per_second":0,"tx_bytes_per_second":0},"history":{"rx_bytes_per_second":[],"tx_bytes_per_second":[]},"interfaces":[],"routes":[],"dns":[],"vpn":{},"proxy":{},"warnings":[],"truncated":false}"#
    let before = try decoder.decode(LiveSnapshot.self, from: Data(first.utf8))
    let after = try decoder.decode(LiveSnapshot.self, from: Data(second.utf8))
    let change = LiveChangeSummary.make(previous: before, current: after)
    #expect(change.kind == .status)
    #expect(change.headline == "Network status changed")
}

@Test("Incident records keep a local capture digest")
func incidentRecordContract() {
    let record = IncidentRecord.make(
        title: "VPN dropped",
        note: "Observed during deploy",
        destination: URL(fileURLWithPath: "/tmp/incident.wsdb"),
        snapshot: nil
    )
    #expect(record.title == "VPN dropped")
    #expect(record.note == "Observed during deploy")
    #expect(record.sessionPath == "/tmp/incident.wsdb")
    #expect(record.networkStatus == "unknown")
}

@Test("Network profiles compare visible state without claiming network identity")
func networkProfileComparisonContract() throws {
    let json = #"{"schema_version":1,"kind":"snapshot","sequence":1,"timestamp":"2026-08-15T10:00:00Z","status":"connected","last_updated":"now","collection_ms":1,"connections":[],"connection_summary":{"visible":0,"total":0,"remote":0,"applications":2,"opened":0,"closed":0},"rates":{"rx_bytes_per_second":0,"tx_bytes_per_second":0},"history":{"rx_bytes_per_second":[],"tx_bytes_per_second":[]},"interfaces":[],"routes":[],"dns":[],"vpn":{},"proxy":{},"warnings":[],"truncated":false}"#
    let changedJSON = #"{"schema_version":1,"kind":"snapshot","sequence":2,"timestamp":"2026-08-15T10:00:01Z","status":"connected","last_updated":"now","collection_ms":1,"connections":[],"connection_summary":{"visible":0,"total":0,"remote":0,"applications":4,"opened":0,"closed":0},"rates":{"rx_bytes_per_second":0,"tx_bytes_per_second":0},"history":{"rx_bytes_per_second":[],"tx_bytes_per_second":[]},"interfaces":[],"routes":[],"dns":[],"vpn":{},"proxy":{},"warnings":[],"truncated":false}"#
    let snapshot = try JSONDecoder().decode(LiveSnapshot.self, from: Data(json.utf8))
    let changedSnapshot = try JSONDecoder().decode(LiveSnapshot.self, from: Data(changedJSON.utf8))
    let profile = NetworkProfile.make(name: "Home", snapshot: snapshot)
    let match = NetworkProfileComparison.make(profile: profile, snapshot: snapshot)
    let changed = NetworkProfileComparison.make(profile: profile, snapshot: changedSnapshot)
    let unavailable = NetworkProfileComparison.make(profile: profile, snapshot: nil)
    #expect(profile.name == "Home")
    #expect(match.state == .match)
    #expect(changed.state == .changed)
    #expect(changed.applicationDelta == 2)
    #expect(changed.detail.contains("applications +2"))
    #expect(unavailable.state == .unavailable)
}

@Test("Information density changes presentation without splitting capability")
func informationDensityContract() {
    #expect(InformationDensity.allCases.map(\.rawValue) == ["comfortable", "balanced", "dense"])
}

@Test("Ask WireScope maps natural language to deterministic safe workflows")
func askWireScopeIntentMapping() {
    let slow = AskWireScope.interpret("Почему интернет медленный?")
    #expect(slow.destination == .health)
    #expect(slow.requiresActiveCheck)

    let vpn = AskWireScope.interpret("Which apps bypassed my VPN?")
    #expect(vpn.destination == .explore)
    #expect(vpn.focus == nil)
    #expect(!vpn.requiresActiveCheck)
    #expect(vpn.scenario == "vpn-bypass")

    let entity = AskWireScope.interpret("What contacted github.com today?")
    #expect(entity.destination == .explore)
    #expect(entity.focus == "github.com")
}

@MainActor
@Test("Pausing Live freezes presentation without stopping ingestion")
func liveViewPauseContract() {
    let store = LiveStore()
    func frame(_ sequence: Int) -> Data {
        let timestamp = ISO8601DateFormatter().string(from: Date())
        let json = #"{"schema_version":1,"kind":"snapshot","sequence":\#(sequence),"timestamp":"\#(timestamp)","status":"connected","last_updated":"now","collection_ms":1,"connections":[],"connection_summary":{"visible":0,"total":0,"remote":0,"applications":0,"opened":0,"closed":0},"rates":{"rx_bytes_per_second":0,"tx_bytes_per_second":0},"history":{"rx_bytes_per_second":[],"tx_bytes_per_second":[]},"interfaces":[],"routes":[],"dns":[],"vpn":{},"proxy":{},"warnings":[],"truncated":false}"#
        return Data(json.utf8)
    }
    store.ingestForTesting(frame(1))
    store.toggleViewPause()
    store.ingestForTesting(frame(2))
    #expect(store.latest?.sequence == 1)
    #expect(store.latestChange == nil)
    #expect(store.snapshots.last?.sequence == 2)
    store.toggleViewPause()
    #expect(store.latest?.sequence == 2)
    #expect(store.latestChange?.kind == .stable)
    store.clear()
    store.toggleViewPause()
    store.ingestForTesting(frame(3))
    #expect(store.latest == nil)
    store.toggleViewPause()
    #expect(store.latest?.sequence == 3)
}

@Test("Session summary decodes the schema-v3 CLI contract")
func sessionSummaryDecoding() throws {
    let json = #"""
    {
      "schema_version": 3,
      "path": "/tmp/sample.wsdb",
      "sessions": [{
        "id": "ses_1",
        "title": "Sample",
        "source": "system",
        "status": "complete",
        "started_at": "2026-08-14T10:00:00Z",
        "ended_at": "2026-08-14T10:01:00Z",
        "forensic_chain": 0
      }],
      "counts": {
        "events": 120,
        "entities": 31,
        "relations": 42,
        "findings": 2,
        "artifacts": 1,
        "attachments": 0
      },
      "events_by_type": {"connection.opened": 100},
      "entities_by_type": {"connection": 20}
    }
    """#

    let summary = try JSONDecoder().decode(SessionSummary.self, from: Data(json.utf8))
    #expect(summary.schemaVersion == 3)
    #expect(summary.sessions.first?.status == "complete")
    #expect(summary.counts.relations == 42)
}

@Test("Sharing plans default to sanitized derivatives and never invoke a shell")
func sessionSharingPlanContract() {
    let source = "/private/investigation.wsdb"
    let destination = "/private/report.html"
    let safe = SessionExportAction.shareSafeReport.arguments(sessionPath: source, outputPath: destination)
    let privateReport = SessionExportAction.privateReport.arguments(sessionPath: source, outputPath: destination)
    let json = SessionExportAction.shareSafeJSON.arguments(sessionPath: source, outputPath: "/private/report.json")
    let safeBundle = SessionExportAction.shareSafeBundle.arguments(sessionPath: source, outputPath: "/private/support.zip")
    let privateBundle = SessionExportAction.privateBundle.arguments(sessionPath: source, outputPath: "/private/private-support.zip")

    #expect(safe == ["session", "report", source, "--output", destination, "--share-safe"])
    #expect(!privateReport.contains("--share-safe"))
    #expect(json.contains("--share-safe"))
    #expect(safeBundle == ["session", "bundle", "create", source, "--output", "/private/support.zip", "--share-safe", "--json"])
    #expect(privateBundle.contains("--include-raw-private"))
    #expect(!safe.contains("sh"))
    #expect(SessionExportAction.shareSafeReport.isShareSafe)
    #expect(SessionExportAction.shareSafeBundle.isShareSafe)
    #expect(!SessionExportAction.privateReport.isShareSafe)
    #expect(!SessionExportAction.privateBundle.isShareSafe)
}

@Test("Finding review records preserve local workflow state")
func findingReviewRecordRoundTrip() throws {
    let source = FindingReviewRecord(
        id: "session|finding",
        status: .reviewing,
        note: "Compare against the office baseline.",
        updatedAt: Date(timeIntervalSince1970: 1_800_000_000)
    )
    let encoded = try JSONEncoder().encode(source)
    let decoded = try JSONDecoder().decode(FindingReviewRecord.self, from: encoded)

    #expect(decoded == source)
    #expect(decoded.status.systemImage == "hourglass.circle")
}

@Test("Copied investigation summaries omit the private folder path")
func sessionClipboardSummaryContract() throws {
    let json = #"{"schema_version":3,"path":"/Users/alice/private/sample.wsdb","sessions":[{"id":"ses_1","title":"Sample","source":"system","status":"complete","started_at":"2026-08-14T10:00:00Z","ended_at":"2026-08-14T10:01:00Z","forensic_chain":0}],"counts":{"events":12,"entities":3,"relations":4,"findings":1,"artifacts":1,"attachments":0},"events_by_type":{},"entities_by_type":{}}"#
    let summary = try JSONDecoder().decode(SessionSummary.self, from: Data(json.utf8))
    let value = try #require(SessionClipboardSummary.make(
        summary: summary,
        sessionURL: URL(fileURLWithPath: "/Users/alice/private/sample.wsdb"),
        verification: nil
    ))
    #expect(value.contains("File: sample.wsdb"))
    #expect(value.contains("12"))
    #expect(!value.contains("/Users/alice"))
}

@Test("Session comparison decodes bounded changes and metric deltas")
func sessionComparisonDecoding() throws {
    let json = #"{"schema_version":1,"kind":"wirescope-session-comparison","before":{"fingerprint":"a","session_id":"before"},"after":{"fingerprint":"b","session_id":"after"},"metrics":{"connection_churn":{"before":2,"after":5,"delta":3,"status":"known"}},"changes":{"domains":{"added":["new.example"],"removed":[],"added_count":1,"removed_count":0,"truncated":false}},"compatibility":{"session_schema":true,"capabilities":true,"rule_packs":true,"importers":true,"compatible":true},"summary":{"changed_metrics":1,"set_changes":1,"returned_changes":1},"truncated":false}"#
    let value = try JSONDecoder().decode(SessionComparisonResult.self, from: Data(json.utf8))
    #expect(value.summary.changedMetrics == 1)
    #expect(value.metrics["connection_churn"]?.delta == 3)
    #expect(value.changes["domains"]?.added == ["new.example"])
    #expect(value.compatibility.compatible)
}

@Test("Timeline and findings preserve selection identifiers")
func timelineAndFindingsDecoding() throws {
    let timelineJSON = #"""
    [{
      "schema_version": 2,
      "session_id": "ses_1",
      "sequence": 7,
      "event_id": "evt_7",
      "timestamp": "2026-08-14T10:00:07Z",
      "source": "system.sockets",
      "event_type": "connection.opened",
      "severity": "info",
      "confidence": 0.95,
      "entity_id": "connection:7",
      "correlation_id": "corr_7",
      "artifact_id": "artifact_7",
      "source_index": 3,
      "original_timestamp": "2026-08-14T10:00:06Z",
      "previous_hash": "abc",
      "event_hash": "def",
      "payload": {"remote": {"host": "203.0.113.8", "port": 443}}
    }]
    """#
    let findingsJSON = #"""
    {
      "schema_version": 1,
      "session_id": "ses_1",
      "counts": {"total": 1, "selected": 1, "by_severity": {"warning": 1}},
      "truncated": false,
      "findings": [{
        "id": "finding_1",
        "rule_id": "core.listener",
        "title": "Unexpected listener",
        "category": "exposure",
        "severity": "warning",
        "confidence": 0.8,
        "explanation": "A new listener was observed.",
        "recommendation": "Confirm the owning process.",
        "status": "open",
        "pack_id": "core",
        "pack_version": "1",
        "limitations": []
      }]
    }
    """#

    let events = try JSONDecoder().decode([TimelineEvent].self, from: Data(timelineJSON.utf8))
    let envelope = try JSONDecoder().decode(FindingEnvelope.self, from: Data(findingsJSON.utf8))
    #expect(events.first?.id == "evt_7")
    #expect(events.first?.entityID == "connection:7")
    #expect(events.first?.schemaVersion == 2)
    #expect(events.first?.correlationID == "corr_7")
    #expect(events.first?.payload?.prettyPrinted.contains("203.0.113.8") == true)
    #expect(events.first?.eventHash == "def")
    #expect(envelope.findings.first?.ruleID == "core.listener")
}

@Test("Live stream v1 decodes bounded snapshot and event contracts")
func liveStreamDecoding() throws {
    let snapshot = #"{"schema_version":1,"kind":"snapshot","sequence":3,"timestamp":"2026-08-15T10:00:00Z","status":"connected","last_updated":"13:00:00","collection_ms":8.2,"connections":[],"connection_summary":{"visible":0,"total":0,"remote":0,"applications":0,"opened":0,"closed":0},"rates":{"rx_bytes_per_second":1200,"tx_bytes_per_second":300},"history":{"rx_bytes_per_second":[100,1200],"tx_bytes_per_second":[40,300]},"interfaces":[],"routes":[],"dns":[],"vpn":{"active":false},"proxy":{},"warnings":[],"truncated":false}"#
    let value = try JSONDecoder().decode(LiveSnapshot.self, from: Data(snapshot.utf8))
    #expect(value.sequence == 3)
    #expect(value.rates.rxBytesPerSecond == 1200)
    #expect(value.status == "connected")
}

@Test("Live stream v1 additive evidence fields decode without changing required fields")
func evidenceStreamDecoding() throws {
    let snapshot = #"{"schema_version":1,"kind":"snapshot","sequence":4,"timestamp":"2026-08-15T10:00:00Z","status":"connected","last_updated":"13:00:00","collection_ms":8.2,"connections":[],"connection_groups":[{"id":"grp_1","app_id":"app_1","application":"Safari","pid":42,"domain":null,"endpoint":{"host":"1.1.1.1","port":"443"},"classification":"direct","protocols":["TCP"],"states":["ESTABLISHED"],"connection_ids":["con_1"],"connection_count":1,"confidence":0.65,"visibility_limitations":["domain_not_observed"]}],"activity_stories":[],"connection_summary":{"visible":1,"total":1,"remote":1,"applications":1,"opened":1,"closed":0},"rates":{"rx_bytes_per_second":1200,"tx_bytes_per_second":300,"by_interface":{"en0":{"rx":1200,"tx":300}}},"history":{"rx_bytes_per_second":[100,1200],"tx_bytes_per_second":[40,300]},"interfaces":[],"routes":[],"dns":[],"vpn":{"active":false},"proxy":{},"capabilities":{},"health":{},"warnings":[],"truncated":false}"#
    let value = try JSONDecoder().decode(LiveSnapshot.self, from: Data(snapshot.utf8))
    #expect(value.connectionGroups?.first?.classification == "direct")
    #expect(value.connectionGroups?.first?.destination == "1.1.1.1:443")
    #expect(value.rates.byInterface != nil)
}

@Test("Guided diagnostic result preserves unknown and explicit probe")
func guidedDiagnosticDecoding() throws {
    let json = #"{"schema_version":1,"kind":"wirescope-diagnostic-result","scenario":"slow-internet","status":"unknown","answer":"An active check is required.","confidence":null,"evidence":[],"visibility_limitations":["latency_not_measured"],"required_probe":{"active":true,"command":"wirescope diagnose --scenario slow-internet --active","contacts_external_hosts":true},"remediation":"Run the explicit check.","raw_references":[]}"#
    let value = try JSONDecoder().decode(DiagnosticResult.self, from: Data(json.utf8))
    #expect(value.status == "unknown")
    #expect(value.requiredProbe?.contactsExternalHosts == true)
}

@Test("Passive guard report decodes protection events")
func guardReportDecoding() throws {
    let json = #"{"schema_version":1,"kind":"wirescope-guard-report","scope":{"process":null,"duration_seconds":0,"interval_seconds":1,"passive_only":true,"blocks_traffic":false},"baseline":{"remote_connections":0},"summary":{"snapshots":1,"events":1,"by_severity":{"warning":1},"attention":1},"events":[{"schema_version":1,"kind":"wirescope-guard-event","timestamp":"2026-08-16T10:00:00Z","code":"dns-changed","severity":"warning","title":"DNS configuration changed","detail":"198.51.100.53","visibility_limitations":[]}],"limitations":[]}"#
    let value = try JSONDecoder().decode(GuardReport.self, from: Data(json.utf8))
    #expect(value.scope.passiveOnly)
    #expect(!value.scope.blocksTraffic)
    #expect(value.summary.attention == 1)
    #expect(value.events.first?.code == "dns-changed")
}

@Test("JSONL framer handles partial and multiple chunks")
func jsonlPartialChunks() throws {
    var framer = JSONLFramer()
    #expect(try framer.append(Data("{\"kind\":\"snap".utf8)).isEmpty)
    let first = try framer.append(Data("shot\"}\n{\"kind\":\"heartbeat\"}\npar".utf8))
    #expect(first.count == 2)
    #expect(String(data: first[0], encoding: .utf8) == #"{"kind":"snapshot"}"#)
    let second = try framer.append(Data("tial\n".utf8))
    #expect(String(data: second[0], encoding: .utf8) == "partial")
    #expect(framer.buffer.isEmpty)
}

@MainActor
@Test("Live store remains bounded to 600 frames")
func liveStoreBoundedFrames() {
    let store = LiveStore()
    let timestamp = ISO8601DateFormatter().string(from: Date())
    for sequence in 1...605 {
        let json = #"{"schema_version":1,"kind":"snapshot","sequence":\#(sequence),"timestamp":"\#(timestamp)","status":"connected","last_updated":"now","collection_ms":1,"connections":[],"connection_summary":{"visible":0,"total":0,"remote":0,"applications":0,"opened":0,"closed":0},"rates":{"rx_bytes_per_second":0,"tx_bytes_per_second":0},"history":{"rx_bytes_per_second":[],"tx_bytes_per_second":[]},"interfaces":[],"routes":[],"dns":[],"vpn":{},"proxy":{},"warnings":[],"truncated":false}"#
        store.ingestForTesting(Data(json.utf8))
    }
    #expect(store.snapshots.count == 600)
    #expect(store.snapshots.first?.sequence == 6)
    #expect(store.snapshots.last?.sequence == 605)
}

@MainActor
@Test("Live store expires fractional ISO-8601 timestamps")
func liveStoreExpiresFractionalTimestamps() {
    let store = LiveStore()
    let timestamp = "2020-01-01T00:00:00.123+00:00"
    let json = #"{"schema_version":1,"kind":"snapshot","sequence":1,"timestamp":"\#(timestamp)","status":"connected","last_updated":"now","collection_ms":1,"connections":[],"connection_summary":{"visible":0,"total":0,"remote":0,"applications":0,"opened":0,"closed":0},"rates":{"rx_bytes_per_second":0,"tx_bytes_per_second":0},"history":{"rx_bytes_per_second":[],"tx_bytes_per_second":[]},"interfaces":[],"routes":[],"dns":[],"vpn":{},"proxy":{},"warnings":[],"truncated":false}"#

    store.ingestForTesting(Data(json.utf8))

    #expect(store.snapshots.isEmpty)
}

@MainActor
@Test("Live raw history is bounded by a byte budget")
func liveStoreBoundsRawHistoryBytes() throws {
    let store = LiveStore(rawRecordByteLimit: 2_000)
    let timestamp = ISO8601DateFormatter().string(from: Date())
    let padding = String(repeating: "x", count: 900)
    for sequence in 1...4 {
        let json = #"{"schema_version":1,"kind":"snapshot","sequence":\#(sequence),"timestamp":"\#(timestamp)","status":"connected","last_updated":"now","collection_ms":1,"connections":[],"connection_summary":{"visible":0,"total":0,"remote":0,"applications":0,"opened":0,"closed":0},"rates":{"rx_bytes_per_second":0,"tx_bytes_per_second":0},"history":{"rx_bytes_per_second":[],"tx_bytes_per_second":[]},"interfaces":[],"routes":[],"dns":[],"vpn":{},"proxy":{},"warnings":[],"truncated":false,"padding":"\#(padding)"}"#
        store.ingestForTesting(Data(json.utf8))
    }

    #expect(store.rawHistoryWasTruncated)
    #expect(try store.eventEnvelopesForSaving().count < 4)
    #expect(store.snapshots.count == 4)
}

@Test("Unrecognized and URL-like questions are not turned into network targets")
func opaqueQuestionsRemainLocalNavigationOnly() {
    for question in ["", "какой-то текст", "https://name:secret@example.invalid/path", "example.invalid?key=value"] {
        let route = AskWireScope.interpret(question)
        #expect(route.scenario == nil)
        #expect(route.focus == nil)
        #expect(!route.requiresActiveCheck)
        #expect(route.destination == .explore)
    }
}
