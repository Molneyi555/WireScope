import Foundation
import SwiftUI
import Testing
@testable import WireScopeMac

@MainActor
@Test("Opening the bundled demo never constructs the real workspace")
func demoEntryDoesNotLoadWorkspace() throws {
    var configurationReads = 0
    var flow = WorkspaceEntryFlow<String>()
    #expect(flow.isLanding)
    flow.select(.demo, makeWorkspace: { _ in
        configurationReads += 1
        return "unexpected"
    })
    let snapshot = try #require(flow.demo)
    #expect(snapshot.summary.requests == 8)
    #expect(snapshot.summary.httpErrors == 1)
    #expect(snapshot.summary.cached == 1)
    #expect(snapshot.summary.transferBytes == 2_344_440)
    #expect(snapshot.summary.pageSpanMs == 1_625)
    #expect(snapshot.summary.duplicateRequests == 1)
    #expect(snapshot.requests.count == 8)
    #expect(configurationReads == 0)
    #expect(flow.workspace == nil)
    #expect(flow.monitorOnAppear == false)
    flow.reset()
    flow.select(.demo, makeWorkspace: { _ in configurationReads += 1; return "unexpected" })
    #expect(flow.demo != nil && configurationReads == 0)
}

@MainActor
@Test("Invalid demo fails closed without falling back to real data or a collector")
func demoEntryFailsClosed() {
    var reads = 0
    var flow = WorkspaceEntryFlow<String>()
    flow.select(.demo, loadDemo: { throw OfflineDemoError.invalidFixture },
                makeWorkspace: { _ in reads += 1; return "unexpected" })
    #expect(flow.demo == nil && flow.workspace == nil && flow.hasDemoError)
    #expect(!flow.monitorOnAppear && reads == 0)
}

@MainActor
@Test("Only a new explicit monitoring choice asks for a live lease")
func explicitWorkspaceOnly() {
    var choices: [WorkspaceEntryChoice] = []
    var flow = WorkspaceEntryFlow<String>()
    flow.select(.library, makeWorkspace: { choices.append($0); return "library" })
    #expect(flow.workspace == "library")
    #expect(flow.monitorOnAppear == false)
    flow.reset()
    flow.select(.monitor, makeWorkspace: { choices.append($0); return "monitor" })
    #expect(flow.workspace == "monitor")
    #expect(flow.monitorOnAppear)
    #expect(choices == [.library, .monitor])
}

@Test("A resource with another schema or safety marker cannot appear as a demo")
func invalidDemoEnvelopeRejected() throws {
    let source = try OfflineDemoSnapshot.bundledData()
    let valid = try OfflineDemoSnapshot.decode(source)
    #expect(valid.source == "synthetic-demo")
    let json = String(decoding: source, as: UTF8.self)
    #expect(throws: (any Error).self) {
        try OfflineDemoSnapshot.decode(Data(json.replacingOccurrences(of: "synthetic-demo", with: "user-capture").utf8))
    }
    #expect(throws: (any Error).self) {
        try OfflineDemoSnapshot.decode(Data(json.replacingOccurrences(of: "\"schema_version\": 1", with: "\"schema_version\": 99").utf8))
    }
    #expect(throws: (any Error).self) {
        try OfflineDemoSnapshot.decode(Data(repeating: 0, count: 65537))
    }
}

@Test("A well-formed fixture cannot hide requests beyond its displayed timeline")
func impossibleDemoTimelineRejected() throws {
    let data = try OfflineDemoSnapshot.bundledData()
    var object = try #require(JSONSerialization.jsonObject(with: data) as? [String: Any])
    var summary = try #require(object["summary"] as? [String: Any])
    summary["page_span_ms"] = 500
    object["summary"] = summary
    let bad = try JSONSerialization.data(withJSONObject: object)
    #expect(throws: OfflineDemoError.self) { try OfflineDemoSnapshot.decode(bad) }
}
@Test("A missing product bundle, or one without the fixture, is an ordinary recoverable error")
func missingOfflineDemoResourceIsRecoverable() throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: false)
    defer { try? FileManager.default.removeItem(at: dir) }
    #expect(throws: OfflineDemoError.self) {
        try OfflineDemoSnapshot.bundledData(resourceRoots: [dir])
    }
    let empty = dir.appendingPathComponent("WireScopeMac_WireScopeMac.bundle")
    try FileManager.default.createDirectory(at: empty, withIntermediateDirectories: false)
    #expect(throws: OfflineDemoError.self) {
        try OfflineDemoSnapshot.bundledData(resourceRoots: [dir])
    }
}


@MainActor
@Test("Onboarding and demo lay out offscreen in English and Russian without a workspace")
func offlineScreensLayoutWithoutWorkspace() throws {
    let demo = try OfflineDemoSnapshot.loadBundled()
    var intents: [WorkspaceEntryChoice] = []
    for code in ["en", "ru"] {
        let locale = Locale(identifier: code)
        let landing = NSHostingView(rootView: WorkspaceEntryView { intents.append($0) }
            .environment(\.locale, locale).frame(width: 900))
        let report = NSHostingView(rootView: OfflineDemoView(snapshot: demo, back: {})
            .environment(\.locale, locale).frame(width: 900))
        #expect(landing.window == nil && report.window == nil)
        let landingSize = landing.fittingSize
        let reportSize = report.fittingSize
        #expect(landingSize.width == 900 && landingSize.height > 100 && landingSize.height <= 600)
        #expect(reportSize.width == 900 && reportSize.height > 0 && reportSize.height.isFinite)
    }
    #expect(intents.isEmpty)
}

@MainActor
@Test("All three welcome shortcuts select only an offline task and never construct a workspace")
func demoTaskEntryContracts() throws {
    let demo = try OfflineDemoSnapshot.loadBundled()
    var factoryCalls: [WorkspaceEntryChoice] = []
    var demoLoads = 0
    var flow = WorkspaceEntryFlow<String>()
    for (choice, expected): (WorkspaceEntryChoice, DemoTask) in [
        (.demo,.browser),(.socketDemo,.sockets),(.privacyDemo,.sharing)
    ] {
        flow.select(choice,loadDemo:{ demoLoads += 1; return demo },
                    makeWorkspace:{ factoryCalls.append($0); return "real" })
        #expect(flow.demoTask == expected && flow.demo == demo)
        #expect(flow.workspace == nil && !flow.monitorOnAppear)
        flow.reset()
        #expect(flow.isLanding && flow.demoTask == nil)
    }
    #expect(demoLoads == 3 && factoryCalls.isEmpty)
    flow.select(.privacyDemo,loadDemo:{ throw OfflineDemoError.invalidFixture },
                makeWorkspace:{ factoryCalls.append($0); return "unexpected" })
    #expect(flow.hasDemoError && flow.demoTask == nil && factoryCalls.isEmpty)
    flow.reset()
    flow.select(.library,makeWorkspace:{ factoryCalls.append($0); return "library" })
    #expect(flow.workspace == "library" && !flow.monitorOnAppear && factoryCalls == [.library])
}

@Test("Browser tasks choose the actual longest request and HTTP errors without changing the report")
func demoBrowserQuickActions() throws {
    let snapshot = try OfflineDemoSnapshot.loadBundled()
    var investigation = DemoBrowserInvestigation()
    #expect(investigation.visible(in:snapshot).count == 8 && investigation.selected(in:snapshot) == nil)
    investigation.showLongest(in:snapshot)
    let longest = try #require(investigation.selected(in:snapshot))
    #expect(longest.id == "4" && longest.durationMs == 1480 && longest.transferBytes == 1_800_000)
    #expect(investigation.visible(in:snapshot).count == 8)
    investigation.showErrors(in:snapshot)
    let error = try #require(investigation.selected(in:snapshot))
    #expect(error.id == "8" && error.status == 503 && error.failed == false)
    #expect(investigation.visible(in:snapshot).map(\.id) == ["8"])
    #expect(snapshot.summary.requests == 8 && snapshot.summary.pageSpanMs == 1625)
    investigation.showLongest(in:snapshot)
    #expect(investigation.scope == .all && investigation.domain == nil && investigation.selectedID == "4")
}

@Test("Combining scope and domain removes hidden selections and supports an honest empty result")
func demoBrowserFilterSelection() throws {
    let snapshot = try OfflineDemoSnapshot.loadBundled()
    var investigation = DemoBrowserInvestigation()
    investigation.showErrors(in:snapshot)
    investigation.select("7",in:snapshot)  // invisible; cannot quietly switch to it
    #expect(investigation.selectedID == "8")
    investigation.setDomain("shop.example.test",in:snapshot)
    #expect(investigation.visible(in:snapshot).isEmpty && investigation.selectedID == nil)
    investigation.setScope(.cache,in:snapshot)
    #expect(investigation.visible(in:snapshot).map(\.id) == ["7"])
    investigation.select("7",in:snapshot)
    #expect(investigation.selected(in:snapshot)?.transferBytes == 0)
    investigation.setDomain("cdn.example.net",in:snapshot)
    #expect(investigation.selectedID == nil && investigation.visible(in:snapshot).isEmpty)
    investigation.reset()
    #expect(investigation.visible(in:snapshot).count == 8 && investigation.selectedID == nil)
    #expect(snapshot.summary.transferBytes == 2_344_440 && snapshot.summary.httpErrors == 1)
}

@MainActor
@Test("Every native demo task lays out at 900 by 600 in both languages and requests no workspace")
func directDemoTaskLayout() throws {
    let snapshot = try OfflineDemoSnapshot.loadBundled()
    var actions = 0
    for language in ["en","ru"] {
        for task in DemoTask.allCases {
            let v = NSHostingView(rootView: OfflineDemoView(snapshot:snapshot,back:{ actions += 1 },
                openLibrary:{ actions += 1 },initialTask:task)
                .environment(\.locale, Locale(identifier:language)).frame(width:900,height:600))
            #expect(v.window == nil)
            #expect(v.fittingSize.width == 900 && v.fittingSize.height == 600)
        }
    }
    #expect(actions == 0)
}
