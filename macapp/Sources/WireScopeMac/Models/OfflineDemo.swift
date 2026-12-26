import Foundation

enum WorkspaceEntryChoice: String, CaseIterable, Identifiable {
    case demo, socketDemo, privacyDemo, reviewHAR, compareHAR, library, monitor
    var id: String { rawValue }
    var demoTask: DemoTask? {
        switch self {
        case .demo: .browser
        case .socketDemo: .sockets
        case .privacyDemo: .sharing
        default: nil
        }
    }
}

enum DemoTask: String, CaseIterable, Identifiable {
    case browser, sockets, sharing
    var id: Self { self }
}

enum DemoRequestScope: String, CaseIterable, Identifiable {
    case all, httpErrors, cache
    var id: Self { self }
    func includes(_ request: OfflineDemoSnapshot.Request) -> Bool {
        switch self {
        case .all: true
        case .httpErrors: request.status >= 400
        case .cache: request.fromCache
        }
    }
}

/// All interaction state is purely a view of the bounded invented report.
struct DemoBrowserInvestigation {
    private(set) var scope: DemoRequestScope = .all
    private(set) var domain: String?
    private(set) var selectedID: String?

    func visible(in snapshot: OfflineDemoSnapshot) -> [OfflineDemoSnapshot.Request] {
        snapshot.requests.filter { (domain == nil || $0.domain == domain) && scope.includes($0) }
    }
    func selected(in snapshot: OfflineDemoSnapshot) -> OfflineDemoSnapshot.Request? {
        visible(in: snapshot).first { $0.id == selectedID }
    }
    mutating func setScope(_ scope: DemoRequestScope, in snapshot: OfflineDemoSnapshot) {
        self.scope = scope
        if selected(in: snapshot) == nil { selectedID = nil }
    }
    mutating func setDomain(_ domain: String?, in snapshot: OfflineDemoSnapshot) {
        self.domain = domain
        if selected(in: snapshot) == nil { selectedID = nil }
    }
    mutating func select(_ id: String, in snapshot: OfflineDemoSnapshot) {
        guard visible(in: snapshot).contains(where: { $0.id == id }) else { return }
        selectedID = id
    }
    mutating func showLongest(in snapshot: OfflineDemoSnapshot) {
        reset()
        selectedID = snapshot.requests.max(by: { $0.durationMs < $1.durationMs })?.id
    }
    mutating func showErrors(in snapshot: OfflineDemoSnapshot) {
        reset()
        scope = .httpErrors
        selectedID = visible(in: snapshot).first?.id
    }
    mutating func reset() { self = .init() }
}

/// Window restoration may reopen a view, but is never consent to monitoring.
enum WorkspaceWindowIntent: String, Codable, Hashable {
    case workspace, demo
}

enum OfflineDemoError: Error { case invalidFixture }

/// SwiftPM's synthesized Bundle.module traps when the whole bundle is missing.
/// Limit lookup to resources shipped with this binary, never the current directory or user home.
private final class OfflineDemoBundleAnchor {}

/// Read an immutable bundled projection of the analyzer's synthetic demo.
struct OfflineDemoSnapshot: Decodable, Equatable, Sendable {
    let schemaVersion: Int
    let source: String
    struct Summary: Decodable, Equatable, Sendable {
        let requests: Int
        let domains: Int
        let transferBytes: Int64
        let pageSpanMs: Double
        let httpErrors: Int
        let cached: Int
        let duplicateRequests: Int
    }
    struct Request: Decodable, Equatable, Identifiable, Sendable {
        let id: String
        let domain: String
        let resourceType: String
        let offsetMs: Double
        let durationMs: Double
        let status: Int
        let transferBytes: Int64
        let fromCache: Bool
        let failed: Bool
    }
    struct Finding: Decodable, Equatable, Identifiable, Sendable {
        let code: String
        let severity: String
        let title: String
        let recommendation: String
        var id: String { code }
    }
    struct PrivacyExample: Decodable, Equatable, Sendable {
        let domain: String
        let privatePath: String
        let shareSafePath: String
        let privateIp: String
        let shareSafeIp: String
    }
    let summary: Summary
    let requests: [Request]
    let findings: [Finding]
    let privacyExample: PrivacyExample

    static func bundledData() throws -> Data {
        let roots = [Bundle.main.resourceURL, Bundle(for: OfflineDemoBundleAnchor.self).resourceURL,
                     Bundle.main.bundleURL, Bundle.main.executableURL?.deletingLastPathComponent()].compactMap { $0 }
        return try bundledData(resourceRoots: roots)
    }

    static func bundledData(resourceRoots: [URL]) throws -> Data {
        for root in resourceRoots {
            let bundleURL = root.appendingPathComponent("WireScopeMac_WireScopeMac.bundle", isDirectory: true)
            guard let bundle = Bundle(url: bundleURL) else { continue }
            // An installed but malformed bundle fails closed; do not try a different copy.
            return try loadResource(in: bundle)
        }
        throw OfflineDemoError.invalidFixture
    }

    private static func loadResource(in bundle: Bundle) throws -> Data {
        guard let url = bundle.url(forResource: "OfflineDemo.v1", withExtension: "json") else {
            throw OfflineDemoError.invalidFixture
        }
        let count = try url.resourceValues(forKeys: [.fileSizeKey]).fileSize ?? -1
        guard (1...65536).contains(count) else { throw OfflineDemoError.invalidFixture }
        return try Data(contentsOf: url)
    }

    static func loadBundled() throws -> Self { try decode(bundledData()) }

    static func decode(_ data: Data) throws -> Self {
        guard data.count <= 65536 else { throw OfflineDemoError.invalidFixture }
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        let demo = try decoder.decode(Self.self, from: data)
        let summary = demo.summary
        let samples = demo.requests
        let fictionalDomains: Set<String> = ["shop.example.test", "cdn.example.net"]
        func validMilliseconds(_ value: Double) -> Bool { value.isFinite && (0...60_000).contains(value) }
        guard demo.schemaVersion == 1, demo.source == "synthetic-demo",
              (1...64).contains(samples.count), samples.count == summary.requests,
              Set(samples.map(\.domain)).count == summary.domains,
              Set(samples.map(\.id)).count == samples.count,
              samples.allSatisfy({ fictionalDomains.contains($0.domain) &&
                  validMilliseconds($0.offsetMs) && validMilliseconds($0.durationMs) &&
                  (100...599).contains($0.status) && (0...100_000_000).contains($0.transferBytes) }),
              samples.reduce(0, { $0 + $1.transferBytes }) == summary.transferBytes,
              samples.filter({ $0.status >= 400 }).count == summary.httpErrors,
              samples.filter(\.fromCache).count == summary.cached,
              (0...summary.requests).contains(summary.duplicateRequests),
              validMilliseconds(summary.pageSpanMs),
              // Timestamps and durations can each be rounded by the analyzer.
              samples.allSatisfy({ $0.offsetMs + $0.durationMs <= summary.pageSpanMs + 0.01 }),
              demo.findings.count <= 64,
              Set(demo.findings.map(\.code)).count == demo.findings.count,
              fictionalDomains.contains(demo.privacyExample.domain),
              demo.privacyExample.privateIp == "192.0.2.10",
              demo.privacyExample.shareSafeIp == "[REDACTED]",
              demo.privacyExample.shareSafePath == "[REDACTED]" else {
            throw OfflineDemoError.invalidFixture
        }
        return demo
    }
}

@MainActor
struct WorkspaceEntryFlow<Workspace> {
    private enum Stage {
        case landing, demo(OfflineDemoSnapshot, DemoTask), demoError, harReview, harCompare
        case workspace(Workspace, monitorOnAppear: Bool)
    }
    private var stage: Stage = .landing
    init() {}
    var isLanding: Bool { if case .landing = stage { true } else { false } }
    var demo: OfflineDemoSnapshot? { if case .demo(let value, _) = stage { value } else { nil } }
    var demoTask: DemoTask? { if case .demo(_, let task) = stage { task } else { nil } }
    var isHARReview: Bool { if case .harReview = stage { true } else { false } }
    var isHARCompare: Bool { if case .harCompare = stage { true } else { false } }
    var hasDemoError: Bool { if case .demoError = stage { true } else { false } }
    var workspace: Workspace? { if case .workspace(let value, _) = stage { value } else { nil } }
    var monitorOnAppear: Bool { if case .workspace(_, let monitor) = stage { monitor } else { false } }

    mutating func select(_ choice: WorkspaceEntryChoice,
                         loadDemo: () throws -> OfflineDemoSnapshot = OfflineDemoSnapshot.loadBundled,
                         makeWorkspace: (WorkspaceEntryChoice) -> Workspace) {
        if let task = choice.demoTask {
            do { stage = .demo(try loadDemo(), task) }
            catch { stage = .demoError }
        } else if choice == .reviewHAR {
            stage = .harReview
        } else if choice == .compareHAR {
            stage = .harCompare
        } else {
            stage = .workspace(makeWorkspace(choice), monitorOnAppear: choice == .monitor)
        }
    }

    mutating func reset() { stage = .landing }
}
