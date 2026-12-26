import Foundation
import Testing
@testable import WireScopeMac

@Test("Executable candidates fail closed to the bundled engine")
func executableCandidatesFailClosed() {
    let bundle = URL(fileURLWithPath: "/workspace/dist/WireScope.app", isDirectory: true)
    let resources = bundle.appendingPathComponent("Contents/Resources", isDirectory: true)
    let currentDirectory = URL(fileURLWithPath: "/workspace", isDirectory: true)
    let configured = "/private/tmp/custom-wirescope"

    let bundled = WireScopeCLI.executableCandidates(
        resourceURL: resources,
        bundleURL: bundle,
        currentDirectoryURL: currentDirectory,
        configuredPath: configured,
        allowExternalEngine: false
    )
    #expect(bundled == [
        resources.appendingPathComponent("wirescope-engine/wirescope-engine"),
        resources.appendingPathComponent("wirescope-engine"),
        resources.appendingPathComponent("wirescope"),
    ])
    #expect(!bundled.contains(URL(fileURLWithPath: configured)))
    #expect(!bundled.contains(currentDirectory.appendingPathComponent("bin/wirescope")))

    let withoutBundle = WireScopeCLI.executableCandidates(
        resourceURL: nil,
        bundleURL: bundle,
        currentDirectoryURL: currentDirectory,
        configuredPath: configured,
        allowExternalEngine: false
    )
    #expect(withoutBundle.isEmpty)
}

@Test("External executable candidates require the developer override")
func executableCandidatesAllowExplicitExternalEngine() {
    let bundle = URL(fileURLWithPath: "/workspace/dist/WireScope.app", isDirectory: true)
    let resources = bundle.appendingPathComponent("Contents/Resources", isDirectory: true)
    let currentDirectory = URL(fileURLWithPath: "/workspace", isDirectory: true)
    let configured = URL(fileURLWithPath: "/private/tmp/custom-wirescope")
    let candidates = WireScopeCLI.executableCandidates(
        resourceURL: resources,
        bundleURL: bundle,
        currentDirectoryURL: currentDirectory,
        configuredPath: "  \(configured.path)  ",
        allowExternalEngine: true
    )

    #expect(candidates.first == resources.appendingPathComponent("wirescope-engine/wirescope-engine"))
    #expect(candidates.contains(configured))
    #expect(candidates.contains(currentDirectory.appendingPathComponent("bin/wirescope")))
    #expect(candidates.contains(URL(fileURLWithPath: "/opt/homebrew/bin/wirescope")))
    #expect(candidates.contains(URL(fileURLWithPath: "/usr/local/bin/wirescope")))
}

@Test("Executable selection rejects directories and non-executable files")
func executableSelectionRejectsDirectories() {
    let directory = URL(fileURLWithPath: "/candidate/directory", isDirectory: true)
    let nonExecutable = URL(fileURLWithPath: "/candidate/plain-file")
    let executable = URL(fileURLWithPath: "/candidate/engine")
    let selected = WireScopeCLI.firstExecutableFile(
        in: [directory, nonExecutable, executable]
    ) { candidate in
        switch candidate {
        case directory:
            WireScopeCLI.ExecutableFileStatus(isDirectory: true, isExecutable: true)
        case nonExecutable:
            WireScopeCLI.ExecutableFileStatus(isDirectory: false, isExecutable: false)
        case executable:
            WireScopeCLI.ExecutableFileStatus(isDirectory: false, isExecutable: true)
        default:
            nil
        }
    }
    #expect(selected == executable)
}

@Test("Engine generations invalidate callbacks from older readers")
func engineRunGenerationContract() {
    var generation = EngineRunGeneration()
    let first = generation.advance()
    #expect(generation.matches(first))
    let second = generation.advance()
    #expect(!generation.matches(first))
    #expect(generation.matches(second))
}

@Test("Unexpected clean exit and malformed EOF both restart the live engine")
func engineTerminationPolicy() {
    #expect(EngineTerminationKind.exited(status: 0).action(requestedStop: false) == .restart)
    #expect(EngineTerminationKind.exited(status: 1).action(requestedStop: false) == .restart)
    #expect(EngineTerminationKind.malformedFrame(status: 0).action(requestedStop: false) == .restart)
    #expect(EngineTerminationKind.readerFailure.action(requestedStop: false) == .fail)
    #expect(EngineTerminationKind.exited(status: 0).action(requestedStop: true) == .stop)
}

@Test("JSONL framing rejects oversized and unterminated records")
func jsonlFramingBounds() throws {
    var framer = JSONLFramer(maximumRecordBytes: 4)
    let accepted = try framer.append(Data("1234\n".utf8))
    #expect(accepted == [Data("1234".utf8)])
    #expect(framer.buffer.isEmpty)

    do {
        _ = try framer.append(Data("12345".utf8))
        Issue.record("Expected the oversized JSONL record to fail")
    } catch {
        #expect(error.localizedDescription.contains("exceeds 4 bytes"))
    }
    #expect(framer.buffer.isEmpty)

    _ = try framer.append(Data("tail".utf8))
    do {
        try framer.finish()
        Issue.record("Expected an unterminated JSONL record to fail at EOF")
    } catch {
        #expect(error.localizedDescription.contains("unterminated JSONL record"))
    }
    #expect(framer.buffer.isEmpty)
}

@Test("JSONL framing preserves records across bulk chunk boundaries")
func jsonlFramingBulkChunks() throws {
    var framer = JSONLFramer(maximumRecordBytes: 32)
    #expect(try framer.append(Data("first-part".utf8)).isEmpty)

    let records = try framer.append(Data("-done\nsecond\n\nthird".utf8))

    #expect(records == [Data("first-part-done".utf8), Data("second".utf8)])
    #expect(framer.buffer == Data("third".utf8))
    let final = try framer.append(Data("-done\n".utf8))
    #expect(final == [Data("third-done".utf8)])
    #expect(framer.buffer.isEmpty)
}

@Test("Recording termination distinguishes requested stop from completion and SIGINT")
func recordingTerminationContract() {
    #expect(RecordingTermination.classify(
        requestedStop: false,
        reason: .exit,
        status: 0
    ) == .completedNormally)
    #expect(RecordingTermination.classify(
        requestedStop: true,
        reason: .exit,
        status: 0
    ) == .requestedStop)

    let signal = RecordingTermination.classify(
        requestedStop: false,
        reason: .uncaughtSignal,
        status: 2
    )
    #expect(signal == .interrupted(status: 2))
    #expect(!signal.completedNormally)
}

@Test("Decode the Python writer's synthetic UTF-8 golden event across arbitrary byte splits")
func pythonWriterGoldenContract() throws {
    let sourceRoot = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent().deletingLastPathComponent()
        .deletingLastPathComponent().deletingLastPathComponent()
    let data = try Data(contentsOf: sourceRoot.appendingPathComponent("tests/fixtures/native/live-wire-event-v1.json"))
    for split in 0...data.count {
        var framer = JSONLFramer(maximumRecordBytes: 4096)
        var frames = try framer.append(Data(data.prefix(split)))
        frames += try framer.append(Data(data.dropFirst(split)))
        try framer.finish()
        try #require(frames.count == 1)
        let record = try JSONDecoder().decode(LiveWireRecord.self, from: frames[0])
        #expect(record.kind == "event")
        #expect(record.sequence == 1)
        #expect(record.schemaVersion == 1)
        let event = try #require(record.event)
        #expect(event.schemaVersion == 2)
        #expect(event.eventID == "evt_golden")
        #expect(event.sessionID == "session_golden")
        #expect(event.source == "fixture.generator")
        #expect(event.eventType == "fixture.changed")
        guard case let .object(payload) = event.payload else {
            Issue.record("Expected an object payload")
            return
        }
        #expect(payload["summary"] == .string("Образец"))
    }
}

@MainActor
private final class StubLifecycleEngine: LiveEngineControlling {
    var starts = 0
    var stops = 0
    func start(arguments: [String], onRecord: @escaping (Data) -> Void,
               onDiagnostic: @escaping (String) -> Void, onFailure: @escaping (Error) -> Void) throws {
        starts += 1
    }
    func stop() { stops += 1 }
}

@MainActor
@Test("Two windows, view pause, manual start/stop share one fake collector")
func multipleWindowLifecycleWithoutCollector() {
    let stub = StubLifecycleEngine()
    let store = LiveStore(engine: stub, configuredInterval: { 1.5 })
    store.acquireWindow()
    store.acquireWindow()
    #expect(stub.starts == 1 && store.activeWindowCount == 2)
    store.toggleViewPause()
    #expect(store.isRunning && store.isViewPaused && stub.stops == 0)
    store.releaseWindow()
    #expect(stub.stops == 0 && store.isRunning)
    store.toggleViewPause()
    store.releaseWindow()
    #expect(stub.stops == 1 && !store.isRunning)
    store.start()
    store.acquireWindow()
    store.releaseWindow()
    #expect(stub.starts == 2 && stub.stops == 1 && store.isRunning)
    store.stop()
    #expect(stub.stops == 2 && !store.isRunning)
}

@MainActor
@Test("Malformed frame or unsupported schema is reported without adding false evidence")
func invalidFrameNoFalseEvidence() {
    let store = LiveStore(engine: StubLifecycleEngine(), configuredInterval: { 1.5 })
    for text in ["{bad json", #"{"schema_version":999,"sequence":0,"kind":"hello","timestamp":"2001-02-03T04:05:06Z"}"#] {
        store.ingestForTesting(Data(text.utf8))
        #expect(store.errorMessage != nil)
        #expect(!store.isRunning && store.events.isEmpty && store.rawRecords.isEmpty)
    }
}

@Test("Eight independent watchlist edits preserve every other client rule")
func concurrentSyntheticWatchlist() async throws {
    let folder = FileManager.default.temporaryDirectory.appendingPathComponent("synthetic-ws-" + UUID().uuidString)
    try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: false)
    defer { try? FileManager.default.removeItem(at: folder) }
    let file = folder.appendingPathComponent("watchlist.json")
    try SharedWatchlistStore.save([WatchlistRule(term: "seed", enabled: false)], to: file)
    try await withThrowingTaskGroup(of: Void.self) { group in
        for index in 0..<8 {
            group.addTask {
                _ = try SharedWatchlistStore.mutate({ $0 + [WatchlistRule(term: "fixture-\(index)")] }, at: file)
            }
        }
        try await group.waitForAll()
    }
    let rules = try SharedWatchlistStore.load(from: file).rules
    #expect(rules.count == 9)
    #expect(Set(rules.map(\.term)) == Set(["seed"] + (0..<8).map { "fixture-\($0)" }))
    #expect(rules.first(where: { $0.term == "seed" })?.enabled == false)
}
