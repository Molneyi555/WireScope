import Foundation
import Testing
@testable import WireScopeMac

@MainActor
@Suite("Selected offline evidence")
struct EvidenceFileImportTests {
    private func directory() throws -> URL {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        return directory
    }

    private var verified: Data {
        Data(#"{"passed":true,"checks":[{"name":"schema","passed":true,"detail":"ok"}]}"#.utf8)
    }

    @Test("Packet selection passes discrete argv and verifies before returning")
    func selectedFormats() async throws {
        let root = try directory()
        defer { try? FileManager.default.removeItem(at: root) }
        for ext in ["pcap", "PCAPNG", "cap"] {
            let input = root.appendingPathComponent("-my packet file.\(ext)")
            let target = root.appendingPathComponent("-my packet file.wsdb")
            try Data().write(to: input)
            var calls: [[String]] = []
            let result = try await EvidenceFileImport.run(input) { args in
                calls.append(args)
                if args[1] == "import" {
                    let staged = URL(fileURLWithPath: args[4])
                    let directory = staged.deletingLastPathComponent()
                    #expect(directory.deletingLastPathComponent().standardizedFileURL.path == root.standardizedFileURL.path)
                    let mode = try #require(FileManager.default.attributesOfItem(atPath: directory.path)[.posixPermissions] as? NSNumber)
                    #expect(mode.intValue & 0o777 == 0o700)
                    try Data("fixture".utf8).write(to: staged)
                    return Data()
                }
                #expect(!FileManager.default.fileExists(atPath: target.path))
                return verified
            }
            #expect(result == target)
            let path = try #require(calls.first?[4])
            #expect(calls == [["session","import",input.path,"--output",path,"--format","pcap"],
                              ["session","verify",path,"--json"]])
            #expect(!FileManager.default.fileExists(atPath: path))
            let mode = try #require(FileManager.default.attributesOfItem(atPath: target.path)[.posixPermissions] as? NSNumber)
            #expect(mode.intValue & 0o777 == 0o600)
            try FileManager.default.removeItem(at: target)
        }
        #expect(EvidenceFileImport.format(root.appendingPathComponent("mystery.bin")) == nil)
    }

    @Test("Evidence format hints match whole tokens, not substrings in ordinary names")
    func namedFormats() async throws {
        let root = try directory()
        defer { try? FileManager.default.removeItem(at: root) }
        let cases: [(String, String?)] = [
            ("events.jsonl", "jsonl"), ("my-event-log.json", nil),
            ("notzeek.jsonl", "jsonl"), ("leverage.JSON", nil),
            ("myneTloGger.json", nil), ("myqlogging.json", nil),
            ("conn.ZeEk.JSONL", "zeek-json"), ("zeek-conn.json", "zeek-json"),
            ("capture.EVE.jsonl", "suricata-eve"), ("suricata-2026.jsonl", "suricata-eve"),
            ("eve.json", "suricata-eve"), ("chrome-netlog.json", "netlog"),
            ("trace_qlog.JSON", "qlog"), ("capture.PCAPNG", "pcap"),
            ("zeek-eve.json", nil), ("suricata.eve.json", "suricata-eve")
        ]
        for (name, expected) in cases {
            let input = root.appendingPathComponent(name)
            #expect(EvidenceFileImport.format(input) == expected)
        }
        // Exercise the argv boundary used by the picker, not just classification.
        for (name, expected) in [("events.jsonl", ["--format", "jsonl"]), ("event-log.json", [])] {
            let input = root.appendingPathComponent(name)
            try Data(#"{"event_type":"fixture"}"#.utf8).write(to: input)
            _ = try await EvidenceFileImport.run(input) { args in
                if args[1] == "import" {
                    #expect(Array(args.dropFirst(5)) == expected)
                    try Data("fixture".utf8).write(to: URL(fileURLWithPath: args[4]))
                    return Data()
                }
                return verified
            }
        }
    }

    @Test("A collision before or during import cannot delete another writer's output")
    func outputOwnership() async throws {
        let root = try directory()
        defer { try? FileManager.default.removeItem(at: root) }
        let source = root.appendingPathComponent("other.cap")
        let destination = root.appendingPathComponent("other.wsdb")
        let original = Data("synthetic original".utf8), other = Data("synthetic other writer".utf8)
        try original.write(to: source)
        var calls = 0
        do {
            _ = try await EvidenceFileImport.run(source) { _ in
                calls += 1
                try other.write(to: destination, options: .withoutOverwriting)
                throw NSError(domain: "SyntheticImport", code: 4)
            }
            Issue.record("Expected a competing writer error")
        } catch { #expect((error as NSError).domain == "SyntheticImport") }
        do {
            _ = try await EvidenceFileImport.run(source) { _ in calls += 1; return Data() }
            Issue.record("Expected an existing destination refusal")
        } catch { #expect(error as? EvidenceFileImport.Failure == .outputExists) }
        #expect(calls == 1)
        #expect(try Data(contentsOf: destination) == other)
        #expect(try Data(contentsOf: source) == original)
    }

    @Test("An unverifiable private candidate is removed, never published")
    func incompleteVerification() async throws {
        let root = try directory()
        defer { try? FileManager.default.removeItem(at: root) }
        for (index, response) in ["{}", "not-json", #"{"passed":true,"checks":[]}"#,
            #"{"passed":true,"checks":[{"name":"schema","passed":false,"detail":"no"}]}"#,
            #"{"passed":false,"checks":[{"name":"schema","passed":true,"detail":"ok"}]}"#].enumerated() {
            let source = root.appendingPathComponent("\(index).pcap")
            let destination = root.appendingPathComponent("\(index).wsdb")
            try Data().write(to: source)
            let candidate = Data("synthetic database stand-in".utf8)
            do {
                _ = try await EvidenceFileImport.run(source) { args in
                    if args[1] == "import" { try candidate.write(to: URL(fileURLWithPath: args[4])); return Data() }
                    return Data(response.utf8)
                }
                Issue.record("Incomplete or contradictory checks must fail")
            } catch { #expect(error as? EvidenceFileImport.Failure == .unverified) }
            #expect(!FileManager.default.fileExists(atPath: destination.path))
            #expect(try FileManager.default.contentsOfDirectory(atPath: root.path).allSatisfy { !$0.hasPrefix(".wirescope-import-") })
        }
    }

    @Test("Late competing names and SQLite companions survive without replacement")
    func lateCollision() async throws {
        for suffix in ["", "-shm", "-wal", "-journal"] {
            let root = try directory()
            defer { try? FileManager.default.removeItem(at: root) }
            let source = root.appendingPathComponent("source.cap")
            let destination = root.appendingPathComponent("source.wsdb")
            let foreign = root.appendingPathComponent("source.wsdb" + suffix)
            try Data().write(to: source)
            do {
                _ = try await EvidenceFileImport.run(source) { args in
                    if args[1] == "import" {
                        try Data("private".utf8).write(to: URL(fileURLWithPath: args[4]))
                        return Data()
                    }
                    try Data("foreign".utf8).write(to: foreign, options: .withoutOverwriting)
                    return verified
                }
                Issue.record("Expected collision")
            } catch { #expect(error as? EvidenceFileImport.Failure == .outputExists) }
            #expect(try Data(contentsOf: foreign) == Data("foreign".utf8))
            if !suffix.isEmpty { #expect(!FileManager.default.fileExists(atPath: destination.path)) }
        }
    }

    @Test("Refuses a staged companion, nonregular candidate, or swapped verified inode")
    func invalidStage() async throws {
        for scenario in ["companion", "alias", "replace"] {
            let root = try directory()
            defer { try? FileManager.default.removeItem(at: root) }
            let source = root.appendingPathComponent("file.cap"), target = root.appendingPathComponent("file.wsdb")
            let initial = Data("source".utf8)
            try initial.write(to: source)
            do {
                _ = try await EvidenceFileImport.run(source) { args in
                    if args[1] == "import" {
                        let candidate = URL(fileURLWithPath: args[4])
                        if scenario == "alias" { try FileManager.default.linkItem(at: source, to: candidate) }
                        else { try Data("candidate".utf8).write(to: candidate) }
                        return Data()
                    }
                    let candidate = URL(fileURLWithPath: args[2])
                    if scenario == "companion" { try Data().write(to: URL(fileURLWithPath: candidate.path + "-wal")) }
                    else { try Data("replacement".utf8).write(to: candidate, options: .atomic) }
                    return verified
                }
                Issue.record("Expected refusal")
            } catch { #expect(error is EvidenceFileImport.Failure) }
            #expect(try Data(contentsOf: source) == initial)
            #expect(!FileManager.default.fileExists(atPath: target.path))
        }
    }

    @Test("Dangling public symlinks, source symlinks and source as companion are rejected upfront")
    func strangeNames() async throws {
        let root = try directory()
        defer { try? FileManager.default.removeItem(at: root) }
        let source = root.appendingPathComponent("file.cap")
        try Data().write(to: source)
        let fm = FileManager.default
        var calls = 0
        for suffix in ["", "-journal", "-wal", "-shm"] {
            let link = root.appendingPathComponent("file.wsdb" + suffix)
            try fm.createSymbolicLink(atPath: link.path, withDestinationPath: "absent")
            do { _ = try await EvidenceFileImport.run(source) { _ in calls += 1; return Data() }; Issue.record("Expected collision") }
            catch { #expect(error as? EvidenceFileImport.Failure == .outputExists) }
            #expect(try fm.destinationOfSymbolicLink(atPath: link.path) == "absent")
            try fm.removeItem(at: link)
        }
        let link = root.appendingPathComponent("alias.pcap")
        try fm.createSymbolicLink(at: link, withDestinationURL: source)
        do { _ = try await EvidenceFileImport.run(link) { _ in calls += 1; return Data() }; Issue.record("Expected refusal") }
        catch { #expect(error as? EvidenceFileImport.Failure == .localFile) }
        let occupied = root.appendingPathComponent("alias.wsdb-shm")
        try Data("original".utf8).write(to: occupied)
        do { _ = try await EvidenceFileImport.run(occupied) { _ in calls += 1; return Data() }; Issue.record("Expected refusal") }
        catch { #expect(error as? EvidenceFileImport.Failure == .outputExists) }
        #expect(calls == 0)
    }

    @Test("A replaced selection is not attributed to the old file")
    func replacement() async throws {
        let root = try directory()
        defer { try? FileManager.default.removeItem(at: root) }
        let source = root.appendingPathComponent("file.cap"), target = root.appendingPathComponent("file.wsdb")
        try Data("input".utf8).write(to: source)
        do {
            _ = try await EvidenceFileImport.run(source) { args in
                if args[1] == "import" {
                    try Data("private".utf8).write(to: URL(fileURLWithPath: args[4]))
                    return Data()
                }
                try Data("another".utf8).write(to: source, options: .atomic)
                return verified
            }
            Issue.record("Expected selection replacement to be detected")
        } catch { #expect(error as? EvidenceFileImport.Failure == .unverified) }
        #expect(try Data(contentsOf: source) == Data("another".utf8))
        #expect(!FileManager.default.fileExists(atPath: target.path))
    }

    @Test("Partial packet evidence never guesses size, owner or an unreported zero")
    func evidencePresentation() throws {
        let payload: [String: Any] = ["link_type": "ethernet", "pcap_decode_status": "unknown-future",
            "captured_length": -1, "original_length": 0.5]
        func row(_ type: String, _ source: String, _ metadata: [String: Any]) throws -> TimelineEvent {
            let item: [String: Any] = ["event_id":"fixture", "sequence":1, "timestamp":"2001-01-01T00:00:00Z",
                                       "event_type":type, "source":source, "payload":metadata]
            return try JSONDecoder().decode(TimelineEvent.self, from: JSONSerialization.data(withJSONObject: item))
        }
        let result = try #require(SavedPacketEvidence(try row("packet.observed", "import", payload)))
        #expect(result.capturedBytes == nil && result.reportedBytes == nil && result.truncated == nil)
        #expect(try SavedPacketEvidence(row("packet.observed", "sensor", payload)) == nil)
        #expect(try SavedPacketEvidence(row("http.request", "import", payload)) == nil)
        #expect(try SavedPacketEvidence(row("packet.observed", "import", [:])) == nil)
    }

    @Test("Remote URLs and session files never reach import")
    func invalidSelection() async throws {
        var calls = 0
        for raw in ["https://example.invalid/x.pcap", "file://example.invalid/x.pcap", "file:///synthetic/example.wsdb"] {
            let url = try #require(URL(string: raw))
            do {
                _ = try await EvidenceFileImport.run(url) { _ in calls += 1; return Data() }
                Issue.record("Expected rejection of invalid input")
            } catch { #expect(error as? EvidenceFileImport.Failure == .localFile) }
        }
        #expect(calls == 0)
    }

    @Test("A selected synthetic PCAPNG imports and verifies through the actual offline engine")
    func engineRoundTrip() async throws {
        let root = try directory()
        defer { try? FileManager.default.removeItem(at: root) }
        let source = root.appendingPathComponent("synthetic file.pcapng")
        let hex = "0a0d0d0a1c0000004d3c2b1a01000000ffffffffffffffff1c00000001000000140000000100000040000000140000000600000020000000000000000000000001000000000000000e00000020000000"
        let bytes = Array(hex.utf8)
        let data = Data(try stride(from: 0, to: bytes.count, by: 2).map { offset in
            try #require(UInt8(String(decoding: bytes[offset..<(offset+2)], as: UTF8.self), radix: 16))
        })
        try data.write(to: source)
        var location = URL(fileURLWithPath: #filePath)
        for _ in 0..<4 { location.deleteLastPathComponent() }
        let entry = location.appendingPathComponent("macapp/engine_entry.py")
        let guardCode = """
        import runpy,sys
        def lock(event,args):
            if event in ('socket.__new__','socket.getaddrinfo','subprocess.Popen','os.system'):
                raise PermissionError('synthetic offline test: operation not allowed')
        sys.addaudithook(lock)
        sys.argv=sys.argv[1:]
        runpy.run_path(sys.argv[0],run_name='__main__')
        """
        func engine(_ arguments: [String]) async throws -> Data {
            try await CLIProcessExecution().run(executable: URL(fileURLWithPath: "/usr/bin/python3"),
                 arguments: ["-I","-B","-c",guardCode,entry.path] + arguments,
                 environment: ["HOME":root.path, "LANG":"C", "LC_ALL":"C", "PATH":"/usr/bin:/bin"])
        }
        let result = try await EvidenceFileImport.run(source) { try await engine($0) }
        #expect(try Data(contentsOf: source) == data)
        try FileManager.default.removeItem(at: source)
        let check = try await engine(["session","verify",result.path,"--json"])
        #expect(try JSONDecoder().decode(VerificationResult.self, from: check).passed)
        let timeline = try await engine(["session","timeline",result.path,"--json"])
        let rows = try JSONDecoder().decode([TimelineEvent].self, from: timeline)
        #expect(rows.count == 1)
        let event = try #require(rows.first)
        let packet = try #require(SavedPacketEvidence(event))
        #expect(event.sourceIndex == 1)
        #expect(packet.capturedBytes == 0 && packet.reportedBytes == 14 && packet.truncated == true)
        let invalid = root.appendingPathComponent("invalid.pcapng")
        try Data("not a packet file".utf8).write(to: invalid)
        do {
            _ = try await EvidenceFileImport.run(invalid) { try await engine($0) }
            Issue.record("Malformed input must not create a session")
        } catch { #expect(!(error is EvidenceFileImport.Failure)) }
        #expect(!FileManager.default.fileExists(atPath:root.appendingPathComponent("invalid.wsdb").path))
    }
}
