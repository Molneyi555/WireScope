import Testing
import Foundation
import Network
@testable import WireScopeDiagnostics

@Test func normalizesAddressesWithoutLeakingCredentials() {
    #expect(TargetInput.httpsURL(" example.com ")?.absoluteString == "https://example.com")
    #expect(TargetInput.httpsURL("https://example.com:8443/health")?.port == 8443)
    for invalid in ["", "http://example.com", "https://user:secret@example.com", "https://example.com?token=x", "https://example.com#secret", "hello world", "https://example.com:0", "https://example.com:65536"] {
        #expect(TargetInput.httpsURL(invalid) == nil)
    }
    #expect(TargetInput.host("example.com") == "example.com")
    #expect(TargetInput.host("https://example.com/path") == nil)
    #expect(TargetInput.host("example.com:443") == nil)
    #expect(TargetInput.host("::::") == nil)
    #expect(TargetInput.host("2001:db8::1") == "2001:db8::1")
}

@Test func subnetBoundariesAndPointToPointRanges() throws {
    let ordinary = try #require(IPv4Subnet("192.168.1.10/24"))
    #expect(IPv4Subnet.format(ordinary.network) == "192.168.1.0")
    #expect(IPv4Subnet.format(ordinary.broadcast) == "192.168.1.255")
    #expect(ordinary.hostCount == 254)
    let all = try #require(IPv4Subnet("10.0.0.1/0"))
    #expect(all.hostCount == 4_294_967_294)
    #expect(all.mask == 0)
    let link = try #require(IPv4Subnet("10.0.0.1/31"))
    #expect(link.hostCount == 2)
    #expect(IPv4Subnet.format(link.firstHost) == "10.0.0.0")
    #expect(IPv4Subnet.format(link.lastHost) == "10.0.0.1")
    let single = try #require(IPv4Subnet("255.255.255.255/32"))
    #expect(single.hostCount == 1)
    #expect(single.firstHost == single.lastHost)
    for input in ["1.2.3.256/24", "1.2.3/24", "1.2.3.4/33", "1.2.3.4/-1", "1.2.3.4", "1..3.4/24", "1.2.3.4/24/1"] {
        #expect(IPv4Subnet(input) == nil)
    }
}

@Test func failedConnectionsDoNotDistortLatency() {
    let samples = [DiagnosticSample(number: 1, milliseconds: 10, error: nil), DiagnosticSample(number: 2, milliseconds: nil, error: "timeout"), DiagnosticSample(number: 3, milliseconds: 30, error: nil)]
    let statistics = SampleStatistics(samples: samples)
    #expect(statistics.mean == 20)
    #expect(statistics.spread == 20)
    #expect(statistics.failures == 1)
    #expect(SampleStatistics(samples: []).mean == nil)
    #expect(SampleStatistics(samples: [samples[1]]).spread == nil)
}

@Test func recordRoundTripPreservesFailures() throws {
    let record = DiagnosticRecord(tool: .stability, target: "localhost:443", values: [], samples: [.init(number: 1, milliseconds: nil, error: "refused")], succeeded: false, advice: "Retry")
    let copy = try JSONDecoder().decode(DiagnosticRecord.self, from: JSONEncoder().encode(record))
    #expect(copy.id == record.id)
    #expect(!copy.succeeded)
    #expect(copy.report.contains("refused"))
}

@Test func cancellationBeforeStartCompletes() async {
    let task = Task { () -> Bool in
        do { _ = try await TCPCheck().run(host: "192.0.2.1", port: 443, timeout: 0.2); return false }
        catch { return error is CancellationError }
    }
    task.cancel()
    #expect(await task.value)
    let dns = Task { () -> Bool in
        do { _ = try await DNSQuery().run(host: "example.invalid", ipv6: false, timeout: 0.2); return false }
        catch { return error is CancellationError }
    }
    dns.cancel()
    #expect(await dns.value)
}

@Test func tcpConnectsToLocalListener() async throws {
    let listener = try NWListener(using: .tcp, on: .any)
    listener.newConnectionHandler = { connection in connection.cancel() }
    let port: UInt16 = try await withCheckedThrowingContinuation { continuation in
        listener.stateUpdateHandler = { state in
            switch state {
            case .ready:
                listener.stateUpdateHandler = nil
                continuation.resume(returning: listener.port!.rawValue)
            case .failed(let error):
                listener.stateUpdateHandler = nil
                continuation.resume(throwing: error)
            default: break
            }
        }
        listener.start(queue: DispatchQueue(label: "WireScope.TestListener"))
    }
    defer { listener.cancel() }
    let duration = try await TCPCheck().run(host: "127.0.0.1", port: port)
    #expect(duration >= 0)
}

@Test func dnsMissingNameFinishesWithoutAnAddress() async {
    do {
        let addresses = try await DNSQuery().run(host: "wirescope-missing.invalid", ipv6: false, timeout: 0.3)
        #expect(addresses.isEmpty)
    } catch { #expect(!(error is CancellationError)) }
}

@Test func inconsistentOrOutOfRangeMeasurementsAreNotSuccessfulLatency() {
    let bad = [
        DiagnosticSample(number: 1, milliseconds: 3, error: "timeout"),
        DiagnosticSample(number: 2, milliseconds: -1, error: nil),
        DiagnosticSample(number: 3, milliseconds: .nan, error: nil),
        DiagnosticSample(number: 4, milliseconds: .infinity, error: nil),
        DiagnosticSample(number: 5, milliseconds: 1e100, error: nil)
    ]
    let valid = DiagnosticSample(number: 6, milliseconds: 21.75, error: nil)
    let stats = SampleStatistics(samples: bad + [valid])
    #expect(stats.durations == [21.75])
    #expect(stats.failures == 5)
    #expect(stats.spread == nil)
    // Keep the red run non-crashing: only feed malformed numbers to the
    // renderer once the filter itself is known to reject them.
    guard stats.durations == [21.75] else { return }
    let record = DiagnosticRecord(tool: .stability, target: "fixture.invalid",
        values: [], samples: bad + [valid], succeeded: false, advice: "Review")
    #expect(record.report.contains("#1: timeout"))
    #expect(record.report.contains("#6: 21 мс"))
    #expect(record.report.components(separatedBy: "Нет ответа").count - 1 == 4)
}
