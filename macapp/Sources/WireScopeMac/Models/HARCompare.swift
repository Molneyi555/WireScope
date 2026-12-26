import Foundation
import Observation

/// Only a minimized comparison of two explicitly selected local HAR archives.
/// No path/URL, header, body, raw source identity or arbitrary output prose is decoded.
struct HARCompareReport: Decodable, Equatable, Sendable {
    enum Status: String, Decodable, Equatable, Sendable { case complete, incomplete }
    enum Method: String, Decodable, Equatable, Sendable {
        case get = "GET", head = "HEAD", post = "POST", put = "PUT", delete = "DELETE",
             patch = "PATCH", options = "OPTIONS", connect = "CONNECT", trace = "TRACE", other = "OTHER"
    }
    enum PhaseKey: String, CaseIterable, Decodable, Equatable, Sendable {
        case blocked, dns, connect, tls, send = "http_send", wait = "http_wait", receive = "http_receive"
    }
    struct Measurement<T: Decodable & Equatable & Sendable>: Decodable, Equatable, Sendable {
        let before: T?
        let after: T?
        let delta: T?
    }
    struct Phases: Decodable, Equatable, Sendable {
        let blocked, dns, connect, tls, httpSend, httpWait, httpReceive: Measurement<Double>
        subscript(_ key: PhaseKey) -> Measurement<Double> {
            switch key {
            case .blocked: blocked
            case .dns: dns
            case .connect: connect
            case .tls: tls
            case .send: httpSend
            case .wait: httpWait
            case .receive: httpReceive
            }
        }
    }
    struct Pair: Decodable, Equatable, Identifiable, Sendable {
        let beforeSourceIndex, afterSourceIndex: Int
        let method: Method
        let beforeStatus, afterStatus: Int?
        let beforeRedirect, afterRedirect: Bool
        let durationMs: Measurement<Double>
        let phaseMs: Phases
        let pairedPhases: Int
        let largestObservedIncrease: [PhaseKey]
        var id: Int { beforeSourceIndex }
    }
    struct Summary: Decodable, Equatable, Sendable {
        let requests: Measurement<Int>
        let transferBytes: Measurement<Int64>
        let pageSpanMs, navigationOnloadMs: Measurement<Double>
        let httpErrors, cached: Measurement<Int>
    }

    let schemaVersion: Int
    let source: String
    let status: Status
    let matchBasis: String
    let beforeRequests, afterRequests, matchedPairs: Int
    let ambiguousBefore, ambiguousAfter, onlyBefore, onlyAfter, unmatchableBefore, unmatchableAfter: Int
    let pairLimit, omittedPairs: Int
    let pairs: [Pair]
    let summary: Summary

    static func decode(_ data: Data) throws -> Self {
        guard (1...2_097_152).contains(data.count) else { throw HARReviewFailure.invalidOutput }
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        let r: Self
        do { r = try decoder.decode(Self.self, from: data) }
        catch { throw HARReviewFailure.invalidOutput }
        let count = [r.beforeRequests, r.afterRequests, r.matchedPairs, r.ambiguousBefore, r.ambiguousAfter,
                     r.onlyBefore, r.onlyAfter, r.unmatchableBefore, r.unmatchableAfter, r.omittedPairs]
        guard r.schemaVersion == 1, r.source == "selected-local-har-comparison",
              r.matchBasis == "unique-exact-source-method-url",
              count.allSatisfy({ (0...20_000).contains($0) }),
              r.beforeRequests == r.matchedPairs + r.ambiguousBefore + r.onlyBefore + r.unmatchableBefore,
              r.afterRequests == r.matchedPairs + r.ambiguousAfter + r.onlyAfter + r.unmatchableAfter,
              r.pairLimit == 100, r.pairs.count == min(r.pairLimit,r.matchedPairs),
              r.omittedPairs == r.matchedPairs - r.pairs.count,
              Set(r.pairs.map(\.beforeSourceIndex)).count == r.pairs.count,
              Set(r.pairs.map(\.afterSourceIndex)).count == r.pairs.count,
              r.summary.requests.before == r.beforeRequests, r.summary.requests.after == r.afterRequests,
              r.summary.requests.delta == r.afterRequests - r.beforeRequests
              else { throw HARReviewFailure.invalidOutput }

        func validCount(_ m: Measurement<Int>) -> Bool {
            guard let before = m.before, let after = m.after,
                  (0...r.beforeRequests).contains(before), (0...r.afterRequests).contains(after)
            else { return false }
            return m.delta == after - before
        }
        func validBytes(_ m: Measurement<Int64>) -> Bool {
            guard m.before.map({ $0 >= 0 }) ?? true, m.after.map({ $0 >= 0 }) ?? true else { return false }
            if let a = m.before, let b = m.after { return m.delta == b - a }
            return m.delta == nil
        }
        func validMS(_ m: Measurement<Double>) -> Bool {
            func point(_ value: Double?) -> Bool { value.map { $0.isFinite && (0...1e15).contains($0) } ?? true }
            guard point(m.before), point(m.after) else { return false }
            if let a = m.before, let b = m.after {
                guard let delta = m.delta, delta.isFinite, abs(delta) <= 1e15 else { return false }
                // The analyzer rounds deltas to hundredths. Use only a bounded
                // rounding tolerance, including floating-point resolution at large values.
                return abs(delta - (b-a)) <= max(0.0051, max(a.ulp,b.ulp)*4)
            }
            return m.delta == nil
        }
        func validStatus(_ value: Int?) -> Bool { value.map { (100...599).contains($0) } ?? true }
        func validPair(_ pair: Pair) -> Bool {
            guard (1...max(1,r.beforeRequests)).contains(pair.beforeSourceIndex),
                  (1...max(1,r.afterRequests)).contains(pair.afterSourceIndex),
                  validStatus(pair.beforeStatus), validStatus(pair.afterStatus),
                  validMS(pair.durationMs),
                  PhaseKey.allCases.allSatisfy({ validMS(pair.phaseMs[$0]) })
            else { return false }
            let paired = PhaseKey.allCases.filter { pair.phaseMs[$0].delta != nil }
            let positive = paired.filter { (pair.phaseMs[$0].delta ?? 0) > 0 }
            let largest = positive.compactMap { pair.phaseMs[$0].delta }.max()
            let expected = positive.filter { pair.phaseMs[$0].delta == largest }
            return pair.pairedPhases == paired.count &&
                pair.largestObservedIncrease.count == expected.count &&
                Set(pair.largestObservedIncrease) == Set(expected)
        }
        guard validCount(r.summary.httpErrors), validCount(r.summary.cached),
              validBytes(r.summary.transferBytes), validMS(r.summary.pageSpanMs), validMS(r.summary.navigationOnloadMs),
              r.pairs.allSatisfy(validPair) else { throw HARReviewFailure.invalidOutput }
        // The engine reports complete only when all source identities pair
        // uniquely and both archives have core measured span/transfer plus
        // duration, waiting and status for every request. We can verify those
        // essential fields in every displayed pair; omitted pairs remain the
        // engine's responsibility. DNS/TLS/navigation/cache markers are optional.
        if r.status == .complete {
            guard r.matchedPairs > 0, r.beforeRequests == r.matchedPairs, r.afterRequests == r.matchedPairs,
                  r.summary.transferBytes.delta != nil, r.summary.pageSpanMs.delta != nil,
                  r.pairs.allSatisfy({ pair in
                      pair.beforeStatus != nil && pair.afterStatus != nil &&
                      pair.durationMs.delta != nil && pair.phaseMs.httpWait.delta != nil
                  }) else { throw HARReviewFailure.invalidOutput }
        }
        return r
    }
}

enum HARCompareRole: String, CaseIterable, Identifiable {
    case baseline, candidate
    var id: Self { self }
}

struct HARCompareService: Sendable {
    let invoke: @Sendable ([String]) async throws -> Data
    static let bundled = Self(invoke: { args in
        let engine = try WireScopeCLI.resolveExecutable(allowDeveloperOverride:false)
        return try await CLIProcessExecution().run(executable:engine, arguments:args,
            environment:["LANG":"C","LC_ALL":"C","PYTHONUNBUFFERED":"1"],
            limits:.init(timeout:120,stdoutBytes:2_097_152,stderrBytes:65_536))
    })

    static func allowed(_ url: URL) -> Bool {
        url.isFileURL && url.path.hasPrefix("/") && !url.hasDirectoryPath && url.pathExtension.lowercased() == "har"
    }
    func compare(_ baseline: URL, _ candidate: URL) async throws -> HARCompareReport {
        guard Self.allowed(baseline), Self.allowed(candidate), baseline.path != candidate.path else {
            throw HARReviewFailure.selectHAR
        }
        let a = baseline.startAccessingSecurityScopedResource()
        defer { if a { baseline.stopAccessingSecurityScopedResource() } }
        let b = candidate.startAccessingSecurityScopedResource()
        defer { if b { candidate.stopAccessingSecurityScopedResource() } }
        let bytes: Data
        do {
            try Task.checkCancellation()
            // Do not standardize, resolve symlinks, open folders, or shell-quote:
            // the bundled engine enforces path safety and receives two arguments.
            bytes = try await invoke(["review-compare",baseline.path,candidate.path])
            try Task.checkCancellation()
        } catch is CancellationError { throw CancellationError() }
        catch WireScopeCLIError.executableNotFound { throw HARReviewFailure.engineMissing }
        catch CLIProcessExecution.Failure.timedOut { throw HARReviewFailure.timedOut }
        catch CLIProcessExecution.Failure.outputLimit { throw HARReviewFailure.invalidOutput }
        catch { throw HARReviewFailure.cannotReview }
        return try HARCompareReport.decode(bytes)
    }
}

@MainActor
@Observable
final class HARCompareController {
    enum State: Equatable {
        case idle, processing, result(HARCompareReport), failed(HARReviewFailure)
    }
    private(set) var state: State = .idle
    private var baseline: URL?
    private var candidate: URL?
    @ObservationIgnored private var currentTask: Task<Void,Never>?
    @ObservationIgnored private var generation = UUID()
    private let service: HARCompareService

    init(service: HARCompareService = .bundled) { self.service = service }
    func selected(_ role: HARCompareRole) -> Bool { role == .baseline ? baseline != nil : candidate != nil }
    func selectedName(_ role: HARCompareRole) -> String? {
        // Only displayed when the user explicitly reveals local file names.
        (role == .baseline ? baseline : candidate)?.lastPathComponent
    }
    var sameSelection: Bool { baseline != nil && baseline?.path == candidate?.path }
    var canCompare: Bool { baseline != nil && candidate != nil && !sameSelection && state != .processing }

    func choose(_ url: URL, role: HARCompareRole) {
        cancel()
        guard HARCompareService.allowed(url) else {
            if role == .baseline { baseline = nil } else { candidate = nil }
            state = .failed(.selectHAR)
            return
        }
        if role == .baseline { baseline = url } else { candidate = url }
    }
    func remove(_ role: HARCompareRole) {
        cancel()
        if role == .baseline { baseline = nil } else { candidate = nil }
    }
    func swap() {
        cancel()
        let oldBaseline = baseline
        baseline = candidate
        candidate = oldBaseline
    }
    func pickerFailed() {
        cancel()
        state = .failed(.selectHAR)
    }

    @discardableResult
    func compare() -> Task<Void,Never>? {
        guard canCompare, let baseline, let candidate else { return nil }
        let ticket = UUID()
        generation = ticket
        state = .processing
        let service = self.service
        let task = Task { [weak self] in
            let outcome: State
            do { outcome = .result(try await service.compare(baseline,candidate)) }
            catch is CancellationError { return }
            catch let failure as HARReviewFailure { outcome = .failed(failure) }
            catch { outcome = .failed(.cannotReview) }
            guard !Task.isCancelled, let self, self.generation == ticket else { return }
            self.state = outcome
            self.currentTask = nil
        }
        currentTask = task
        return task
    }

    func cancel() {
        currentTask?.cancel()
        currentTask = nil
        generation = UUID()
        state = .idle
    }
    func clear() {
        cancel()
        baseline = nil
        candidate = nil
    }
}
