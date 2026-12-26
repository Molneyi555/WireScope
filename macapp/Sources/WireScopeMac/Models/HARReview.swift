import Foundation
import Observation

/// An engine-generated projection, not a loaded HAR. The view never receives the
/// input path, URL, header, response body, cookies or source hostnames.
struct HARReviewReport: Decodable, Equatable, Sendable {
    let schemaVersion: Int
    let source: String
    enum Status: String, Decodable, Equatable, Sendable { case complete, incomplete }
    let status: Status
    struct Summary: Decodable, Equatable, Sendable {
        let requests: Int
        let domains: Int?
        let transferBytes: Int64?
        let pageSpanMs: Double?
        let navigationOnloadMs: Double?
        let httpErrors: Int?
        let cached: Int?
        let duplicateRequests: Int?
    }
    struct Request: Decodable, Equatable, Identifiable, Sendable {
        let id: String
        let domain: String?
        let resourceType: String?
        let offsetMs: Double?
        let durationMs: Double?
        let waitingMs: Double?
        let status: Int?
        let transferBytes: Int64?
        let fromCache: Bool?
        let failed: Bool?

        /// Never display a string from the input merely because it was in a
        /// supposedly redacted report. Only generated host aliases and categories.
        var displayHost: String? {
            guard let domain, domain.hasPrefix("Host "),
                  let number = Int(domain.dropFirst(5)), (1...1_000_000).contains(number),
                  domain == "Host \(number)" else { return nil }
            return domain
        }
        var displayResourceType: String? {
            guard let resourceType else { return nil }
            let safe = ["document", "stylesheet", "script", "image", "font", "fetch", "xhr",
                        "media", "data", "other"]
            let lower = resourceType.lowercased()
            return safe.contains(lower) ? lower : nil
        }
    }
    // Deliberately do not decode strings from findings or limitations. The
    // privacy UI presents static, localized explanations, never engine prose.
    private struct OpaqueFinding: Decodable, Equatable, Sendable {
        init(from decoder: Decoder) throws {
            _ = try decoder.container(keyedBy: StubKey.self)
        }
        enum StubKey: String, CodingKey { case code }
    }
    let summary: Summary
    let requests: [Request]
    let slowestRequest: Request?
    let truncated: Bool
    let totalRequests: Int
    private let findings: [OpaqueFinding]?
    var findingCount: Int? { findings?.count }

    var hasPartialCoverage: Bool { status == .incomplete || summary.requests != totalRequests }
    var hasLimitedList: Bool { truncated || requests.count < summary.requests }

    struct VisibleCoverage: Equatable {
        let shown, measuredTransfers, recordedStatuses, cacheMarkers: Int
    }

    /// The denominator is only the bounded list the user can inspect, not the
    /// entire archive or the separately projected slowest request.
    var visibleCoverage: VisibleCoverage {
        VisibleCoverage(shown: requests.count,
                       measuredTransfers: requests.filter { $0.transferBytes != nil }.count,
                       recordedStatuses: requests.filter { $0.status != nil }.count,
                       cacheMarkers: requests.filter { $0.fromCache != nil }.count)
    }

    /// Counts in this schema describe recorded markers, not inferred misses
    /// or failures. Validate exact totals if every decoded row is visible;
    /// otherwise only reject totals impossible under every unseen suffix.
    private func hasConsistentTotals() -> Bool {
        var observed = requests
        if let longest = slowestRequest, !observed.contains(where: { $0.id == longest.id }) {
            observed.append(longest)
        }
        let unseen = summary.requests - observed.count
        guard unseen >= 0 else { return false }
        func fits(_ total: Int?, _ known: Int) -> Bool {
            total.map { (known...known + unseen).contains($0) } ?? true
        }
        guard fits(summary.httpErrors, observed.filter { ($0.status ?? 0) >= 400 }.count),
              fits(summary.cached, observed.filter { $0.fromCache == true }.count),
              fits(summary.domains, Set(observed.compactMap(\.domain)).count) else { return false }

        guard let total = summary.transferBytes else { return true }
        guard !observed.isEmpty else { return false }
        var subtotal: Int64 = 0
        for row in observed {
            guard let size = row.transferBytes else { return false }
            let (next, overflow) = subtotal.addingReportingOverflow(size)
            guard !overflow, next <= total else { return false }
            subtotal = next
        }
        return unseen > 0 || subtotal == total
    }

    static func decode(_ data: Data) throws -> Self {
        guard (1...2_097_152).contains(data.count) else { throw HARReviewFailure.invalidOutput }
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        let report: Self
        do { report = try decoder.decode(Self.self, from: data) }
        catch { throw HARReviewFailure.invalidOutput }
        let summary = report.summary
        func validCount(_ value: Int?) -> Bool { value.map { (0...summary.requests).contains($0) } ?? true }
        func validMs(_ value: Double?) -> Bool { value.map { $0.isFinite && (0...1e15).contains($0) } ?? true }
        func validBytes(_ value: Int64?) -> Bool { value.map { $0 >= 0 } ?? true }
        func validRequest(_ row: Request) -> Bool {
            guard row.id.hasPrefix("Request "), let number = Int(row.id.dropFirst(8)),
                  (1...max(1,summary.requests)).contains(number), row.id == "Request \(number)" else { return false }
            return
                (row.domain == nil || row.displayHost != nil) &&
                validMs(row.offsetMs) && validMs(row.durationMs) && validMs(row.waitingMs) &&
                validBytes(row.transferBytes) && (row.status.map { (100...599).contains($0) } ?? true)
        }

        guard report.schemaVersion == 1, report.source == "selected-local-har",
              (0...20_000).contains(report.totalRequests),
              (0...report.totalRequests).contains(summary.requests),
              validCount(summary.domains), validCount(summary.httpErrors), validCount(summary.cached),
              validCount(summary.duplicateRequests), validBytes(summary.transferBytes),
              validMs(summary.pageSpanMs), validMs(summary.navigationOnloadMs),
              report.requests.count <= summary.requests, report.requests.count <= 200,
              report.findingCount.map({ $0 <= 12 }) ?? true,
              Set(report.requests.map(\.id)).count == report.requests.count,
              report.requests.allSatisfy(validRequest),
              report.truncated == (report.requests.count < summary.requests) else { throw HARReviewFailure.invalidOutput }

        if let slowest = report.slowestRequest {
            guard summary.requests > 0, validRequest(slowest),
                  let duration = slowest.durationMs,
                  report.requests.allSatisfy({ ($0.durationMs ?? 0) <= duration + 0.000001 }),
                  report.requests.first(where: { $0.id == slowest.id }).map({ $0 == slowest }) ?? true
            else { throw HARReviewFailure.invalidOutput }
        } else if report.requests.contains(where: { $0.durationMs != nil }) {
            throw HARReviewFailure.invalidOutput
        }
        guard report.hasConsistentTotals() else { throw HARReviewFailure.invalidOutput }
        if report.status == .complete {
            // Complete means the engine measured every essential field. For
            // bounded display we independently verify all shown rows and the
            // longest request (which may be outside the first 200 rows).
            // Navigation onLoad and cache indicators may remain unknown.
            func coreMeasured(_ row: Request) -> Bool {
                row.offsetMs != nil && row.durationMs != nil && row.waitingMs != nil &&
                    row.status != nil && row.transferBytes != nil
            }
            guard summary.requests > 0, summary.requests == report.totalRequests,
                  summary.pageSpanMs != nil, summary.transferBytes != nil,
                  report.requests.count == min(200, summary.requests),
                  report.requests.allSatisfy(coreMeasured),
                  let longest = report.slowestRequest, coreMeasured(longest)
            else { throw HARReviewFailure.invalidOutput }
        }
        return report
    }
}

enum HARReviewFailure: Error, Equatable, Sendable {
    case selectHAR, engineMissing, cannotReview, timedOut, invalidOutput
}

struct HARReviewService: Sendable {
    let invoke: @Sendable ([String]) async throws -> Data
    static let bundled = Self(invoke: { args in
        let engine = try WireScopeCLI.resolveExecutable(allowDeveloperOverride: false)
        return try await CLIProcessExecution().run(executable: engine, arguments: args,
            environment: ["LANG":"C", "LC_ALL":"C", "PYTHONUNBUFFERED":"1"],
            limits: .init(timeout:120,stdoutBytes:2_097_152,stderrBytes:65_536))
    })

    func review(_ url: URL) async throws -> HARReviewReport {
        guard url.isFileURL, url.path.hasPrefix("/"), !url.hasDirectoryPath,
              url.pathExtension.lowercased() == "har" else { throw HARReviewFailure.selectHAR }
        let acquired = url.startAccessingSecurityScopedResource()
        defer { if acquired { url.stopAccessingSecurityScopedResource() } }
        let bytes: Data
        do {
            try Task.checkCancellation()
            // One argument is the absolute selected path, never a shell or glob.
            // There is no collector command, external engine override or fallback.
            bytes = try await invoke(["review-har", url.path])
            try Task.checkCancellation()
        } catch is CancellationError { throw CancellationError() }
        catch WireScopeCLIError.executableNotFound { throw HARReviewFailure.engineMissing }
        catch CLIProcessExecution.Failure.timedOut { throw HARReviewFailure.timedOut }
        catch CLIProcessExecution.Failure.outputLimit { throw HARReviewFailure.invalidOutput }
        catch { throw HARReviewFailure.cannotReview } // never render stderr/selected paths
        return try HARReviewReport.decode(bytes)
    }
}

/// A cancelled or superseded selection can never publish stale results.
@MainActor
@Observable
final class HARReviewController {
    enum Phase: Equatable {
        case idle, processing, result(HARReviewReport), failed(HARReviewFailure)
    }
    private(set) var phase: Phase = .idle
    @ObservationIgnored private var currentTask: Task<Void, Never>?
    @ObservationIgnored private var generation = UUID()
    private let service: HARReviewService

    init(service: HARReviewService = .bundled) { self.service = service }

    @discardableResult
    func choose(_ url: URL) -> Task<Void, Never> {
        currentTask?.cancel()
        let currentID = UUID()
        generation = currentID
        phase = .processing
        let service = self.service
        let task = Task { [weak self] in
            let outcome: Phase
            do {
                outcome = .result(try await service.review(url))
            } catch is CancellationError {
                return
            } catch let failure as HARReviewFailure {
                outcome = .failed(failure)
            } catch {
                outcome = .failed(.cannotReview)
            }
            guard !Task.isCancelled, let self, self.generation == currentID else { return }
            self.phase = outcome
            self.currentTask = nil
        }
        currentTask = task
        return task
    }

    func cancel() {
        currentTask?.cancel()
        currentTask = nil
        generation = UUID()
        phase = .idle
    }
    func pickerFailed() {
        cancel()
        phase = .failed(.selectHAR)
    }
}
