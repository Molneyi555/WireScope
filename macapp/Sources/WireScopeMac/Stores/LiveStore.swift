import Foundation
import Observation

/// Substitutable process boundary: lifecycle tests never start a collector.
@MainActor
protocol LiveEngineControlling: AnyObject {
    func start(arguments: [String], onRecord: @escaping (Data) -> Void,
               onDiagnostic: @escaping (String) -> Void, onFailure: @escaping (Error) -> Void) throws
    func stop()
}
extension EngineProcess: LiveEngineControlling {}

@MainActor
@Observable
final class LiveStore {
    private(set) var snapshots: [LiveSnapshot] = []
    private(set) var events: [LiveEventEnvelope] = []
    private(set) var rawRecords: [Data] = []
    private(set) var sensorErrors: [LiveWarning] = []
    private(set) var isRunning = false
    private(set) var engineVersion = ""
    private(set) var lastHeartbeat: Date?
    private(set) var isViewPaused = false
    private(set) var activeWindowCount = 0
    private(set) var lastEngineDiagnostic: String?
    private(set) var rawHistoryWasTruncated = false
    var errorMessage: String?

    private let engine: any LiveEngineControlling
    private let configuredInterval: () -> Double
    private let decoder = JSONDecoder()
    @ObservationIgnored private var watchlistCache = WatchlistEvaluationCache()
    private var snapshotDates: [Date] = []
    private var eventDates: [Date] = []
    private var rawRecordDates: [Date] = []
    private var rawRecordBytes = 0
    private let maximumFrames = 600
    private let maximumEvents = 500
    private let maximumRawBytes: Int
    private let retentionSeconds: TimeInterval = 15 * 60
    private var pausedSnapshot: LiveSnapshot?
    private var pausedChange: LiveChangeSummary?
    private var manualRunRequested = false

    init(rawRecordByteLimit: Int = 32 * 1_024 * 1_024,
         engine: any LiveEngineControlling = EngineProcess(),
         configuredInterval: @escaping () -> Double = { UserDefaults.standard.double(forKey: "liveInterval") }) {
        self.engine = engine
        self.configuredInterval = configuredInterval
        maximumRawBytes = max(1_024, rawRecordByteLimit)
    }

    var latest: LiveSnapshot? { isViewPaused ? pausedSnapshot : snapshots.last }
    var latestChange: LiveChangeSummary? {
        if isViewPaused { return pausedChange }
        guard snapshots.count >= 2 else { return nil }
        let previous = snapshots[snapshots.count - 2]
        let current = snapshots[snapshots.count - 1]
        return LiveChangeSummary.make(previous: previous, current: current)
    }
    var networkStatus: String { latest?.status ?? (isRunning ? "checking" : "stopped") }
    var warningCount: Int { (latest?.warnings.count ?? 0) + sensorErrors.count }

    /// No collector or configuration reads beyond the existing displayed snapshot
    /// and presentation language. Destroy the cache with the live frame/clear.
    func evaluateWatchlist(_ rules: [WatchlistRule]) -> WatchlistEvaluation {
        let groups = latest?.connectionGroups ?? []
        return watchlistCache.evaluate(groups: groups, rules: rules,
            localActivity: AppLocalization.string("Local activity"), locale: .current)
    }

    func acquireWindow() {
        activeWindowCount += 1
        startEngineIfNeeded()
    }

    func releaseWindow() {
        activeWindowCount = max(0, activeWindowCount - 1)
        if activeWindowCount == 0 && !manualRunRequested {
            stopEngine()
        }
    }

    func start(interval: Double? = nil) {
        manualRunRequested = true
        startEngineIfNeeded(interval: interval)
    }

    private func startEngineIfNeeded(interval: Double? = nil) {
        guard !isRunning else { return }
        errorMessage = nil
        let storedInterval = configuredInterval()
        let cadence = max(0.5, min(10, interval ?? (storedInterval == 0 ? 1.5 : storedInterval)))
        do {
            try engine.start(
                arguments: [
                    "live", "--json-stream", "--interval", String(cadence),
                    "--max-connections", "500", "--max-events", "500",
                    "--max-frame-bytes", "1048576"
                ],
                onRecord: { [weak self] data in self?.consume(data) },
                onDiagnostic: { [weak self] message in
                    self?.lastEngineDiagnostic = String(message.suffix(2_048))
                },
                onFailure: { [weak self] error in
                    self?.errorMessage = error.localizedDescription
                    self?.isRunning = false
                }
            )
            isRunning = true
        } catch {
            errorMessage = error.localizedDescription
            isRunning = false
        }
    }

    func stop() {
        manualRunRequested = false
        stopEngine()
    }

    private func stopEngine() {
        engine.stop()
        isRunning = false
    }

    func toggleViewPause() {
        watchlistCache = WatchlistEvaluationCache()
        if isViewPaused {
            pausedChange = nil
            pausedSnapshot = nil
            isViewPaused = false
        } else {
            pausedChange = latestChange
            pausedSnapshot = snapshots.last
            isViewPaused = true
        }
    }

    func clear() {
        watchlistCache = WatchlistEvaluationCache()
        snapshots.removeAll(keepingCapacity: true)
        snapshotDates.removeAll(keepingCapacity: true)
        events.removeAll(keepingCapacity: true)
        eventDates.removeAll(keepingCapacity: true)
        rawRecords.removeAll(keepingCapacity: true)
        rawRecordDates.removeAll(keepingCapacity: true)
        rawRecordBytes = 0
        rawHistoryWasTruncated = false
        sensorErrors.removeAll(keepingCapacity: true)
        pausedChange = nil
        pausedSnapshot = nil
        isViewPaused = false
    }

    func eventEnvelopesForSaving() throws -> [Data] {
        try rawRecords.compactMap { record in
            guard let object = try JSONSerialization.jsonObject(with: record) as? [String: Any] else { return nil }
            if let event = object["event"] as? [String: Any] {
                return try JSONSerialization.data(withJSONObject: event, options: [.sortedKeys])
            }
            guard object["kind"] as? String == "snapshot" else { return nil }
            var payload = object
            payload.removeValue(forKey: "schema_version")
            payload.removeValue(forKey: "kind")
            let sequence = object["sequence"] as? Int ?? 0
            let timestamp = object["timestamp"] as? String ?? ISO8601DateFormatter().string(from: Date())
            let envelope: [String: Any] = [
                "schema_version": 2,
                "event_id": "evt_live_snapshot_\(sequence)",
                "session_id": "ses_live_saved",
                "timestamp": timestamp,
                "source": "live-monitor",
                "event_type": "live.snapshot",
                "severity": "info",
                "payload": payload
            ]
            return try JSONSerialization.data(withJSONObject: envelope, options: [.sortedKeys])
        }
    }

    func ingestForTesting(_ data: Data) { consume(data) }

    private func consume(_ data: Data) {
        do {
            let header = try decoder.decode(LiveWireRecord.self, from: data)
            guard header.schemaVersion == 1 else {
                throw EngineProcessError.malformedFrame("unsupported schema \(header.schemaVersion)")
            }
            switch header.kind {
            case "hello":
                isRunning = true
                if let object = try JSONSerialization.jsonObject(with: data) as? [String: Any] {
                    engineVersion = object["engine_version"] as? String ?? ""
                }
            case "snapshot":
                let previous = snapshots.last
                let snapshot = try decoder.decode(LiveSnapshot.self, from: data)
                if !isViewPaused { watchlistCache = WatchlistEvaluationCache() }
                snapshots.append(snapshot)
                snapshotDates.append(Self.date(header.timestamp) ?? Date())
                appendRaw(data, timestamp: header.timestamp)
                notifyIfNeeded(previous: previous, current: snapshot)
            case "event":
                if let event = header.event {
                    events.append(event)
                    eventDates.append(Self.date(header.timestamp) ?? Date())
                    appendRaw(data, timestamp: header.timestamp)
                }
            case "sensor_error":
                if let object = try JSONSerialization.jsonObject(with: data) as? [String: Any] {
                    sensorErrors.append(LiveWarning(
                        code: object["code"] as? String ?? "sensor_error",
                        message: object["message"] as? String ?? "Sensor unavailable"
                    ))
                }
            case "heartbeat":
                lastHeartbeat = Date()
            case "end":
                isRunning = false
            default:
                break
            }
            trim()
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    private func trim() {
        let cutoff = Date().addingTimeInterval(-retentionSeconds)
        Self.trimRetained(
            &snapshots,
            dates: &snapshotDates,
            maximumCount: maximumFrames,
            cutoff: cutoff
        )
        Self.trimRetained(
            &events,
            dates: &eventDates,
            maximumCount: maximumEvents,
            cutoff: cutoff
        )
        if rawRecords.count > maximumFrames + maximumEvents {
            let overflow = rawRecords.count - maximumFrames - maximumEvents
            rawRecordBytes -= rawRecords.prefix(overflow).reduce(0) { $0 + $1.count }
            rawRecords.removeFirst(overflow)
            rawRecordDates.removeFirst(overflow)
            rawHistoryWasTruncated = true
        }
        if let firstRetained = rawRecordDates.firstIndex(where: { $0 >= cutoff }), firstRetained > 0 {
            rawRecordBytes -= rawRecords.prefix(firstRetained).reduce(0) { $0 + $1.count }
            rawRecords.removeFirst(firstRetained)
            rawRecordDates.removeFirst(firstRetained)
        } else if !rawRecordDates.isEmpty && rawRecordDates.allSatisfy({ $0 < cutoff }) {
            rawRecords.removeAll(keepingCapacity: true)
            rawRecordDates.removeAll(keepingCapacity: true)
            rawRecordBytes = 0
        }
        if rawRecordBytes > maximumRawBytes {
            var removeCount = 0
            var removedBytes = 0
            while removeCount < rawRecords.count,
                  rawRecordBytes - removedBytes > maximumRawBytes {
                removedBytes += rawRecords[removeCount].count
                removeCount += 1
            }
            if removeCount > 0 {
                rawRecords.removeFirst(removeCount)
                rawRecordDates.removeFirst(removeCount)
                rawRecordBytes -= removedBytes
                rawHistoryWasTruncated = true
            }
        }
        if !isViewPaused && snapshots.isEmpty { watchlistCache = WatchlistEvaluationCache() }
        if sensorErrors.count > 100 { sensorErrors.removeFirst(sensorErrors.count - 100) }
    }

    private func appendRaw(_ data: Data, timestamp: String) {
        rawRecords.append(data)
        rawRecordDates.append(Self.date(timestamp) ?? Date())
        rawRecordBytes += data.count
    }

    private func notifyIfNeeded(previous: LiveSnapshot?, current: LiveSnapshot) {
        if let previous, previous.status != current.status {
            let title = current.status == "offline" ? AppLocalization.string("Network connection lost") : AppLocalization.string("Network status changed")
            LocalNetworkNotifications.post(
                code: "network_status_changed", title: title,
                body: AppLocalization.string("Open WireScope to review the local evidence. Private endpoints are hidden here.")
            )
        }
        let oldCodes = Set(previous?.warnings.map(\.code) ?? [])
        if let warning = current.warnings.first(where: { !oldCodes.contains($0.code) }) {
            LocalNetworkNotifications.post(
                code: warning.code, title: AppLocalization.string("WireScope needs attention"),
                body: AppLocalization.string("A new network warning was observed. Open WireScope for evidence and a safe next step.")
            )
        }
    }

    private static func date(_ value: String) -> Date? {
        fractionalTimestampFormatter.date(from: value) ?? timestampFormatter.date(from: value)
    }

    private static func trimRetained<Value>(
        _ values: inout [Value],
        dates: inout [Date],
        maximumCount: Int,
        cutoff: Date
    ) {
        if values.count > maximumCount {
            let overflow = values.count - maximumCount
            values.removeFirst(overflow)
            dates.removeFirst(overflow)
        }
        guard !dates.isEmpty else { return }
        if let firstRetained = dates.firstIndex(where: { $0 >= cutoff }) {
            guard firstRetained > 0 else { return }
            values.removeFirst(firstRetained)
            dates.removeFirst(firstRetained)
        } else {
            values.removeAll(keepingCapacity: true)
            dates.removeAll(keepingCapacity: true)
        }
    }

    private static let fractionalTimestampFormatter: ISO8601DateFormatter = {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return formatter
    }()

    private static let timestampFormatter = ISO8601DateFormatter()
}
