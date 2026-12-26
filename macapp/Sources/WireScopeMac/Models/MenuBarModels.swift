import Foundation

enum MenuBarMetric: String, CaseIterable, Identifiable, Sendable {
    case icon
    case network
    case traffic
    case connections
    case applications
    case vpn
    case warnings

    var id: String { rawValue }

    var titleKey: String {
        switch self {
        case .icon: "Icon only"
        case .network: "Network status"
        case .traffic: "Traffic rate"
        case .connections: "Remote connections"
        case .applications: "Applications"
        case .vpn: "VPN"
        case .warnings: "Sample warnings"
        }
    }
    var title: String { NativeCatalog.label(titleKey, locale: AppLocalization.locale) }

    var terminalStatusCommand: String {
        let metric = self == .icon ? "all" : rawValue
        return "wirescope status --watch --metric \(metric)"
    }

    func label(for metrics: MenuBarMetrics, locale: Locale = AppLocalization.locale) -> String {
        func text(_ key: String) -> String { NativeCatalog.label(key, locale: locale) }
        let value: String
        switch self {
        case .icon:
            value = ""
        case .network:
            value = metrics.networkLabel(locale: locale)
        case .traffic:
            guard metrics.hasRates else { return text("Not observed") }
            value = "↓\(Self.compactRate(metrics.receiveRate)) ↑\(Self.compactRate(metrics.sendRate))"
        case .connections:
            value = "↗\(metrics.remoteConnections) · ◉\(metrics.applications)"
        case .applications:
            value = "◉ \(metrics.applications)"
        case .vpn:
            value = text(metrics.vpnActive ? "VPN observed" : "No VPN observed")
        case .warnings:
            value = metrics.warningCount == 0 ? "✓ 0" : "⚠ \(metrics.warningCount)"
        }
        guard value.count > 30 else { return value }
        return String(value.prefix(27)) + "…"
    }

    private static func compactRate(_ value: Double) -> String {
        let amount = max(0, value)
        switch amount {
        case 1_000_000_000...:
            return compactNumber(amount / 1_000_000_000) + "G"
        case 1_000_000...:
            return compactNumber(amount / 1_000_000) + "M"
        case 1_000...:
            return compactNumber(amount / 1_000) + "K"
        default:
            return "\(Int(amount))B"
        }
    }

    private static func compactNumber(_ value: Double) -> String {
        if value >= 100 { return String(format: "%.0f", value) }
        if value >= 10 { return String(format: "%.1f", value) }
        return String(format: "%.2f", value)
    }
}

struct MenuBarMetrics: Equatable, Sendable {
    let networkStatus: String
    let receiveRate: Double
    let sendRate: Double
    let remoteConnections: Int
    let applications: Int
    let warningCount: Int
    let vpnActive: Bool

    var ratesReported = true
    var hasRates: Bool {
        ratesReported && [receiveRate, sendRate].allSatisfy { $0.isFinite && $0 >= 0 && $0 < Double(Int64.max) }
    }

    func rateText(download: Bool, locale: Locale) -> String {
        guard hasRates else { return NativeCatalog.label("Not observed", locale: locale) }
        let bytes = Int64(download ? receiveRate : sendRate)
        return bytes.formatted(.byteCount(style: .file, spellsOutZero: false).locale(locale)) + NativeCatalog.label("/s", locale: locale)
    }

    func networkLabel(locale: Locale) -> String {
        let key = switch networkStatus.lowercased() {
        case "connected": "Passive path visible"
        case "limited": "Limited"
        case "offline": "No path observed"
        case "checking": "Checking…"
        case "stopped": "Monitoring stopped"
        default: "Not observed"
        }
        return NativeCatalog.label(key, locale: locale)
    }
    var networkLabel: String { networkLabel(locale: AppLocalization.locale) }
}

/// The menu describes the displayed frame, not reachability or a session-wide clean bill of health.
/// A paused view can still collect frames; a stopped collector retains history.
struct MenuBarObservation {
    enum Phase: String {
        case stopped = "Monitoring stopped"
        case frozen = "View paused"
        case waiting = "Waiting for first sample"
        case sampled = "Last sample"
        case stale = "Sample is 30 s or older"
        case unknownAge = "Sample age unknown"
    }
    // A display policy, not a sensor timeout or a claim about reachability. Native
    // sampling can be configured up to 10 seconds. Keep the actual time in detail.
    private static let staleAfter: TimeInterval = 30
    private static func sourceDate(_ raw: String) -> Date? {
        // Foundation accepts some partial matches. Only trust a complete timestamp
        // with an explicit UTC offset for comparisons to this Mac’s wall clock.
        guard raw.utf8.count <= 64,
              let match = raw.wholeMatch(of: #/([0-9]{4})-([0-9]{2})-([0-9]{2})T(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](?:\.[0-9]{1,9})?(?:Z|[+\-](?:[01][0-9]|2[0-3]):[0-5][0-9])/#),
              let year = Int(match.1), year > 0, let month = Int(match.2), (1...12).contains(month),
              let day = Int(match.3) else { return nil }
        // The ISO parser normalizes e.g. February 30 rather than failing.
        let leap = year.isMultiple(of: 4) && (!year.isMultiple(of: 100) || year.isMultiple(of: 400))
        let days = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
        guard (1...days[month - 1]).contains(day) else { return nil }
        return EvidenceTimestamp.parse(raw)
    }
    let phase: Phase
    var nextAgeTransition: Date? {
        phase == .sampled ? sampledAt?.addingTimeInterval(Self.staleAfter) : nil
    }
    let metrics: MenuBarMetrics?
    let sampledAt: Date?
    let retainedSensorErrors: Int
    init(running: Bool, paused: Bool, frame: LiveSnapshot?, sensorErrors: Int, now: Date = .now) {
        sampledAt = frame.flatMap { Self.sourceDate($0.timestamp) }
        if !running { phase = .stopped }
        else if paused { phase = .frozen }
        else if frame == nil { phase = .waiting }
        else if let sampledAt, sampledAt <= now {
            phase = now.timeIntervalSince(sampledAt) >= Self.staleAfter ? .stale : .sampled
        } else { phase = .unknownAge }
        retainedSensorErrors = sensorErrors
        metrics = frame.map { s in
            MenuBarMetrics(networkStatus: s.status, receiveRate: s.rates.rxBytesPerSecond,
                sendRate: s.rates.txBytesPerSecond, remoteConnections: s.connectionSummary.remote,
                applications: s.connectionSummary.applications, warningCount: s.warnings.count,
                vpnActive: s.interfaces.contains { $0.isVPN && $0.status == "active" },
                ratesReported: s.rates.byInterface?.isEmpty == false)
        }
    }

    func title(locale: Locale) -> String { NativeCatalog.label(phase.rawValue, locale: locale) }

    func pinned(_ metric: MenuBarMetric, locale: Locale) -> String {
        guard metric != .icon else { return "" }
        guard phase == .sampled, let metrics else { return title(locale: locale) }
        return metric.label(for: metrics, locale: locale)
    }

    func symbol(recording: Bool) -> String {
        if recording { return "record.circle.fill" }
        switch phase {
        case .stopped: return "stop.circle"
        case .frozen: return "pause.circle"
        case .waiting: return "hourglass"
        case .stale: return "clock.badge.exclamationmark"
        case .unknownAge: return "questionmark.circle"
        case .sampled:
            if (metrics?.warningCount ?? 0) > 0 { return "exclamationmark.triangle.fill" }
            return metrics?.networkStatus == "offline" ? "wifi.slash" : "scope"
        }
    }

    func accessibility(metric: MenuBarMetric, recording: Bool, locale: Locale) -> String {
        var parts = ["WireScope", title(locale: locale)]
        if recording { parts.append(NativeCatalog.label("Recording", locale: locale)) }
        if phase == .sampled, let metrics {
            parts.append(metrics.networkLabel(locale: locale))
            func item(_ key: String, _ value: String) -> String { NativeCatalog.label(key, locale: locale) + ": " + value }
            switch metric {
            case .traffic:
                parts.append(item("Download", metrics.rateText(download: true, locale: locale)))
                parts.append(item("Upload", metrics.rateText(download: false, locale: locale)))
            case .connections:
                parts.append(item("Remote connections", metrics.remoteConnections.formatted(.number.locale(locale))))
                parts.append(item("Applications", metrics.applications.formatted(.number.locale(locale))))
            case .applications: parts.append(item("Applications", metrics.applications.formatted(.number.locale(locale))))
            case .warnings: parts.append(item("Sample warnings", metrics.warningCount.formatted(.number.locale(locale))))
            case .vpn: parts.append(pinned(.vpn, locale: locale))
            case .icon, .network: break
            }
        }
        return parts.joined(separator: ", ")
    }
}
