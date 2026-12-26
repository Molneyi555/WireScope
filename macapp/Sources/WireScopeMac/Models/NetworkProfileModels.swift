import Foundation

struct NetworkProfile: Codable, Hashable, Identifiable, Sendable {
    let id: String
    var name: String
    let capturedAt: String
    let status: String
    let interfaceName: String?
    let dnsSummary: String
    let vpnActive: Bool
    let applicationCount: Int
    let remoteConnectionCount: Int
    let warningCount: Int

    var capturedDate: Date? { ISO8601DateFormatter().date(from: capturedAt) }

    static func make(name: String, snapshot: LiveSnapshot) -> NetworkProfile {
        let cleanedName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        let interfaceName = snapshot.interfaces.first(where: { $0.status == "active" && !$0.isVPN })?.name
        let dnsSummary = snapshot.dns.prefix(3).map(\.displayText).joined(separator: ", ")
        return NetworkProfile(
            id: "profile_\(UUID().uuidString.lowercased())",
            name: cleanedName.isEmpty ? AppLocalization.string("Unnamed network") : cleanedName,
            capturedAt: ISO8601DateFormatter().string(from: Date()),
            status: snapshot.status,
            interfaceName: interfaceName,
            dnsSummary: dnsSummary,
            vpnActive: snapshot.interfaces.contains(where: \.isVPN),
            applicationCount: snapshot.connectionSummary.applications,
            remoteConnectionCount: snapshot.connectionSummary.remote,
            warningCount: snapshot.warnings.count
        )
    }
}

struct NetworkProfileComparison: Hashable, Sendable {
    enum State: String, Hashable, Sendable {
        case match
        case changed
        case unavailable
    }

    let state: State
    let changedSignals: [String]
    let applicationDelta: Int
    let remoteConnectionDelta: Int
    let warningDelta: Int

    var headline: String {
        switch state {
        case .match: AppLocalization.string("Matches this profile")
        case .changed: AppLocalization.string("Different from this profile")
        case .unavailable: AppLocalization.string("Current network is not available")
        }
    }

    var detail: String {
        switch state {
        case .match: AppLocalization.string("Visible network signals are consistent with the saved baseline.")
        case .changed: changedSignals.joined(separator: " • ")
        case .unavailable: AppLocalization.string("Start passive monitoring to compare the current state.")
        }
    }

    static func make(profile: NetworkProfile, snapshot: LiveSnapshot?) -> NetworkProfileComparison {
        guard let snapshot else {
            return NetworkProfileComparison(
                state: .unavailable,
                changedSignals: [],
                applicationDelta: 0,
                remoteConnectionDelta: 0,
                warningDelta: 0
            )
        }

        let currentInterface = snapshot.interfaces.first(where: { $0.status == "active" && !$0.isVPN })?.name
        let currentDNS = snapshot.dns.prefix(3).map(\.displayText).joined(separator: ", ")
        var signals: [String] = []
        if snapshot.status != profile.status { signals.append(AppLocalization.string("status changed")) }
        if currentInterface != profile.interfaceName { signals.append(AppLocalization.string("interface changed")) }
        if currentDNS != profile.dnsSummary { signals.append(AppLocalization.string("DNS changed")) }
        if snapshot.interfaces.contains(where: \.isVPN) != profile.vpnActive { signals.append(AppLocalization.string("VPN state changed")) }
        let applicationDelta = snapshot.connectionSummary.applications - profile.applicationCount
        let remoteDelta = snapshot.connectionSummary.remote - profile.remoteConnectionCount
        let warningDelta = snapshot.warnings.count - profile.warningCount
        if applicationDelta != 0 { signals.append(AppLocalization.string("applications \(signed(applicationDelta))")) }
        if remoteDelta != 0 { signals.append(AppLocalization.string("remote connections \(signed(remoteDelta))")) }
        if warningDelta != 0 { signals.append(AppLocalization.string("warnings \(signed(warningDelta))")) }

        return NetworkProfileComparison(
            state: signals.isEmpty ? .match : .changed,
            changedSignals: signals,
            applicationDelta: applicationDelta,
            remoteConnectionDelta: remoteDelta,
            warningDelta: warningDelta
        )
    }

    private static func signed(_ value: Int) -> String { value >= 0 ? "+\(value)" : "\(value)" }
}
