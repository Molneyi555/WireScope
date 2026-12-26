import SwiftUI

enum AppSection: String, CaseIterable, Identifiable, Hashable, Sendable {
    case home
    case live
    case timeline
    case explore
    case issues
    case watchlist
    case sessions
    case incidents
    case compare
    case health
    case overview
    case networkDetails
    case findings
    case queryLab
    case automation

    var id: String { rawValue }

    var title: String { AppLocalization.string(String.LocalizationValue(stringLiteral: titleKey)) }

    var titleKey: String {
        switch self {
        case .home: "Home"
        case .live: "Live"
        case .timeline: "Timeline"
        case .explore: "Explore"
        case .issues: "Issues"
        case .watchlist: "Watchlist"
        case .sessions: "Sessions"
        case .incidents: "Incidents"
        case .compare: "What Changed"
        case .health: "Network Health"
        case .overview: "Overview"
        case .networkDetails: "DNS & VPN"
        case .findings: "Findings"
        case .queryLab: "Query Lab"
        case .automation: "Automation"
        }
    }

    var subtitle: String { AppLocalization.string(String.LocalizationValue(stringLiteral: subtitleKey)) }

    var subtitleKey: String {
        switch self {
        case .home: "Is my network okay?"
        case .live: "What is happening now"
        case .timeline: "Causal activity over time"
        case .explore: "Find apps, domains and evidence"
        case .issues: "Prioritized incidents and findings"
        case .watchlist: "Applications and endpoints to follow"
        case .sessions: "Saved investigations"
        case .incidents: "Captured moments and notes"
        case .compare: "Changes between investigations"
        case .health: "DNS, VPN and connectivity checks"
        case .overview: "Session metrics and sensor coverage"
        case .networkDetails: "Interfaces, routes, DNS and VPN state"
        case .findings: "Evidence-backed analysis results"
        case .queryLab: "Run bounded evidence queries"
        case .automation: "Reports, exports and CI workflows"
        }
    }

    var systemImage: String {
        switch self {
        case .home: "house"
        case .live: "waveform.path.ecg"
        case .timeline: "timeline.selection"
        case .explore: "magnifyingglass.circle"
        case .issues: "exclamationmark.bubble"
        case .watchlist: "eye.circle"
        case .sessions: "clock.arrow.circlepath"
        case .incidents: "camera.metering.center.weighted"
        case .compare: "arrow.left.arrow.right"
        case .health: "stethoscope"
        case .overview: "rectangle.grid.2x2"
        case .networkDetails: "network"
        case .findings: "shield.lefthalf.filled"
        case .queryLab: "point.3.connected.trianglepath.dotted"
        case .automation: "gearshape.2"
        }
    }

    var requiresSession: Bool {
        switch self {
        case .timeline, .compare, .overview, .findings, .queryLab, .automation: true
        default: false
        }
    }

    var isExpert: Bool {
        switch self {
        case .overview, .networkDetails, .findings, .queryLab, .automation: true
        default: false
        }
    }

    func isAvailable(in mode: AppMode) -> Bool {
        mode == .expert || !isExpert
    }

    static func sections(for mode: AppMode) -> [AppSection] {
        allCases.filter { $0.isAvailable(in: mode) }
    }
}

enum AppMode: String, CaseIterable, Identifiable, Sendable {
    case standard
    case expert

    var id: String { rawValue }

    var title: String {
        switch self {
        case .standard: AppLocalization.string("Standard")
        case .expert: AppLocalization.string("Expert")
        }
    }
}

enum InformationDensity: String, CaseIterable, Identifiable {
    case comfortable
    case balanced
    case dense

    var id: String { rawValue }

    var title: String {
        switch self {
        case .comfortable: AppLocalization.string("Comfortable")
        case .balanced: AppLocalization.string("Balanced")
        case .dense: AppLocalization.string("Dense")
        }
    }
}

enum AppAppearance: String, CaseIterable, Identifiable {
    case system
    case light
    case dark

    var id: String { rawValue }
    var title: String {
        switch self {
        case .system: AppLocalization.string("System")
        case .light: AppLocalization.string("Light")
        case .dark: AppLocalization.string("Dark")
        }
    }

    var colorScheme: ColorScheme? {
        switch self {
        case .system: nil
        case .light: .light
        case .dark: .dark
        }
    }
}
