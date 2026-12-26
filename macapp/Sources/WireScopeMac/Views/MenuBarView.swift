import AppKit
import SwiftUI

@MainActor
struct MenuBarLabel: View {
    let live: LiveStore
    let recording: RecordingController
    let metric: MenuBarMetric

    var body: some View {
        AtMenuSampleAge(live: live) { evidence in
            label(evidence)
        }
    }

    private func label(_ evidence: MenuBarObservation) -> some View {
        let locale = AppLocalization.locale
        let symbol = evidence.symbol(recording: recording.isRecording)
        return Group {
            if metric == .icon {
                Image(systemName: symbol)
            } else {
                Label(evidence.pinned(metric, locale: locale), systemImage: symbol)
            }
        }.accessibilityLabel(Text(verbatim: evidence.accessibility(metric: metric, recording: recording.isRecording, locale: locale)))
    }
}

@MainActor
struct MenuBarView: View {
    let live: LiveStore
    let recording: RecordingController
    @Environment(\.openWindow) private var openWindow
    @AppStorage("menuBarMetric") private var menuBarMetric = MenuBarMetric.traffic.rawValue

    var body: some View {
        Button("Open Dashboard") {
            routeToMainWindow {
                NotificationCenter.default.post(
                    name: .wireScopeSelectSection,
                    object: AppSection.home.rawValue
                )
            }
        }

        Button("Command Palette…") {
            routeToMainWindow {
                NotificationCenter.default.post(name: .wireScopeCommandPalette, object: nil)
            }
        }

        Button("Open Watchlist") {
            routeToMainWindow {
                NotificationCenter.default.post(name: .wireScopeSelectSection, object: AppSection.watchlist.rawValue)
            }
        }

        Button("Capture Incident…") {
            routeToMainWindow {
                NotificationCenter.default.post(name: .wireScopeCaptureIncident, object: nil)
            }
        }

        Button(recording.isRecording ? "Stop Recording" : "Start Recording") {
            let shouldRecord = !recording.isRecording
            routeToMainWindow {
                NotificationCenter.default.post(name: .wireScopeSetRecording, object: shouldRecord)
            }
        }
        if recording.isRecording {
            Label("Private metadata capture", systemImage: "lock.shield.fill")
        }
        Button("Save Recent Observations…") {
            routeToMainWindow {
                NotificationCenter.default.post(name: .wireScopeSaveRecent, object: nil)
            }
        }

        Divider()
        AtMenuSampleAge(live: live) { evidence in
            Text(verbatim: evidence.title(locale: AppLocalization.locale))
        }
        MenuBarObservationRows(evidence: live.menuObservation(at: .now))
        Picker("Pinned Info", selection: $menuBarMetric) {
            ForEach(MenuBarMetric.allCases) { metric in
                Text(metric.title).tag(metric.rawValue)
            }
        }
        Button("Copy Terminal Status Command") {
            let metric = MenuBarMetric(rawValue: menuBarMetric) ?? .traffic
            NSPasteboard.general.clearContents()
            NSPasteboard.general.setString(metric.terminalStatusCommand, forType: .string)
        }
        Button(live.isRunning ? "Stop Live Monitoring" : "Start Live Monitoring") {
            let shouldMonitor = !live.isRunning
            routeToMainWindow {
                NotificationCenter.default.post(name: .wireScopeSetLiveMonitoring, object: shouldMonitor)
            }
        }
        Button("Passive Network Check") {
            routeToMainWindow {
                NotificationCenter.default.post(name: .wireScopeRunPassiveCheck, object: nil)
            }
        }
        Button("Full Internet Check…") {
            routeToMainWindow {
                NotificationCenter.default.post(name: .wireScopeRunActiveInternetCheck, object: nil)
            }
        }

        Divider()
        SettingsLink { Text("Settings…") }
        Button("Quit WireScope") {
            NSApplication.shared.terminate(nil)
        }
    }

    private func routeToMainWindow(_ action: @escaping @MainActor @Sendable () -> Void) {
        openWindow(id: "main", value: WorkspaceWindowIntent.workspace)
        NSApp.activate(ignoringOtherApps: true)
        Task { @MainActor in
            await Task.yield()
            action()
        }
    }
}

struct MenuBarObservationRows: View {
    let evidence: MenuBarObservation
    @Environment(\.locale) private var locale

    private func text(_ key: String) -> String { NativeCatalog.label(key, locale: locale) }
    private func row(_ key: String, _ value: String) -> some View {
        LabeledContent { Text(verbatim: value) } label: { Text(verbatim: text(key)) }
    }

    var body: some View {
        if let m = evidence.metrics {
            row("Sample time", evidence.sampledAt?.formatted(.dateTime.year().month().day().hour().minute().second().locale(locale)) ?? text("Not observed"))
            row("Observed path", m.networkLabel(locale: locale))
            row("Download", m.rateText(download: true, locale: locale))
            row("Upload", m.rateText(download: false, locale: locale))
            row("Remote connections", m.remoteConnections.formatted(.number.locale(locale)))
            row("Applications", m.applications.formatted(.number.locale(locale)))
            row("Sample warnings", m.warningCount.formatted(.number.locale(locale)))
        } else {
            Text(verbatim: text("No samples to display."))
        }
        if evidence.retainedSensorErrors > 0 {
            row("Retained sensor errors", evidence.retainedSensorErrors.formatted(.number.locale(locale)))
        }
    }
}

// Schedule a single presentation update at expiry, rather than polling the
// collector or waking the app every second while no samples are being shown.
@MainActor
private struct AtMenuSampleAge<Content: View>: View {
    let live: LiveStore
    @ViewBuilder let content: (MenuBarObservation) -> Content

    var body: some View {
        let now = Date.now
        let observation = live.menuObservation(at: now)
        if let expiry = observation.nextAgeTransition {
            SwiftUI.TimelineView(.explicit([now, expiry])) { _ in
                content(live.menuObservation(at: .now))
            }
        } else {
            content(observation)
        }
    }
}

@MainActor
private extension LiveStore {
    func menuObservation(at now: Date) -> MenuBarObservation {
        MenuBarObservation(running: isRunning, paused: isViewPaused, frame: latest, sensorErrors: sensorErrors.count, now: now)
    }
}
