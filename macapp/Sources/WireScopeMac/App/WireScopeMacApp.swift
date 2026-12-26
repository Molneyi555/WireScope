import AppKit
import SwiftUI

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.regular)
        NSApp.activate(ignoringOtherApps: true)
    }
}

@main
@MainActor
struct WireScopeMacApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
    @State private var live: LiveStore
    @State private var recording: RecordingController
    @AppStorage("appearance") private var appearance = AppAppearance.system.rawValue
    @AppStorage("showMenuBarExtra") private var showMenuBarExtra = true
    @AppStorage("menuBarMetric") private var menuBarMetric = MenuBarMetric.traffic.rawValue
    @AppStorage("appLanguage") private var appLanguage = "system"

    init() {
        let sharedLive = LiveStore()
        let sharedRecording = RecordingController()
        _live = State(initialValue: sharedLive)
        _recording = State(initialValue: sharedRecording)
    }

    var body: some Scene {
        WindowGroup(AppLocalization.string("WireScope"), id: "main", for: WorkspaceWindowIntent.self) { $intent in
            Group {
                if intent == .workspace {
                    WireScopeWindowRoot(live: live, recording: recording, appearance: appearance)
                } else {
                    WireScopeEntryRoot(live: live, recording: recording, initiallyDemo: intent == .demo)
                }
            }
            .preferredColorScheme(AppAppearance(rawValue: appearance)?.colorScheme)
            .environment(\.locale, appLocale)
            .frame(minWidth: 900, minHeight: 600)
        }
        .defaultSize(width: 1280, height: 820)
        .commands {
            WireScopeCommands()
        }

        MenuBarExtra(isInserted: $showMenuBarExtra) {
            MenuBarView(live: live, recording: recording)
                .preferredColorScheme(AppAppearance(rawValue: appearance)?.colorScheme)
                .environment(\.locale, appLocale)
        } label: {
            MenuBarLabel(
                live: live,
                recording: recording,
                metric: MenuBarMetric(rawValue: menuBarMetric) ?? .traffic
            )
        }

        Settings {
            SettingsView()
                .preferredColorScheme(AppAppearance(rawValue: appearance)?.colorScheme)
                .environment(\.locale, appLocale)
        }
    }

    private var appLocale: Locale {
        appLanguage == "system" ? .autoupdatingCurrent : Locale(identifier: appLanguage)
    }
}

private struct WireScopeCommands: Commands {
    @FocusedValue(\.wireScopeWindowActions) private var actions

    var body: some Commands {
        CommandMenu(AppLocalization.string("Investigation")) {
            Button(AppLocalization.string("Command Palette…")) { actions?.commandPalette() }
                .keyboardShortcut("k")
                .disabled(actions == nil)

            Button(AppLocalization.string("Toggle Inspector")) { actions?.toggleInspector() }
                .keyboardShortcut("i", modifiers: [.command, .option])
                .disabled(actions == nil)

            Divider()

            Button(AppLocalization.string("Open Session…")) { actions?.openSession() }
                .keyboardShortcut("o")
                .disabled(actions == nil)

            Button(AppLocalization.string("Import Evidence…")) { actions?.importEvidence() }
                .keyboardShortcut("o", modifiers: [.command, .option])
                .disabled(actions == nil)

            Button(AppLocalization.string("Refresh Evidence")) { actions?.refresh() }
                .keyboardShortcut("r")
                .disabled(actions == nil)

            Divider()

            Button(actions?.isRecording == true ? AppLocalization.string("Stop Recording") : AppLocalization.string("Start Recording…")) {
                actions?.toggleRecording()
            }
            .keyboardShortcut("r", modifiers: [.command, .shift])
            .disabled(actions == nil)

            Button(AppLocalization.string("Save Recent Observations…")) { actions?.saveRecent() }
                .keyboardShortcut("s")
                .disabled(actions?.canSaveRecent != true)

            Button(AppLocalization.string("Capture Incident…")) { actions?.captureIncident() }
                .keyboardShortcut("i", modifiers: [.command, .shift])
                .disabled(actions?.canCaptureIncident != true)

            Divider()

            Button(AppLocalization.string("Run Passive Network Check")) { actions?.runPassiveCheck() }
                .keyboardShortcut("d", modifiers: [.command, .option])
                .disabled(actions == nil)

            Button(AppLocalization.string("Create Share-Safe Report…")) { actions?.exportShareSafeReport() }
                .keyboardShortcut("e", modifiers: [.command, .shift])
                .disabled(actions?.canExportSession != true)

            Button(AppLocalization.string("Copy Investigation Summary")) { actions?.copySessionSummary() }
                .keyboardShortcut("c", modifiers: [.command, .shift])
                .disabled(actions?.canCopySummary != true)
        }

        CommandMenu(AppLocalization.string("Navigate")) {
            Button(AppLocalization.string("Back")) { actions?.navigateBack() }
                .keyboardShortcut("[")
                .disabled(actions?.canNavigateBack != true)
            Button(AppLocalization.string("Forward")) { actions?.navigateForward() }
                .keyboardShortcut("]")
                .disabled(actions?.canNavigateForward != true)
            Divider()
            navigationButton(.home, key: "1")
            navigationButton(.live, key: "2")
            navigationButton(.health, key: "3")
            navigationButton(.timeline, key: "4")
            navigationButton(.explore, key: "5")
            navigationButton(.issues, key: "6")
            navigationButton(.sessions, key: "7")
            navigationButton(.incidents, key: "8")
            navigationButton(.compare, key: "9")
            navigationButton(.watchlist, key: "0")
        }
    }

    private func navigationButton(_ section: AppSection, key: KeyEquivalent) -> some View {
        Button(section.title) { actions?.selectSection(section) }
            .keyboardShortcut(key)
            .disabled(actions == nil)
    }
}

@MainActor
private struct WireScopeWindowRoot: View {
    @State private var store: AppStore
    let appearance: String

    init(live: LiveStore, recording: RecordingController, appearance: String) {
        _store = State(initialValue: AppStore(live: live, recording: recording))
        self.appearance = appearance
    }

    var body: some View {
        ContentView(store: store)
            .onAppear { applyAppearance(appearance) }
            .onChange(of: appearance) { _, value in applyAppearance(value) }
    }

    private func applyAppearance(_ value: String) {
        switch AppAppearance(rawValue: value) ?? .system {
        case .system: NSApp.appearance = nil
        case .light: NSApp.appearance = NSAppearance(named: .aqua)
        case .dark: NSApp.appearance = NSAppearance(named: .darkAqua)
        }
    }
}


/// Until a real workspace is explicitly selected, the gate owns no AppStore.
@MainActor
private struct WireScopeEntryRoot: View {
    @State private var flow = WorkspaceEntryFlow<AppStore>()
    let live: LiveStore
    let recording: RecordingController
    let initiallyDemo: Bool

    var body: some View {
        Group {
            if let workspace = flow.workspace {
                ContentView(store: workspace, startMonitoringOnAppear: flow.monitorOnAppear)
            } else if let snapshot = flow.demo {
                OfflineDemoView(snapshot: snapshot, back: { flow.reset() },
                                openLibrary: { choose(.library) }, openHAR: { choose(.reviewHAR) },
                                initialTask: flow.demoTask ?? .browser)
            } else if flow.isHARReview {
                HARReviewView(back: { flow.reset() }, openCompare: { choose(.compareHAR) })
            } else if flow.isHARCompare {
                HARCompareView(back: { flow.reset() })
            } else if flow.hasDemoError {
                VStack(spacing: 14) {
                    ContentUnavailableView("Offline demo unavailable", systemImage: "exclamationmark.triangle")
                    Button("Back") { flow.reset() }
                }
            } else {
                WorkspaceEntryView(select: choose)
            }
        }
        .onAppear {
            if initiallyDemo && flow.isLanding { choose(.demo) }
        }
    }
    private func choose(_ choice: WorkspaceEntryChoice) {
        let sharedLive = live
        let sharedRecording = recording
        flow.select(choice, makeWorkspace: { selected in
            let workspace = AppStore(live: sharedLive, recording: sharedRecording)
            workspace.section = selected == .library ? .sessions : .home
            return workspace
        })
    }
}
