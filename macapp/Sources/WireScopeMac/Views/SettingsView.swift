import SwiftUI

struct SettingsView: View {
    @AppStorage("appearance") private var appearance = AppAppearance.system.rawValue
    @AppStorage("recordingDuration") private var recordingDuration = 30
    @AppStorage("cliPath") private var cliPath = ""
    @AppStorage("showMenuBarExtra") private var showMenuBarExtra = true
    @AppStorage("menuBarMetric") private var menuBarMetric = MenuBarMetric.traffic.rawValue
    @AppStorage("informationDensity") private var informationDensity = InformationDensity.balanced.rawValue
    @AppStorage("appMode") private var appMode = AppMode.standard.rawValue
    @AppStorage("appLanguage") private var appLanguage = "system"
    @AppStorage("liveInterval") private var liveInterval = 1.5
    @AppStorage("notificationsEnabled") private var notificationsEnabled = false
    @AppStorage("allowExternalEngine") private var allowExternalEngine = false

    var body: some View {
        TabView {
            Form {
                Picker("Appearance", selection: $appearance) {
                    ForEach(AppAppearance.allCases) { appearance in
                        Text(appearance.title).tag(appearance.rawValue)
                    }
                }
                .pickerStyle(.segmented)

                Toggle("Show WireScope in the menu bar", isOn: $showMenuBarExtra)
                Picker("Pinned menu bar info", selection: $menuBarMetric) {
                    ForEach(MenuBarMetric.allCases) { metric in
                        Text(metric.title).tag(metric.rawValue)
                    }
                }
                .disabled(!showMenuBarExtra)
                Text("Pin network status, traffic, connection counts, VPN, or warnings beside the WireScope icon. Only aggregate values are shown.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Picker("Workspace mode", selection: $appMode) {
                    ForEach(AppMode.allCases) { Text($0.title).tag($0.rawValue) }
                }
                Text(mode == .expert
                    ? "Expert adds session overview, raw network details, findings, bounded queries, and automation."
                    : "Standard keeps monitoring and guided investigations focused.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Picker("Information density", selection: $informationDensity) {
                    ForEach(InformationDensity.allCases) { Text($0.title).tag($0.rawValue) }
                }
                Picker("Language", selection: $appLanguage) {
                    Text("System").tag("system"); Text("Русский").tag("ru"); Text("English").tag("en")
                }
                Toggle("Local network notifications", isOn: $notificationsEnabled)

                LabeledContent("Design") {
                    Text("Liquid Glass with adaptive white/dark canvas")
                        .foregroundStyle(.secondary)
                }
            }
            .formStyle(.grouped)
            .tabItem { Label("General", systemImage: "gearshape") }

            Form {
                Slider(value: $liveInterval, in: 0.5...10, step: 0.5) {
                    Text("Refresh interval")
                }
                LabeledContent("Refresh interval", value: "\(liveInterval.formatted()) s")
                Text("Live observations stay in bounded memory for up to 15 minutes and are not saved automatically.")
                    .font(.caption).foregroundStyle(.secondary)
            }
            .formStyle(.grouped)
            .tabItem { Label("Live", systemImage: "waveform.path.ecg") }

            Form {
                Stepper(value: $recordingDuration, in: 5...3600, step: 5) {
                    LabeledContent("Default duration") {
                        Text("\(recordingDuration) seconds")
                    }
                }
                Text("Recording uses the shared WireScope 0.11 engine and writes a private .wsdb file.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            .formStyle(.grouped)
            .tabItem { Label("Recording", systemImage: "record.circle") }

            Form {
                LabeledContent("Bundled engine") { Label("Required in release builds", systemImage: "checkmark.seal.fill").foregroundStyle(.green) }
                Toggle("Developer override", isOn: $allowExternalEngine)
                TextField("WireScope executable", text: $cliPath, prompt: Text("Developer CLI path"))
                    .disabled(!allowExternalEngine)
                Text("The bundled engine is always preferred. External execution is a developer override only.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                LabeledContent("Privacy") {
                    Label("Local process execution only", systemImage: "lock.shield")
                        .foregroundStyle(.green)
                }
            }
            .formStyle(.grouped)
            .tabItem { Label("Engine", systemImage: "terminal") }

            Form {
                LabeledContent("Command palette", value: "⌘K")
                LabeledContent("Navigate", value: "⌘1 … ⌘9")
                LabeledContent("Watchlist", value: "⌘0")
                LabeledContent("Back / forward", value: "⌘[ / ⌘]")
                LabeledContent("Open / import", value: "⌘O / ⌥⌘O")
                LabeledContent("Record", value: "⇧⌘R")
                LabeledContent("Capture incident", value: "⇧⌘I")
                LabeledContent("Passive check", value: "⌥⌘D")
                LabeledContent("Share-safe report", value: "⇧⌘E")
                LabeledContent("Inspector", value: "⌥⌘I")
                Text("Drop a .wsdb anywhere in the window to open it. Drop HAR, PCAP, NetLog, QLOG, Zeek, Suricata, or JSONL evidence to import it locally.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            .formStyle(.grouped)
            .tabItem { Label("Shortcuts", systemImage: "keyboard") }
        }
        .frame(minWidth: 540, idealWidth: 660, minHeight: 400, idealHeight: 520)
        .scenePadding()
        .onChange(of: notificationsEnabled) { _, enabled in
            if enabled { LocalNetworkNotifications.requestAuthorization() }
        }
    }

    private var mode: AppMode {
        AppMode(rawValue: appMode) ?? .standard
    }
}
