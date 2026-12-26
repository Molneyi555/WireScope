import SwiftUI

struct ContentView: View {
    @Bindable var store: AppStore
    var startMonitoringOnAppear: Bool = false
    @Environment(\.controlActiveState) private var controlActiveState
    @Environment(\.scenePhase) private var scenePhase
    @SceneStorage("showInspector") private var showInspector = false
    @State private var showCommandPalette = false
    @State private var acquiredLiveService = false
    @State private var sectionHistory: [AppSection] = [.home]
    @State private var sectionHistoryIndex = 0
    @State private var historyNavigationTarget: AppSection?
    @AppStorage("informationDensity") private var informationDensity = InformationDensity.balanced.rawValue
    @AppStorage("appMode") private var appMode = AppMode.standard.rawValue

    var body: some View {
        NavigationSplitView {
            SidebarView(store: store)
        } detail: {
            detail
                .safeAreaInset(edge: .bottom, spacing: 0) {
                    WorkspaceStatusBar(store: store)
                }
                .inspector(isPresented: $showInspector) {
                    EvidenceInspectorView(store: store)
                        .inspectorColumnWidth(min: 260, ideal: 320, max: 440)
                }
        }
        .navigationTitle(store.section.title)
        .modifier(ScopedSearchModifier(text: $store.searchText, section: store.section, prompt: searchPrompt))
        .toolbar {
            ToolbarItemGroup(placement: .navigation) {
                Button(action: navigateBack) {
                    Label("Back", systemImage: "chevron.backward")
                }
                .disabled(!canNavigateBack)
                .help("Previous workspace (⌘[)")

                Button(action: navigateForward) {
                    Label("Forward", systemImage: "chevron.forward")
                }
                .disabled(!canNavigateForward)
                .help("Next workspace (⌘])")

                Button { store.chooseSession() } label: {
                    Label("Open Session", systemImage: "folder")
                }
                .help("Open a local WireScope session (⌘O)")

                Button { Task { await store.reload() } } label: {
                    Label("Refresh", systemImage: "arrow.clockwise")
                }
                .disabled((store.section.requiresSession && store.sessionURL == nil) || store.isLoading)
                .help("Refresh local evidence (⌘R)")
            }

            ToolbarItemGroup(placement: .primaryAction) {
                if store.isLoading {
                    ProgressView()
                        .controlSize(.small)
                        .help(store.activityMessage)
                }

                if let focus = store.activeFocus {
                    Button { store.clearFocus() } label: {
                        Label(focus, systemImage: "scope")
                    }
                    .help("Clear global focus")
                }

                Menu {
                    ForEach(InformationDensity.allCases) { density in
                        Button {
                            informationDensity = density.rawValue
                        } label: {
                            if informationDensity == density.rawValue {
                                Label(density.title, systemImage: "checkmark")
                            } else {
                                Text(density.title)
                            }
                        }
                    }
                } label: {
                    Label("Density", systemImage: "text.justify")
                }

                Menu {
                    Button("Run Core Analysis", systemImage: "shield.checkered") {
                        Task { await store.analyzeSession() }
                    }
                    Button("Rebuild Correlation", systemImage: "arrow.triangle.2.circlepath") {
                        Task { await store.correlateSession() }
                    }
                    Divider()
                    Button("Verify Integrity", systemImage: "checkmark.shield") {
                        Task { await store.verifySession() }
                    }
                } label: {
                    Label("Analyze", systemImage: "sparkles.rectangle.stack")
                }
                .disabled(store.sessionURL == nil || store.isLoading)

                Button { store.isRecording ? store.stopRecording() : store.startRecording() } label: {
                    Label(
                        store.isRecording ? "Stop Recording" : "Record",
                        systemImage: store.isRecording ? "stop.circle.fill" : "record.circle"
                    )
                }
                .tint(store.isRecording ? .red : .accentColor)

                Menu {
                    Button("Share-Safe Report…", systemImage: SessionExportAction.shareSafeReport.systemImage) {
                        store.generateShareSafeReport()
                    }
                    Button("Private Offline Report…", systemImage: SessionExportAction.privateReport.systemImage) {
                        store.generateReport()
                    }
                    Button("Share-Safe Support Bundle…", systemImage: SessionExportAction.shareSafeBundle.systemImage) {
                        store.exportShareSafeBundle()
                    }
                    Button("Private Support Bundle…", systemImage: SessionExportAction.privateBundle.systemImage) {
                        store.exportPrivateBundle()
                    }
                    Divider()
                    Button("Share-Safe JSON…", systemImage: SessionExportAction.shareSafeJSON.systemImage) {
                        store.exportShareSafeJSON()
                    }
                    Button("Share-Safe JSONL…", systemImage: SessionExportAction.shareSafeJSONL.systemImage) {
                        store.exportShareSafeJSONL()
                    }
                    Button("SARIF Findings…", systemImage: SessionExportAction.sarif.systemImage) {
                        store.exportSARIF()
                    }
                    Divider()
                    Button("Copy Investigation Summary", systemImage: "doc.on.doc") {
                        store.copySessionSummary()
                    }
                } label: {
                    Label("Share", systemImage: "square.and.arrow.up")
                }
                .disabled(store.sessionURL == nil || store.isLoading)
                .help("Create reviewed local derivatives; share-safe is the recommended default")

                Button { store.requestIncidentCapture() } label: {
                    Label("Capture Incident", systemImage: "camera.metering.center.weighted")
                }
                .disabled(store.live.latest == nil)
                .help("Capture a verified local snapshot from live memory")

                Button { showCommandPalette = true } label: {
                    Label("Command Palette", systemImage: "command")
                }
                .help("Find a view or action (⌘K)")

                Button { showInspector.toggle() } label: {
                    Label("Inspector", systemImage: "sidebar.trailing")
                }
                .help("Toggle evidence inspector (⌥⌘I)")
            }
        }
        .sheet(isPresented: $showCommandPalette) {
            CommandPaletteView(mode: mode, initial: store.section, open: { section in
                guard section.isAvailable(in: mode) else { return }
                store.section = section
                showCommandPalette = false
            }, close: { showCommandPalette = false })
        }
        .dropDestination(for: URL.self) { urls, _ in
            store.handleDroppedFiles(urls)
        }
        .focusedSceneValue(\.wireScopeWindowActions, focusedWindowActions)
        .modifier(WindowActionRoutingModifier(store: store, mode: mode, acceptsGlobalActions: controlActiveState == .key))
        .onReceive(NotificationCenter.default.publisher(for: .wireScopeCommandPalette)) { _ in
            guard controlActiveState == .key else { return }
            showCommandPalette = true
        }
        .onReceive(NotificationCenter.default.publisher(for: .wireScopeShowInspector)) { _ in
            guard controlActiveState == .key else { return }
            showInspector = true
        }
        .onOpenURL { url in
            guard url.pathExtension.lowercased() == "wsdb" else { return }
            Task { await store.openSession(url) }
        }
        .onAppear {
            normalizeSectionForMode()
            store.refreshSharedWatchlistIfChanged()
            guard startMonitoringOnAppear, !acquiredLiveService else { return }
            acquiredLiveService = true
            store.live.acquireWindow()
        }
        .onDisappear {
            guard acquiredLiveService else { return }
            acquiredLiveService = false
            store.live.releaseWindow()
        }
        .onChange(of: store.section) { _, section in
            store.searchText = ""
            recordNavigation(to: section)
        }
        .onChange(of: appMode) { _, _ in normalizeSectionForMode() }
        .onChange(of: scenePhase) { _, phase in
            if phase == .active { store.refreshSharedWatchlistIfChanged() }
        }
        .task {
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(2))
                guard !Task.isCancelled else { break }
                store.refreshSharedWatchlistIfChanged()
            }
        }
        .alert("WireScope", isPresented: Binding(
            get: { store.errorMessage != nil },
            set: { if !$0 { store.errorMessage = nil } }
        )) {
            Button("OK", role: .cancel) { store.errorMessage = nil }
        } message: {
            Text(store.errorMessage ?? "Unknown error")
        }
    }

    @ViewBuilder
    private var detail: some View {
        switch store.section {
        case .home: NowView(store: store)
        case .live: LiveActivityView(store: store)
        case .timeline: TimelineView(store: store)
        case .explore: ExploreView(store: store)
        case .issues: ProblemsView(store: store)
        case .watchlist: WatchlistView(store: store)
        case .sessions: HistoryView(store: store)
        case .incidents: IncidentCenterView(store: store)
        case .compare: CompareView(store: store)
        case .health: InternetCheckView(store: store)
        case .overview: DashboardView(store: store)
        case .networkDetails: NetworkDetailsView(store: store)
        case .findings: FindingsView(store: store)
        case .queryLab: QueryLabView(store: store)
        case .automation: AutomationView(store: store)
        }
    }

    private var mode: AppMode {
        AppMode(rawValue: appMode) ?? .standard
    }

    private var focusedWindowActions: WireScopeWindowActions {
        WireScopeWindowActions(
            isRecording: store.isRecording,
            canSaveRecent: !store.live.snapshots.isEmpty,
            canCaptureIncident: store.live.latest != nil,
            canExportSession: store.sessionURL != nil && !store.isLoading,
            canCopySummary: store.sessionSummaryText != nil,
            canNavigateBack: canNavigateBack,
            canNavigateForward: canNavigateForward,
            commandPalette: { showCommandPalette = true },
            toggleInspector: { showInspector.toggle() },
            openSession: store.chooseSession,
            importEvidence: store.chooseEvidenceToImport,
            refresh: { Task { await store.reload() } },
            toggleRecording: { store.isRecording ? store.stopRecording() : store.startRecording() },
            saveRecent: store.saveRecentLive,
            captureIncident: store.requestIncidentCapture,
            runPassiveCheck: { Task { await store.runInternetCheck(active: false) } },
            exportShareSafeReport: store.generateShareSafeReport,
            copySessionSummary: store.copySessionSummary,
            navigateBack: navigateBack,
            navigateForward: navigateForward,
            selectSection: { section in
                guard section.isAvailable(in: mode) else { return }
                store.section = section
            }
        )
    }

    private var canNavigateBack: Bool {
        sectionHistory.indices.contains { index in
            index < sectionHistoryIndex && sectionHistory[index].isAvailable(in: mode)
        }
    }

    private var canNavigateForward: Bool {
        sectionHistory.indices.contains { index in
            index > sectionHistoryIndex && sectionHistory[index].isAvailable(in: mode)
        }
    }

    private func navigateBack() {
        navigateHistory(step: -1)
    }

    private func navigateForward() {
        navigateHistory(step: 1)
    }

    private func navigateHistory(step: Int) {
        var candidate = sectionHistoryIndex + step
        while sectionHistory.indices.contains(candidate), !sectionHistory[candidate].isAvailable(in: mode) {
            candidate += step
        }
        guard sectionHistory.indices.contains(candidate) else { return }
        sectionHistoryIndex = candidate
        let destination = sectionHistory[candidate]
        historyNavigationTarget = destination
        store.section = destination
    }

    private func recordNavigation(to section: AppSection) {
        if historyNavigationTarget == section {
            historyNavigationTarget = nil
            return
        }
        var history = Array(sectionHistory.prefix(sectionHistoryIndex + 1))
        if history.last != section { history.append(section) }
        if history.count > 50 { history.removeFirst(history.count - 50) }
        sectionHistory = history
        sectionHistoryIndex = max(0, history.count - 1)
    }

    private func normalizeSectionForMode() {
        guard !store.section.isAvailable(in: mode) else { return }
        store.section = .home
    }

    private var searchPrompt: String {
        switch store.section {
        case .live: AppLocalization.string("Search applications or endpoints")
        case .issues: AppLocalization.string("Search problems")
        case .watchlist: AppLocalization.string("Search watch terms and matches")
        case .findings: AppLocalization.string("Search findings")
        case .timeline: AppLocalization.string("Search events")
        case .explore: AppLocalization.string("Search loaded events by type, source, entity or ID")
        case .sessions: AppLocalization.string("Search sessions")
        default: AppLocalization.string("Search this screen")
        }
    }
}

private struct WindowActionRoutingModifier: ViewModifier {
    @Bindable var store: AppStore
    let mode: AppMode
    let acceptsGlobalActions: Bool

    func body(content: Content) -> some View {
        content
            .onReceive(NotificationCenter.default.publisher(for: .wireScopeSelectSection)) { notification in
                guard acceptsGlobalActions else { return }
                let requestedSection = (notification.object as? AppSection)
                    ?? (notification.object as? String).flatMap(AppSection.init(rawValue:))
                guard let requestedSection, requestedSection.isAvailable(in: mode) else { return }
                store.section = requestedSection
            }
            .onReceive(NotificationCenter.default.publisher(for: .wireScopeCaptureIncident)) { _ in
                guard acceptsGlobalActions else { return }
                store.requestIncidentCapture()
            }
            .onReceive(NotificationCenter.default.publisher(for: .wireScopeRunActiveInternetCheck)) { _ in
                guard acceptsGlobalActions else { return }
                store.section = .health
                Task { await store.runInternetCheck(active: true) }
            }
            .onReceive(NotificationCenter.default.publisher(for: .wireScopeSetLiveMonitoring)) { notification in
                guard acceptsGlobalActions else { return }
                guard let shouldMonitor = notification.object as? Bool else { return }
                if shouldMonitor && !store.live.isRunning {
                    store.startLive()
                } else if !shouldMonitor && store.live.isRunning {
                    store.stopLive()
                }
            }
            .onReceive(NotificationCenter.default.publisher(for: .wireScopeSetRecording)) { notification in
                guard acceptsGlobalActions else { return }
                guard let shouldRecord = notification.object as? Bool else { return }
                if shouldRecord && !store.isRecording {
                    store.startRecording()
                } else if !shouldRecord && store.isRecording {
                    store.stopRecording()
                }
            }
            .onReceive(NotificationCenter.default.publisher(for: .wireScopeSaveRecent)) { _ in
                guard acceptsGlobalActions else { return }
                store.saveRecentLive()
            }
            .onReceive(NotificationCenter.default.publisher(for: .wireScopeRunPassiveCheck)) { _ in
                guard acceptsGlobalActions else { return }
                Task { await store.runInternetCheck(active: false) }
            }
    }
}

private struct WorkspaceStatusBar: View {
    @Bindable var store: AppStore

    var body: some View {
        HStack(spacing: 9) {
            if store.isLoading {
                ProgressView().controlSize(.mini)
            } else {
                Circle()
                    .fill(statusColor)
                    .frame(width: 7, height: 7)
                    .accessibilityHidden(true)
            }
            Text(store.activityMessage)
                .font(.caption)
                .foregroundStyle(.secondary)
                .lineLimit(1)
            Spacer(minLength: 12)
            if let sessionURL = store.sessionURL {
                Label(sessionURL.deletingPathExtension().lastPathComponent, systemImage: "cylinder.split.1x2")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .help(sessionURL.path(percentEncoded: false))
            }
            if store.live.rawHistoryWasTruncated {
                Label("Live history bounded", systemImage: "clock.badge.exclamationmark")
                    .font(.caption)
                    .foregroundStyle(.orange)
                    .help("Old raw live frames were discarded to keep memory use bounded.")
            }
            Label("Local only", systemImage: "lock.shield")
                .font(.caption)
                .foregroundStyle(.secondary)
                .help("No account, cloud upload, or telemetry")
        }
        .padding(.horizontal, 12)
        .frame(height: 30)
        .background(.bar)
        .overlay(alignment: .top) { Divider() }
        .accessibilityElement(children: .combine)
    }

    private var statusColor: Color {
        if store.errorMessage != nil || store.live.errorMessage != nil { return .red }
        if store.live.warningCount > 0 { return .orange }
        return store.live.isRunning ? .green : .secondary
    }
}

private struct ScopedSearchModifier: ViewModifier {
    @Binding var text: String
    let section: AppSection
    let prompt: String

    @ViewBuilder
    func body(content: Content) -> some View {
        switch section {
        case .live, .timeline, .explore, .issues, .watchlist, .findings, .sessions:
            content.searchable(text: $text, prompt: prompt)
        default:
            content
        }
    }
}
