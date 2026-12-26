import SwiftUI

struct NowView: View {
    @Bindable var store: AppStore
    @Environment(\.openWindow) private var openWindow
    @State private var rewind: LiveRewind?
    private var snapshot: LiveSnapshot? { store.live.latest }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                GlassCard {
                    VStack(alignment: .leading, spacing: 10) {
                        Text("Choose a workflow").font(.headline)
                        HStack(spacing: 12) {
                            Button("Try the offline demo", systemImage: "play.rectangle") {
                                openWindow(id: "main", value: WorkspaceWindowIntent.demo)
                            }
                            Button("Open a saved investigation", systemImage: "folder") {
                                store.section = .sessions
                            }
                            Button("Start live monitoring", systemImage: "waveform.path.ecg") {
                                store.startLive()
                            }.disabled(store.live.isRunning)
                        }
                        Text("The demo window never starts monitoring; existing workspace activity is separate.")
                            .font(.caption).foregroundStyle(.secondary)
                    }.frame(maxWidth: .infinity, alignment: .leading)
                }
                GlassCard(prominent: true) {
                    HStack(alignment: .center, spacing: 16) {
                        ZStack {
                            Circle()
                                .fill(statusColor.opacity(0.14))
                                .frame(width: 48, height: 48)
                            Image(systemName: statusIcon)
                                .font(.title3.weight(.semibold))
                                .foregroundStyle(statusColor)
                        }

                        VStack(alignment: .leading, spacing: 5) {
                            Text("Now")
                                .font(.largeTitle.bold())
                            Text(statusExplanation)
                                .foregroundStyle(.secondary)
                                .fixedSize(horizontal: false, vertical: true)
                        }

                        Spacer(minLength: 12)

                        VStack(alignment: .trailing, spacing: 6) {
                            StatusPill(text: statusTitle, color: statusColor)
                            if store.isRecording {
                                StatusPill(text: AppLocalization.string("Recording • Private metadata"), color: .red)
                            }
                        }
                    }
                }

                LazyVGrid(columns: Array(repeating: GridItem(.flexible(), spacing: 14), count: 3), spacing: 14) {
                    LiveMetric(
                        title: AppLocalization.string("System traffic"),
                        value: "↓ \(byteRate(snapshot?.rates.rxBytesPerSecond ?? 0))  ↑ \(byteRate(snapshot?.rates.txBytesPerSecond ?? 0))",
                        icon: "arrow.up.arrow.down",
                        color: .accentColor
                    )
                    LiveMetric(title: AppLocalization.string("Applications"), value: "\(snapshot?.connectionSummary.applications ?? 0)", icon: "app", color: .blue)
                    LiveMetric(title: AppLocalization.string("Remote connections"), value: "\(snapshot?.connectionSummary.remote ?? 0)", icon: "link", color: .secondary)
                }

                GlassCard(prominent: true) {
                    VStack(alignment: .leading, spacing: 14) {
                        HStack {
                            Label("Recent traffic", systemImage: "waveform.path")
                                .font(.headline)
                            Spacer()
                            if store.live.isViewPaused {
                                Button("Resume View", systemImage: "play.fill") { store.live.toggleViewPause() }
                            } else if store.live.isRunning {
                                Text("Live").font(.caption).foregroundStyle(.secondary)
                            }
                            Button("Rewind", systemImage: "backward.end.circle") {
                                rewind = LiveRewind(store.live.snapshots)
                            }
                            .disabled(store.live.snapshots.count < 2)
                            .help("Compare two retained samples, including those collected during a pause.")
                            if snapshot?.truncated == true {
                                StatusPill(text: AppLocalization.string("Limited view"), color: .orange)
                            }
                        }
                        TrafficGraph(receive: snapshot?.history.rxBytesPerSecond ?? [], send: snapshot?.history.txBytesPerSecond ?? [])
                            .frame(height: 150)
                            .accessibilityLabel("Recent traffic")
                    }
                }

                if let change = store.live.latestChange {
                    GlassCard(prominent: change.kind == .status || change.kind == .warning) {
                        HStack(alignment: .top, spacing: 12) {
                            Image(systemName: changeIcon(change.kind))
                                .font(.title3)
                                .foregroundStyle(changeColor(change.kind))
                                .frame(width: 28, height: 28)
                            VStack(alignment: .leading, spacing: 5) {
                                HStack {
                                    Text("What changed")
                                        .font(.headline)
                                    StatusPill(text: change.kind == .stable ? "STABLE" : "NEW", color: changeColor(change.kind))
                                }
                                Text(change.headline)
                                    .font(.title3.weight(.semibold))
                                Text(change.detail)
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            Button("Capture incident", systemImage: "camera.metering.center.weighted") {
                                store.requestIncidentCapture()
                            }
                            .buttonStyle(.bordered)
                        }
                    }
                }

                if let story = snapshot?.activityStories?.last {
                    GlassCard {
                        VStack(alignment: .leading, spacing: 8) {
                            Label("Latest meaningful change", systemImage: "clock.arrow.circlepath").font(.headline)
                            Text(story.subject).font(.title3.weight(.semibold))
                            Text(story.eventTypes.map { $0.replacingOccurrences(of: "_", with: " ") }.joined(separator: " • "))
                                .foregroundStyle(.secondary)
                            Button("Open Timeline", systemImage: "arrow.right") { store.section = .timeline }
                        }
                    }
                }

                AskWireScopeView(store: store)

                HStack(alignment: .top, spacing: 14) {
                    GlassCard {
                        VStack(alignment: .leading, spacing: 12) {
                            Label("Network path", systemImage: "point.topleft.down.to.point.bottomright.curvepath")
                                .font(.headline)
                            statusRow("Interface", snapshot?.interfaces.first(where: { $0.status == "active" && !$0.isVPN })?.name ?? "—")
                            statusRow("DNS", snapshot?.dns.isEmpty == false ? AppLocalization.string("Visible") : AppLocalization.string("Not visible"))
                            statusRow("VPN", snapshot?.interfaces.contains(where: \.isVPN) == true ? AppLocalization.string("Active") : AppLocalization.string("Not active"))
                        }
                    }
                    GlassCard {
                        VStack(alignment: .leading, spacing: 12) {
                            Label("Quick actions", systemImage: "bolt.fill").font(.headline)
                            Button("Internet is slow", systemImage: "tortoise") { Task { await store.runSlowInternetDiagnosis(active: false) } }
                            Button("Which apps use the network?", systemImage: "app.badge") { store.section = .live }
                            Button("Check VPN / DNS", systemImage: "network.badge.shield.half.filled") { store.section = .health }
                            Button("Check connection protection", systemImage: "lock.shield") { Task { await store.runProtectionSnapshot() } }
                            Button("Watch an app or host", systemImage: "eye") { store.section = .watchlist }
                            Button("Save investigation", systemImage: "square.and.arrow.down") { store.saveRecentLive() }
                            Button("Capture incident", systemImage: "camera.metering.center.weighted") { store.requestIncidentCapture() }
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                    }
                }
            }
            .padding(24)
        }
        .appCanvas()
        .sheet(item: $rewind) { LiveRewindView(history: $0) }
    }

    private func statusRow(_ label: LocalizedStringKey, _ value: String) -> some View {
        HStack { Text(label).foregroundStyle(.secondary); Spacer(); Text(value).fontWeight(.medium) }
    }
    private var statusTitle: String {
        if store.live.isViewPaused { return AppLocalization.string("Paused") }
        if !store.live.isRunning { return AppLocalization.string("Monitoring stopped") }
        return switch snapshot?.status { case "connected": AppLocalization.string("Passive path visible"); case "limited": AppLocalization.string("There are limitations"); case "offline": AppLocalization.string("Needs attention"); default: AppLocalization.string("Checking…") }
    }
    private var statusExplanation: String {
        if store.live.isViewPaused || !store.live.isRunning {
            if let snapshot, let date = EvidenceTimestamp.parse(snapshot.timestamp) {
                return AppLocalization.string("Last sample") + " • " + date.formatted(date: .abbreviated, time: .standard)
            }
            return AppLocalization.string("No samples to display.")
        }
        return switch snapshot?.status { case "connected": AppLocalization.string("An interface, default route and DNS configuration are visible. External connectivity has not been tested."); case "limited": AppLocalization.string("Some network evidence is unavailable. Open Problems for a safe next step."); case "offline": AppLocalization.string("No active network path is visible right now."); default: AppLocalization.string("Starting passive monitoring. No external checks are running.") }
    }
    private var statusColor: Color { store.live.isViewPaused || !store.live.isRunning ? .secondary : snapshot?.status == "connected" ? .green : snapshot?.status == "offline" ? .red : .orange }
    private var statusIcon: String { store.live.isViewPaused || !store.live.isRunning ? "pause.circle" : snapshot?.status == "connected" ? "checkmark.shield.fill" : snapshot?.status == "offline" ? "wifi.slash" : "eye" }

    private func changeIcon(_ kind: LiveChangeSummary.Kind) -> String {
        switch kind {
        case .status: "arrow.triangle.2.circlepath"
        case .warning: "exclamationmark.triangle"
        case .activity: "point.3.connected.trianglepath.dotted"
        case .stable: "checkmark.circle"
        }
    }

    private func changeColor(_ kind: LiveChangeSummary.Kind) -> Color {
        switch kind {
        case .status: .orange
        case .warning: .red
        case .activity: .blue
        case .stable: .green
        }
    }
}

struct LiveMetric: View {
    let title: String; let value: String; let icon: String; let color: Color
    var body: some View {
        GlassCard {
            VStack(alignment: .leading, spacing: 10) {
                Image(systemName: icon).foregroundStyle(color)
                Text(value).font(.title2.bold()).monospacedDigit().lineLimit(1).minimumScaleFactor(0.7)
                Text(title).font(.caption).foregroundStyle(.secondary)
            }.frame(maxWidth: .infinity, alignment: .leading)
        }
    }
}

struct TrafficGraph: View {
    let receive: [Double]; let send: [Double]
    var body: some View {
        GeometryReader { proxy in
            ZStack {
                RoundedRectangle(cornerRadius: 12).fill(.primary.opacity(0.025))
                line(receive, size: proxy.size).stroke(.cyan, style: StrokeStyle(lineWidth: 2.5, lineJoin: .round))
                line(send, size: proxy.size).stroke(.purple, style: StrokeStyle(lineWidth: 2, lineJoin: .round))
                VStack {
                    HStack(spacing: 14) {
                        Label("Download", systemImage: "arrow.down").foregroundStyle(.cyan)
                        Label("Upload", systemImage: "arrow.up").foregroundStyle(.purple)
                        Spacer()
                        Text("Peak \(byteRate(max(receive.max() ?? 0, send.max() ?? 0)))")
                            .foregroundStyle(.secondary)
                    }
                    .font(.caption)
                    .padding(10)
                    Spacer()
                }
            }
        }
    }
    private func line(_ values: [Double], size: CGSize) -> Path {
        var path = Path(); guard values.count > 1 else { return path }
        let ceiling = max(1, max(receive.max() ?? 0, send.max() ?? 0))
        for (index, value) in values.enumerated() {
            let point = CGPoint(x: size.width * CGFloat(index) / CGFloat(max(1, values.count - 1)), y: size.height * (1 - CGFloat(value / ceiling)))
            index == 0 ? path.move(to: point) : path.addLine(to: point)
        }
        return path
    }
}

struct LiveActivityView: View {
    @Bindable var store: AppStore
    @AppStorage("informationDensity") private var density = InformationDensity.balanced.rawValue
    @State private var sort = ActivitySort.activity
    @State private var scope = ActivityScope.all
    @State private var showSocketLens = false
    @State private var capturedFrame = LensFrame(nil)
    @State private var capturedTimestamp: String?

    private var groups: [LiveConnectionGroup] {
        let scoped = store.filteredActivityGroups.filter { activity in
            switch scope {
            case .all: true
            case .watched: store.isWatched(activity)
            case .direct: activity.classification == "direct"
            case .protected: activity.classification == "vpn" || activity.classification == "tunnel"
            case .local: activity.classification == "local"
            }
        }
        return switch sort {
        case .activity: scoped.sorted { $0.connectionCount > $1.connectionCount }
        case .application: scoped.sorted { $0.application.localizedCaseInsensitiveCompare($1.application) == .orderedAscending }
        case .route: scoped.sorted { $0.classification < $1.classification }
        }
    }

    private var selection: Binding<LiveConnectionGroup.ID?> {
        Binding(
            get: { store.selectedActivity?.id },
            set: { id in store.selectedActivity = groups.first { $0.id == id } }
        )
    }

    private var hasFilters: Bool {
        scope != .all || !store.searchText.isEmpty || store.activeFocus != nil
    }

    private func resetFilters() {
        scope = .all
        store.searchText = ""
        store.clearFocus()
    }

    var body: some View {
        Table(groups, selection: selection) {
            TableColumn("Application") { activity in
                HStack(spacing: 7) {
                    if store.isWatched(activity) {
                        Image(systemName: "eye.fill")
                            .foregroundStyle(.green)
                            .help("Matches the local watchlist")
                    }
                    VStack(alignment: .leading, spacing: 1) {
                        Text(activity.application)
                        if density == InformationDensity.dense.rawValue {
                            Text("PID \(activity.pid)").font(.caption2).foregroundStyle(.secondary)
                        }
                    }
                }
                .contextMenu {
                    Button("Watch Destination", systemImage: "eye") { store.addActivityToWatchlist(activity) }
                    Button("Watch Application", systemImage: "app.badge") { store.addActivityToWatchlist(activity, application: true) }
                    Divider()
                    Button("Focus", systemImage: "scope") { store.focus(on: activity.destination) }
                }
            }
            TableColumn("Destination") { Text($0.destination).lineLimit(1) }
            TableColumn("Activity") { activity in
                VStack(alignment: .leading, spacing: 1) {
                    Text("\(activity.connectionCount) connection\(activity.connectionCount == 1 ? "" : "s")")
                    if density == InformationDensity.dense.rawValue {
                        Text(activity.protocols.joined(separator: ", ")).font(.caption2).foregroundStyle(.secondary)
                    }
                }
            }
            TableColumn("Route") { Text(routeTitle($0.classification)).lineLimit(1) }
        }
        .navigationTitle("Activity")
        .sheet(isPresented: $showSocketLens) {
            SocketLensView(source: .captured(capturedFrame, timestamp: capturedTimestamp))
        }
        .overlay { emptyState }
        .onChange(of: groups, initial: true) { _, visibleGroups in
            if let selected = store.selectedActivity {
                store.selectedActivity = visibleGroups.first { $0.id == selected.id }
            }
        }
        .safeAreaInset(edge: .bottom, spacing: 0) {
            HStack {
                Text("\(groups.count) application destinations")
                    .font(.caption).foregroundStyle(.secondary)
                if store.live.isViewPaused {
                    Label("View paused; collection continues", systemImage: "pause.circle")
                        .font(.caption).foregroundStyle(.orange)
                }
                Spacer()
                if hasFilters {
                    Button("Reset Filters", action: resetFilters)
                        .buttonStyle(.borderless)
                }
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 8)
            .background(.bar)
        }
        .toolbar {
            ToolbarItem {
                Button("Socket filters", systemImage: "line.3.horizontal.decrease.circle") {
                    let snapshot = store.live.latest
                    capturedFrame = LensFrame(snapshot: snapshot)
                    capturedTimestamp = snapshot?.timestamp
                    showSocketLens = true
                }
            }
            ToolbarItem {
                Picker("Show", selection: $scope) {
                    ForEach(ActivityScope.allCases) { item in
                        Label(item.title, systemImage: item.systemImage).tag(item)
                    }
                }
                .pickerStyle(.menu)
                .help("Filter visible activity by watch status or observed route")
            }
            ToolbarItem {
                Picker("Sort", selection: $sort) {
                    ForEach(ActivitySort.allCases) { Text($0.title).tag($0) }
                }
                .pickerStyle(.menu)
            }
            ToolbarItem {
                Menu {
                    Button("Watch Destination", systemImage: "eye") {
                        guard let activity = store.selectedActivity else { return }
                        store.addActivityToWatchlist(activity)
                    }
                    .disabled(store.selectedActivity == nil)
                    Button("Watch Application", systemImage: "app.badge") {
                        guard let activity = store.selectedActivity else { return }
                        store.addActivityToWatchlist(activity, application: true)
                    }
                    .disabled(store.selectedActivity == nil)
                    Divider()
                    Button("Open Watchlist", systemImage: "eye.circle") { store.section = .watchlist }
                } label: {
                    Label("Watch", systemImage: "eye")
                }
            }
            ToolbarItem {
                Button {
                    store.live.toggleViewPause()
                } label: {
                    Label(store.live.isViewPaused ? "Resume View" : "Pause View", systemImage: store.live.isViewPaused ? "play.fill" : "pause.fill")
                }
                .help(store.live.isViewPaused
                    ? "Resume visual updates. Collection continued while paused."
                    : "Freeze the visible snapshot without stopping collection.")
            }
        }
    }

    @ViewBuilder
    private var emptyState: some View {
        if groups.isEmpty && hasFilters {
            ContentUnavailableView {
                Label("No matching activity", systemImage: "line.3.horizontal.decrease.circle")
            } description: {
                Text("Try another search or reset the filters to show all observed activity.")
            } actions: {
                Button("Reset Filters", action: resetFilters)
            }
        } else if groups.isEmpty {
            ContentUnavailableView(
                "No active connections",
                systemImage: "network.slash",
                description: Text("WireScope will show applications as they use the network.")
            )
        }
    }

    private func routeTitle(_ value: String) -> String {
        switch value {
        case "local": AppLocalization.string("Local")
        case "vpn": AppLocalization.string("VPN")
        case "tunnel": AppLocalization.string("Tunnel")
        case "direct": AppLocalization.string("Direct")
        default: AppLocalization.string("Unknown")
        }
    }
}

private enum ActivityScope: String, CaseIterable, Identifiable {
    case all, watched, direct, protected, local

    var id: String { rawValue }
    var title: String {
        switch self {
        case .all: AppLocalization.string("All")
        case .watched: AppLocalization.string("Watched")
        case .direct: AppLocalization.string("Direct")
        case .protected: AppLocalization.string("VPN / Tunnel")
        case .local: AppLocalization.string("Local")
        }
    }
    var systemImage: String {
        switch self {
        case .all: "line.3.horizontal.decrease.circle"
        case .watched: "eye.fill"
        case .direct: "arrow.up.right"
        case .protected: "lock.shield"
        case .local: "house"
        }
    }
}

private enum ActivitySort: String, CaseIterable, Identifiable {
    case activity, application, route
    var id: String { rawValue }
    var title: String {
        switch self {
        case .activity: AppLocalization.string("Most active")
        case .application: AppLocalization.string("Application")
        case .route: AppLocalization.string("Route")
        }
    }
}

struct InternetCheckView: View {
    @Bindable var store: AppStore
    private var snapshot: LiveSnapshot? { store.live.latest }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                HStack(alignment: .top) {
                    VStack(alignment: .leading, spacing: 5) {
                        Text("Network Health").font(.largeTitle.bold())
                        Text("A calm view of what WireScope can currently observe.")
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    StatusPill(text: snapshot == nil ? "Waiting for snapshot" : healthTitle, color: healthColor)
                }

                HealthSummaryCard(
                    title: healthTitle,
                    subtitle: "Active checks contact selected test hosts only after you press the button.",
                    detail: healthDetail,
                    systemImage: healthIcon,
                    color: healthColor
                )

                NetworkProfilesCard(store: store)

                GlassCard {
                    VStack(spacing: 0) {
                        PassiveHealthRow(
                            title: AppLocalization.string("Internet path"),
                            value: store.live.latest?.status ?? "checking",
                            healthy: store.live.latest?.status == "connected"
                        )
                        Divider()
                        PassiveHealthRow(
                            title: AppLocalization.string("Interface"),
                            value: store.live.latest?.interfaces.first(where: { $0.status == "active" && !$0.isVPN })?.name ?? AppLocalization.string("Not visible"),
                            healthy: store.live.latest?.interfaces.contains(where: { $0.status == "active" && !$0.isVPN }) == true
                        )
                        Divider()
                        PassiveHealthRow(
                            title: AppLocalization.string("DNS configuration"),
                            value: store.live.latest?.dns.isEmpty == false ? AppLocalization.string("Visible") : AppLocalization.string("Not visible"),
                            healthy: store.live.latest?.dns.isEmpty == false
                        )
                        Divider()
                        PassiveHealthRow(
                            title: AppLocalization.string("VPN"),
                            value: store.live.latest?.interfaces.contains(where: \.isVPN) == true ? AppLocalization.string("Active") : AppLocalization.string("Not active"),
                            healthy: nil
                        )
                        Divider()
                        PassiveHealthRow(
                            title: AppLocalization.string("Privacy"),
                            value: AppLocalization.string("Passive • Local only"),
                            healthy: true
                        )
                    }
                }
                HStack {
                    Button("Run passive check", systemImage: "eye") { Task { await store.runInternetCheck(active: false) } }
                    Button("Run full internet check", systemImage: "play.fill") { Task { await store.runSlowInternetDiagnosis(active: true) } }.buttonStyle(.borderedProminent)
                    Button("Check protection", systemImage: "lock.shield") { Task { await store.runProtectionSnapshot() } }
                }
                if store.isLoading { ProgressView("Checking DNS, latency, TLS, HTTP and network quality…") }
                if let result = store.networkCheck {
                    GlassCard(prominent: result.status != "healthy") {
                        VStack(alignment: .leading, spacing: 12) {
                            StatusPill(
                                text: result.status,
                                color: result.status == "healthy" ? .green : result.status == "visible" ? .blue : .orange
                            )
                            ForEach(result.issues) { issue in
                                VStack(alignment: .leading, spacing: 4) {
                                    Text(AppLocalization.engineText(issue.title)).font(.headline)
                                    Text(AppLocalization.engineText(issue.detail)).foregroundStyle(.secondary)
                                    Label(AppLocalization.engineText(issue.recommendation), systemImage: "arrow.right.circle")
                                }.padding(.vertical, 4)
                            }
                            if result.issues.isEmpty { Label("No problems were found in this check.", systemImage: "checkmark.circle.fill").foregroundStyle(.green) }
                        }
                    }
                }
                if let diagnosis = store.diagnosticResult {
                    GlassCard(prominent: diagnosis.status == "attention") {
                        VStack(alignment: .leading, spacing: 12) {
                            HStack {
                                Label("Why the internet feels slow", systemImage: "tortoise")
                                    .font(.headline)
                                Spacer()
                                StatusPill(
                                    text: AppLocalization.status(diagnosis.status),
                                    color: diagnosis.status == "healthy" ? .green : diagnosis.status == "attention" ? .orange : .secondary
                                )
                            }
                            Text(AppLocalization.engineText(diagnosis.answer)).font(.title3.weight(.semibold))
                            if let confidence = diagnosis.confidence {
                                Text("Confidence \(Int(confidence * 100))%")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            if let remediation = diagnosis.remediation {
                                Label(AppLocalization.engineText(remediation), systemImage: "arrow.right.circle")
                                    .font(.callout)
                                    .foregroundStyle(.secondary)
                            }
                            ForEach(diagnosis.visibilityLimitations.prefix(3), id: \.self) { limitation in
                                Label(AppLocalization.visibilityLimitation(limitation), systemImage: "eye.slash")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            if let probe = diagnosis.requiredProbe, probe.active {
                                Button("Run explicit active check", systemImage: "play.fill") {
                                    Task { await store.runSlowInternetDiagnosis(active: true) }
                                }
                                .buttonStyle(.borderedProminent)
                            }
                        }
                    }
                }
                if let guardReport = store.guardReport {
                    GlassCard(prominent: guardReport.summary.attention > 0) {
                        VStack(alignment: .leading, spacing: 12) {
                            HStack {
                                Label("Connection protection", systemImage: "lock.shield")
                                    .font(.headline)
                                Spacer()
                                StatusPill(
                                    text: guardReport.summary.attention > 0 ? "ATTENTION" : "OBSERVING",
                                    color: guardReport.summary.attention > 0 ? .orange : .green
                                )
                            }
                            Text("\(guardReport.summary.events) events across \(guardReport.summary.snapshots) local snapshot\(guardReport.summary.snapshots == 1 ? "" : "s")")
                                .font(.title3.weight(.semibold))
                            Text(guardReport.scope.blocksTraffic ? "Traffic enforcement is active." : "Passive only • nothing was blocked")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            ForEach(guardReport.events.prefix(8)) { event in
                                VStack(alignment: .leading, spacing: 3) {
                                    HStack {
                                        StatusPill(text: event.severity.uppercased(), color: event.severity == "warning" ? .orange : .secondary)
                                        Text(event.title).fontWeight(.medium)
                                    }
                                    Text(event.detail).font(.caption).foregroundStyle(.secondary)
                                }
                            }
                            if guardReport.events.isEmpty {
                                Label("No protected-scope changes were observed.", systemImage: "checkmark.shield.fill")
                                    .foregroundStyle(.green)
                            }
                            Button("Refresh protection snapshot", systemImage: "arrow.clockwise") {
                                Task { await store.runProtectionSnapshot() }
                            }
                        }
                    }
                }
                DisclosureGroup("Network evidence") {
                    VStack(alignment: .leading, spacing: 10) {
                        ForEach(store.live.latest?.interfaces ?? []) { item in
                            LabeledContent(item.name, value: "\(item.status) • MTU \(item.mtu?.description ?? "—")")
                        }
                        Divider()
                        LabeledContent("DNS", value: store.live.latest?.dns.first?.displayText ?? "Not visible")
                        LabeledContent("VPN", value: store.live.latest?.vpn.displayText ?? "Not visible")
                        LabeledContent("Route", value: store.live.latest?.routes.first?.displayText ?? "Not visible")
                    }
                    .padding(.top, 8)
                }
                .padding(14)
                .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 14))
            }.padding(24)
        }.appCanvas()
    }
    private var healthTitle: String {
        switch snapshot?.status {
        case "connected": AppLocalization.string("Passive path visible")
        case "limited": AppLocalization.string("Some evidence is limited")
        case "offline": AppLocalization.string("Network needs attention")
        default: AppLocalization.string("No snapshot yet")
        }
    }

    private var healthDetail: String {
        guard let snapshot else { return AppLocalization.string("Start passive monitoring to populate the baseline") }
        let visible = [
            snapshot.status == "connected",
            snapshot.interfaces.contains(where: { $0.status == "active" && !$0.isVPN }),
            !snapshot.dns.isEmpty,
            true
        ].filter { $0 }.count
        return AppLocalization.string("\(visible) of 4 passive signals visible")
    }

    private var healthColor: Color {
        switch snapshot?.status {
        case "connected": .green
        case "offline": .red
        default: .orange
        }
    }

    private var healthIcon: String {
        switch snapshot?.status {
        case "connected": "checkmark.shield.fill"
        case "offline": "wifi.slash"
        default: "eye"
        }
    }
}

private struct PassiveHealthRow: View {
    let title: String
    let value: String
    let healthy: Bool?

    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: healthy == true ? "checkmark.circle.fill" : healthy == false ? "exclamationmark.triangle.fill" : "minus.circle")
                .foregroundStyle(healthy == true ? .green : healthy == false ? .orange : .secondary)
                .frame(width: 20)
            Text(title)
            Spacer()
            Text(value.replacingOccurrences(of: "_", with: " "))
                .foregroundStyle(.secondary)
        }
        .padding(.vertical, 11)
    }
}

struct ProblemsView: View {
    @Bindable var store: AppStore
    @State private var showResolved = false

    private var displayedFindings: [Finding] {
        (showResolved ? store.filteredFindings : store.filteredFindings.filter {
            store.findingReview(for: $0).status != .resolved
        }).sorted(by: FindingPriority.precedes)
    }

    var body: some View {
        List {
            Section {
                HStack {
                    Label("\(store.unresolvedFindingCount) \(AppLocalization.string("open findings"))", systemImage: "checklist")
                    Spacer()
                    Toggle("Show resolved", isOn: $showResolved)
                        .toggleStyle(.switch)
                }
            }
            if displayedFindings.isEmpty && store.live.warningCount == 0 {
                Section {
                    VStack(alignment: .leading, spacing: 8) {
                        Label(emptyTitle, systemImage: emptyIcon)
                            .font(.title3.weight(.semibold))
                            .foregroundStyle(.primary)
                        Text(emptyDetail)
                            .foregroundStyle(.secondary)
                        if let timestamp = store.live.latest?.timestamp {
                            Text("Last passive analysis: \(timestamp)").font(.caption).foregroundStyle(.tertiary)
                        }
                    }
                    .padding(.vertical, 8)
                }
            }
            if !displayedFindings.isEmpty {
                Section("Investigation findings") {
                    ForEach(displayedFindings) { finding in
                        Button {
                            store.selectedFinding = finding
                            NotificationCenter.default.post(name: .wireScopeShowInspector, object: nil)
                        } label: {
                            HStack(alignment: .top, spacing: 12) {
                                Image(systemName: "exclamationmark.shield")
                                    .foregroundStyle(findingColor(finding.severity))
                                VStack(alignment: .leading, spacing: 4) {
                                    Text(AppLocalization.engineText(finding.title)).font(.headline)
                                    Text(AppLocalization.engineText(finding.explanation)).foregroundStyle(.secondary).lineLimit(2)
                                    HStack {
                                        Text(AppLocalization.severity(finding.severity))
                                        if let confidence = finding.confidence {
                                            Text("• \(Int(confidence * 100))% \(AppLocalization.string("confidence"))")
                                        }
                                    }
                                    .font(.caption)
                                    .foregroundStyle(.tertiary)
                                    let review = store.findingReview(for: finding)
                                    if review.status != .open || !review.note.isEmpty {
                                        HStack(spacing: 8) {
                                            Label(review.status.title, systemImage: review.status.systemImage)
                                            if !review.note.isEmpty {
                                                Label("Note", systemImage: "note.text")
                                            }
                                        }
                                        .font(.caption)
                                        .foregroundStyle(review.status == .resolved ? .green : .secondary)
                                    }
                                }
                            }
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                    }
                }
            }
            Section("Live limitations") {
                ForEach(store.live.latest?.warnings ?? []) { warning in
                    Label { VStack(alignment: .leading) { Text(warning.code); Text(warning.message).font(.caption).foregroundStyle(.secondary) } } icon: { Image(systemName: "exclamationmark.triangle").foregroundStyle(.orange) }
                }
                ForEach(store.live.sensorErrors) { warning in
                    Label { VStack(alignment: .leading) { Text(warning.code); Text(warning.message).font(.caption).foregroundStyle(.secondary) } } icon: { Image(systemName: "sensor.tag.radiowaves.forward").foregroundStyle(.orange) }
                }
                if let diagnostic = store.live.lastEngineDiagnostic {
                    Label {
                        VStack(alignment: .leading) {
                            Text("Engine diagnostic")
                            Text(diagnostic).font(.caption).foregroundStyle(.secondary).lineLimit(4)
                        }
                    } icon: {
                        Image(systemName: "terminal").foregroundStyle(.orange)
                    }
                }
                if let error = store.live.errorMessage {
                    Label(error, systemImage: "exclamationmark.triangle").foregroundStyle(.orange)
                } else if store.live.latest == nil {
                    Label("No snapshot yet", systemImage: "eye.slash").foregroundStyle(.secondary)
                } else if !store.live.isRunning {
                    Label("Monitoring stopped", systemImage: "pause.circle").foregroundStyle(.secondary)
                } else if store.live.warningCount == 0 {
                    Label("No current warnings", systemImage: "checkmark.circle.fill").foregroundStyle(.green)
                }
            }
            Section("Safe next steps") {
                Button("Run passive check") { Task { await store.runInternetCheck(active: false) } }
                Button("Open network evidence") { store.section = .health }
            }
        }.navigationTitle("Issues")
    }

    private var emptyTitle: String {
        if store.isLoading { return AppLocalization.string("Reading local evidence…") }
        if !store.searchText.isEmpty || store.activeFocus != nil { return AppLocalization.string("No matching findings") }
        if !store.findings.isEmpty { return AppLocalization.string("All findings are resolved") }
        if store.summary != nil { return AppLocalization.string("No findings stored") }
        return AppLocalization.string("No investigation has been analyzed")
    }

    private func findingColor(_ severity: String) -> Color {
        switch severity.lowercased() {
        case "critical", "error": .red
        case "warning": .orange
        case "notice", "info": .blue
        default: .secondary
        }
    }

    private var emptyIcon: String { store.isLoading ? "hourglass" : "doc.text.magnifyingglass" }

    private var emptyDetail: String {
        if !store.searchText.isEmpty || store.activeFocus != nil {
            return AppLocalization.string("Try another severity or search term.")
        }
        if store.findings.isEmpty {
            return AppLocalization.string("Open or record a session, then run Core Analysis to generate findings. Live sensor warnings are shown separately below.")
        }
        return AppLocalization.string("Review status is recorded locally. It does not prove that the original network condition has changed.")
    }
}

struct NetworkDetailsView: View {
    @Bindable var store: AppStore
    var body: some View {
        List {
            Section("Interfaces") { ForEach(store.live.latest?.interfaces ?? []) { item in LabeledContent(item.name, value: "\(item.status) • MTU \(item.mtu?.description ?? "—")") } }
            Section("DNS") { ForEach(Array((store.live.latest?.dns ?? []).enumerated()), id: \.offset) { _, value in Text(value.displayText).textSelection(.enabled) } }
            Section("Routes") { ForEach(Array((store.live.latest?.routes ?? []).enumerated()), id: \.offset) { _, value in Text(value.displayText).font(.system(.caption, design: .monospaced)).textSelection(.enabled) } }
            Section("VPN") { Text(store.live.latest?.vpn.displayText ?? "—").textSelection(.enabled) }
        }.navigationTitle("DNS & VPN")
    }
}


func byteRate(_ value: Double) -> String {
    let formatter = ByteCountFormatter(); formatter.countStyle = .file
    return formatter.string(fromByteCount: Int64(value)) + "/s"
}
