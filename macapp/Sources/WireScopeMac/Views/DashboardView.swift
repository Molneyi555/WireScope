import SwiftUI

struct DashboardView: View {
    @Bindable var store: AppStore
    @AppStorage("appMode") private var appMode = AppMode.standard.rawValue

    private let metricColumns = [
        GridItem(.adaptive(minimum: 170, maximum: 300), spacing: 16, alignment: .top)
    ]

    private let detailColumns = [
        GridItem(.adaptive(minimum: 320, maximum: 640), spacing: 16, alignment: .top)
    ]

    var body: some View {
        ScrollView {
            if let summary = store.summary {
                VStack(alignment: .leading, spacing: 22) {
                    hero(summary)
                    GlassCluster {
                        LazyVGrid(columns: metricColumns, spacing: 16) {
                            metricButton(
                                title: "Events",
                                value: summary.counts.events,
                                systemImage: "waveform.path.ecg",
                                tint: .blue,
                                destination: .timeline,
                                hint: "Open the evidence timeline"
                            )
                            metricButton(
                                title: "Entities",
                                value: summary.counts.entities,
                                systemImage: "point.3.filled.connected.trianglepath.dotted",
                                tint: .purple,
                                destination: .queryLab,
                                hint: "Explore session entities in Query Lab"
                            )
                            metricButton(
                                title: "Relations",
                                value: summary.counts.relations,
                                systemImage: "arrow.triangle.branch",
                                tint: .teal,
                                destination: .queryLab,
                                hint: "Explore session relations in Query Lab"
                            )
                            metricButton(
                                title: "Findings",
                                value: summary.counts.findings,
                                systemImage: "shield.lefthalf.filled",
                                tint: summary.counts.findings > 0 ? .orange : .green,
                                destination: findingsDestination,
                                hint: "Open prioritized findings"
                            )
                            metricButton(
                                title: "Applications",
                                value: store.live.latest?.connectionSummary.applications ?? 0,
                                systemImage: "app.badge",
                                tint: .blue,
                                destination: .live,
                                hint: "Open live application activity"
                            )
                        }
                    }
                    LazyVGrid(columns: detailColumns, alignment: .leading, spacing: 16) {
                        healthCard
                        visibilityCard
                    }
                    activityCard
                }
                .padding(26)
            } else {
                EmptyWorkspaceView(open: store.chooseSession, record: store.startRecording)
                    .frame(maxWidth: .infinity, minHeight: 600)
                    .padding(32)
            }
        }
        .appCanvas()
        .navigationTitle(store.summary?.sessions.last?.title ?? "Overview")
    }

    private func hero(_ summary: SessionSummary) -> some View {
        GlassCard(prominent: true) {
            HStack(spacing: 20) {
                ZStack {
                    Circle().fill(Color.accentColor.opacity(0.12)).frame(width: 74, height: 74)
                    Image(systemName: "scope")
                        .font(.system(size: 31, weight: .medium))
                        .foregroundStyle(.tint)
                }
                VStack(alignment: .leading, spacing: 7) {
                    HStack {
                        Text(summary.sessions.last?.title ?? "WireScope Investigation")
                            .font(.title.bold())
                        StatusPill(
                            text: (summary.sessions.last?.status ?? "unknown").capitalized,
                            color: summary.sessions.last?.status == "complete" ? .green : .orange
                        )
                    }
                    Text(store.sessionURL?.path(percentEncoded: false) ?? summary.path)
                        .font(.callout)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                    Text(store.activityMessage)
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                VStack(alignment: .trailing, spacing: 8) {
                    Text("SCHEMA V\(summary.schemaVersion)")
                        .font(.caption2.weight(.bold))
                        .foregroundStyle(.secondary)
                    Button("Share-Safe Report", systemImage: "lock.shield") {
                        store.generateShareSafeReport()
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.large)
                    .help("Strictly sanitized derivative; review before publishing")
                }
            }
        }
    }

    private var healthCard: some View {
        GlassCard {
            VStack(alignment: .leading, spacing: 14) {
                Label("Integrity & Readiness", systemImage: "checkmark.shield")
                    .font(.headline)
                if let verification = store.verification {
                    HStack {
                        StatusPill(text: verification.passed ? "Verified" : "Needs attention", color: verification.passed ? .green : .red)
                        Text("\(verification.checks.filter(\.passed).count)/\(verification.checks.count) checks")
                            .foregroundStyle(.secondary)
                    }
                    ForEach(verification.checks.prefix(4)) { check in
                        Label(check.name.replacingOccurrences(of: "-", with: " ").capitalized,
                              systemImage: check.passed ? "checkmark.circle.fill" : "exclamationmark.triangle.fill")
                            .foregroundStyle(check.passed ? Color.secondary : Color.orange)
                    }
                } else {
                    ProgressView().controlSize(.small)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    private var visibilityCard: some View {
        Button {
            store.section = .networkDetails
        } label: {
            GlassCard {
                VStack(alignment: .leading, spacing: 14) {
                    Label("Sensor Visibility", systemImage: "eye")
                        .font(.headline)
                    if let doctor = store.doctor {
                        HStack {
                            StatusPill(
                                text: doctor.state.replacingOccurrences(of: "-", with: " ").capitalized,
                                color: doctor.state == "ready" ? .green : .orange
                            )
                            Spacer()
                            Text("\(doctor.coverage.filter { $0.status == "observed" }.count)/\(doctor.coverage.count) \(AppLocalization.string("observed"))")
                                .foregroundStyle(.secondary)
                        }
                        ForEach(doctor.coverage.prefix(4)) { item in
                            HStack {
                                Image(systemName: item.status == "observed" ? "eye.fill" : "eye.slash")
                                    .foregroundStyle(item.status == "observed" ? .green : .secondary)
                                Text(item.title)
                                Spacer()
                                Text(item.status.replacingOccurrences(of: "-", with: " "))
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                        }
                    } else {
                        ProgressView().controlSize(.small)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
        .buttonStyle(.plain)
        .contentShape(Rectangle())
        .help("Open interfaces, routes, DNS, and VPN details")
        .accessibilityLabel("Sensor Visibility")
        .accessibilityHint("Opens network details")
    }

    private var activityCard: some View {
        GlassCard {
            VStack(alignment: .leading, spacing: 14) {
                HStack {
                    Label("Latest Activity", systemImage: "clock.arrow.circlepath")
                        .font(.headline)
                    Spacer()
                    Button("Open Timeline") { store.section = .timeline }
                        .buttonStyle(.link)
                }
                ForEach(store.timeline.prefix(6)) { event in
                    HStack(spacing: 12) {
                        Image(systemName: icon(for: event.eventType))
                            .foregroundStyle(.secondary)
                            .frame(width: 20)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(event.eventType).lineLimit(1)
                            Text(event.source).font(.caption).foregroundStyle(.secondary)
                        }
                        Spacer()
                        Text(event.timestamp)
                            .font(.caption.monospacedDigit())
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }
                }
            }
        }
    }

    private func icon(for event: String) -> String {
        if event.contains("dns") { return "network" }
        if event.contains("tls") { return "lock.shield" }
        if event.contains("http") || event.contains("browser") { return "globe" }
        if event.contains("connection") { return "point.3.connected.trianglepath.dotted" }
        return "waveform.path.ecg"
    }

    private var findingsDestination: AppSection {
        AppMode(rawValue: appMode) == .expert ? .findings : .issues
    }

    private func metricButton(
        title: LocalizedStringKey,
        value: Int,
        systemImage: String,
        tint: Color,
        destination: AppSection,
        hint: LocalizedStringKey
    ) -> some View {
        Button {
            store.section = destination
        } label: {
            MetricCard(title: title, value: value, systemImage: systemImage, tint: tint)
                .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .help(Text(hint))
        .accessibilityLabel(Text(title))
        .accessibilityValue(value.formatted())
        .accessibilityHint(Text(hint))
    }
}
