import SwiftUI

struct TimelineView: View {
    @Bindable var store: AppStore
    @State private var selectedStory: TimelineStory.ID?
    @AppStorage("informationDensity") private var density = InformationDensity.balanced.rawValue
    @State private var window = TimelineWindow.all
    @State private var rangeStart: TimelineStory.ID?
    @State private var rangeEnd: TimelineStory.ID?
    @State private var analysis: TimelineSelectionAnalysis?
    @State private var isReplaying = false
    @State private var replayIndex = 0.0

    private var stories: [TimelineStory] {
        TimelineStory.visible(engine: store.activityStories, events: store.investigationTimeline,
                              focus: store.activeFocus, query: store.searchText, window: window)
    }
    private var replayStories: [TimelineStory] { Array(stories.reversed()) }
    private var storyIDs: [TimelineStory.ID] { stories.map(\.id) }

    var body: some View {
        Group {
            if store.sessionURL == nil {
                EmptyWorkspaceView(open: store.chooseSession, record: store.startRecording)
                    .padding(32)
            } else {
                VStack(spacing: 0) {
                    TimelineControls(
                        window: $window,
                        isReplaying: $isReplaying,
                        replayIndex: $replayIndex,
                        maximumReplayIndex: Double(max(0, replayStories.count - 1)),
                        replayItemCount: replayStories.count,
                        hasSelection: selectedStory.map(storyIDs.contains) ?? false,
                        hasRange: rangeStart != nil && rangeEnd != nil,
                        setStart: { rangeStart = selectedStory },
                        setEnd: { rangeEnd = selectedStory },
                        analyze: analyzeRange
                    )
                    Divider()
                    TimelineSummary(
                        storyCount: stories.count,
                        eventCount: stories.reduce(0) { $0 + $1.events.count },
                        isFocused: store.activeFocus != nil
                    )
                    Divider()
                    ScrollViewReader { proxy in
                    List(selection: $selectedStory) {
                        if !stories.isEmpty {
                            Section("Activity stories") {
                                ForEach(stories) { story in
                                    TimelineStoryRow(
                                        story: story,
                                        density: density,
                                        isRangeBoundary: story.id == rangeStart || story.id == rangeEnd
                                    )
                                    .tag(story.id)
                                    .id(story.id)
                                }
                            }
                        }
                    }
                    .listStyle(.inset)
                    .overlay {
                        if stories.isEmpty { ContentUnavailableView.search(text: store.searchText) }
                    }
                    .onChange(of: selectedStory) { _, id in
                        if let id { proxy.scrollTo(id, anchor: .center) }
                    }
                    }
                }
            }
        }
        .appCanvas()
        .navigationTitle("Timeline")
        .onChange(of: selectedStory) { _, id in
            guard let story = stories.first(where: { $0.id == id }) else {
                store.selectedEvent = nil
                return
            }
            if !story.events.contains(where: { $0.id == store.selectedEvent?.id }) {
                store.selectedEvent = story.events.first
            }
        }
        .onChange(of: storyIDs, initial: true) { _, visibleStoryIDs in
            reconcileTimelineState(visibleStoryIDs: visibleStoryIDs)
            focusRequestedEvent()
        }
        .onChange(of: store.timelineFocusEventID, initial: true) { _, _ in focusRequestedEvent() }
        .onChange(of: store.sessionURL) { _, _ in
            reconcileTimelineState(visibleStoryIDs: [])
        }
        .onChange(of: replayIndex) { _, value in
            guard !replayStories.isEmpty else { return }
            let index = min(replayStories.count - 1, max(0, Int(value.rounded())))
            selectedStory = replayStories[index].id
            store.selectedEvent = replayStories[index].events.first
        }
        .task(id: isReplaying) {
            while isReplaying {
                let maximumReplayIndex = Double(max(0, replayStories.count - 1))
                guard replayIndex < maximumReplayIndex else { break }
                try? await Task.sleep(for: .milliseconds(700))
                guard !Task.isCancelled, isReplaying else { break }
                let refreshedMaximum = Double(max(0, replayStories.count - 1))
                replayIndex = min(replayIndex + 1, refreshedMaximum)
            }
            if replayIndex >= Double(max(0, replayStories.count - 1)) { isReplaying = false }
        }
        .sheet(item: $analysis) { value in
            TimelineAnalysisView(analysis: value)
        }
    }

    private func focusRequestedEvent() {
        guard let eventID = store.timelineFocusEventID else { return }
        window = .all
        isReplaying = false
        guard let story = stories.first(where: { $0.events.contains(where: { $0.id == eventID }) }) else { return }
        selectedStory = story.id
        store.selectedEvent = story.events.first { $0.id == eventID }
        store.timelineFocusEventID = nil
    }

    private func reconcileTimelineState(visibleStoryIDs: [TimelineStory.ID]) {
        let next = TimelineStateReconciler.reconcile(
            visibleStoryIDs: visibleStoryIDs,
            selectedStory: selectedStory,
            rangeStart: rangeStart,
            rangeEnd: rangeEnd,
            replayIndex: replayIndex,
            isReplaying: isReplaying
        )
        let selectionBecameInvalid = selectedStory != nil && next.selectedStory == nil
        if selectedStory != next.selectedStory { selectedStory = next.selectedStory }
        if rangeStart != next.rangeStart { rangeStart = next.rangeStart }
        if rangeEnd != next.rangeEnd { rangeEnd = next.rangeEnd }
        if replayIndex != next.replayIndex { replayIndex = next.replayIndex }
        if isReplaying != next.isReplaying { isReplaying = next.isReplaying }
        if selectionBecameInvalid { store.selectedEvent = nil }
    }

    private func analyzeRange() {
        guard let start = rangeStart,
              let end = rangeEnd,
              let first = stories.firstIndex(where: { $0.id == start }),
              let last = stories.firstIndex(where: { $0.id == end }) else { return }
        let bounds = min(first, last)...max(first, last)
        analysis = TimelineSelectionAnalysis.make(from: bounds.map { stories[$0] })
    }
}

struct TimelineViewState: Equatable {
    let selectedStory: String?
    let rangeStart: String?
    let rangeEnd: String?
    let replayIndex: Double
    let isReplaying: Bool
}

enum TimelineStateReconciler {
    static func reconcile(
        visibleStoryIDs: [String],
        selectedStory: String?,
        rangeStart: String?,
        rangeEnd: String?,
        replayIndex: Double,
        isReplaying: Bool
    ) -> TimelineViewState {
        let visible = Set(visibleStoryIDs)
        let maximumReplayIndex = Double(max(0, visibleStoryIDs.count - 1))
        let finiteReplayIndex = replayIndex.isFinite ? replayIndex.rounded() : 0
        let clampedReplayIndex = min(max(0, finiteReplayIndex), maximumReplayIndex)
        return TimelineViewState(
            selectedStory: selectedStory.flatMap { visible.contains($0) ? $0 : nil },
            rangeStart: rangeStart.flatMap { visible.contains($0) ? $0 : nil },
            rangeEnd: rangeEnd.flatMap { visible.contains($0) ? $0 : nil },
            replayIndex: clampedReplayIndex,
            isReplaying: isReplaying
                && visibleStoryIDs.count > 1
                && clampedReplayIndex < maximumReplayIndex
        )
    }
}

private struct TimelineSummary: View {
    let storyCount: Int
    let eventCount: Int
    let isFocused: Bool

    var body: some View {
        HStack(spacing: 8) {
            Label("\(storyCount) stories", systemImage: "rectangle.stack")
                .font(.subheadline.weight(.medium))
            Text("•")
                .foregroundStyle(.tertiary)
            Text("\(eventCount) exact events")
                .font(.subheadline)
                .foregroundStyle(.secondary)
            if isFocused {
                StatusPill(text: AppLocalization.string("Focused"), color: .blue)
            }
            Spacer()
            Text("Select a story to inspect evidence")
                .font(.caption)
                .foregroundStyle(.tertiary)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 9)
        .background(.bar)
    }
}

enum TimelineWindow: String, CaseIterable, Identifiable {
    case all
    case oneMinute
    case fiveMinutes
    case fifteenMinutes

    var id: String { rawValue }
    var title: String {
        switch self {
        case .all: AppLocalization.string("All")
        case .oneMinute: AppLocalization.string("1 min")
        case .fiveMinutes: AppLocalization.string("5 min")
        case .fifteenMinutes: AppLocalization.string("15 min")
        }
    }

    func filter(_ events: [TimelineEvent]) -> [TimelineEvent] {
        guard self != .all else { return events }
        let seconds: TimeInterval = switch self {
        case .oneMinute: 60
        case .fiveMinutes: 300
        case .fifteenMinutes: 900
        case .all: .infinity
        }
        return EvidenceTimestamp.recent(events, seconds: seconds)
    }
}

private struct TimelineControls: View {
    @Binding var window: TimelineWindow
    @Binding var isReplaying: Bool
    @Binding var replayIndex: Double
    let maximumReplayIndex: Double
    let replayItemCount: Int
    let hasSelection: Bool
    let hasRange: Bool
    let setStart: () -> Void
    let setEnd: () -> Void
    let analyze: () -> Void

    private var replayPosition: Int {
        guard replayItemCount > 0 else { return 0 }
        return min(replayItemCount, max(1, Int(replayIndex.rounded()) + 1))
    }

    private var previousReplayLabel: String {
        "\(AppLocalization.string("Back")) — \(AppLocalization.string("Replay"))"
    }

    private var nextReplayLabel: String {
        "\(AppLocalization.string("Forward")) — \(AppLocalization.string("Replay"))"
    }

    private var playbackLabel: String {
        AppLocalization.string(isReplaying ? "Pause" : "Replay")
    }

    var body: some View {
        VStack(spacing: 10) {
            HStack {
                Picker("Time range", selection: $window) {
                    ForEach(TimelineWindow.allCases) { Text($0.title).tag($0) }
                }
                .pickerStyle(.segmented)
                .frame(maxWidth: 360)
                Spacer()
                Button("Set Range Start", systemImage: "bracket.square") { setStart() }.disabled(!hasSelection)
                Button("Set Range End", systemImage: "square.fill.on.square.fill") { setEnd() }.disabled(!hasSelection)
                Button("Analyze Selection", systemImage: "sparkles") { analyze() }
                    .buttonStyle(.borderedProminent)
                    .disabled(!hasRange)
            }
            HStack(spacing: 12) {
                Text("Replay")
                    .font(.caption.weight(.medium))
                    .foregroundStyle(.secondary)
                Button { replayIndex = max(0, replayIndex - 1) } label: {
                    Image(systemName: "backward.frame.fill")
                }
                .disabled(replayItemCount == 0 || replayIndex <= 0)
                .accessibilityLabel(Text(previousReplayLabel))
                .help(previousReplayLabel)
                Button { isReplaying.toggle() } label: {
                    Image(systemName: isReplaying ? "pause.fill" : "play.fill")
                }
                .disabled(replayItemCount < 2)
                .accessibilityLabel(Text(playbackLabel))
                .help(playbackLabel)
                Button { replayIndex = min(maximumReplayIndex, replayIndex + 1) } label: {
                    Image(systemName: "forward.frame.fill")
                }
                .disabled(replayItemCount == 0 || replayIndex >= maximumReplayIndex)
                .accessibilityLabel(Text(nextReplayLabel))
                .help(nextReplayLabel)
                Slider(value: $replayIndex, in: 0...max(1, maximumReplayIndex), step: 1)
                    .disabled(replayItemCount < 2)
                    .accessibilityLabel(Text(AppLocalization.string("Replay")))
                    .accessibilityValue(Text("\(replayPosition) / \(replayItemCount)"))
                    .help(AppLocalization.string("Replay"))
                Text("\(replayPosition) / \(replayItemCount)")
                    .font(.caption.monospacedDigit())
                    .foregroundStyle(.secondary)
                    .frame(minWidth: 42, alignment: .trailing)
            }
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 12)
        .background(.bar)
    }
}

struct TimelineStory: Identifiable, Hashable {
    let id: String
    let category: String
    let subject: String
    let events: [TimelineEvent]
    let engineSeverity: String?
    let engineEventTypes: [String]
    let timestamp: String

    var severity: String? {
        engineSeverity ?? events.first(where: { ["critical", "error", "warning"].contains($0.severity?.lowercased() ?? "") })?.severity
    }

    var title: String {
        switch category {
        case "dns": "DNS activity for \(subject)"
        case "path": "Network path changed"
        case "request": "Secure request activity"
        case "connection": "Connection activity for \(subject)"
        case "issue": "Network issue observed"
        default: "Network activity from \(subject)"
        }
    }

    var explanation: String {
        let sourceTypes = engineEventTypes.isEmpty ? events.map(\.eventType) : engineEventTypes
        let types = Array(Set(sourceTypes.map { $0.replacingOccurrences(of: "_", with: " ") })).sorted()
        return types.prefix(3).joined(separator: " • ")
    }

    static func visible(engine: [ActivityStory], events: [TimelineEvent], focus: String?, query: String,
                        window: TimelineWindow) -> [TimelineStory] {
        // A window is relative to the newest valid timestamp in the loaded session,
        // never the newest search hit (which might be hours old).
        let inWindow = window.filter(events)
        let hits = WorkspaceSearch.events(inWindow, focus: focus, matching: query)
        guard !engine.isEmpty else { return group(hits) }
        let terms = WorkspaceSearch.terms(query)
        let values = engine.filter { story in
            if let focus, !WorkspaceSearch.matches([focus], in: [story.subject] + story.sources + story.eventTypes) {
                return false
            }
            return WorkspaceSearch.matches(terms, in: [story.subject, story.category] + story.eventTypes)
        }
        let visibleStories = fromEngine(values, events: inWindow)
        // An event can match source/entity/ID even if its summarized story does not.
        // Suppress only events already displayed, not every ID mentioned by the engine.
        let displayedIDs = Set(visibleStories.flatMap { $0.events.map(\.id) })
        let extra = hits.filter { !displayedIDs.contains($0.id) }
        return (visibleStories + group(extra)).sorted { $0.timestamp > $1.timestamp }
    }

    static func group(_ events: [TimelineEvent]) -> [TimelineStory] {
        var groups: [[TimelineEvent]] = []
        for event in events {
            if let last = groups.indices.last,
               let previous = groups[last].last,
               subject(for: previous) == subject(for: event),
               category(for: previous) == category(for: event),
               closeInTime(previous.timestamp, event.timestamp) {
                groups[last].append(event)
            } else {
                groups.append([event])
            }
        }
        return groups.compactMap { group in
            guard let first = group.first else { return nil }
            return TimelineStory(
                id: first.id,
                category: category(for: first),
                subject: subject(for: first),
                events: group,
                engineSeverity: nil,
                engineEventTypes: [],
                timestamp: first.timestamp
            )
        }
    }

    static func fromEngine(_ values: [ActivityStory], events: [TimelineEvent]) -> [TimelineStory] {
        let visibleIDs = Set(events.map(\.id))
        let byID = Dictionary(uniqueKeysWithValues: events.map { ($0.id, $0) })
        return values.compactMap { story in
            let matching = story.eventIDs.compactMap { byID[$0] }
            guard !matching.isEmpty || story.eventIDs.contains(where: visibleIDs.contains) else { return nil }
            return TimelineStory(
                id: story.id,
                category: story.category,
                subject: story.subject,
                events: matching,
                engineSeverity: story.severity,
                engineEventTypes: story.eventTypes,
                timestamp: story.startedAt
            )
        }
    }

    private static func subject(for event: TimelineEvent) -> String {
        event.entityID ?? event.source
    }

    private static func category(for event: TimelineEvent) -> String {
        let value = event.eventType.lowercased()
        if value.contains("dns") { return "dns" }
        if value.contains("route") || value.contains("vpn") || value.contains("interface") { return "path" }
        if value.contains("tls") || value.contains("http") || value.contains("browser") || value.contains("quic") { return "request" }
        if value.contains("socket") || value.contains("connection") { return "connection" }
        if value.contains("finding") || value.contains("error") || value.contains("warning") { return "issue" }
        return "activity"
    }

    private static func closeInTime(_ lhs: String, _ rhs: String) -> Bool {
        EvidenceTimestamp.areWithin(lhs, rhs, seconds: 10)
    }
}

private struct TimelineStoryRow: View {
    let story: TimelineStory
    let density: String
    let isRangeBoundary: Bool

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            ZStack {
                Circle().fill(color.opacity(0.12)).frame(width: 34, height: 34)
                Image(systemName: icon).foregroundStyle(color)
            }
            VStack(alignment: .leading, spacing: density == InformationDensity.dense.rawValue ? 1 : 4) {
                HStack {
                    Text(story.title).font(.body.weight(.medium)).lineLimit(1)
                    if story.events.count > 1 {
                        Text("\(story.events.count) events")
                            .font(.caption2.weight(.semibold))
                            .padding(.horizontal, 6)
                            .padding(.vertical, 3)
                            .background(.primary.opacity(0.06), in: Capsule())
                            .foregroundStyle(.secondary)
                    }
                }
                if density != InformationDensity.dense.rawValue {
                    Text(story.explanation).font(.caption).foregroundStyle(.secondary).lineLimit(2)
                }
                HStack(spacing: 7) {
                    Text(story.subject)
                    Text("#\(story.events.first?.sequence ?? 0)")
                }
                .font(.caption2)
                .foregroundStyle(.tertiary)
            }
            Spacer()
            Text(shortTimestamp)
                .font(.caption.monospacedDigit())
                .foregroundStyle(.secondary)
                .lineLimit(1)
        }
        .padding(.vertical, density == InformationDensity.comfortable.rawValue ? 8 : 4)
        .overlay(alignment: .leading) {
            if isRangeBoundary {
                RoundedRectangle(cornerRadius: 2).fill(.tint).frame(width: 3)
            }
        }
    }

    private var color: Color {
        switch story.severity?.lowercased() {
        case "critical", "error": .red
        case "warning": .orange
        default: .blue
        }
    }

    private var icon: String {
        switch story.category {
        case "dns": "network"
        case "path": "point.topleft.down.to.point.bottomright.curvepath"
        case "request": "lock"
        case "connection": "link"
        case "issue": "exclamationmark.shield"
        default: "waveform.path.ecg"
        }
    }

    private var shortTimestamp: String {
        guard let date = EvidenceTimestamp.parse(story.timestamp) else { return story.timestamp }
        return date.formatted(date: .omitted, time: .standard)
    }
}

private struct TimelineSelectionAnalysis: Identifiable {
    let id = UUID()
    let summary: String
    let storyCount: Int
    let eventCount: Int
    let sources: [String]
    let categories: [String: Int]
    let attentionCount: Int

    static func make(from stories: [TimelineStory]) -> TimelineSelectionAnalysis {
        let events = stories.flatMap(\.events)
        let categories = Dictionary(grouping: stories, by: \.category).mapValues(\.count)
        let hasPath = categories["path", default: 0] > 0
        let hasDNS = categories["dns", default: 0] > 0
        let hasConnections = categories["connection", default: 0] > 0
        let summary: String
        if hasPath && hasDNS && hasConnections {
            summary = AppLocalization.string("During this range, the network path changed alongside DNS and connection activity. Review the ordered evidence before treating the relationship as causal.")
        } else if hasPath && hasConnections {
            summary = AppLocalization.string("Connection activity occurred near a network path change. WireScope preserved the exact events for verification.")
        } else if hasDNS {
            summary = AppLocalization.string("DNS activity is the strongest visible signal in this selected range.")
        } else {
            summary = AppLocalization.string("WireScope grouped the selected events without inventing a causal conclusion.")
        }
        return TimelineSelectionAnalysis(
            summary: summary,
            storyCount: stories.count,
            eventCount: events.count,
            sources: Array(Set(events.map(\.source))).sorted(),
            categories: categories,
            attentionCount: events.filter { ["warning", "error", "critical"].contains($0.severity?.lowercased() ?? "") }.count
        )
    }
}

private struct TimelineAnalysisView: View {
    let analysis: TimelineSelectionAnalysis
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            HStack {
                Label("Selection Analysis", systemImage: "sparkles.rectangle.stack")
                    .font(.title2.bold())
                Spacer()
                Button("Done") { dismiss() }.keyboardShortcut(.defaultAction)
            }
            Text(analysis.summary).font(.title3)
            HStack(spacing: 12) {
                analysisMetric("Stories", analysis.storyCount)
                analysisMetric("Exact events", analysis.eventCount)
                analysisMetric("Needs attention", analysis.attentionCount)
            }
            GroupBox("Evidence coverage") {
                VStack(alignment: .leading, spacing: 8) {
                    ForEach(analysis.categories.sorted(by: { $0.key < $1.key }), id: \.key) { category, count in
                        LabeledContent(category.capitalized, value: count.formatted())
                    }
                    Divider()
                    Text(analysis.sources.joined(separator: " • "))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                .padding(8)
            }
            Label("This explanation is deterministic. Open the Inspector for exact event IDs and timestamps.", systemImage: "checkmark.shield")
                .font(.caption)
                .foregroundStyle(.secondary)
        }
        .padding(24)
        .frame(width: 620, height: 430)
    }

    private func analysisMetric(_ title: String, _ value: Int) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(value.formatted()).font(.title2.bold()).monospacedDigit()
            Text(title).font(.caption).foregroundStyle(.secondary)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(12)
        .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 12))
    }
}
