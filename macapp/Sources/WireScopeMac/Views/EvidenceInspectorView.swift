import SwiftUI

struct EvidenceInspectorView: View {
    @Bindable var store: AppStore
    @State private var layer = InspectorLayer.answer
    @State private var findingNote = ""

    var body: some View {
        VStack(spacing: 0) {
            Picker("Detail layer", selection: $layer) {
                ForEach(InspectorLayer.allCases) { item in
                    Text(item.title).tag(item)
                }
            }
            .pickerStyle(.segmented)
            .padding(12)

            Divider()

            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    inspectorContent
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(16)
            }
        }
        .onChange(of: store.selectedFinding?.id, initial: true) { _, _ in
            findingNote = store.selectedFinding.map { store.findingReview(for: $0).note } ?? ""
        }
    }

    @ViewBuilder
    private var inspectorContent: some View {
        if store.section == .live || store.section == .explore || store.section == .watchlist, let activity = store.selectedActivity {
            activityInspector(activity)
        } else if store.section == .live || store.section == .explore, let connection = store.selectedConnection {
            connectionInspector(connection)
        } else if store.section == .timeline, let event = store.selectedEvent {
            eventInspector(event)
        } else if store.section == .issues || store.section == .findings, let finding = store.selectedFinding {
            findingInspector(finding)
        } else if let summary = store.summary, let session = summary.sessions.last {
            sessionInspector(summary: summary, session: session)
        } else {
            unavailable("Select an application, event, issue, or session to keep its context here.")
        }
    }

    @ViewBuilder
    private func activityInspector(_ activity: LiveConnectionGroup) -> some View {
        inspectorHeader(activity.application, icon: "app.connected.to.app.below.fill")
        switch layer {
        case .answer:
            Text("\(activity.application) has \(activity.connectionCount) observed \(activity.classification) network connection\(activity.connectionCount == 1 ? "" : "s") to \(activity.destination).")
                .font(.title3.weight(.medium))
            if activity.domain == nil, activity.endpoint != nil {
                Label("The domain was not observed, so WireScope is showing the endpoint instead.", systemImage: "eye.slash")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            Button("Focus everywhere on \(activity.application)", systemImage: "scope") {
                store.focus(on: activity.application)
            }
            Menu("Watch", systemImage: "eye") {
                Button("Watch Destination") { store.addActivityToWatchlist(activity) }
                Button("Watch Application") { store.addActivityToWatchlist(activity, application: true) }
                Button("Open Watchlist") { store.section = .watchlist }
            }
        case .evidence:
            entityLink("Destination", activity.destination, focus: activity.domain ?? activity.endpoint?.host ?? activity.application)
            field("Observed route", activity.classification)
            field("Connections", activity.connectionCount.formatted())
            field("Protocols", activity.protocols.joined(separator: ", "))
            if let confidence = activity.confidence { field("Confidence", "\(Int(confidence * 100))%") }
            ForEach(activity.visibilityLimitations, id: \.self) { limitation in
                Label(limitation.replacingOccurrences(of: "_", with: " "), systemImage: "eye.slash")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        case .raw:
            field("Activity ID", activity.id)
            field("Application ID", activity.appID)
            field("PID", activity.pid.formatted())
            field("Connection IDs", activity.connectionIDs.joined(separator: "\n"))
        }
    }

    @ViewBuilder
    private func connectionInspector(_ connection: LiveConnection) -> some View {
        inspectorHeader(connection.process, icon: "app.connected.to.app.below.fill")
        switch layer {
        case .answer:
            Text(connection.remote.map { "\(connection.process) has an active network path to \($0.host)." } ?? "\(connection.process) has a local network connection.")
                .font(.title3.weight(.medium))
            Text("This is a directly observed socket, not an inferred relationship.")
                .foregroundStyle(.secondary)
            Button("Focus everywhere on \(connection.process)", systemImage: "scope") {
                store.focus(on: connection.process)
            }
        case .evidence:
            if let remote = connection.remote {
                entityLink("Destination", "\(remote.host):\(remote.port)", focus: remote.host)
            } else {
                field("Destination", "Local")
            }
            entityLink("Route", connection.path.isEmpty ? "Default path" : connection.path, focus: connection.path)
            Text("Why this route? It reflects the observed default path at collection time; it is not inferred from application intent.")
                .font(.caption)
                .foregroundStyle(.secondary)
            field("State", connection.state)
            field("Protocol", connection.protocolName)
        case .raw:
            field("PID", connection.pid.formatted())
            field("File descriptor", connection.fd)
            field("Family", connection.family)
            field("Local endpoint", "\(connection.local.host):\(connection.local.port)")
            field("Observed route", connection.path.isEmpty ? "unknown" : connection.path)
        }
    }

    @ViewBuilder
    private func eventInspector(_ event: TimelineEvent) -> some View {
        inspectorHeader("Event", icon: "timeline.selection")
        switch layer {
        case .answer:
            Text(eventSummary(event)).font(.title3.weight(.medium))
            Text("WireScope observed this activity at \(event.timestamp).")
                .foregroundStyle(.secondary)
        case .evidence:
            field("Source", event.source)
            field("Timestamp", event.timestamp)
            if let packet = SavedPacketEvidence(event) {
                field(AppLocalization.string("Packet decoding"), packet.decoding)
                if let count = packet.capturedBytes { field(AppLocalization.string("Captured bytes"), String(count)) }
                if let count = packet.reportedBytes { field(AppLocalization.string("Reported frame bytes"), String(count)) }
                if packet.truncated == true {
                    Text(AppLocalization.string("The capture contains only part of the frame.")).foregroundStyle(.secondary)
                }
                Text(AppLocalization.string("This packet file does not identify the owning app.")).foregroundStyle(.secondary)
            }
            if let severity = event.severity { field("Severity", severity) }
            if let confidence = event.confidence { field("Confidence", "\(Int(confidence * 100))%") }
            if let entity = event.entityID {
                field("Related entity", entity)
                Button("Focus on this entity", systemImage: "scope") { store.focus(on: entity) }
            }
        case .raw:
            if let schemaVersion = event.schemaVersion { field("Schema", "v\(schemaVersion)") }
            field("Event type", event.eventType)
            field("Event ID", event.id)
            if let sessionID = event.sessionID { field("Session ID", sessionID) }
            field("Sequence", String(event.sequence))
            if let entity = event.entityID { field("Entity ID", entity) }
            if let correlationID = event.correlationID { field("Correlation ID", correlationID) }
            if let artifactID = event.artifactID { field("Artifact ID", artifactID) }
            if let sourceIndex = event.sourceIndex { field("Source index", sourceIndex.formatted()) }
            if let originalTimestamp = event.originalTimestamp { field("Original timestamp", originalTimestamp) }
            if let previousHash = event.previousHash { field("Previous hash", previousHash) }
            if let eventHash = event.eventHash { field("Event hash", eventHash) }
            if let payload = event.payload { field("Payload", payload.prettyPrinted) }
        }
    }

    @ViewBuilder
    private func findingInspector(_ finding: Finding) -> some View {
        inspectorHeader("Issue", icon: "exclamationmark.shield")
        switch layer {
        case .answer:
            HStack {
                StatusPill(text: AppLocalization.severity(finding.severity), color: severityColor(finding.severity))
                if let confidence = finding.confidence {
                    Text("\(Int(confidence * 100))% \(AppLocalization.string("confidence"))")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
            Text(AppLocalization.engineText(finding.title)).font(.title3.bold())
            Text(AppLocalization.engineText(finding.explanation)).foregroundStyle(.secondary)
            if !finding.recommendation.isEmpty {
                Label(AppLocalization.engineText(finding.recommendation), systemImage: "arrow.right.circle")
            }
            Divider()
            Text("Next safe steps")
                .font(.caption.weight(.semibold))
                .foregroundStyle(.secondary)
            Button("Show linked evidence", systemImage: "timeline.selection") {
                Task { await store.showCause(for: finding) }
            }
            .buttonStyle(.borderedProminent)
            .disabled(store.isLoading)
            Button("Check current network", systemImage: "arrow.clockwise.circle") {
                Task { await store.recheckFinding(finding) }
            }
            .disabled(store.isLoading)
            if let check = store.recheck(for: finding) { FindingRecheckView(check: check) }
            Divider()
            Text("Investigation workflow")
                .font(.caption.weight(.semibold))
                .foregroundStyle(.secondary)
            Picker("Review status", selection: findingStatusBinding(finding)) {
                ForEach(FindingReviewStatus.allCases) { status in
                    Label(status.title, systemImage: status.systemImage).tag(status)
                }
            }
            .pickerStyle(.segmented)
            TextEditor(text: $findingNote)
                .frame(minHeight: 72)
                .padding(6)
                .overlay {
                    RoundedRectangle(cornerRadius: 8)
                        .stroke(Color.secondary.opacity(0.25), lineWidth: 1)
                }
                .accessibilityLabel("Local finding note")
            HStack {
                Button("Save Note", systemImage: "square.and.arrow.down") {
                    store.saveFindingNote(findingNote, for: finding)
                }
                .disabled(findingNote.trimmingCharacters(in: .whitespacesAndNewlines) == store.findingReview(for: finding).note)
                Button("Copy Action Summary", systemImage: "doc.on.doc") {
                    store.copyFindingActionSummary(finding)
                }
            }
        case .evidence:
            field("Rule", finding.ruleID)
            field("Category", finding.category)
            field("Status", finding.status)
            if let references = finding.evidence, !references.isEmpty {
                Text("Evidence references").font(.caption.weight(.semibold))
                ForEach(Array(references.enumerated()), id: \.offset) { _, reference in
                    Text(reference.raw.prettyPrinted)
                        .font(.caption.monospaced()).textSelection(.enabled)
                }
            } else {
                Text("This finding has no event references.").foregroundStyle(.secondary)
            }
            if !finding.limitations.isEmpty {
                Text("Visibility limits").font(.caption.weight(.semibold)).foregroundStyle(.secondary)
                ForEach(finding.limitations, id: \.self) { limitation in
                    Label(AppLocalization.engineText(limitation), systemImage: "eye.slash")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
        case .raw:
            field("Finding ID", finding.id)
            field("Rule ID", finding.ruleID)
            if let pack = finding.packID { field("Rule pack", pack) }
            if let version = finding.packVersion { field("Pack version", version) }
        }
    }

    @ViewBuilder
    private func sessionInspector(summary: SessionSummary, session: SessionRecord) -> some View {
        inspectorHeader(session.title, icon: "cylinder.split.1x2")
        switch layer {
        case .answer:
            Text("A durable local investigation containing \(summary.counts.events.formatted()) events and \(summary.counts.findings.formatted()) findings.")
                .font(.title3.weight(.medium))
            Label("All analysis stays local", systemImage: "lock.macwindow")
                .foregroundStyle(.secondary)
        case .evidence:
            field("Status", session.status)
            field("Source", session.source)
            field("Started", session.startedAt)
            if let ended = session.endedAt { field("Ended", ended) }
            field("Relations", summary.counts.relations.formatted())
        case .raw:
            field("Session ID", session.id)
            field("Schema", "v\(summary.schemaVersion)")
            field("Path", summary.path)
        }
    }

    private func eventSummary(_ event: TimelineEvent) -> String {
        let readable = event.eventType.replacingOccurrences(of: "_", with: " ")
        return "\(readable.capitalized) was observed by \(event.source)."
    }

    private func inspectorHeader(_ title: String, icon: String) -> some View {
        Label(title, systemImage: icon).font(.headline)
    }

    private func field(_ title: String, _ value: String) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(title.uppercased()).font(.caption2.weight(.bold)).foregroundStyle(.tertiary)
            Text(value).font(.callout).textSelection(.enabled)
        }
    }

    private func entityLink(_ title: String, _ value: String, focus: String) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(title.uppercased()).font(.caption2.weight(.bold)).foregroundStyle(.tertiary)
            Button {
                store.focus(on: focus)
                store.section = .explore
            } label: {
                HStack(spacing: 5) {
                    Text(value)
                    Image(systemName: "arrow.up.right.square").font(.caption)
                }
            }
            .buttonStyle(.link)
        }
    }

    private func unavailable(_ text: String) -> some View {
        ContentUnavailableView("Nothing Selected", systemImage: "sidebar.trailing", description: Text(text))
    }

    private func severityColor(_ severity: String) -> Color {
        switch severity.lowercased() {
        case "critical": .red
        case "error": .pink
        case "warning": .orange
        default: .blue
        }
    }

    private func findingStatusBinding(_ finding: Finding) -> Binding<FindingReviewStatus> {
        Binding(
            get: { store.findingReview(for: finding).status },
            set: { store.setFindingStatus($0, for: finding) }
        )
    }
}

private enum InspectorLayer: String, CaseIterable, Identifiable {
    case answer
    case evidence
    case raw
    var id: String { rawValue }
    var title: String {
        switch self {
        case .answer: AppLocalization.string("Answer")
        case .evidence: AppLocalization.string("Evidence")
        case .raw: AppLocalization.string("Raw")
        }
    }
}
