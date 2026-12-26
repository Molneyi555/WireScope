import AppKit
import SwiftUI

struct IncidentCenterView: View {
    @Bindable var store: AppStore
    @State private var selection: IncidentRecord.ID?
    @State private var search = ""
    @State private var noteTarget: IncidentNoteTarget?

    private var visibleIncidents: [IncidentRecord] {
        guard !search.isEmpty else { return store.incidents }
        return store.incidents.filter {
            $0.title.localizedCaseInsensitiveContains(search)
                || $0.note.localizedCaseInsensitiveContains(search)
                || $0.destinations.contains { $0.localizedCaseInsensitiveContains(search) }
        }
    }

    private var selectedIncident: IncidentRecord? {
        guard let selection else { return nil }
        return store.incidents.first { $0.id == selection }
    }

    var body: some View {
        VStack(spacing: 0) {
            header
            Divider()
            if store.incidents.isEmpty {
                emptyState
            } else {
                HSplitView {
                    List(selection: $selection) {
                        ForEach(visibleIncidents) { incident in
                            IncidentRow(incident: incident)
                                .tag(incident.id)
                        }
                    }
                    .listStyle(.inset)
                    .frame(minWidth: 290, idealWidth: 350, maxWidth: 430)

                    if let selectedIncident {
                        IncidentDetailView(incident: selectedIncident, store: store)
                    } else {
                        ContentUnavailableView(
                            "Select an incident",
                            systemImage: "camera.metering.center.weighted",
                            description: Text("Choose a captured moment to review its evidence and note.")
                        )
                    }
                }
            }
        }
        .appCanvas()
        .navigationTitle("Incidents")
        .searchable(text: $search, prompt: "Search captured incidents")
        .toolbar {
            ToolbarItem {
                Button("Add session note…",systemImage:"note.text.badge.plus") { noteTarget = store.incidentNoteTarget }
                    .disabled(store.incidentNoteTarget == nil)
                    .help("Open a saved investigation from Sessions first.")
            }
            ToolbarItem(placement: .primaryAction) {
                Button("Capture Incident", systemImage: "camera.metering.center.weighted") {
                    store.requestIncidentCapture()
                }
                .buttonStyle(.borderedProminent)
                .disabled(store.live.latest == nil || store.isLoading)
                .help("Save the bounded live window as a verified local session")
            }
        }
        .sheet(isPresented: $store.isIncidentCapturePresented) {
            IncidentCaptureSheet { title, note in
                store.isIncidentCapturePresented = false
                store.captureIncident(title: title, note: note)
            }
        }
        .sheet(item:$noteTarget) { target in
            IncidentSessionNoteSheet(target:target) { title,note in
                let added = store.addSessionIncident(title:title,note:note,target:target)
                if added { search = ""; selection = store.incidents.first?.id }
                return added
            }
        }
        .onAppear {
            store.refreshIncidentJournal()
            reconcileSelection()
        }
        .onChange(of:visibleIncidents.map(\.id)) { _, _ in reconcileSelection() }
    }

    private func reconcileSelection() {
        guard let heldSelection = selection,
              visibleIncidents.contains(where:{ $0.id == heldSelection }) else {
            selection = visibleIncidents.first?.id
            return
        }
    }

    private var header: some View {
        HStack(alignment: .top, spacing: 18) {
            VStack(alignment: .leading, spacing: 5) {
                Text("Incident Journal")
                    .font(.largeTitle.bold())
                Text("Capture a bounded moment or attach a note to an opened saved investigation.")
                    .foregroundStyle(.secondary)
            }
            Spacer()
            VStack(alignment: .trailing, spacing: 5) {
                Text(store.incidents.count.formatted())
                    .font(.title.bold().monospacedDigit())
                Text("local entries")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
        .padding(22)
    }

    private var emptyState: some View {
        VStack(spacing: 18) {
            Image(systemName: "camera.metering.center.weighted")
                .font(.system(size: 48))
                .foregroundStyle(.tint)
            VStack(spacing: 7) {
                Text("No incidents yet")
                    .font(.title2.bold())
                Text("The journal stays local. Add a note to a saved investigation without monitoring, or capture a recent observation window.")
                    .multilineTextAlignment(.center)
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: 500)
            }
            Button("Capture the current moment", systemImage: "camera.metering.center.weighted") {
                store.requestIncidentCapture()
            }
            .buttonStyle(.borderedProminent)
            .disabled(store.live.latest == nil || store.isLoading)
            Button("Add session note…",systemImage:"note.text.badge.plus") { noteTarget = store.incidentNoteTarget }
                .disabled(store.incidentNoteTarget == nil)
            if store.incidentNoteTarget == nil {
                Button("Open a saved investigation",systemImage:"folder") { store.section = .sessions }
            }
            if store.live.latest == nil {
                Label("Live capture requires passive monitoring", systemImage: "waveform.path.ecg")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .padding(32)
    }
}

/// Reused from Sessions and the journal. Nothing is written simply by
/// showing this sheet; save rechecks the exact opened investigation.
struct IncidentSessionNoteSheet: View {
    @Environment(\.dismiss) private var dismiss
    @FocusState private var titleFocused: Bool
    @State private var title = ""
    @State private var note = ""
    @State private var failed = false
    let target: IncidentNoteTarget
    let save: (String,String) -> Bool

    var canSave: Bool {
        let cleanTitle = title.trimmingCharacters(in:.whitespacesAndNewlines)
        let cleanNote = note.trimmingCharacters(in:.whitespacesAndNewlines)
        return (!cleanTitle.isEmpty || !cleanNote.isEmpty) &&
            cleanTitle.count <= 120 && cleanNote.count <= 2_000
    }

    var body: some View {
        VStack(alignment:.leading,spacing:14) {
            Label("Add session note",systemImage:"note.text.badge.plus").font(.title2.bold())
            Text("Attach a private title and note to the currently opened .wsdb investigation. No monitoring is started and no evidence file is changed.")
                .foregroundStyle(.secondary)
            LabeledContent("Opened investigation",value:target.url.lastPathComponent)
            TextField("Title",text:$title).focused($titleFocused)
            Text("Local note").font(.caption.weight(.semibold))
            TextEditor(text:$note).frame(minHeight:110)
                .accessibilityLabel("Local note")
            Text("Title: up to 120 characters. Note: up to 2,000 characters.")
                .font(.caption).foregroundStyle(.secondary)
            if failed {
                Label("Note not added. The existing journal and evidence remain unchanged.",systemImage:"exclamationmark.triangle")
                    .foregroundStyle(.orange).font(.caption)
            }
            HStack {
                Spacer()
                Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Save note",systemImage:"checkmark") {
                    if save(title,note) { dismiss() } else { failed = true }
                }.buttonStyle(.borderedProminent).keyboardShortcut(.defaultAction).disabled(!canSave)
            }
        }.padding(24).frame(width:520)
        .onAppear { titleFocused = true }
    }
}

private struct IncidentCaptureSheet: View {
    @Environment(\.dismiss) private var dismiss
    @State private var title = ""
    @State private var note = ""
    let capture: (String, String) -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            Label("Capture Incident", systemImage: "camera.metering.center.weighted")
                .font(.title2.bold())
            Text("WireScope will save the bounded live window as a private, verified .wsdb session. Nothing is uploaded.")
                .foregroundStyle(.secondary)
            TextField("Title", text: $title, prompt: Text("For example: VPN dropped during deploy"))
            VStack(alignment: .leading, spacing: 6) {
                Text("What happened? (optional)")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
                TextEditor(text: $note)
                    .frame(minHeight: 110)
                    .padding(5)
                    .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 10))
            }
            HStack {
                Label("Recent observation window • local only", systemImage: "lock.shield")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Spacer()
                Button("Cancel") { dismiss() }
                Button("Choose destination…", systemImage: "checkmark") {
                    capture(title, note)
                }
                .buttonStyle(.borderedProminent)
            }
        }
        .padding(24)
        .frame(width: 520)
    }
}

private struct IncidentRow: View {
    let incident: IncidentRecord

    var body: some View {
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: "camera.metering.center.weighted")
                .foregroundStyle(statusColor)
                .frame(width: 18)
            VStack(alignment: .leading, spacing: 4) {
                Text(incident.title)
                    .font(.headline)
                    .lineLimit(2)
                HStack(spacing: 6) {
                    if incident.isSavedSessionNote {
                        Label("Session note",systemImage:"note.text")
                    } else {
                        StatusPill(text: incident.networkStatus.uppercased(), color: statusColor)
                        if let warnings = incident.warningCount, warnings > 0 {
                            Text("\(warnings) warning\(warnings == 1 ? "" : "s")")
                        }
                    }
                }
                .font(.caption)
                .foregroundStyle(.secondary)
                if let date = incident.createdDate {
                    Text(date, style: .relative)
                        .font(.caption)
                        .foregroundStyle(.tertiary)
                }
            }
        }
        .padding(.vertical, 5)
    }

    private var statusColor: Color {
        switch incident.networkStatus.lowercased() {
        case "connected": .green
        case "offline": .red
        default: .orange
        }
    }
}

private struct IncidentDetailView: View {
    let incident: IncidentRecord
    @Bindable var store: AppStore
    @State private var showDeleteConfirmation = false

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                GlassCard(prominent: true) {
                    VStack(alignment: .leading, spacing: 11) {
                        HStack {
                            if incident.isSavedSessionNote {
                                Label("Saved investigation note",systemImage:"note.text").font(.headline)
                            } else {
                                Label("Captured incident", systemImage: "camera.metering.center.weighted").font(.headline)
                            }
                            Spacer()
                            if !incident.isSavedSessionNote {
                                StatusPill(text: incident.networkStatus.uppercased(), color: statusColor)
                            }
                        }
                        Text(incident.title)
                            .font(.title.bold())
                        if let date = incident.createdDate {
                            Text(date, style: .date)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        if !incident.note.isEmpty {
                            Text(incident.note)
                                .font(.body)
                                .textSelection(.enabled)
                        }
                    }
                }

                if incident.isSavedSessionNote {
                    GlassCard {
                        VStack(alignment:.leading,spacing:8) {
                            Label("Note only · no new capture",systemImage:"note.text").font(.headline)
                            Text("Live connection counts and routes are not inferred from a journal note.")
                                .foregroundStyle(.secondary)
                        }
                    }
                } else {
                    if let apps = incident.applicationCount, let remote = incident.remoteConnectionCount,
                       let warnings = incident.warningCount {
                        LazyVGrid(columns:Array(repeating:GridItem(.flexible(),spacing:12),count:3),spacing:12) {
                            MetricCard(title:"Applications",value:apps,systemImage:"app",tint:.blue)
                            MetricCard(title:"Remote connections",value:remote,systemImage:"link",tint:.purple)
                            MetricCard(title:"Warnings",value:warnings,systemImage:"exclamationmark.triangle",tint:warnings > 0 ? .orange : .green)
                        }
                    } else {
                        Text("Live metrics unavailable.").foregroundStyle(.secondary)
                    }
                    GlassCard {
                        VStack(alignment:.leading,spacing:10) {
                            Label("Observed destinations",systemImage:"globe").font(.headline)
                            if incident.destinations.isEmpty {
                                Text("No destination names were visible in this capture.").foregroundStyle(.secondary)
                            } else {
                                ForEach(incident.destinations,id:\.self) { destination in
                                    Label(destination,systemImage:"arrow.up.right").textSelection(.enabled)
                                }
                            }
                        }
                    }
                }

                GlassCard {
                    VStack(alignment: .leading, spacing: 10) {
                        Label("Evidence actions", systemImage: "doc.text.magnifyingglass")
                            .font(.headline)
                        Text(incident.sessionPath)
                            .font(.caption.monospaced())
                            .foregroundStyle(.secondary)
                            .textSelection(.enabled)
                        if !evidenceAvailable {
                            Label("Evidence file unavailable. The journal entry has been kept.",systemImage:"exclamationmark.triangle")
                                .foregroundStyle(.orange).font(.caption)
                        }
                        HStack {
                            Button("Open session", systemImage: "arrow.up.right.square") { store.openIncident(incident) }
                                .disabled(!evidenceAvailable)
                            Button("Reveal in Finder", systemImage: "finder") { store.revealIncident(incident) }
                                .disabled(!evidenceAvailable)
                            Button("Copy digest", systemImage: "doc.on.doc") { copyDigest() }
                        }
                    }
                }

                HStack {
                    if incident.isSavedSessionNote {
                        Label("Source: existing local investigation",systemImage:"note.text")
                            .font(.caption).foregroundStyle(.secondary)
                    } else {
                        Label("Source: live memory • verified before adding", systemImage: "checkmark.seal")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                    Spacer()
                    Button("Remove from journal", role: .destructive) { showDeleteConfirmation = true }
                }
            }
            .padding(24)
        }
        .confirmationDialog("Remove this incident from the journal?", isPresented: $showDeleteConfirmation) {
            Button("Remove", role: .destructive) { store.deleteIncident(incident) }
            Button("Cancel", role: .cancel) { }
        } message: {
            Text("The saved .wsdb session will stay on disk.")
        }
    }

    private var statusColor: Color {
        switch incident.networkStatus.lowercased() {
        case "connected": .green
        case "offline": .red
        default: .orange
        }
    }

    private var evidenceAvailable: Bool {
        FileManager.default.fileExists(atPath:incident.sessionPath)
    }

    private func copyDigest() {
        var lines = [incident.title,incident.note]
        if incident.isSavedSessionNote {
            lines.append(AppLocalization.string("Saved investigation note"))
        } else {
            lines.append("Status: \(incident.networkStatus)")
            if let value = incident.applicationCount { lines.append("Applications: \(value)") }
            if let value = incident.remoteConnectionCount { lines.append("Remote connections: \(value)") }
            if let value = incident.warningCount { lines.append("Warnings: \(value)") }
        }
        lines.append("Session: \(incident.sessionPath)")
        let digest = lines.filter { !$0.isEmpty }.joined(separator: "\n")
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(digest, forType: .string)
        store.activityMessage = AppLocalization.string("Incident digest copied to the clipboard.")
    }
}
