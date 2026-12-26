import SwiftUI

struct HistoryView: View {
    @Bindable var store: AppStore
    @State private var noteTarget: IncidentNoteTarget?
    private var recentSessions: [URL] {
        WorkspaceSearch.sessions(store.recentSessions, matching: store.searchText)
    }

    var body: some View {
        List {
            if let summary = store.summary, let session = summary.sessions.last {
                Section("Open investigation") {
                    VStack(alignment: .leading, spacing: 10) {
                        HStack {
                            VStack(alignment: .leading, spacing: 3) {
                                Text(session.title).font(.headline)
                                Text("\(session.startedAt) → \(session.endedAt ?? AppLocalization.string("Interrupted"))")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            StatusPill(text: session.status.uppercased(), color: session.status == "complete" ? .green : .orange)
                        }
                        HStack(spacing: 16) {
                            Label("\(summary.counts.events) events", systemImage: "waveform.path.ecg")
                            Label("\(summary.counts.relations) relations", systemImage: "arrow.triangle.branch")
                            Label("\(summary.counts.findings) findings", systemImage: "exclamationmark.shield")
                        }
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        HStack {
                            Button("Replay", systemImage: "play.circle") { store.section = .timeline }
                            Button("Compare", systemImage: "arrow.left.arrow.right") { store.section = .compare }
                            Button("Add session note…",systemImage:"note.text.badge.plus") { noteTarget = store.incidentNoteTarget }
                                .disabled(store.incidentNoteTarget == nil)
                            Menu("Export", systemImage: "square.and.arrow.up") {
                                Button("Share-Safe Report…", systemImage: "lock.shield") { store.generateShareSafeReport() }
                                Button("Private Offline Report…", systemImage: "doc.richtext") { store.generateReport() }
                                Button("Share-Safe JSON…", systemImage: "curlybraces.square") { store.exportShareSafeJSON() }
                                Button("Copy Summary", systemImage: "doc.on.doc") { store.copySessionSummary() }
                            }
                            if session.status != "complete" {
                                Button("Create Recovered Copy", systemImage: "cross.case") {
                                    store.recoverSession()
                                }
                                .buttonStyle(.borderedProminent)
                            }
                        }
                    }
                    .padding(.vertical, 6)
                }
            }
            Section {
                Button("Save recent observations", systemImage: "square.and.arrow.down") { store.saveRecentLive() }.disabled(store.live.snapshots.isEmpty)
                Button("Import evidence…", systemImage: "square.and.arrow.down.on.square") { store.chooseEvidenceToImport() }
                Button("Open session…", systemImage: "folder") { store.chooseSession() }
            }
            if !store.recentSessions.isEmpty {
                Section {
                    if recentSessions.isEmpty {
                        ContentUnavailableView {
                            Label("No matching sessions", systemImage: "magnifyingglass")
                        } description: {
                            Text("Search by investigation name or folder.")
                        } actions: {
                            Button("Clear Search") { store.searchText = "" }
                        }
                    }
                    ForEach(recentSessions, id: \.path) { url in
                        Button { Task { await store.openSession(url) } } label: {
                            Label {
                                VStack(alignment: .leading, spacing: 3) {
                                    Text(url.deletingPathExtension().lastPathComponent)
                                    Text(url.deletingLastPathComponent().path)
                                        .font(.caption).foregroundStyle(.secondary).lineLimit(1)
                                        .truncationMode(.middle)
                                }
                            } icon: {
                                Image(systemName: "cylinder.split.1x2")
                            }
                        }
                        .contextMenu {
                            Button("Reveal in Finder", systemImage: "finder") { store.revealSession(url) }
                            Button("Remove from Recents", systemImage: "xmark") { store.removeRecentSession(url) }
                        }
                    }
                } header: {
                    HStack {
                        Text("Recent sessions")
                        Spacer()
                        Button("Clear") { store.clearRecentSessions() }
                            .buttonStyle(.plain)
                    }
                }
            }
            if store.recentSessions.isEmpty && store.sessionURL == nil {
                ContentUnavailableView {
                    Label("No recordings yet", systemImage: "clock.arrow.circlepath")
                } description: {
                    Text("Record a new investigation, import network evidence, or drop compatible files here.")
                } actions: {
                    HStack {
                        Button("Start Recording", systemImage: "record.circle") { store.startRecording() }
                            .buttonStyle(.borderedProminent)
                        Button("Import Evidence…", systemImage: "square.and.arrow.down.on.square") {
                            store.chooseEvidenceToImport()
                        }
                    }
                }
                .padding()
                .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 18))
            }
        }
        .dropDestination(for: URL.self) { urls, _ in
            let files = urls.filter(\.isFileURL)
            guard !files.isEmpty else { return false }
            return store.handleDroppedFiles(files)
        }
        .navigationTitle("Sessions")
        .sheet(item:$noteTarget) { target in
            IncidentSessionNoteSheet(target:target) { title,note in
                let added = store.addSessionIncident(title:title,note:note,target:target)
                if added { store.section = .incidents }
                return added
            }
        }
    }
}
