import SwiftUI

struct FindingsView: View {
    @Bindable var store: AppStore
    @State private var severity = "all"

    private var visible: [Finding] {
        store.filteredFindings.filter { severity == "all" || $0.severity.lowercased() == severity }
            .sorted(by: FindingPriority.precedes)
    }

    private var selection: Binding<Finding.ID?> {
        Binding(
            get: { store.selectedFinding?.id },
            set: { id in store.selectedFinding = visible.first { $0.id == id } }
        )
    }

    private var visibleIDs: [Finding.ID] { visible.map(\.id) }

    var body: some View {
        VStack(spacing: 0) {
            if store.sessionURL == nil {
                EmptyWorkspaceView(open: store.chooseSession, record: store.startRecording)
                    .padding(32)
            } else {
                HStack {
                    Picker("Severity", selection: $severity) {
                        Text("All").tag("all")
                        Text("Critical").tag("critical")
                        Text("Error").tag("error")
                        Text("Warning").tag("warning")
                        Text("Notice").tag("notice")
                        Text("Info").tag("info")
                    }
                    .pickerStyle(.segmented)
                    .frame(maxWidth: 470)
                    Spacer()
                    Button("Export SARIF", systemImage: "arrow.up.doc") {
                        store.exportSARIF()
                    }
                    .buttonStyle(.borderedProminent)
                }
                .padding(18)

                List(selection: selection) {
                    ForEach(visible) { finding in
                        FindingRow(finding: finding)
                            .tag(finding.id)
                    }
                }
                .listStyle(.inset)
                .overlay {
                    if visible.isEmpty {
                        VStack(spacing: 12) {
                            ContentUnavailableView(
                                store.findings.isEmpty ? "No findings stored" : "No matching findings",
                                systemImage: "checkmark.shield",
                                description: Text(store.findings.isEmpty
                                    ? "Run the reviewed core rules to generate evidence-backed findings."
                                    : "Try another severity or search term.")
                            )
                            if store.findings.isEmpty {
                                Button("Run Core Analysis", systemImage: "play.fill") {
                                    Task { await store.analyzeSession() }
                                }
                                .buttonStyle(.borderedProminent)
                                .disabled(store.isLoading)
                            }
                        }
                    }
                }
            }
        }
        .appCanvas()
        .navigationTitle("Findings")
        .onChange(of: visibleIDs, initial: true) { _, ids in
            if let selected = store.selectedFinding, !ids.contains(selected.id) {
                store.selectedFinding = nil
            }
        }
    }
}

private struct FindingRow: View {
    let finding: Finding

    var body: some View {
        HStack(alignment: .top, spacing: 13) {
            Image(systemName: "shield.lefthalf.filled")
                .font(.title3)
                .foregroundStyle(color)
                .frame(width: 24)
            VStack(alignment: .leading, spacing: 5) {
                HStack {
                    Text(AppLocalization.engineText(finding.title)).font(.headline)
                    StatusPill(text: AppLocalization.severity(finding.severity), color: color)
                }
                Text(AppLocalization.engineText(finding.explanation))
                    .foregroundStyle(.secondary)
                    .lineLimit(2)
                HStack {
                    Text(finding.ruleID)
                    Text("•")
                    Text(finding.category)
                    if let confidence = finding.confidence {
                        Text("•")
                        Text("\(Int(confidence * 100))% \(AppLocalization.string("confidence"))")
                    }
                }
                .font(.caption)
                .foregroundStyle(.tertiary)
            }
            Spacer()
        }
        .padding(.vertical, 7)
    }

    private var color: Color {
        switch finding.severity.lowercased() {
        case "critical": .red
        case "error": .pink
        case "warning": .orange
        default: .blue
        }
    }
}
