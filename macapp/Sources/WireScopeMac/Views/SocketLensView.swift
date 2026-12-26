import SwiftUI

struct SocketLensView: View {
    enum Source {
        case demo
        case captured(LensFrame, timestamp: String?)
        var isDemo: Bool { if case .demo = self { return true }; return false }
    }

    let source: Source
    var embedded = false
    @Environment(\.dismiss) private var dismiss
    @State private var controls = LensControls()
    @State private var step = 0

    private var frame: LensFrame {
        switch source {
        case .demo: LensDemo.frames[step]
        case .captured(let frame, _): frame
        }
    }

    var body: some View {
        if embedded {
            lensContent
        } else {
            VStack(spacing: 0) {
                HStack {
                    VStack(alignment: .leading, spacing: 4) {
                        Label("Socket filters", systemImage: "line.3.horizontal.decrease.circle").font(.title2.bold())
                        if source.isDemo { Text("Offline replay · invented sockets").foregroundStyle(.secondary) }
                        else { Text("Frozen snapshot · no new collection").foregroundStyle(.secondary) }
                    }
                    Spacer()
                    Button("Done") { dismiss() }.keyboardShortcut(.cancelAction)
                }.padding()
                Divider()
                ScrollView { lensContent.padding() }
            }.frame(minWidth: 650, idealWidth: 750, minHeight: 470, idealHeight: 575)
        }
    }

    private var lensContent: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("Filter remote socket rows already in memory. Fields combine with AND; comma-separated choices within a field use OR. This does not block traffic or look up hosts.")
                .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            LazyVGrid(columns: Array(repeating: GridItem(.flexible(), alignment: .leading), count: 3), alignment: .leading, spacing: 10) {
                ForEach(LensField.allCases) { field in
                    VStack(alignment: .leading, spacing: 3) {
                        Text(LocalizedStringKey(field.title)).font(.caption).foregroundStyle(.secondary)
                        TextField(text: Binding(get: { controls.draft[field, default: ""] },
                                                set: { controls.draft[field] = $0 }),
                                  prompt: Text(verbatim: field.example)) {
                            Text(LocalizedStringKey(field.title))
                        }
                        .textFieldStyle(.roundedBorder)
                        .onSubmit { controls.apply() }
                    }
                }
            }
            HStack {
                Button("Apply filters") { controls.apply() }.buttonStyle(.borderedProminent)
                Button("Clear filters") { controls.clear() }
                if source.isDemo {
                    Button("Try TCP 443") {
                        controls.draft = [.process: "Browser, Editor", .transport: "TCP", .port: "443"]
                        controls.apply()
                    }
                }
            }
            if let error = controls.errorField {
                HStack { Image(systemName: "exclamationmark.triangle")
                    Text("Invalid value. Previous filters still apply:"); Text(LocalizedStringKey(error.title)) }
                    .foregroundStyle(.orange).accessibilityElement(children: .combine)
            }
            if controls.applied.activeFields.isEmpty {
                Text("Active filters: none").font(.callout.bold())
            } else {
                Text("Active filters").font(.callout.bold())
                ForEach(controls.applied.activeFields) { field in
                    HStack { Text(LocalizedStringKey(field.title)); Text(verbatim: controls.applied.summary(field)) }
                        .font(.callout).accessibilityElement(children: .combine)
                }
            }
            Divider()
            if source.isDemo {
                HStack {
                    Text("Synthetic sample").font(.headline)
                    Text(verbatim: "\(step + 1) / \(LensDemo.frames.count)").monospacedDigit()
                    Spacer()
                    Button("Previous") { step = max(0, step-1) }.disabled(step == 0)
                    Button("Next") { step = min(LensDemo.frames.count-1, step+1) }.disabled(step == LensDemo.frames.count-1)
                }
            } else if case .captured(_, let stamp?) = source {
                LabeledContent("Snapshot time") { Text(verbatim: stamp) }
            }
            if let rows = frame.visible(controls.applied) {
                LabeledContent("Matching visible rows") { Text(rows.count.formatted()).monospacedDigit() }
                if frame.partial {
                    Text("Coverage is not guaranteed. Missing rows do not prove a connection was closed.")
                        .font(.callout).foregroundStyle(.secondary)
                }
                if source.isDemo {
                    if let change = LensDemo.changes(at: step, filter: controls.applied) {
                        HStack(spacing: 16) {
                            tally("Appeared", change.appeared); tally("Disappeared", change.disappeared)
                            tally("Changed", change.changed); tally("Left filter", change.leftFilter)
                        }
                    } else {
                        Text("Baseline sample. No changes inferred across a gap.").font(.callout)
                    }
                }
                if rows.isEmpty { Text("No matching rows in this sample.").foregroundStyle(.secondary) }
                ForEach(Array(rows.prefix(100).enumerated()), id: \.offset) { _, row in
                    VStack(alignment: .leading, spacing: 2) {
                        HStack {
                            Text(verbatim: row.process).font(.body.bold())
                            Text(verbatim: "PID \(row.pid)"); Spacer()
                            Text(verbatim: "\(row.protocolName) · \(row.family)")
                        }
                        HStack {
                            Text(verbatim: endpoint(row.local) + " → " + endpoint(row.remote))
                            Spacer()
                            Text(verbatim: [row.state, row.path].filter { !$0.isEmpty }.joined(separator: " · "))
                        }.font(.caption).foregroundStyle(.secondary)
                    }.accessibilityElement(children: .combine)
                    Divider()
                }
                if rows.count > 100 { Text("Showing the first 100 matches.").font(.caption) }
            } else {
                Label("Socket data unavailable", systemImage: "questionmark.circle").font(.headline)
                Text("The match count is unknown, not zero. No changes can be inferred.")
                    .foregroundStyle(.secondary)
            }
        }.frame(maxWidth: .infinity, alignment: .leading)
    }

    private func tally(_ key: LocalizedStringKey, _ n: Int) -> some View {
        VStack(alignment: .leading) { Text(key).font(.caption); Text(n.formatted()).monospacedDigit() }
            .accessibilityElement(children: .combine)
    }
    private func endpoint(_ value: LiveEndpoint?) -> String {
        guard let value else { return "—" }
        return value.host.contains(":") ? "[\(value.host)]:\(value.port)" : "\(value.host):\(value.port)"
    }
}
