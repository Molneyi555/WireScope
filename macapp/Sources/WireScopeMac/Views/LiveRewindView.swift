import SwiftUI

struct LiveRewindView: View {
    @State var history: LiveRewind
    @Environment(\.dismiss) private var dismiss
    @State private var draggingStart: Bool?

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                Label("Rewind", systemImage: "backward.end.circle").font(.title2.bold())
                Spacer()
                Button("Done") { dismiss() }.keyboardShortcut(.defaultAction)
            }
            Text("Frozen history • One point per sample. Drag the markers to compare two moments.")
                .foregroundStyle(.secondary)
            graph
            marker("A", index: history.start, color: .orange, first: true)
            marker("B", index: history.end, color: .blue, first: false)
            HStack {
                Button("Peak download", systemImage: "arrow.down") { history.peak(upload: false) }
                    .disabled(history.receive.max() ?? 0 <= 0)
                Button("Peak upload", systemImage: "arrow.up") { history.peak(upload: true) }
                    .disabled(history.send.max() ?? 0 <= 0)
                Spacer()
                let previous = history.previousChange
                let next = history.nextChange
                Button("Previous change", systemImage: "chevron.left") {
                    if let previous { history.focus(previous) }
                }.disabled(previous == nil)
                Button("Next change", systemImage: "chevron.right") {
                    if let next { history.focus(next) }
                }.disabled(next == nil)
            }
            Divider()
            ScrollView {
                VStack(alignment: .leading, spacing: 10) {
                    comparison
                    Divider()
                    Label("Remote connections by process", systemImage: "app.connected.to.app").font(.headline)
                    Text("Counts reflect visible connections. Traffic rates are system-wide.")
                        .font(.callout).foregroundStyle(.secondary)
                    if history.limited {
                        Label("Visibility is limited. Missing connections may still be active.", systemImage: "eye.slash")
                            .foregroundStyle(.orange)
                    }
                    let changes = history.appChanges
                    if changes.isEmpty {
                        Text("No difference in visible counts by process.").foregroundStyle(.secondary)
                    }
                    LazyVStack(spacing: 8) {
                        ForEach(changes) { row in
                            HStack {
                                Text(verbatim: row.id).lineLimit(1).truncationMode(.middle)
                                Spacer()
                                Text(verbatim: "\(row.from) → \(row.to)")
                                Text(verbatim: row.delta > 0 ? "+\(row.delta)" : "\(row.delta)")
                                    .foregroundStyle(row.delta > 0 ? Color.blue : .secondary)
                                    .frame(width: 55, alignment: .trailing)
                            }.monospacedDigit()
                        }
                    }
                }.padding(.trailing, 10)
            }
        }
        .padding(22)
        .frame(width: 760, height: 570)
    }

    private var graph: some View {
        TrafficGraph(receive: history.receive, send: history.send)
            .overlay {
                GeometryReader { proxy in
                    let step = proxy.size.width / CGFloat(history.frames.count - 1)
                    Rectangle().fill(.blue.opacity(0.08))
                        .frame(width: step * CGFloat(history.end - history.start))
                        .offset(x: step * CGFloat(history.start))
                    ForEach(history.changes, id: \.self) { i in
                        Circle().fill(.orange).frame(width: 6, height: 6)
                            .position(x: CGFloat(i) * step, y: proxy.size.height - 4)
                    }
                    ForEach([history.start, history.end], id: \.self) { i in
                        Rectangle().fill(i == history.start ? Color.orange : .blue)
                            .frame(width: 2).offset(x: step * CGFloat(i) - 1)
                    }
                    Color.clear.contentShape(Rectangle())
                        .gesture(DragGesture(minimumDistance: 0).onChanged { value in
                            let i = Int((value.location.x / step).rounded())
                            if draggingStart == nil {
                                draggingStart = abs(i - history.start) < abs(i - history.end)
                            }
                            if draggingStart == true { history.moveStart(to: i) }
                            else { history.moveEnd(to: i) }
                        }.onEnded { _ in draggingStart = nil })
                }
            }
            .frame(height: 90)
            .help("Orange dots mark changes in status, active interfaces, DNS or warning codes.")
    }

    private func marker(_ name: String, index: Int, color: Color, first: Bool) -> some View {
        HStack {
            Text(name).bold().foregroundStyle(color)
            Slider(value: Binding(get: { Double(index) }, set: { value in
                if first { history.moveStart(to: Int(value.rounded())) }
                else { history.moveEnd(to: Int(value.rounded())) }
            }), in: 0...Double(history.frames.count - 1)) {
                Text(name)
            }.labelsHidden().tint(color)
            Text(verbatim: time(index)).monospacedDigit()
        }
    }

    private func time(_ i: Int) -> String {
        let stamp = history.frames[i].timestamp
        let date = EvidenceTimestamp.parse(stamp)
        return "#\(i + 1)  " + (date?.formatted(.dateTime.hour().minute().second().secondFraction(.fractional(3))) ?? stamp)
    }

    private var comparison: some View {
        let a = history.before, b = history.after
        return Grid(alignment: .leading, horizontalSpacing: 30, verticalSpacing: 6) {
            GridRow {
                Text("Network path").font(.headline)
                Text("A").foregroundStyle(.orange).bold()
                Text("B").foregroundStyle(.blue).bold()
            }
            row("Download", byteRate(a.rates.rxBytesPerSecond), byteRate(b.rates.rxBytesPerSecond))
            row("Upload", byteRate(a.rates.txBytesPerSecond), byteRate(b.rates.txBytesPerSecond))
            row("Remote connections", String(a.connectionSummary.remote), String(b.connectionSummary.remote))
            row("Status", status(a), status(b))
            row("Active interfaces", interfaces(a), interfaces(b))
            row("Warnings", warnings(a), warnings(b))
            GridRow {
                Text("DNS").foregroundStyle(.secondary)
                if a.dns.isEmpty || b.dns.isEmpty {
                    Text("Not enough data").gridCellColumns(2)
                } else if a.dns == b.dns {
                    Text("Unchanged").gridCellColumns(2)
                } else {
                    Text("DNS configuration changed").gridCellColumns(2).bold()
                }
            }
        }.monospacedDigit()
    }

    private func row(_ title: LocalizedStringKey, _ a: String, _ b: String) -> some View {
        GridRow {
            Text(title).foregroundStyle(.secondary)
            Text(a)
            Text(b).fontWeight(a == b ? .regular : .semibold)
        }
    }

    private func status(_ frame: LiveSnapshot) -> String {
        switch frame.status {
        case "connected": AppLocalization.string("Passive path visible")
        case "offline": AppLocalization.string("Offline")
        case "limited": AppLocalization.string("There are limitations")
        default: AppLocalization.status(frame.status)
        }
    }

    private func interfaces(_ frame: LiveSnapshot) -> String {
        let names = LiveRewind.interfaces(frame)
        return names.isEmpty ? "—" : names.joined(separator: ", ")
    }

    private func warnings(_ frame: LiveSnapshot) -> String {
        let codes = Set(frame.warnings.map(\.code))
        return codes.isEmpty ? "—" : codes.sorted().joined(separator: ", ")
    }
}
