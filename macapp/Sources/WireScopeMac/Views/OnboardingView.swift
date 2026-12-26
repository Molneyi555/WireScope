import SwiftUI

/// The welcome screen is deliberately outside ContentView/AppStore. It
/// displays no live values and has no process or configuration dependencies.
struct WorkspaceEntryView: View {
    let select: (WorkspaceEntryChoice) -> Void
    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Label("Welcome to WireScope", systemImage: "scope").font(.largeTitle.bold())
            Text("Choose what WireScope should do. Monitoring is not started by this screen.")
                .foregroundStyle(.secondary)
            HStack(alignment: .top, spacing: 12) {
                card(.reviewHAR, title: "Review a local HAR", icon: "doc.text.magnifyingglass",
                     detail: "Inspect a browser network export offline before starting any monitoring.")
                card(.compareHAR, title: "Compare two local HARs", icon: "arrow.left.arrow.right",
                     detail: "Compare before and after using two selected files.")
            }
            card(.demo, title: "Try the offline demo", icon: "play.rectangle", detail: "Inspect eight invented browser requests. No sensor, real investigation or internet access.")
            HStack(spacing: 16) {
                Button("Follow socket changes", systemImage: "point.3.connected.trianglepath.dotted") { select(.socketDemo) }
                Button("Review sharing privacy", systemImage: "lock.shield") { select(.privacyDemo) }
            }.controlSize(.large)
            card(.library, title: "Open a saved investigation", icon: "folder", detail: "Open the local workspace without starting live monitoring.")
            card(.monitor, title: "Start live monitoring", icon: "waveform.path.ecg", detail: "Read live, locally available network metadata. Active external checks remain separate.")
            Spacer(minLength: 0)
            Text("WireScope can see only the evidence available to its sources. An absent observation is not proof of no activity.")
                .font(.callout).foregroundStyle(.secondary)
        }.padding(24).frame(maxWidth: 760, maxHeight: .infinity, alignment: .leading)
            .frame(maxWidth: .infinity, alignment: .center).appCanvas()
    }
    private func card(_ choice: WorkspaceEntryChoice, title: LocalizedStringKey,
                      icon: String, detail: LocalizedStringKey) -> some View {
        Button { select(choice) } label: {
            GlassCard(prominent: choice == .reviewHAR || choice == .compareHAR) {
                HStack(spacing: 16) {
                    Image(systemName: icon).font(.title2).foregroundStyle(.tint).frame(width: 32)
                    VStack(alignment: .leading, spacing: 6) {
                        Text(title).font(.headline)
                        Text(detail).font(.callout).foregroundStyle(.secondary)
                    }
                    Spacer()
                    Image(systemName: "arrow.right").foregroundStyle(.secondary)
                }.contentShape(Rectangle())
            }
        }.buttonStyle(.plain)
    }
}

struct OfflineDemoView: View {
    let snapshot: OfflineDemoSnapshot
    let back: () -> Void
    let openLibrary: (() -> Void)?
    let openHAR: (() -> Void)?
    @State private var task: DemoTask
    @State private var browser = DemoBrowserInvestigation()
    @State private var shareSafe = true

    init(snapshot: OfflineDemoSnapshot, back: @escaping () -> Void,
         openLibrary: (() -> Void)? = nil, openHAR: (() -> Void)? = nil, initialTask: DemoTask = .browser) {
        self.snapshot = snapshot
        self.back = back
        self.openLibrary = openLibrary
        self.openHAR = openHAR
        _task = State(initialValue: initialTask)
    }

    var body: some View {
        VStack(spacing: 0) {
            VStack(alignment: .leading, spacing: 10) {
                HStack {
                    Button(action: back) { Label("Back", systemImage: "chevron.backward") }
                    Spacer()
                    Label("Synthetic demo · not real traffic", systemImage: "sparkle.magnifyingglass")
                        .font(.caption.bold()).foregroundStyle(.tint)
                }
                Text("Learn WireScope by doing").font(.title2.bold())
                Text("Only invented evidence is displayed. The demo never starts monitoring or contacts a host. Other open workspaces operate separately.")
                    .font(.callout).foregroundStyle(.secondary)
                Picker("Demo task", selection: $task) {
                    Text("Browser report").tag(DemoTask.browser)
                    Text("Socket changes").tag(DemoTask.sockets)
                    Text("Sharing privacy").tag(DemoTask.sharing)
                }.pickerStyle(.segmented)
            }.padding(.horizontal, 30).padding(.vertical, 16)
                .frame(maxWidth: 1000).frame(maxWidth: .infinity)
            Divider()
            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    switch task {
                    case .browser:
                        browserTask
                    case .sockets:
                        socketTask
                    case .sharing:
                        sharingTask
                    }
                }.padding(30).frame(maxWidth: 1000).frame(maxWidth: .infinity)
            }.id(task) // reset scroll position when switching tasks, not browser selection
        }.appCanvas()
    }

    private var browserTask: some View {
        VStack(alignment: .leading, spacing: 18) {
            GlassCard(prominent: true) {
                VStack(alignment: .leading, spacing: 8) {
                    Text("Which request needs investigation?").font(.title.bold())
                    Text("Compare timing, status and transfer size. Find a slow request or HTTP error without claiming its root cause.")
                        .foregroundStyle(.secondary)
                    HStack {
                        Button("Show longest request", systemImage: "timer") { browser.showLongest(in: snapshot) }
                            .buttonStyle(.borderedProminent)
                        Button("Show HTTP errors", systemImage: "exclamationmark.triangle") { browser.showErrors(in: snapshot) }
                    }
                }.frame(maxWidth: .infinity, alignment: .leading)
            }
            Text("Full demo report").font(.headline)
            LazyVGrid(columns: Array(repeating: GridItem(.flexible()), count: 4)) {
                metric("Requests", value: snapshot.summary.requests.formatted())
                metric("Transfer", value: bytes(snapshot.summary.transferBytes))
                metric("Page span", value: milliseconds(snapshot.summary.pageSpanMs))
                metric("HTTP errors", value: snapshot.summary.httpErrors.formatted())
                metric("Domains", value: snapshot.summary.domains.formatted())
                metric("Cached", value: snapshot.summary.cached.formatted())
                metric("Duplicate requests", value: snapshot.summary.duplicateRequests.formatted())
            }
            Text("These totals describe all requests; filters below do not change the report or its time scale.")
                .font(.caption).foregroundStyle(.secondary)
            GlassCard {
                VStack(alignment: .leading, spacing: 12) {
                    HStack {
                        Text("Request timeline").font(.headline)
                        Spacer()
                        Text("\(browser.visible(in: snapshot).count) / \(snapshot.requests.count)")
                            .monospacedDigit().foregroundStyle(.secondary)
                            .accessibilityLabel("Visible / total requests")
                    }
                    HStack(spacing: 14) {
                        Picker("Requests", selection: Binding(
                            get: { browser.scope },
                            set: { browser.setScope($0, in: snapshot) }
                        )) {
                            Text("All").tag(DemoRequestScope.all)
                            Text("HTTP errors").tag(DemoRequestScope.httpErrors)
                            Text("Cached").tag(DemoRequestScope.cache)
                        }
                        Picker("Domain", selection: Binding(
                            get: { browser.domain },
                            set: { browser.setDomain($0, in: snapshot) }
                        )) {
                            Text("All domains").tag(nil as String?)
                            ForEach(Set(snapshot.requests.map(\.domain)).sorted(), id: \.self) { domain in
                                Text(verbatim: domain).tag(Optional(domain))
                            }
                        }
                        Button("Reset Filters") { browser.reset() }
                    }
                    Divider()
                    HStack(alignment: .top, spacing: 16) {
                        VStack(alignment: .leading, spacing: 5) {
                            if browser.visible(in: snapshot).isEmpty {
                                ContentUnavailableView("No matching requests", systemImage: "line.3.horizontal.decrease.circle",
                                                       description: Text("Change a filter or reset to the full report."))
                            } else {
                                ForEach(browser.visible(in: snapshot)) { request in
                                    requestRow(request)
                                }
                            }
                            Text("Bars use the full report span and request start offsets.")
                                .font(.caption).foregroundStyle(.secondary)
                        }
                        Divider()
                        requestInspector.frame(width: 225, alignment: .leading)
                    }
                }.frame(maxWidth: .infinity, alignment: .leading)
            }
            GlassCard {
                VStack(alignment: .leading, spacing: 10) {
                    Text("Engine findings (English)").font(.headline)
                    ForEach(snapshot.findings) { finding in
                        VStack(alignment: .leading, spacing: 4) {
                            Text(verbatim: finding.title).font(.subheadline.bold())
                            Text(verbatim: finding.recommendation).font(.callout).foregroundStyle(.secondary)
                        }.frame(maxWidth: .infinity, alignment: .leading)
                    }
                    Text("Findings describe the whole fictional capture, not only the selected request.")
                        .font(.caption).foregroundStyle(.secondary)
                }
            }
            if let openHAR {
                GlassCard {
                    HStack {
                        Text("Try these measurements on your own browser export.").foregroundStyle(.secondary)
                        Spacer()
                        Button("Review a local HAR", systemImage: "doc.text.magnifyingglass", action: openHAR)
                            .buttonStyle(.borderedProminent)
                    }
                }
            }
            nextTask("Next: follow socket changes", detail: "Learn why a missing socket is not proof of a close.", destination: .sockets)
        }
    }

    private func requestRow(_ request: OfflineDemoSnapshot.Request) -> some View {
        let selected = browser.selectedID == request.id
        return Button {
            browser.select(request.id, in: snapshot)
        } label: {
            VStack(alignment: .leading, spacing: 5) {
                HStack {
                    Text(verbatim: request.domain).font(.callout.weight(.semibold))
                    Text(verbatim: request.resourceType).font(.caption).foregroundStyle(.secondary)
                    Spacer(minLength: 3)
                    Text(request.status.formatted()).foregroundStyle(request.status >= 400 ? Color.orange : Color.secondary)
                    Text(milliseconds(request.durationMs)).monospacedDigit()
                }
                GeometryReader { geo in
                    let extent = max(1, snapshot.summary.pageSpanMs)
                    Capsule().fill(request.status >= 400 ? Color.orange : Color.accentColor)
                        .frame(width: max(1, geo.size.width * CGFloat(min(1, request.durationMs / extent))))
                        .offset(x: geo.size.width * CGFloat(min(1, request.offsetMs / extent)))
                }.frame(height: 7).clipped()
                if request.fromCache { Text("From cache").font(.caption).foregroundStyle(.secondary) }
                if selected { Label("Selected request", systemImage: "checkmark.circle.fill").font(.caption).foregroundStyle(.tint) }
            }.padding(8)
                .background(selected ? Color.accentColor.opacity(0.10) : Color.clear,
                            in: RoundedRectangle(cornerRadius: 9))
                .contentShape(Rectangle())
        }.buttonStyle(.plain)
        .accessibilityAddTraits(selected ? [.isSelected] : [])
    }

    @ViewBuilder private var requestInspector: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Request detail").font(.headline)
            if let row = browser.selected(in: snapshot) {
                Text(verbatim: row.domain).font(.subheadline.bold()).textSelection(.enabled)
                Text(verbatim: row.resourceType).foregroundStyle(.secondary)
                LabeledContent("HTTP status", value: row.status.formatted())
                LabeledContent("Start offset", value: milliseconds(row.offsetMs))
                LabeledContent("Duration", value: milliseconds(row.durationMs))
                LabeledContent("Transfer", value: bytes(row.transferBytes))
                LabeledContent("From cache") { Text(row.fromCache ? "Yes" : "No") }
                if row.status >= 400 {
                    Text("The recorded HTTP status is an error. It does not by itself establish the cause.")
                        .font(.caption).foregroundStyle(.orange)
                }
                Text("This demo has no request URL, headers, body or live diagnostics.")
                    .font(.caption).foregroundStyle(.secondary)
            } else {
                Text("Select a request or use one of the guided actions above.")
                    .foregroundStyle(.secondary).font(.callout)
            }
        }.frame(maxWidth: .infinity, alignment: .leading)
    }

    private var socketTask: some View {
        VStack(alignment: .leading, spacing: 18) {
            GlassCard(prominent: true) {
                VStack(alignment: .leading, spacing: 8) {
                    Text("Which connections changed?").font(.title.bold())
                    Text("Try TCP 443, advance through five invented observations, and compare only adjacent visible samples. At the third sample the sensor is unavailable.")
                        .foregroundStyle(.secondary)
                    Text("The socket example is independent of the browser report. No relationship between their rows is implied.")
                        .font(.caption).foregroundStyle(.secondary)
                }.frame(maxWidth: .infinity, alignment: .leading)
            }
            GlassCard {
                SocketLensView(source: .demo, embedded: true)
            }
            nextTask("Next: review sharing privacy", detail: "Inspect what a share-safe view hides and what remains.", destination: .sharing)
        }
    }

    private var sharingTask: some View {
        VStack(alignment: .leading, spacing: 18) {
            GlassCard(prominent: true) {
                VStack(alignment: .leading, spacing: 8) {
                    Text("What should be shared with support?").font(.title.bold())
                    Text("Start with the share-safe example and compare it with the fictional private view before sharing any real evidence.")
                        .foregroundStyle(.secondary)
                }.frame(maxWidth: .infinity, alignment: .leading)
            }
            GlassCard {
                VStack(alignment: .leading, spacing: 12) {
                    Text("Before sharing a report").font(.headline)
                    Picker("Illustrative export view", selection: $shareSafe) {
                        Text("Private").tag(false); Text("Share-safe").tag(true)
                    }.pickerStyle(.segmented)
                    LabeledContent("Domain", value: snapshot.privacyExample.domain)
                    LabeledContent("Path", value: shareSafe ? snapshot.privacyExample.shareSafePath : snapshot.privacyExample.privatePath)
                    LabeledContent("IP address", value: shareSafe ? snapshot.privacyExample.shareSafeIp : snapshot.privacyExample.privateIp)
                    Label("Domains remain visible in both views.", systemImage: "exclamationmark.shield")
                        .foregroundStyle(.orange)
                    Text("Share-safe removes paths and addresses here, but domains remain visible. Review real exports before sharing. The toggle is only a synthetic illustration; no private artifact is created.")
                        .font(.callout).foregroundStyle(.secondary)
                }.frame(maxWidth: .infinity, alignment: .leading)
            }
            GlassCard {
                VStack(alignment: .leading, spacing: 8) {
                    Text("A support note with no endpoints (fictional only)").font(.headline)
                    LabeledContent("Requests", value: snapshot.summary.requests.formatted())
                    LabeledContent("HTTP errors", value: snapshot.summary.httpErrors.formatted())
                    LabeledContent("Page span", value: milliseconds(snapshot.summary.pageSpanMs))
                    Text("No diagnosis is established by these figures. This is training data, not a real incident. Do not send it as a support request.")
                        .font(.caption).foregroundStyle(.secondary)
                }.frame(maxWidth: .infinity, alignment: .leading)
            }
            GlassCard {
                VStack(alignment: .leading, spacing: 10) {
                    Text("Ready for your own evidence?").font(.headline)
                    Text("Open a saved investigation to review actual findings. Opening the library does not start monitoring; existing workspaces are unaffected.")
                        .foregroundStyle(.secondary)
                    HStack {
                        if let openLibrary {
                            Button("Open a saved investigation", systemImage: "folder", action: openLibrary)
                                .buttonStyle(.borderedProminent)
                        }
                        Button("Return to demo start", systemImage: "arrow.uturn.backward") { task = .browser; browser.reset(); shareSafe = true }
                    }
                }.frame(maxWidth: .infinity, alignment: .leading)
            }
        }
    }

    private func nextTask(_ title: LocalizedStringKey, detail: LocalizedStringKey, destination: DemoTask) -> some View {
        GlassCard {
            HStack {
                VStack(alignment: .leading, spacing: 5) {
                    Button { task = destination } label: { Label(title, systemImage: "arrow.right.circle") }
                        .buttonStyle(.borderedProminent)
                    Text(detail).font(.callout).foregroundStyle(.secondary)
                }
                Spacer()
            }
        }
    }

    private func milliseconds(_ value: Double) -> String { value.formatted() + " ms" }
    private func bytes(_ value: Int64) -> String { ByteCountFormatter.string(fromByteCount: value, countStyle: .decimal) }

    private func metric(_ title: LocalizedStringKey, value: String) -> some View {
        GlassCard {
            VStack(alignment: .leading, spacing: 8) {
                Text(title).font(.caption).foregroundStyle(.secondary)
                Text(verbatim: value).font(.title2.monospacedDigit().weight(.semibold))
            }.frame(maxWidth: .infinity, alignment: .leading)
        }
    }
}
