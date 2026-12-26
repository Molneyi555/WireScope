import SwiftUI
import UniformTypeIdentifiers

/// The review route lives outside AppStore, the recording controller and the live
/// collector. A user-selected file is the only input; results are held in memory.
@MainActor
struct HARReviewView: View {
    let back: () -> Void
    let openCompare: (() -> Void)?
    @State private var controller: HARReviewController
    @State private var showPicker = false

    init(back: @escaping () -> Void, controller: HARReviewController = HARReviewController(), openCompare: (() -> Void)? = nil) {
        self.back = back
        self.openCompare = openCompare
        _controller = State(initialValue: controller)
    }

    var body: some View {
        VStack(spacing: 0) {
            VStack(alignment: .leading, spacing: 10) {
                HStack {
                    Button { controller.cancel(); back() } label: { Label("Back", systemImage: "chevron.backward") }
                    Spacer()
                    Label("Offline review · selected file only", systemImage: "lock.shield")
                        .foregroundStyle(.tint).font(.caption.bold())
                }
                Text("Review a local HAR").font(.title2.bold())
                Text("Use a local browser network export (.har, up to 16 MiB). The bundled analyzer reads only your selected file; it does not start monitoring, call a host, or save a session.")
                    .foregroundStyle(.secondary)
                HStack {
                    Button("Choose HAR file…", systemImage: "folder", action: { showPicker = true })
                        .buttonStyle(.borderedProminent)
                        .disabled(controller.phase == .processing)
                    if controller.phase == .processing {
                        Button("Cancel review", systemImage: "xmark.circle") { controller.cancel() }
                    } else {
                        if controller.phase != .idle {
                            Button("Clear result", systemImage: "trash") { controller.cancel() }
                        }
                        if let openCompare {
                            Button("Compare two local HARs", systemImage: "arrow.left.arrow.right") {
                                controller.cancel()
                                openCompare()
                            }
                        }
                    }
                }
            }.padding(.horizontal,30).padding(.vertical,16)
                .frame(maxWidth:1000,alignment:.leading).frame(maxWidth:.infinity)
            Divider()
            ScrollView {
                VStack(alignment:.leading,spacing:18) {
                    switch controller.phase {
                    case .idle:
                        GlassCard {
                            VStack(alignment:.leading,spacing:9) {
                                Label("1. Select the HAR you want to inspect", systemImage:"doc.badge.plus").font(.headline)
                                Text("2. Review measured timings, observed status codes and the longest recorded request.")
                                Text("3. Use the result as a starting point. Review actual evidence locally before sharing anything.")
                                Text("HAR files can contain credentials and response data. This view displays only generated host labels and a bounded measurement summary; it does not edit the selected file.").font(.callout).foregroundStyle(.secondary)
                            }.frame(maxWidth:.infinity,alignment:.leading)
                        }
                    case .processing:
                        GlassCard {
                            HStack {
                                ProgressView().controlSize(.small)
                                Text("Reading the selected HAR…").font(.headline)
                                Spacer()
                            }
                        }
                    case .failed(let reason):
                        GlassCard {
                            VStack(alignment:.leading,spacing:8) {
                                Label("No review result", systemImage:"exclamationmark.triangle")
                                    .font(.headline).foregroundStyle(.orange)
                                Text(failureText(reason))
                                Text("Nothing is inferred from this failure. Choose another local HAR or return to the offline demo.")
                                    .font(.caption).foregroundStyle(.secondary)
                            }.frame(maxWidth:.infinity,alignment:.leading)
                        }
                    case .result(let report): resultView(report)
                    }
                }.padding(30).frame(maxWidth:1000).frame(maxWidth:.infinity)
            }
        }.appCanvas()
        .fileImporter(isPresented:$showPicker,allowedContentTypes:[UTType(filenameExtension:"har") ?? .data]) { result in
            switch result {
            case .success(let url): controller.choose(url)
            case .failure: controller.pickerFailed()
            }
        }
        .onDisappear { controller.cancel() }
    }

    private func resultView(_ report: HARReviewReport) -> some View {
        VStack(alignment:.leading,spacing:18) {
            GlassCard(prominent:true) {
                VStack(alignment:.leading,spacing:8) {
                    Label("Selected HAR reviewed", systemImage:"doc.text.magnifyingglass").font(.headline)
                    if report.hasPartialCoverage {
                        Label("Some measurements are unknown",systemImage:"exclamationmark.triangle")
                            .foregroundStyle(.orange)
                    } else {
                        Label("Requested measurement checks completed", systemImage:"checkmark.circle")
                            .foregroundStyle(.tint)
                    }
                    Text("This is an offline observation, not a diagnosis of the website or current network conditions.")
                        .font(.callout).foregroundStyle(.secondary)
                    HARExportButton(report:.review(report))
                }.frame(maxWidth:.infinity,alignment:.leading)
            }
            LazyVGrid(columns:Array(repeating:GridItem(.flexible()),count:3),spacing:12) {
                metric("Declared requests", report.totalRequests.formatted())
                metric("Decoded requests", report.summary.requests.formatted())
                metric("Known host aliases", count(report.summary.domains))
                metric("Recorded request span", ms(report.summary.pageSpanMs))
                metric("Recorded page onLoad", ms(report.summary.navigationOnloadMs))
                metric("Measured transfer", bytes(report.summary.transferBytes))
                metric("Recorded HTTP errors", count(report.summary.httpErrors))
                metric("Recorded cache hits", count(report.summary.cached))
                metric("Duplicate requests", count(report.summary.duplicateRequests))
            }
            Text("Request span and page onLoad are different measurements. Counts reflect available markers only; unknown fields are not treated as zero.")
                .font(.caption).foregroundStyle(.secondary)
            if !report.requests.isEmpty {
                DisclosureGroup("Measurement coverage in displayed rows") {
                    let coverage = report.visibleCoverage
                    Grid(alignment:.leading,horizontalSpacing:12,verticalSpacing:6) {
                        coverageRow("Rows with a transfer size",coverage.measuredTransfers,coverage.shown)
                        coverageRow("Rows with an HTTP status",coverage.recordedStatuses,coverage.shown)
                        coverageRow("Rows with a cache marker",coverage.cacheMarkers,coverage.shown)
                    }.frame(maxWidth:.infinity,alignment:.leading)
                }
            }
            GlassCard {
                VStack(alignment:.leading,spacing:10) {
                    Text("Longest measured request").font(.headline)
                    if let row = report.slowestRequest {
                        requestHeader(row)
                        LazyVGrid(columns:Array(repeating:GridItem(.flexible()),count:3)) {
                            metric("Duration",ms(row.durationMs))
                            metric("HAR waiting phase",ms(row.waitingMs))
                            metric("HTTP status",count(row.status))
                        }
                        Text("Waiting is the recorded HAR timing phase. It does not isolate server processing or prove why the request was slow.")
                            .foregroundStyle(.secondary).font(.callout)
                    } else {
                        Text("No request duration was measured. A longest request cannot be determined.")
                            .foregroundStyle(.secondary)
                    }
                }.frame(maxWidth:.infinity,alignment:.leading)
            }
            GlassCard {
                VStack(alignment:.leading,spacing:10) {
                    HStack {
                        Text("Recorded requests").font(.headline)
                        Spacer()
                        Text("\(report.requests.count) / \(report.summary.requests)").monospacedDigit()
                    }
                    if report.hasLimitedList {
                        Text("Only the first 200 chronological requests are shown. Summary counts and the longest measured request use the decoded report.")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                    if report.requests.isEmpty {
                        Text("No request rows are available.").foregroundStyle(.secondary)
                    }
                    LazyVStack(alignment:.leading,spacing:8) {
                        ForEach(report.requests) { row in
                            VStack(alignment:.leading,spacing:5) {
                                requestHeader(row)
                                HStack {
                                    LabeledContent("Duration",value:ms(row.durationMs))
                                    Divider()
                                    LabeledContent("HTTP status",value:count(row.status))
                                    Divider()
                                    LabeledContent("Transfer",value:bytes(row.transferBytes))
                                }.font(.caption)
                                if row.failed == true {
                                    Label("No response was recorded",systemImage:"exclamationmark.circle").font(.caption).foregroundStyle(.orange)
                                }
                            }.padding(.vertical,3)
                            Divider()
                        }
                    }
                }
            }
            GlassCard {
                VStack(alignment:.leading,spacing:9) {
                    Text("Before sharing any result").font(.headline)
                    Text("Host labels are aliases, not real domains. The input file, URL, request headers and bodies are not shown here. This is a reduced view and not a certificate that the original HAR is safe to share.")
                        .font(.callout).foregroundStyle(.secondary)
                    Text("Even alias-only counts, timings and sizes can reveal activity. Review before sharing this result.")
                        .font(.callout).foregroundStyle(.secondary)
                    Text("Use the original browser evidence locally to check the timing or error, and remove sensitive information before contacting support.")
                        .font(.callout).foregroundStyle(.secondary)
                }.frame(maxWidth:.infinity,alignment:.leading)
            }
        }
    }

    private func coverageRow(_ key: LocalizedStringKey, _ known: Int, _ shown: Int) -> some View {
        GridRow {
            Text(key)
            Text(verbatim: "\(known) / \(shown)").monospacedDigit()
        }
    }

    private func requestHeader(_ row: HARReviewReport.Request) -> some View {
        HStack {
            // Generated numeric ID passed the decoder's validation.
            Text(verbatim:row.id).fontWeight(.semibold)
            if let host = row.displayHost { Text(verbatim:host).foregroundStyle(.secondary) }
            else { Text("Unknown host").foregroundStyle(.secondary) }
            Spacer()
            if let category = row.displayResourceType { Text(verbatim:category.capitalized).foregroundStyle(.secondary) }
        }
    }

    private func failureText(_ reason: HARReviewFailure) -> LocalizedStringKey {
        switch reason {
        case .selectHAR: "Select one local .har file."
        case .engineMissing: "The bundled analyzer is missing. Use a complete WireScope application build."
        case .cannotReview: "The analyzer could not read this recording. Use a valid local HAR under the size limit."
        case .timedOut: "The review exceeded its time limit. Try a smaller HAR."
        case .invalidOutput: "The analyzer returned an invalid or oversized result. No review was displayed."
        }
    }

    private func count(_ value: Int?) -> String { value?.formatted() ?? AppLocalization.string("Unknown") }
    private func ms(_ value: Double?) -> String { value.map { $0.formatted() + " ms" } ?? AppLocalization.string("Unknown") }
    private func bytes(_ value: Int64?) -> String {
        value.map { ByteCountFormatter.string(fromByteCount:$0,countStyle:.decimal) } ?? AppLocalization.string("Unknown")
    }

    private func metric(_ key:LocalizedStringKey,_ value:String) -> some View {
        VStack(alignment:.leading,spacing:6) {
            Text(key).font(.caption).foregroundStyle(.secondary)
            Text(verbatim:value).font(.title2.monospacedDigit().weight(.medium))
        }.frame(maxWidth:.infinity,alignment:.leading)
            .padding(12).background(.quaternary,in:RoundedRectangle(cornerRadius:12))
    }
}
