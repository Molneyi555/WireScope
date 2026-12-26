import SwiftUI
import UniformTypeIdentifiers

@MainActor
struct HARCompareView: View {
    let back: () -> Void
    @State private var controller: HARCompareController
    @State private var pickerRole = HARCompareRole.baseline
    @State private var showPicker = false
    @State private var showNames = false
    @State private var selectedPairID: Int?

    init(back: @escaping () -> Void, controller: HARCompareController = HARCompareController()) {
        self.back = back
        _controller = State(initialValue:controller)
    }

    var body: some View {
        VStack(spacing:0) {
            VStack(alignment:.leading,spacing:9) {
                HStack {
                    Button { controller.clear(); back() } label: { Label("Back",systemImage:"chevron.backward") }
                    Spacer()
                    Label("Offline comparison · selected files only",systemImage:"lock.shield")
                        .font(.caption.bold()).foregroundStyle(.tint)
                }
                Text("Compare two local HARs").font(.title2.bold())
                Text("Choose before and after browser exports (.har, up to 16 MiB each). The bundled analyzer reads only these files and does not start monitoring, call a host or save sessions.")
                    .foregroundStyle(.secondary).font(.callout)
            }.padding(.horizontal,30).padding(.vertical,16)
                .frame(maxWidth:1000,alignment:.leading).frame(maxWidth:.infinity)
            Divider()
            ScrollView {
                VStack(alignment:.leading,spacing:18) {
                    inputs
                    switch controller.state {
                    case .idle:
                        GlassCard {
                            VStack(alignment:.leading,spacing:8) {
                                Text("Compare the same workflow before and after a change.").font(.headline)
                                Text("Select a baseline and a candidate, then start the comparison explicitly. Repeated or unavailable request identities are not force-matched; the result is not proof of a performance cause.")
                                    .foregroundStyle(.secondary)
                            }.frame(maxWidth:.infinity,alignment:.leading)
                        }
                    case .processing:
                        GlassCard {
                            HStack {
                                ProgressView().controlSize(.small)
                                Text("Comparing the selected HARs…").font(.headline)
                                Spacer()
                            }
                        }
                    case .failed(let reason):
                        GlassCard {
                            VStack(alignment:.leading,spacing:7) {
                                Label("No comparison result",systemImage:"exclamationmark.triangle")
                                    .font(.headline).foregroundStyle(.orange)
                                Text(failure(reason))
                                Text("No data is inferred from this failure. Check both file selections and try again.")
                                    .font(.callout).foregroundStyle(.secondary)
                            }.frame(maxWidth:.infinity,alignment:.leading)
                        }
                    case .result(let report): result(report)
                    }
                }.padding(30).frame(maxWidth:1000).frame(maxWidth:.infinity)
            }
        }.appCanvas()
        .fileImporter(isPresented:$showPicker,allowedContentTypes:[UTType(filenameExtension:"har") ?? .data]) { selection in
            switch selection {
            case .success(let url):
                selectedPairID = nil
                controller.choose(url,role:pickerRole)
            case .failure:
                controller.pickerFailed()
            }
        }
        .onDisappear { controller.clear() }
    }

    private var inputs: some View {
        GlassCard(prominent:true) {
            VStack(alignment:.leading,spacing:12) {
                HStack(alignment:.top,spacing:12) {
                    fileCard(.baseline, title:"Baseline (before)", icon:"1.circle")
                    fileCard(.candidate, title:"Candidate (after)", icon:"2.circle")
                }
                HStack(spacing:12) {
                    Button("Compare selected files",systemImage:"arrow.left.arrow.right") {
                        selectedPairID = nil
                        showNames = false
                        controller.compare()
                    }.buttonStyle(.borderedProminent).disabled(!controller.canCompare)
                    if controller.state == .processing {
                        Button("Cancel comparison",systemImage:"xmark.circle") { controller.cancel() }
                    } else {
                        Button("Swap before and after",systemImage:"arrow.left.arrow.right") {
                            selectedPairID = nil; controller.swap()
                        }.disabled(!controller.selected(.baseline) || !controller.selected(.candidate))
                        Button("Clear selections",systemImage:"trash") {
                            selectedPairID = nil; controller.clear(); showNames = false
                        }.disabled(!controller.selected(.baseline) && !controller.selected(.candidate) && controller.state == .idle)
                    }
                }
                Toggle("Show selected file names",isOn:$showNames)
                    .disabled(controller.state == .processing)
                Text("File names are hidden by default. Names and report measurements may reveal private activity.")
                    .font(.caption).foregroundStyle(.secondary)
                if controller.sameSelection {
                    Label("Choose two different files.",systemImage:"exclamationmark.triangle")
                        .foregroundStyle(.orange)
                }
            }.frame(maxWidth:.infinity,alignment:.leading)
        }
    }

    private func fileCard(_ role:HARCompareRole,title:LocalizedStringKey,icon:String) -> some View {
        VStack(alignment:.leading,spacing:8) {
            Label(title,systemImage:icon).font(.headline)
            Label(LocalizedStringKey(controller.selected(role) ? "File selected" : "No file selected"),
                  systemImage:controller.selected(role) ? "checkmark.circle.fill" : "circle")
                .foregroundStyle(controller.selected(role) ? Color.accentColor : Color.secondary)
                .font(.callout)
            if showNames, let name = controller.selectedName(role) {
                Text(verbatim:name).font(.caption).lineLimit(1).truncationMode(.middle)
            }
            HStack {
                Button(LocalizedStringKey(role == .baseline ? "Choose baseline…" : "Choose candidate…"),systemImage:"folder") {
                    pickerRole = role; showPicker = true
                }
                if controller.selected(role) {
                    Button { selectedPairID = nil; controller.remove(role) } label: { Image(systemName:"xmark.circle") }
                        .accessibilityLabel(Text(LocalizedStringKey(role == .baseline ? "Remove baseline" : "Remove candidate")))
                }
            }.disabled(controller.state == .processing)
        }.padding(12)
            .frame(maxWidth:.infinity,alignment:.leading)
            .background(.quaternary,in:RoundedRectangle(cornerRadius:12))
    }

    private func result(_ r:HARCompareReport) -> some View {
        VStack(alignment:.leading,spacing:18) {
            GlassCard {
                VStack(alignment:.leading,spacing:10) {
                    HStack {
                        Text("Recorded comparison").font(.headline)
                        Spacer()
                        if r.status == .incomplete {
                            Label("Incomplete evidence",systemImage:"exclamationmark.triangle").foregroundStyle(.orange)
                        } else { Label("Comparison completed",systemImage:"checkmark.circle").foregroundStyle(.tint) }
                    }
                    Text("Change means candidate minus baseline. Recorded request span is not page onLoad. Unknown measurements are not zero, and differences alone do not identify their causes.")
                        .font(.callout).foregroundStyle(.secondary)
                    HARExportButton(report:.comparison(r))
                    measurementHeader()
                    line("Requests",count(r.summary.requests.before),count(r.summary.requests.after),signed(r.summary.requests.delta))
                    line("Measured transfer",bytes(r.summary.transferBytes.before),bytes(r.summary.transferBytes.after),signedBytes(r.summary.transferBytes.delta))
                    line("Recorded request span",ms(r.summary.pageSpanMs.before),ms(r.summary.pageSpanMs.after),signedMS(r.summary.pageSpanMs.delta))
                    line("Recorded page onLoad",ms(r.summary.navigationOnloadMs.before),ms(r.summary.navigationOnloadMs.after),signedMS(r.summary.navigationOnloadMs.delta))
                    line("Recorded HTTP errors",count(r.summary.httpErrors.before),count(r.summary.httpErrors.after),signed(r.summary.httpErrors.delta))
                    line("Recorded cache hits",count(r.summary.cached.before),count(r.summary.cached.after),signed(r.summary.cached.delta))
                }.frame(maxWidth:.infinity,alignment:.leading)
            }
            GlassCard {
                VStack(alignment:.leading,spacing:9) {
                    Text("Match coverage").font(.headline)
                    Text("Only unique exact source method-and-URL matches are paired locally. Raw URLs and source keys are omitted from this view.")
                        .font(.caption).foregroundStyle(.secondary)
                    Text("Known redaction placeholders are excluded. Other placeholders may not be detectable. A match does not establish identical request bodies, page contexts or cache states.")
                        .font(.caption).foregroundStyle(.secondary)
                    coverageHeader()
                    coverage("All request rows",r.beforeRequests,r.afterRequests)
                    coverage("Matched pairs",r.matchedPairs,r.matchedPairs)
                    coverage("Ambiguous repeated identities",r.ambiguousBefore,r.ambiguousAfter)
                    coverage("Only in this recording",r.onlyBefore,r.onlyAfter)
                    coverage("Unavailable identity",r.unmatchableBefore,r.unmatchableAfter)
                    if r.omittedPairs > 0 {
                        Text("Showing up to 100 matched pairs. Coverage includes all decoded rows.")
                            .font(.caption).foregroundStyle(.secondary)
                        LabeledContent("Pairs omitted from the view",value:r.omittedPairs.formatted())
                    }
                    Text("Only-in-one-file and unmatchable rows are not evidence of a new or removed network connection.")
                        .font(.caption).foregroundStyle(.secondary)
                }.frame(maxWidth:.infinity,alignment:.leading)
            }
            GlassCard {
                VStack(alignment:.leading,spacing:12) {
                    Text("Matched request phases").font(.headline)
                    if let first = r.pairs.first {
                        let selected = r.pairs.first(where: { $0.id == selectedPairID }) ?? first
                        Picker("Request pair",selection:Binding(
                            get:{ selected.id },
                            set:{ selectedPairID = $0 }
                        )) {
                            ForEach(r.pairs) { pair in
                                Text(verbatim:"\(pair.method.rawValue) · #\(pair.beforeSourceIndex) → #\(pair.afterSourceIndex)").tag(pair.id)
                            }
                        }
                        Text("Numbers identify one-based rows in each source recording, not original request IDs.")
                            .font(.caption).foregroundStyle(.secondary)
                        HStack(alignment:.top) {
                            VStack(alignment:.leading,spacing:3) {
                                Text("Baseline (before)").font(.caption).foregroundStyle(.secondary)
                                Text(verbatim:"#\(selected.beforeSourceIndex) · \(selected.method.rawValue)").fontWeight(.semibold)
                                LabeledContent("HTTP status",value:count(selected.beforeStatus))
                                if selected.beforeRedirect { Label("Recorded redirect",systemImage:"arrow.turn.up.right").font(.caption) }
                            }.frame(maxWidth:.infinity,alignment:.leading)
                            Divider()
                            VStack(alignment:.leading,spacing:3) {
                                Text("Candidate (after)").font(.caption).foregroundStyle(.secondary)
                                Text(verbatim:"#\(selected.afterSourceIndex) · \(selected.method.rawValue)").fontWeight(.semibold)
                                LabeledContent("HTTP status",value:count(selected.afterStatus))
                                if selected.afterRedirect { Label("Recorded redirect",systemImage:"arrow.turn.up.right").font(.caption) }
                            }.frame(maxWidth:.infinity,alignment:.leading)
                        }
                        measurementHeader()
                        line("Request duration",ms(selected.durationMs.before),ms(selected.durationMs.after),signedMS(selected.durationMs.delta))
                        ForEach(HARCompareReport.PhaseKey.allCases,id:\.self) { phase in
                            let m = selected.phaseMs[phase]
                            line(phaseTitle(phase),ms(m.before),ms(m.after),signedMS(m.delta))
                        }
                        LabeledContent("Phases measured on both sides",value:"\(selected.pairedPhases) / 7")
                        if !selected.largestObservedIncrease.isEmpty {
                            VStack(alignment:.leading,spacing:4) {
                                Text("Largest observed phase increase").font(.subheadline.bold())
                                ForEach(selected.largestObservedIncrease,id:\.self) { phase in
                                    Label(phaseTitle(phase),systemImage:"arrow.up.right").foregroundStyle(.orange)
                                }
                            }
                        } else {
                            Text("No positive increase was recorded among measured phase pairs.")
                                .font(.callout).foregroundStyle(.secondary)
                        }
                        Text("TLS is included inside the connect measurement, so do not sum these phases. HTTP waiting is a recorded timing phase, not isolated server processing. A measured phase increase is not proof of causation.")
                            .font(.callout).foregroundStyle(.secondary)
                    } else {
                        Label("No uniquely matched requests",systemImage:"questionmark.circle")
                            .foregroundStyle(.secondary)
                        Text("The file-level measurements remain visible, but request-by-request timing differences cannot be compared.")
                            .font(.callout).foregroundStyle(.secondary)
                    }
                }.frame(maxWidth:.infinity,alignment:.leading)
            }
            GlassCard {
                VStack(alignment:.leading,spacing:8) {
                    Text("Before sharing any result").font(.headline)
                    Text("This minimized comparison uses source ordinals, fixed methods and measurements instead of raw URLs, headers or input filenames. Totals and timing patterns may still disclose activity. Review before sharing.")
                        .foregroundStyle(.secondary)
                }.frame(maxWidth:.infinity,alignment:.leading)
            }
        }
    }

    private func phaseTitle(_ key:HARCompareReport.PhaseKey) -> LocalizedStringKey {
        switch key {
        case .blocked: "Blocked / queued"
        case .dns: "DNS"
        case .connect: "Connect (includes TLS)"
        case .tls: "TLS (within connect)"
        case .send: "HTTP send"
        case .wait: "HTTP waiting"
        case .receive: "HTTP receive"
        }
    }
    private func measurementHeader() -> some View {
        HStack {
            Text("Measurement").frame(width:200,alignment:.leading)
            Text("Baseline").frame(maxWidth:.infinity,alignment:.trailing)
            Text("Candidate").frame(maxWidth:.infinity,alignment:.trailing)
            Text("Change").frame(maxWidth:.infinity,alignment:.trailing)
        }.font(.caption.bold()).foregroundStyle(.secondary)
    }
    private func line(_ title:LocalizedStringKey,_ before:String,_ after:String,_ delta:String) -> some View {
        HStack {
            Text(title).frame(width:200,alignment:.leading)
            Text(verbatim:before).frame(maxWidth:.infinity,alignment:.trailing)
            Text(verbatim:after).frame(maxWidth:.infinity,alignment:.trailing)
            Text(verbatim:delta).frame(maxWidth:.infinity,alignment:.trailing)
        }.font(.callout).monospacedDigit()
            .accessibilityElement(children:.ignore).accessibilityLabel(Text(title))
            .accessibilityValue(Text("Baseline: \(before), candidate: \(after), change: \(delta)"))
    }
    private func coverageHeader() -> some View {
        HStack {
            Text("Request rows").frame(width:200,alignment:.leading)
            Text("Baseline").frame(maxWidth:.infinity,alignment:.trailing)
            Text("Candidate").frame(maxWidth:.infinity,alignment:.trailing)
        }.font(.caption.bold()).foregroundStyle(.secondary)
    }
    private func coverage(_ title:LocalizedStringKey,_ before:Int,_ after:Int) -> some View {
        HStack {
            Text(title).frame(width:200,alignment:.leading)
            Text(before.formatted()).frame(maxWidth:.infinity,alignment:.trailing)
            Text(after.formatted()).frame(maxWidth:.infinity,alignment:.trailing)
        }.font(.callout).monospacedDigit()
            .accessibilityElement(children:.ignore).accessibilityLabel(Text(title))
            .accessibilityValue(Text("Baseline: \(before), candidate: \(after)"))
    }
    private var unknown: String { AppLocalization.string("Unknown") }
    private func count(_ n:Int?) -> String { n?.formatted() ?? unknown }
    private func bytes(_ n:Int64?) -> String { n.map { ByteCountFormatter.string(fromByteCount:$0,countStyle:.decimal) } ?? unknown }
    private func ms(_ n:Double?) -> String { n.map { $0.formatted() + " ms" } ?? unknown }
    private func signed(_ n:Int?) -> String { n.map { ($0 > 0 ? "+" : "") + $0.formatted() } ?? unknown }
    private func signedMS(_ n:Double?) -> String { n.map { ($0 > 0 ? "+" : "") + $0.formatted() + " ms" } ?? unknown }
    private func signedBytes(_ n:Int64?) -> String {
        n.map {
            ($0 > 0 ? "+" : ($0 < 0 ? "−" : "")) + ByteCountFormatter.string(fromByteCount:abs($0),countStyle:.decimal)
        } ?? unknown
    }
    private func failure(_ reason:HARReviewFailure) -> LocalizedStringKey {
        switch reason {
        case .selectHAR: "Select two different local .har files."
        case .engineMissing: "The bundled analyzer is missing. Use a complete WireScope application build."
        case .cannotReview: "The analyzer could not compare these recordings. Use valid local HARs under the size limit."
        case .timedOut: "The comparison exceeded its time limit. Try smaller HARs."
        case .invalidOutput: "The analyzer returned an invalid or oversized result. No comparison was displayed."
        }
    }
}
