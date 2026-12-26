import AppKit
import SwiftUI
import UniformTypeIdentifiers
import Observation

@MainActor
@Observable
final class HARExportController {
    enum Phase: Equatable {
        case idle, choosing, saving, saved, failed(HARExportError)
    }
    private(set) var phase: Phase = .idle
    @ObservationIgnored private var panel: NSSavePanel?
    @ObservationIgnored private var job: Task<Void,Never>?
    @ObservationIgnored private var generation = UUID()

    var busy: Bool { phase == .choosing || phase == .saving }

    /// The panel is created only after the user requests a save.
    func present(_ report: HARLocalReport) {
        guard !busy else { return }
        let previous = phase
        phase = .choosing
        let ticket = UUID()
        generation = ticket
        let picker = NSSavePanel()
        picker.allowedContentTypes = [.json]
        picker.canCreateDirectories = true
        picker.isExtensionHidden = false
        picker.nameFieldStringValue = report.suggestedName
        picker.message = AppLocalization.string("Choose a local destination. Existing files are never replaced.")
        panel = picker
        picker.begin { [weak self, weak picker] response in
            guard let self, self.generation == ticket else { return }
            let selectedURL = picker?.url
            self.panel = nil
            guard response == .OK, let url = selectedURL else {
                // User canceled the chooser: restore the previous result.
                self.phase = previous
                return
            }
            self.save(report,to:url)
        }
    }

    /// Called only after the chooser returns an explicit selected location.
    /// The worker owns just the typed report and that selected URL.
    @discardableResult
    func save(_ report: HARLocalReport,to url: URL) -> Task<Void,Never> {
        job?.cancel()
        let ticket = UUID()
        generation = ticket
        phase = .saving
        let worker = Task.detached(priority:.userInitiated) {
            try HARLocalExportWriter.write(report,to:url)
        }
        let next = Task { [weak self] in
            let outcome: Phase
            do {
                try await withTaskCancellationHandler {
                    try await worker.value
                } onCancel: { worker.cancel() }
                outcome = .saved
            } catch is CancellationError {
                outcome = .idle
            } catch let error as HARExportError {
                outcome = .failed(error)
            } catch {
                outcome = .failed(.writeFailed)
            }
            guard let self, self.generation == ticket, !Task.isCancelled else { return }
            self.job = nil
            self.phase = outcome
        }
        job = next
        return next
    }

    func dismiss() {
        // Ignore old completion handlers and stop a write before publication
        // where possible. An already committed explicit save is never removed.
        generation = UUID()
        panel?.cancel(nil)
        panel = nil
        job?.cancel()
        job = nil
        phase = .idle
    }
}

@MainActor
struct HARExportButton: View {
    let report: HARLocalReport
    @State private var controller: HARExportController

    init(report: HARLocalReport,controller: HARExportController = HARExportController()) {
        self.report = report
        _controller = State(initialValue:controller)
    }
    var body: some View {
        VStack(alignment:.leading,spacing:9) {
            Button("Save minimized JSON report…",systemImage:"square.and.arrow.down") {
                controller.present(report)
            }.buttonStyle(.borderedProminent).disabled(controller.busy)
                .accessibilityHint("Choose a local destination. Existing files are never replaced.")
            switch controller.phase {
            case .idle, .choosing:
                EmptyView()
            case .saving:
                HStack { ProgressView().controlSize(.small); Text("Saving local report…") }
                    .accessibilityElement(children:.combine)
            case .saved:
                Label("Minimized report saved locally",systemImage:"checkmark.circle")
                    .foregroundStyle(.tint)
            case .failed(let reason):
                VStack(alignment:.leading,spacing:3) {
                    Label("Report not saved",systemImage:"exclamationmark.triangle")
                        .foregroundStyle(.orange).font(.headline)
                    Text(errorText(reason)).font(.callout).foregroundStyle(.secondary)
                }.accessibilityElement(children:.combine)
            }
            Text("Saves only the validated minimized measurements as a new private JSON file. WireScope does not upload it. A synced folder may sync through its provider; always review before sharing.")
                .font(.caption).foregroundStyle(.secondary)
        }.onDisappear { controller.dismiss() }
    }

    private func errorText(_ reason: HARExportError) -> LocalizedStringKey {
        switch reason {
        case .invalidReport: "The minimized report could not be encoded."
        case .invalidDestination: "Choose an owned local folder without shared write access, and a new .json name. Linked folders and extended allow ACLs are unsupported."
        case .existingDestination: "That destination already exists. Choose a different file name; the existing file was not changed."
        case .writeFailed: "The file could not be created safely. Choose a new local destination."
        }
    }
}
