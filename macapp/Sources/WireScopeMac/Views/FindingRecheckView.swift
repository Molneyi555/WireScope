import SwiftUI

struct FindingRecheckView: View {
    let check: FindingRecheck

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            switch check.phase {
            case .checking:
                HStack {
                    ProgressView().controlSize(.small)
                    Text("Checking current configuration…")
                }
            case .failed(let message):
                Label("Check could not finish", systemImage: "exclamationmark.triangle")
                    .foregroundStyle(.orange)
                Text(message).font(.caption).textSelection(.enabled)
            case .completed(let result, let previous):
                Label(AppLocalization.status(result.status), systemImage: "network")
                    .font(.callout.weight(.semibold))
                Text(result.timestamp).font(.caption).foregroundStyle(.secondary)
                if let previous {
                    let old = Set(previous.issues.map(\.code))
                    let new = Set(result.issues.map(\.code))
                    LabeledContent("New observations", value: new.subtracting(old).count.formatted())
                    LabeledContent("No longer reported", value: old.subtracting(new).count.formatted())
                }
                ForEach(result.issues) { issue in
                    VStack(alignment: .leading, spacing: 3) {
                        Text(AppLocalization.engineText(issue.title)).font(.callout.weight(.medium))
                        Text(AppLocalization.engineText(issue.detail)).font(.caption).foregroundStyle(.secondary)
                    }
                }
                Text("This passive check describes current configuration. It cannot confirm that a historical finding is resolved or that an external host is reachable.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
        .padding(12)
        .background(.quaternary.opacity(0.35), in: RoundedRectangle(cornerRadius: 10))
        .accessibilityElement(children: .contain)
    }
}
