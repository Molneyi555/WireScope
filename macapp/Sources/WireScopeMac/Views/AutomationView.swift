import SwiftUI

struct AutomationView: View {
    @Bindable var store: AppStore

    private let actionColumns = [
        GridItem(.adaptive(minimum: 280, maximum: 560), spacing: 16, alignment: .top)
    ]

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 22) {
                VStack(alignment: .leading, spacing: 7) {
                    Text("Automation & Sharing")
                        .font(.largeTitle.bold())
                    Text("Create local derivatives for CI, teammates, and long-term investigations.")
                        .foregroundStyle(.secondary)
                }

                GlassCluster {
                    LazyVGrid(columns: actionColumns, spacing: 16) {
                        actionCard(
                            title: "Share-Safe Report",
                            detail: "Interactive offline evidence with strict second-pass sanitization and a review-before-publishing notice.",
                            icon: "lock.shield",
                            color: .green,
                            button: "Create Safe Report",
                            action: store.generateShareSafeReport
                        )
                        actionCard(
                            title: "Private Offline Report",
                            detail: "Full local graph, waterfall, timeline, and evidence details. Explicitly not prepared for sharing.",
                            icon: "doc.richtext",
                            color: .blue,
                            button: "Create Private Report",
                            action: store.generateReport
                        )
                        actionCard(
                            title: "Share-Safe Support Bundle",
                            detail: "Verified ZIP with a sanitized report, manifest, capability summary, hashes, and a review guide.",
                            icon: "shippingbox.and.arrow.backward",
                            color: .green,
                            button: "Create Support Bundle",
                            action: store.exportShareSafeBundle
                        )
                        actionCard(
                            title: "Private Support Bundle",
                            detail: "Verified ZIP including the raw private session for trusted local support workflows.",
                            icon: "shippingbox.fill",
                            color: .orange,
                            button: "Create Private Bundle",
                            action: store.exportPrivateBundle
                        )
                        actionCard(
                            title: "SARIF Findings",
                            detail: "Export evidence-backed findings as private SARIF 2.1.0 for downstream code-scanning workflows.",
                            icon: "checkmark.shield",
                            color: .purple,
                            button: "Export SARIF",
                            action: store.exportSARIF
                        )
                        actionCard(
                            title: "Share-Safe Data",
                            detail: "Export sanitized structured JSON for bounded downstream tools without changing the source session.",
                            icon: "curlybraces.square",
                            color: .indigo,
                            button: "Export JSON",
                            action: store.exportShareSafeJSON
                        )
                        actionCard(
                            title: "Compact Copy",
                            detail: "VACUUM and verify a new private derivative. The original session is never modified.",
                            icon: "arrow.down.right.and.arrow.up.left",
                            color: .teal,
                            button: "Create Copy",
                            action: store.compactSession
                        )
                        actionCard(
                            title: "CI Diff Gate",
                            detail: "Use WireScope CLI to fail on new findings, domains, incompatibility, or any bounded change.",
                            icon: "arrow.left.arrow.right.square",
                            color: .orange,
                            button: "Open Query Lab",
                            requiresSession: false,
                            action: { store.section = .queryLab }
                        )
                    }
                }

                GlassCard {
                    VStack(alignment: .leading, spacing: 12) {
                        Label("CLI recipe", systemImage: "terminal")
                            .font(.headline)
                        Text("wirescope session diff before.wsdb after.wsdb --check --fail-on new-findings --fail-on new-domains")
                            .font(.body.monospaced())
                            .textSelection(.enabled)
                            .padding(12)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(.background.opacity(0.55), in: RoundedRectangle(cornerRadius: 12))
                        Text("Exit 0 passes, 1 reports a selected change, and 2 fails closed when the bounded result is incomplete.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        HStack {
                            Button("Copy Investigation Summary", systemImage: "doc.on.doc") {
                                store.copySessionSummary()
                            }
                            .disabled(store.sessionURL == nil)
                            Text("The copied digest omits the local folder path.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                }
            }
            .padding(26)
        }
        .appCanvas()
        .navigationTitle("Automation")
    }

    private func actionCard(
        title: String,
        detail: String,
        icon: String,
        color: Color,
        button: String,
        requiresSession: Bool = true,
        action: @escaping () -> Void
    ) -> some View {
        GlassCard {
            VStack(alignment: .leading, spacing: 14) {
                Image(systemName: icon)
                    .font(.title)
                    .foregroundStyle(color)
                Text(title).font(.title3.bold())
                Text(detail)
                    .foregroundStyle(.secondary)
                    .frame(minHeight: 54, alignment: .topLeading)
                Button(button, action: action)
                    .buttonStyle(.bordered)
                    .disabled(requiresSession && store.sessionURL == nil)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }
}
