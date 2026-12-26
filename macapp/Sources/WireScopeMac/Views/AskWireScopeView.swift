import SwiftUI

struct AskWireScopeView: View {
    @Bindable var store: AppStore
    var body: some View {
        GlassCard {
            VStack(alignment: .leading, spacing: 10) {
                Label("Ask WireScope", systemImage: "questionmark.bubble").font(.headline)
                HStack {
                    TextField("VPN, slow internet, example.com", text: $store.askQuestion)
                        .onSubmit { if !store.isLoading { store.askWireScope() } }
                    Button("Ask") { store.askWireScope() }
                        .disabled(store.isLoading || store.askQuestion.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
                if let route = store.askResult {
                    if let verified = store.diagnosticResult, verified.scenario == route.scenario {
                        Text(verified.answer)
                        ForEach(Array(verified.visibilityLimitations.enumerated()), id: \.offset) { _, value in
                            Text(value).font(.caption).foregroundStyle(.secondary)
                        }
                    } else if let focus = route.focus {
                        Text(verbatim: focus).font(.caption.monospaced())
                    } else {
                        Text("No diagnosis is available here. Review local evidence.").font(.caption)
                    }
                    Button { store.performAskAction() } label: { Text(verbatim: route.destination.title) }
                }
            }
        }
    }
}
