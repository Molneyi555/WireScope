import SwiftUI

struct QueryLabView: View {
    @Bindable var store: AppStore

    var body: some View {
        VStack(spacing: 18) {
            GlassCard(prominent: true) {
                VStack(alignment: .leading, spacing: 12) {
                    HStack {
                        Label("Bounded Query DSL", systemImage: "point.3.connected.trianglepath.dotted")
                            .font(.title2.bold())
                        Spacer()
                        StatusPill(text: "No SQL · No code", color: .green)
                    }
                    Text("Search events, entities, relations, and findings without executing SQL or scripts.")
                        .foregroundStyle(.secondary)
                    TextEditor(text: $store.queryText)
                        .font(.body.monospaced())
                        .scrollContentBackground(.hidden)
                        .padding(10)
                        .frame(minHeight: 86, maxHeight: 130)
                        .background(.background.opacity(0.58), in: RoundedRectangle(cornerRadius: 12))
                    HStack {
                        Menu("Examples") {
                            Button("Recent warnings") {
                                store.queryText = "events where severity = \"warning\" order by timestamp desc limit 100"
                            }
                            Button("Domain entities") {
                                store.queryText = "entities where entity_type = \"domain\" order by last_seen desc limit 100"
                            }
                            Button("High-confidence relations") {
                                store.queryText = "relations where confidence >= 0.85 order by last_seen desc limit 100"
                            }
                        }
                        Spacer()
                        Button("Run Query", systemImage: "play.fill") {
                            Task { await store.runQuery() }
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.large)
                        .disabled(store.sessionURL == nil || store.isLoading)
                    }
                }
            }

            GlassCard {
                VStack(alignment: .leading, spacing: 10) {
                    HStack {
                        Text("Result").font(.headline)
                        Spacer()
                        if store.isLoading { ProgressView().controlSize(.small) }
                    }
                    ScrollView([.horizontal, .vertical]) {
                        Text(store.queryResult.isEmpty ? "Run a query to inspect bounded JSON results." : store.queryResult)
                            .font(.system(.callout, design: .monospaced))
                            .foregroundStyle(store.queryResult.isEmpty ? .secondary : .primary)
                            .textSelection(.enabled)
                            .frame(maxWidth: .infinity, alignment: .topLeading)
                    }
                    .frame(maxHeight: .infinity)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
        .padding(24)
        .appCanvas()
        .navigationTitle("Query Lab")
    }
}
