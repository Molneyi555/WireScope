import SwiftUI

/// Search the selected session's loaded events without starting a collector.
struct ExploreView: View {
    @Bindable var store: AppStore
    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Explore").font(.largeTitle.bold())
            Text("Search the loaded timeline by event type, source, entity or ID.").font(.subheadline).foregroundStyle(.secondary)
            let events = store.filteredTimeline
            if let focus = store.activeFocus {
                HStack { Text(verbatim: focus); Button("Clear") { store.clearFocus() } }
            }
            if events.isEmpty {
                if store.investigationTimeline.isEmpty {
                    ContentUnavailableView("No loaded events", systemImage: "clock")
                } else {
                    ContentUnavailableView("No matching events", systemImage: "magnifyingglass")
                }
            } else {
                List(events) { event in
                    Button {
                        store.timelineFocusEventID = event.id
                        store.selectedEvent = event
                        store.section = .timeline
                    } label: {
                        ExploreEventRow(event: event)
                    }
                }
            }
        }.padding().frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
    }
}

/// Result labels show the same metadata the in-memory search uses, not the payload.
struct ExploreEventRow: View {
    let event: TimelineEvent
    var body: some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(verbatim: event.eventType).font(.headline)
            if let entity = event.entityID, !entity.isEmpty { Text(verbatim: entity).lineLimit(1) }
            Text(verbatim: event.timestamp + " · " + event.source).font(.caption).foregroundStyle(.secondary)
            Text(verbatim: event.id).font(.caption.monospaced()).foregroundStyle(.secondary).lineLimit(1)
        }
        .accessibilityElement(children: .combine)
    }
}

struct CompareView: View {
    @Bindable var store: AppStore
    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Compare Sessions").font(.largeTitle.bold())
            filePicker("Before", $store.comparisonBefore)
            filePicker("After", $store.comparisonAfter)
            Button("Compare") { Task { await store.runComparison() } }
                .disabled(store.isLoading || store.comparisonBefore == nil || store.comparisonAfter == nil || store.comparisonBefore == store.comparisonAfter)
            if !store.comparisonResult.isEmpty {
                ScrollView { Text(verbatim: store.comparisonResult).font(.body.monospaced()).textSelection(.enabled) }
            }
        }.padding().frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
    }
    private func filePicker(_ label: LocalizedStringKey, _ selection: Binding<URL?>) -> some View {
        Picker(selection: selection) {
            Text("Choose a session").tag(Optional<URL>.none)
            ForEach(store.recentSessions, id: \.self) { item in
                Text(verbatim: item.lastPathComponent).tag(Optional(item))
            }
        } label: { Text(label) }
        .disabled(store.isLoading)
    }
}
