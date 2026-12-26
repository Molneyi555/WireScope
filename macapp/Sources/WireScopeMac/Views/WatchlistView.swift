import SwiftUI

struct WatchlistView: View {
    @Bindable var store: AppStore
    @State private var draft = ""
    @State private var showClearConfirmation = false

    private var visibleRules: [WatchlistRule] {
        guard !store.searchText.isEmpty else { return store.watchlist }
        return store.watchlist.filter { $0.term.localizedCaseInsensitiveContains(store.searchText) }
    }

    private var visibleMatches: [WatchlistMatch] {
        guard !store.searchText.isEmpty else { return store.watchlistMatches }
        return store.watchlistMatches.filter {
            $0.activity.application.localizedCaseInsensitiveContains(store.searchText)
                || $0.activity.destination.localizedCaseInsensitiveContains(store.searchText)
                || $0.rules.contains { $0.term.localizedCaseInsensitiveContains(store.searchText) }
        }
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                header
                addRuleCard

                if store.watchlist.isEmpty {
                    emptyState
                } else {
                    rulesCard
                    matchesCard
                    cliCard
                }
            }
            .padding(24)
        }
        .appCanvas()
        .navigationTitle("Watchlist")
        .alert("Clear Watchlist?", isPresented: $showClearConfirmation) {
            Button("Cancel", role: .cancel) {}
            Button("Clear", role: .destructive) { store.clearWatchlist() }
        } message: {
            Text("This removes every shared rule from the app, CLI, and terminal dashboard.")
        }
    }

    private var header: some View {
        HStack(alignment: .top, spacing: 16) {
            VStack(alignment: .leading, spacing: 5) {
                Text("Watchlist").font(.largeTitle.bold())
                Text("Follow visible applications, endpoints, routes, or protocols without blocking or decrypting traffic.")
                    .foregroundStyle(.secondary)
            }
            Spacer()
            VStack(alignment: .trailing, spacing: 8) {
                StatusPill(
                    text: liveMatchLabel,
                    color: store.watchlistMatches.isEmpty ? .secondary : .green
                )
                Menu("Manage", systemImage: "ellipsis.circle") {
                    Button("Reload Shared Watchlist", systemImage: "arrow.clockwise") {
                        store.reloadSharedWatchlist()
                    }
                    Button("Reveal Shared File", systemImage: "folder") { store.revealSharedWatchlist() }
                    Divider()
                    Button("Import…", systemImage: "square.and.arrow.down") { store.chooseWatchlistImport() }
                    Button("Export…", systemImage: "square.and.arrow.up") { store.exportWatchlist() }
                    if !store.watchlist.isEmpty {
                        Divider()
                        Button("Resume All", systemImage: "play") { store.setAllWatchRules(enabled: true) }
                            .disabled(store.pausedWatchRuleCount == 0)
                        Button("Pause All", systemImage: "pause") { store.setAllWatchRules(enabled: false) }
                            .disabled(store.enabledWatchRuleCount == 0)
                        Button("Clear Watchlist…", systemImage: "trash", role: .destructive) {
                            showClearConfirmation = true
                        }
                    }
                }
                .menuStyle(.borderlessButton)
            }
        }
    }

    private var addRuleCard: some View {
        GlassCard(prominent: true) {
            VStack(alignment: .leading, spacing: 12) {
                Label("Add something to watch", systemImage: "eye.badge.plus")
                    .font(.headline)
                HStack {
                    TextField("Application, host, port, route, or protocol", text: $draft)
                        .textFieldStyle(.roundedBorder)
                        .onSubmit(addDraft)
                    Button("Add", systemImage: "plus") { addDraft() }
                        .buttonStyle(.borderedProminent)
                        .disabled(WatchlistRule.normalized(draft).isEmpty)
                }
                Text("Matching is case-insensitive and limited to metadata already visible to WireScope.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Label("Shared privately with the CLI and terminal dashboard", systemImage: "lock.shield")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
    }

    private var emptyState: some View {
        ContentUnavailableView {
            Label("Nothing is being watched", systemImage: "eye.slash")
        } description: {
            Text("Add an application or destination here, or select a row in Live Activity and choose Watch.")
        } actions: {
            HStack {
                Button("Watch browsers") { draft = "Browser"; addDraft() }
                Button("Watch HTTPS") { draft = ":443"; addDraft() }
                Button("Open Live Activity") { store.section = .live }
                    .buttonStyle(.borderedProminent)
            }
        }
        .frame(maxWidth: .infinity, minHeight: 260)
    }

    private var rulesCard: some View {
        GlassCard {
            VStack(alignment: .leading, spacing: 12) {
                HStack {
                    Label("Watching", systemImage: "eye")
                        .font(.headline)
                    Spacer()
                    Text("\(store.enabledWatchRuleCount) \(AppLocalization.string("active")) • \(store.pausedWatchRuleCount) \(AppLocalization.string("paused"))")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                if visibleRules.isEmpty {
                    Text("No watch terms match the current search.")
                        .foregroundStyle(.secondary)
                }
                ForEach(visibleRules) { rule in
                    Divider()
                    HStack(spacing: 12) {
                        Button {
                            store.setWatchRule(rule, enabled: !rule.enabled)
                        } label: {
                            Image(systemName: rule.enabled ? "eye.fill" : "eye.slash")
                                .foregroundStyle(rule.enabled && store.matchCount(for: rule) > 0 ? .green : .secondary)
                        }
                        .buttonStyle(.plain)
                        .help(rule.enabled
                            ? AppLocalization.string("Pause Rule")
                            : AppLocalization.string("Resume Rule"))
                            .frame(width: 20)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(rule.term)
                                .fontWeight(.medium)
                                .textSelection(.enabled)
                                .foregroundStyle(rule.enabled ? .primary : .secondary)
                            Text(rule.enabled ? matchCountLabel(for: rule) : AppLocalization.string("Paused"))
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        Button("Focus", systemImage: "scope") {
                            store.focus(on: rule.term)
                            store.section = .live
                        }
                        .buttonStyle(.borderless)
                        .disabled(!rule.enabled)
                        Button(
                            rule.enabled ? AppLocalization.string("Pause") : AppLocalization.string("Resume"),
                            systemImage: rule.enabled ? "pause" : "play"
                        ) {
                            store.setWatchRule(rule, enabled: !rule.enabled)
                        }
                        .buttonStyle(.borderless)
                        Button("Remove", systemImage: "trash", role: .destructive) {
                            store.removeWatchRule(rule)
                        }
                        .buttonStyle(.borderless)
                    }
                }
            }
        }
    }

    private var matchesCard: some View {
        GlassCard(prominent: !visibleMatches.isEmpty) {
            VStack(alignment: .leading, spacing: 12) {
                HStack {
                    Label("Current matches", systemImage: "dot.radiowaves.left.and.right")
                        .font(.headline)
                    Spacer()
                    Text(store.live.isRunning ? "Live" : "Monitoring stopped")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                if visibleMatches.isEmpty {
                    Text("No currently visible activity matches the watchlist.")
                        .foregroundStyle(.secondary)
                        .padding(.vertical, 8)
                }
                ForEach(visibleMatches) { match in
                    Divider()
                    Button {
                        store.selectedActivity = match.activity
                        store.focus(on: match.activity.destination)
                        store.section = .live
                    } label: {
                        HStack(alignment: .top, spacing: 12) {
                            Image(systemName: "eye.fill").foregroundStyle(.green).frame(width: 20)
                            VStack(alignment: .leading, spacing: 3) {
                                Text(match.activity.application).fontWeight(.semibold)
                                Text(match.activity.destination).foregroundStyle(.secondary)
                                Text(match.rules.map(\.term).joined(separator: " • "))
                                    .font(.caption)
                                    .foregroundStyle(.tertiary)
                            }
                            Spacer()
                            StatusPill(text: match.activity.classification.uppercased(), color: .blue)
                            Text(match.activity.connectionCount.formatted())
                                .font(.body.monospacedDigit())
                                .foregroundStyle(.secondary)
                        }
                    }
                    .buttonStyle(.plain)
                }
            }
        }
    }

    private var cliCard: some View {
        GlassCard {
            VStack(alignment: .leading, spacing: 10) {
                HStack {
                    Label("Continue in Terminal", systemImage: "terminal")
                        .font(.headline)
                    Spacer()
                    Button("Copy Shared Command", systemImage: "doc.on.doc") { store.copySavedWatchCommand() }
                }
                Text(store.savedWatchCommand)
                    .font(.body.monospaced())
                    .textSelection(.enabled)
                    .padding(10)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(.background.opacity(0.55), in: RoundedRectangle(cornerRadius: 10))
                HStack {
                    Text("Portable explicit command")
                        .font(.caption.weight(.medium))
                    Spacer()
                    Button("Copy", systemImage: "doc.on.doc") { store.copyWatchCommand() }
                        .buttonStyle(.borderless)
                }
                Text(store.watchCommand)
                    .font(.caption.monospaced())
                    .foregroundStyle(.secondary)
                    .textSelection(.enabled)
                    .lineLimit(3)
                Text(store.sharedWatchlistPath)
                    .font(.caption2.monospaced())
                    .foregroundStyle(.tertiary)
                    .textSelection(.enabled)
                Label("Private local metadata only • no traffic changes", systemImage: "lock.shield")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
    }

    private func addDraft() {
        if store.addWatchTerm(draft) { draft = "" }
    }

    private var liveMatchLabel: String {
        let count = store.watchlistMatches.count
        let noun: String
        if count == 1 {
            noun = AppLocalization.string("live match")
        } else if usesRussianFewForm(count) {
            noun = AppLocalization.string("live matches few")
        } else {
            noun = AppLocalization.string("live matches")
        }
        return "\(count) \(noun)".uppercased(with: AppLocalization.locale)
    }

    private func matchCountLabel(for rule: WatchlistRule) -> String {
        let count = store.matchCount(for: rule)
        let noun: String
        if count == 1 {
            noun = AppLocalization.string("current match")
        } else if usesRussianFewForm(count) {
            noun = AppLocalization.string("current matches few")
        } else {
            noun = AppLocalization.string("current matches")
        }
        return "\(count) \(noun)"
    }

    private func usesRussianFewForm(_ count: Int) -> Bool {
        guard AppLocalization.locale.identifier.lowercased().hasPrefix("ru") else { return false }
        let remainder100 = abs(count) % 100
        guard !(11...14).contains(remainder100) else { return false }
        return (2...4).contains(remainder100 % 10)
    }
}
