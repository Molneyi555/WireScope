import SwiftUI

struct SidebarView: View {
    @Bindable var store: AppStore
    @AppStorage("appMode") private var appMode = AppMode.standard.rawValue

    var body: some View {
        List(selection: $store.section) {
            if mode == .standard {
                Section("Monitor") {
                    sidebarRow(.home)
                    sidebarRow(.live)
                    sidebarRow(.issues, badge: store.unresolvedFindingCount + store.live.warningCount)
                }
                Section("Library") {
                    sidebarRow(.sessions)
                }
            } else {
                Section("Monitor") {
                    sidebarRow(.home)
                    sidebarRow(.live)
                    sidebarRow(.health)
                }
                Section("Investigate") {
                    sidebarRow(.timeline)
                    sidebarRow(.explore)
                    sidebarRow(.issues, badge: store.unresolvedFindingCount + store.live.warningCount)
                    sidebarRow(.watchlist, badge: store.watchlistMatches.count)
                }
                Section("Library") {
                    sidebarRow(.sessions)
                    sidebarRow(.incidents)
                    sidebarRow(.compare)
                }
                Section("Expert") {
                    sidebarRow(.overview)
                    sidebarRow(.networkDetails)
                    sidebarRow(.findings)
                    sidebarRow(.queryLab)
                    sidebarRow(.automation)
                }
            }

            if !store.recentSessions.isEmpty {
                Section("Recent Sessions") {
                    ForEach(store.recentSessions.prefix(4), id: \.path) { url in
                        Button {
                            Task { await store.openSession(url) }
                        } label: {
                            HStack(spacing: 10) {
                                Image(systemName: "cylinder.split.1x2")
                                    .foregroundStyle(.secondary)
                                    .frame(width: 17)
                                VStack(alignment: .leading, spacing: 1) {
                                    Text(url.deletingPathExtension().lastPathComponent).lineLimit(1)
                                    Text(url.deletingLastPathComponent().lastPathComponent)
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                        .lineLimit(1)
                                }
                            }
                        }
                        .buttonStyle(.plain)
                        .contextMenu {
                            Button("Reveal in Finder", systemImage: "finder") {
                                store.revealSession(url)
                            }
                            Button("Remove from Recents", systemImage: "xmark") {
                                store.removeRecentSession(url)
                            }
                        }
                    }
                }
            }
        }
        .listStyle(.sidebar)
        .navigationSplitViewColumnWidth(min: 220, ideal: 260, max: 320)
        .navigationTitle("WireScope")
        .safeAreaInset(edge: .bottom) {
            VStack(alignment: .leading, spacing: 7) {
                if let focus = store.activeFocus {
                    HStack(spacing: 6) {
                        Image(systemName: "scope")
                        Text(focus).lineLimit(1)
                        Spacer()
                        Button { store.clearFocus() } label: { Image(systemName: "xmark.circle.fill") }
                            .buttonStyle(.plain)
                            .help("Clear focus")
                    }
                    .font(.caption)
                    .foregroundStyle(.tint)
                }
                HStack(spacing: 8) {
                    Circle()
                        .fill(store.live.isRunning ? Color.green : Color.secondary)
                        .frame(width: 7, height: 7)
                    Text(store.live.isRunning ? "Live monitoring" : "Monitoring stopped")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                    Spacer()
                }
            }
            .padding(10)
        }
    }

    private var mode: AppMode {
        AppMode(rawValue: appMode) ?? .standard
    }

    private func sidebarRow(_ section: AppSection, badge: Int = 0) -> some View {
        HStack(spacing: 10) {
            Image(systemName: section.systemImage)
                .foregroundStyle(.secondary)
                .frame(width: 17)
            VStack(alignment: .leading, spacing: 1) {
                Text(section.title).lineLimit(1)
                Text(section.subtitle)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
            Spacer(minLength: 6)
            if badge > 0 {
                Text(min(badge, 99).formatted())
                    .font(.caption2.weight(.semibold))
                    .monospacedDigit()
                    .padding(.horizontal, 6)
                    .padding(.vertical, 2)
                    .background(.tint.opacity(0.14), in: Capsule())
                    .foregroundStyle(.tint)
                    .accessibilityLabel("\(badge) \(AppLocalization.string("items"))")
            }
        }
        .tag(section)
    }
}
