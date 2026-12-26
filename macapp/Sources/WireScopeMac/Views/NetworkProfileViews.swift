import SwiftUI

struct NetworkProfilesCard: View {
    @Bindable var store: AppStore
    @State private var showCapture = false

    var body: some View {
        GlassCard {
            VStack(alignment: .leading, spacing: 12) {
                HStack {
                    Label("Network profiles", systemImage: "rectangle.stack.badge.person.crop")
                        .font(.headline)
                    Spacer()
                    Button("Save current", systemImage: "plus") {
                        showCapture = true
                    }
                    .disabled(store.live.latest == nil || store.isLoading)
                }
                Text("Save a local baseline for a place or VPN context. WireScope compares visible signals only; a profile is not proof of network identity.")
                    .font(.caption)
                    .foregroundStyle(.secondary)

                if store.networkProfiles.isEmpty {
                    Label("No profiles saved yet", systemImage: "rectangle.stack.badge.plus")
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(store.networkProfiles) { profile in
                        NetworkProfileRow(
                            profile: profile,
                            comparison: store.compareNetworkProfile(profile),
                            delete: { store.deleteNetworkProfile(profile) }
                        )
                    }
                }
            }
        }
        .sheet(isPresented: $showCapture) {
            NetworkProfileCaptureSheet { name in
                showCapture = false
                store.saveNetworkProfile(name: name)
            }
        }
    }
}

private struct NetworkProfileRow: View {
    let profile: NetworkProfile
    let comparison: NetworkProfileComparison
    let delete: () -> Void

    var body: some View {
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: comparison.state == .match ? "checkmark.circle.fill" : comparison.state == .changed ? "arrow.triangle.2.circlepath" : "questionmark.circle")
                .foregroundStyle(color)
                .frame(width: 20)
            VStack(alignment: .leading, spacing: 4) {
                HStack {
                    Text(profile.name).fontWeight(.semibold)
                    StatusPill(text: label, color: color)
                }
                Text(comparison.detail)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(2)
                HStack(spacing: 8) {
                    Text(profile.interfaceName ?? AppLocalization.string("Interface unknown"))
                    Text("•")
                    Text(profile.vpnActive ? AppLocalization.string("VPN active") : AppLocalization.string("VPN inactive"))
                    if let date = profile.capturedDate {
                        Text("•")
                        Text(date, style: .relative)
                    }
                }
                .font(.caption2)
                .foregroundStyle(.tertiary)
            }
            Spacer()
        }
        .padding(.vertical, 5)
        .contextMenu {
            Button("Remove profile", systemImage: "trash", role: .destructive, action: delete)
        }
    }

    private var label: String {
        switch comparison.state {
        case .match: AppLocalization.string("MATCH")
        case .changed: AppLocalization.string("CHANGED")
        case .unavailable: AppLocalization.string("UNKNOWN")
        }
    }

    private var color: Color {
        switch comparison.state {
        case .match: .green
        case .changed: .orange
        case .unavailable: .secondary
        }
    }
}

private struct NetworkProfileCaptureSheet: View {
    @Environment(\.dismiss) private var dismiss
    @State private var name = ""
    let save: (String) -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            Label("Save network profile", systemImage: "rectangle.stack.badge.person.crop")
                .font(.title2.bold())
            Text("Give this visible network state a name such as Home, Office, or Work VPN. Saving replaces an existing profile with the same name.")
                .foregroundStyle(.secondary)
            TextField("Profile name", text: $name, prompt: Text("Home"))
            HStack {
                Label("Local metadata only", systemImage: "lock.shield")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Spacer()
                Button("Cancel") { dismiss() }
                Button("Save profile", systemImage: "checkmark") { save(name) }
                    .buttonStyle(.borderedProminent)
            }
        }
        .padding(24)
        .frame(width: 500)
    }
}
