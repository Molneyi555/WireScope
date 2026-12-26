import SwiftUI

struct GlassCard<Content: View>: View {
    let prominent: Bool
    @ViewBuilder let content: Content

    init(prominent: Bool = false, @ViewBuilder content: () -> Content) {
        self.prominent = prominent
        self.content = content()
    }

    var body: some View {
        content
            .padding(18)
            .wireGlass(radius: 22, prominent: prominent)
    }
}

struct MetricCard: View {
    let title: LocalizedStringKey
    let value: Int
    let systemImage: String
    let tint: Color

    var body: some View {
        GlassCard {
            VStack(alignment: .leading, spacing: 14) {
                HStack {
                    Image(systemName: systemImage)
                        .foregroundStyle(tint)
                    Spacer()
                    Text(value.formatted())
                        .font(.system(size: 28, weight: .semibold, design: .rounded))
                        .contentTransition(.numericText())
                }
                Text(title)
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }
}

struct StatusPill: View {
    let text: String
    let color: Color

    var body: some View {
        HStack(spacing: 6) {
            Circle().fill(color).frame(width: 7, height: 7)
            Text(text)
                .font(.caption.weight(.medium))
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 6)
        .background(color.opacity(0.12), in: Capsule())
        .foregroundStyle(color)
    }
}

struct HealthSummaryCard: View {
    let title: String
    let subtitle: String
    let detail: String
    let systemImage: String
    let color: Color

    var body: some View {
        GlassCard(prominent: true) {
            HStack(spacing: 16) {
                ZStack {
                    Circle()
                        .fill(color.opacity(0.14))
                        .frame(width: 48, height: 48)
                    Image(systemName: systemImage)
                        .font(.title3.weight(.semibold))
                        .foregroundStyle(color)
                }

                VStack(alignment: .leading, spacing: 4) {
                    Text(title)
                        .font(.title3.weight(.semibold))
                    Text(subtitle)
                        .foregroundStyle(.secondary)
                    Text(detail)
                        .font(.caption.weight(.medium))
                        .foregroundStyle(color)
                }

                Spacer(minLength: 12)
                Image(systemName: systemImage)
                    .font(.title2)
                    .foregroundStyle(color.opacity(0.8))
                    .accessibilityHidden(true)
            }
        }
    }
}

struct EmptyWorkspaceView: View {
    let open: () -> Void
    let record: () -> Void

    var body: some View {
        VStack(spacing: 22) {
            ZStack {
                Circle().fill(Color.accentColor.opacity(0.1)).frame(width: 100, height: 100)
                Image(systemName: "scope")
                    .font(.system(size: 42, weight: .light))
                    .foregroundStyle(.tint)
            }
            VStack(spacing: 8) {
                Text("See the whole network story")
                    .font(.largeTitle.weight(.semibold))
                Text("Open an investigation or record a fresh session. Everything stays local on this Mac.")
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                    .frame(maxWidth: 520)
            }
            HStack(spacing: 12) {
                Button("Open Session", systemImage: "folder", action: open)
                    .buttonStyle(.borderedProminent)
                    .controlSize(.large)
                Button("Start Recording", systemImage: "record.circle", action: record)
                    .controlSize(.large)
            }
        }
        .padding(42)
        .wireGlass(radius: 30, prominent: true)
    }
}
