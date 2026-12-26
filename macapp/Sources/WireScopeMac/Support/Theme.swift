import SwiftUI

struct AppCanvas: ViewModifier {
    func body(content: Content) -> some View {
        content.background(Color(nsColor: .windowBackgroundColor).ignoresSafeArea())
    }
}

extension View {
    func appCanvas() -> some View {
        modifier(AppCanvas())
    }

    @ViewBuilder
    func wireGlass(radius: CGFloat = 22, prominent: Bool = false) -> some View {
        let shape = RoundedRectangle(cornerRadius: radius, style: .continuous)
        if #available(macOS 26.0, *) {
            glassEffect(
                prominent ? .regular.tint(Color.accentColor.opacity(0.14)) : .regular,
                in: shape
            )
        } else {
            background(.regularMaterial, in: shape)
                .overlay {
                    if prominent {
                        shape.fill(Color.accentColor.opacity(0.055))
                    }
                }
                .overlay {
                    shape.strokeBorder(.primary.opacity(prominent ? 0.11 : 0.08))
                }
        }
    }
}

struct GlassCluster<Content: View>: View {
    let spacing: CGFloat
    @ViewBuilder let content: Content

    init(spacing: CGFloat = 16, @ViewBuilder content: () -> Content) {
        self.spacing = spacing
        self.content = content()
    }

    var body: some View {
        if #available(macOS 26.0, *) {
            GlassEffectContainer(spacing: spacing) {
                content
            }
        } else {
            content
        }
    }
}
