import AppKit
import SwiftUI

/// Only titles/subtitles of destinations are indexed: searching cannot open a
/// session, start a collector, run a menu command, or inspect a user's files.
struct PaletteDestination: Identifiable {
    let section: AppSection
    let title, subtitle: String
    var id: AppSection { section }

    static func localizedBundle(roots: [URL]) -> Bundle? { NativeCatalog.localizedBundle(roots: roots) }
    static func label(_ key: String, locale: Locale) -> String { NativeCatalog.label(key, locale: locale) }

    static func matches(query: String, mode: AppMode, locale: Locale) -> [Self] {
        guard query.utf8.prefix(1025).count <= 1024 else { return [] }
        let terms = query.split(whereSeparator: \.isWhitespace).map(String.init)
        return AppSection.sections(for: mode).compactMap { section in
            let title = label(section.titleKey, locale: locale)
            let subtitle = label(section.subtitleKey, locale: locale)
            let fields = [title, subtitle, section.titleKey, section.subtitleKey]
            guard terms.allSatisfy({ term in fields.contains {
                $0.range(of: term, options: [.caseInsensitive, .diacriticInsensitive], locale: locale) != nil
            } }) else { return nil }
            return Self(section: section, title: title, subtitle: subtitle)
        }
    }

    static func target(_ selected: AppSection?, in results: [Self], step: Int = 0) -> AppSection? {
        guard !results.isEmpty else { return nil }
        let current = results.firstIndex(where: { $0.section == selected }) ?? 0
        let delta = step == 0 ? 0 : (step > 0 ? 1 : -1)
        return results[min(max(0,current + delta),results.count - 1)].section
    }
}

struct CommandPaletteView: View {
    let mode: AppMode
    let initial: AppSection
    let open: (AppSection) -> Void
    let close: () -> Void
    @Environment(\.locale) private var locale
    @State private var query = ""
    @State private var selected: AppSection?

    var body: some View {
        let rows = PaletteDestination.matches(query: query, mode: mode, locale: locale)
        let active = PaletteDestination.target(selected, in: rows)
        VStack(alignment: .leading, spacing: 10) {
            Text(verbatim: label("Command Palette")).font(.title2.bold())
            PaletteSearchField(text: Binding(get: { query }, set: {
                query = $0
                selected = nil
            }), prompt: label("Find a view"), keyAction: { key, editorText in
                // The field editor can receive Return before SwiftUI has
                // rendered its last keystroke. Never open a stale filtered row.
                let current = PaletteDestination.matches(query: editorText, mode: mode, locale: locale)
                let target = PaletteDestination.target(selected, in: current)
                switch key {
                case .previous: selected = PaletteDestination.target(target, in: current, step: -1)
                case .next: selected = PaletteDestination.target(target, in: current, step: 1)
                case .open: if let target { open(target) }
                case .close: close()
                }
            }).frame(height: 27)
            if rows.isEmpty {
                ContentUnavailableView {
                    Label { Text(verbatim: label("No matching views")) } icon: { Image(systemName: "magnifyingglass") }
                }
            } else {
                ScrollViewReader { reader in
                    ScrollView {
                        VStack(alignment: .leading, spacing: 2) {
                            ForEach(rows) { row in
                                Button { open(row.section) } label: {
                                    HStack {
                                        Image(systemName: row.section.systemImage).frame(width: 24)
                                        VStack(alignment: .leading) {
                                            Text(verbatim: row.title)
                                            Text(verbatim: row.subtitle).font(.caption).foregroundStyle(.secondary)
                                        }
                                        Spacer()
                                        if row.section == active { Image(systemName: "return").accessibilityHidden(true) }
                                    }
                                    .padding(6).contentShape(Rectangle())
                                }
                                .buttonStyle(.plain)
                                .background(row.section == active ? Color.accentColor.opacity(0.16) : .clear,
                                            in: RoundedRectangle(cornerRadius: 6))
                                .accessibilityAddTraits(row.section == active ? .isSelected : [])
                                .id(row.id)
                            }
                        }
                    }
                    .onChange(of: active, initial: true) { _, target in
                        if let target { reader.scrollTo(target) }
                    }
                }
            }
            HStack {
                Text(verbatim: label("↑ ↓ Select · Return Open · Esc Close")).font(.caption).foregroundStyle(.secondary)
                Spacer()
                Button(label("Close"), action: close).keyboardShortcut(.cancelAction)
            }
        }.padding().frame(minWidth: 420, minHeight: 340)
        .onAppear { selected = initial }
    }

    private func label(_ key: String) -> String { PaletteDestination.label(key, locale: locale) }
}

/// Route editing commands only while this field is the responder; don't
/// intercept global key events or steal shortcuts from another window.
struct PaletteSearchField: NSViewRepresentable {
    enum Key: Equatable { case previous, next, open, close }
    @Binding var text: String
    let prompt: String
    let keyAction: (Key, String) -> Void

    final class Field: NSSearchField {
        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            guard let window else { return }
            Task { @MainActor [weak self, weak window] in
                guard let self, let window, self.window === window else { return }
                window.makeFirstResponder(self)
            }
        }
    }
    final class Coordinator: NSObject, NSSearchFieldDelegate {
        var parent: PaletteSearchField
        init(_ value: PaletteSearchField) { parent = value }
        func controlTextDidChange(_ notification: Notification) {
            if let field = notification.object as? NSSearchField { parent.text = field.stringValue }
        }
        func control(_ control: NSControl, textView: NSTextView, doCommandBy command: Selector) -> Bool {
            guard !textView.hasMarkedText() else { return false }
            let key: Key
            switch command {
            case #selector(NSResponder.moveUp(_:)): key = .previous
            case #selector(NSResponder.moveDown(_:)): key = .next
            case #selector(NSResponder.insertNewline(_:)): key = .open
            case #selector(NSResponder.cancelOperation(_:)): key = .close
            default: return false
            }
            parent.keyAction(key, control.stringValue)
            return true
        }
    }
    func makeCoordinator() -> Coordinator { Coordinator(self) }
    func makeNSView(context: Context) -> Field {
        let field = Field()
        field.delegate = context.coordinator
        return field
    }
    func updateNSView(_ field: Field, context: Context) {
        context.coordinator.parent = self
        if field.stringValue != text { field.stringValue = text }
        field.placeholderString = prompt
        field.setAccessibilityLabel(prompt)
    }
}
