import AppKit
import SwiftUI
import Testing
@testable import WireScopeMac

@Test("Palette searches current mode in English and Russian; terms can span title and subtitle")
func paletteSearch() {
    let ru = Locale(identifier: "ru_RU")
    let en = Locale(identifier: "en_US")
    func ids(_ query: String, _ mode: AppMode = .standard, _ locale: Locale = ru) -> [AppSection] {
        PaletteDestination.matches(query: query, mode: mode, locale: locale).map(\.id)
    }
    #expect(PaletteDestination.localizedBundle(roots: []) == nil)
    #expect(ids("ГЛАВНАЯ сетью") == [.home])
    #expect(ids("sessions сохранённые") == [.sessions])
    #expect(ids("  SaVeD  SESSIONS ", .standard, en) == [.sessions])
    #expect(ids("query lab").isEmpty)
    #expect(ids("лаборатория запросов", .expert) == [.queryLab])
    #expect(ids("намеренно нет совпадений").isEmpty)
    #expect(ids(String(repeating:" ",count:1024) + "other").isEmpty)
    #expect(ids(" \n ") == AppSection.sections(for: .standard))
    #expect(PaletteDestination.label("No matching views", locale: ru) == "Разделы не найдены")
}

@Test("Selection clamps to an available row and never opens hidden or missing destinations")
func paletteSelection() {
    let rows = PaletteDestination.matches(query: "", mode: .standard, locale: Locale(identifier:"en"))
    #expect(PaletteDestination.target(nil, in: []) == nil)
    #expect(PaletteDestination.target(.queryLab, in: rows) == rows.first?.id)
    #expect(PaletteDestination.target(rows.first?.id, in: rows, step: -1) == rows.first?.id)
    #expect(PaletteDestination.target(rows.first?.id, in: rows, step: 1) == rows[1].id)
    #expect(PaletteDestination.target(rows.last?.id, in: rows, step: 1) == rows.last?.id)
}

@MainActor
@Test("Local field editor routes arrow, Return and Escape, but not text editing or IME confirmation")
func paletteKeys() {
    final class Marked: NSTextView { override func hasMarkedText() -> Bool { true } }
    var received: [PaletteSearchField.Key] = []
    var texts: [String] = []
    let field = NSSearchField()
    field.stringValue = "last keystroke"
    let c = PaletteSearchField(text:.constant("stale render"), prompt:"Search",keyAction:{ key, text in
        received.append(key); texts.append(text)
    }).makeCoordinator()
    let editor = NSTextView()
    for sel in [#selector(NSResponder.moveDown(_:)),#selector(NSResponder.moveUp(_:)),
                #selector(NSResponder.insertNewline(_:)),#selector(NSResponder.cancelOperation(_:))] {
        #expect(c.control(field,textView:editor,doCommandBy:sel))
    }
    #expect(!c.control(field,textView:editor,doCommandBy:#selector(NSResponder.moveLeft(_:))))
    #expect(!c.control(field,textView:Marked(),doCommandBy:#selector(NSResponder.insertNewline(_:))))
    #expect(received == [.next,.previous,.open,.close])
    #expect(texts == Array(repeating:"last keystroke", count:4))
}

@MainActor
@Test("Navigation palette lays out without a real workspace, action, or window")
func paletteLayout() {
    for lang in ["ru","en"] {
        let v = NSHostingView(rootView:CommandPaletteView(mode:.standard,initial:.sessions,open:{ _ in
            Issue.record("Opening the palette ran a destination")
        },close:{ Issue.record("Opening the palette requested dismissal") }).environment(\.locale,Locale(identifier:lang))
            .frame(width:480,height:380))
        #expect(v.window == nil && v.fittingSize == NSSize(width:480,height:380))
    }
}
