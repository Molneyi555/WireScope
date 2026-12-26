import AppKit
import SwiftUI
import Testing
@testable import WireScopeMac

private func row(_ id: String, _ source: String, _ timestamp: String = "2026-01-01T10:00:00Z",
                 entity: String? = nil) throws -> TimelineEvent {
    var json: [String:Any] = ["event_id":id, "sequence":1, "event_type":"request_open",
                              "source":source, "timestamp":timestamp, "payload":["hidden":"private-canary"]]
    if let entity { json["entity_id"] = entity }
    return try JSONDecoder().decode(TimelineEvent.self, from: JSONSerialization.data(withJSONObject: json))
}

private func engineStory() -> ActivityStory {
    .init(schemaVersion:1,id:"story-1",category:"request",subject:"group title",startedAt:"2026-01-01T10:00:00Z",
          endedAt:"2026-01-01T10:00:00Z",severity:"info",eventCount:2,eventIDs:["a","b"],
          evidencePath:[],eventTypes:["request_open"],sources:["collector"],confidence:nil,limitations:[])
}

@Test("A hit in Explore stays openable in Timeline even when its enclosing engine story does not match")
func exploreToTimelineExact() throws {
    let events = try [row("a","collector",entity:"ТЕСТ.example"), row("b","other")]
    for (query, focus) in [("collector", nil as String?), ("тест", nil), ("collector", "тест"), ("", "тест")] {
        #expect(WorkspaceSearch.events(events, focus: focus, matching: query).map(\.id) == ["a"])
        let visible = TimelineStory.visible(engine:[engineStory()],events:events,focus:focus,query:query,window:.all)
        #expect(visible.flatMap(\.events).map(\.id) == ["a"])
    }
    let full = TimelineStory.visible(engine:[engineStory()],events:events,focus:nil,query:"group",window:.all)
    #expect(full.map(\.id) == ["story-1"] && full.flatMap(\.events).map(\.id) == ["a","b"])
}

@Test("Last minute is relative to the loaded timeline, not to the most recent matching result")
func exploreWindowBoundary() throws {
    let events = try [row("a","slow"), row("b","latest","2026-01-01T10:02:00Z"),
                      row("edge","slow","2026-01-01T10:01:00Z")]
    for engine in [[], [engineStory()]] {
        let visible = TimelineStory.visible(engine:engine,events:events,focus:nil,query:"slow",window:.oneMinute)
        #expect(visible.flatMap(\.events).map(\.id) == ["edge"])
    }
}

@Test("Multi-term event lookup spans visible metadata, preserves order and never searches payloads")
func exploreSearchScope() throws {
    let events = try [row("evt-7","Café",entity:"Домен"),row("evt-8","Café")]
    #expect(WorkspaceSearch.events(events,focus:nil,matching:"  cafe  ДОМЕН \n").map(\.id) == ["evt-7"])
    #expect(WorkspaceSearch.events(events,focus:nil,matching:"evt-8").map(\.id) == ["evt-8"])
    #expect(WorkspaceSearch.events(events,focus:"невозможно",matching:"cafe").isEmpty)
    #expect(WorkspaceSearch.events(events,focus:nil,matching:"private-canary").isEmpty)
    #expect(WorkspaceSearch.events(events,focus:nil,matching:" \n ").map(\.id) == ["evt-7","evt-8"])
}

@MainActor
@Test("Synthetic event search row lays out offscreen in English and Russian without any session or collector")
func exploreRowLayout() throws {
    let event = try row("evt-synthetic", "Café", entity: "Домен.example")
    for language in ["ru", "en"] {
        let host = NSHostingView(rootView: ExploreEventRow(event: event)
            .environment(\.locale, Locale(identifier: language)).frame(width: 350))
        #expect(host.window == nil && host.fittingSize.width == 350 && host.fittingSize.height > 0)
    }
}
