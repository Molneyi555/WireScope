import Foundation
import Testing
@testable import WireScopeMac

@Test("Timeline state drops hidden range boundaries and clamps replay")
func timelineStateReconcilesAfterFiltering() {
    let state = TimelineStateReconciler.reconcile(
        visibleStoryIDs: ["story-a", "story-c"],
        selectedStory: "story-b",
        rangeStart: "story-a",
        rangeEnd: "story-b",
        replayIndex: 5,
        isReplaying: true
    )

    #expect(state.selectedStory == nil)
    #expect(state.rangeStart == "story-a")
    #expect(state.rangeEnd == nil)
    #expect(state.replayIndex == 1)
    #expect(!state.isReplaying)
}

@Test("Timeline state preserves valid selection while visible history grows")
func timelineStatePreservesValidValues() {
    let state = TimelineStateReconciler.reconcile(
        visibleStoryIDs: ["story-a", "story-b", "story-c", "story-d"],
        selectedStory: "story-b",
        rangeStart: "story-a",
        rangeEnd: "story-c",
        replayIndex: 1.4,
        isReplaying: true
    )

    #expect(state.selectedStory == "story-b")
    #expect(state.rangeStart == "story-a")
    #expect(state.rangeEnd == "story-c")
    #expect(state.replayIndex == 1)
    #expect(state.isReplaying)
}

@Test("Empty timeline resets transient replay and selection state")
func emptyTimelineResetsTransientState() {
    let state = TimelineStateReconciler.reconcile(
        visibleStoryIDs: [],
        selectedStory: "story-a",
        rangeStart: "story-a",
        rangeEnd: "story-b",
        replayIndex: .infinity,
        isReplaying: true
    )

    #expect(state.selectedStory == nil)
    #expect(state.rangeStart == nil)
    #expect(state.rangeEnd == nil)
    #expect(state.replayIndex == 0)
    #expect(!state.isReplaying)
}

@Test("Evidence timestamps accept fractional seconds, plain seconds and timezone offsets")
func evidenceTimestampFormats() throws {
    let plain = try #require(EvidenceTimestamp.parse("2026-10-26T10:00:00Z"))
    let fraction = try #require(EvidenceTimestamp.parse("2026-10-26T10:00:00.125+00:00"))
    let offset = try #require(EvidenceTimestamp.parse("2026-10-26T13:00:00+03:00"))
    #expect(abs(fraction.timeIntervalSince(plain) - 0.125) < 0.001)
    #expect(offset == plain)
    #expect(EvidenceTimestamp.parse("unavailable") == nil)
    #expect(!EvidenceTimestamp.areWithin("unavailable", "unavailable", seconds: 10))
    #expect(!EvidenceTimestamp.areWithin("2026-10-26T10:00:00.000Z", "2026-10-26T10:01:00.000Z", seconds: 10))
}

@Test("A recent timeline window actually excludes old fractional and invalid timestamps")
func timelineRecentWindowUsesFractionalTimestamps() throws {
    func event(_ id: String, _ timestamp: String) throws -> TimelineEvent {
        try JSONDecoder().decode(TimelineEvent.self, from: JSONSerialization.data(withJSONObject: [
            "event_id": id, "sequence": 1, "timestamp": timestamp,
            "event_type": "dns.failed", "source": "fixture"
        ]))
    }
    let events = try [
        event("old", "2026-10-26T10:00:00.000Z"),
        event("edge", "2026-10-26T10:01:00.000Z"),
        event("new", "2026-10-26T10:02:00Z"),
        event("invalid", "unavailable")
    ]
    #expect(EvidenceTimestamp.recent(events, seconds: 60).map(\.id) == ["edge", "new"])
}
