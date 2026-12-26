import Foundation
import SwiftUI
import Testing
@testable import WireScopeMac

private func sample(_ rx: Int, _ tx: Int = 0, apps: [String] = [], dns: [String] = [],
                    limited: Bool = false, status: String = "connected") throws -> LiveSnapshot {
    let connections: [[String: Any]] = (apps + ["Listener"]).enumerated().map { index, name in
        var item: [String: Any] = [
            "process": name, "pid": index, "fd": "1", "family": "IPv4", "protocol": "TCP",
            "local": ["host": "localhost", "port": "8080"], "state": "", "path": "direct"
        ]
        if name != "Listener" { item["remote"] = ["host": "example.test", "port": "443"] }
        return item
    }
    let object: [String: Any] = [
        "sequence": 1, "timestamp": "2026-10-25T10:00:00.789+00:00", "status": status,
        "collection_ms": 1, "connections": connections, "connection_summary": [
            "visible": connections.count, "total": connections.count, "remote": apps.count,
            "applications": Set(apps).count, "opened": 0, "closed": 0
        ],
        "rates": ["rx_bytes_per_second": rx, "tx_bytes_per_second": tx],
        "history": ["rx_bytes_per_second": [rx], "tx_bytes_per_second": [tx]],
        "interfaces": [], "routes": [], "dns": dns, "vpn": [:], "proxy": [:],
        "warnings": [], "truncated": limited
    ]
    return try JSONDecoder().decode(LiveSnapshot.self, from: JSONSerialization.data(withJSONObject: object))
}

@Test("Rewind requires a pair, keeps ordered markers and handles first and last peaks")
func rewindBounds() throws {
    let first = try sample(100)
    #expect(LiveRewind([]) == nil)
    #expect(LiveRewind([first]) == nil)
    var frames = try [first, sample(10), sample(0, 100)]
    var history = try #require(LiveRewind(frames))
    frames.removeAll()
    history.peak(upload: false)
    #expect(history.start == 0 && history.end == 1)
    history.peak(upload: true)
    #expect(history.start == 1 && history.end == 2)
    history.moveStart(to: 500)
    history.moveEnd(to: -5)
    #expect(history.start == 1 && history.end == 2)
    history.moveStart(to: -5)
    history.moveEnd(to: 500)
    #expect(history.start == 0 && history.end == 2)
}

@Test("Rewind locates transient path changes even with matching endpoints and repeated sequence IDs")
func rewindNavigation() throws {
    let normal = try sample(1, dns: ["a"])
    let other = try sample(1, dns: ["b"])
    let offline = try sample(1, dns: ["b"], status: "offline")
    var history = try #require(LiveRewind([normal, normal, other, offline, normal]))
    #expect(history.changes == [2, 3, 4])
    #expect(history.previousChange == 4)
    history.focus(4)
    #expect(history.previousChange == 3)
    #expect(history.nextChange == nil)
    history.focus(2)
    #expect(history.start == 1 && history.end == 2)
    #expect(history.previousChange == nil)
    #expect(history.nextChange == 3)
}

@Test("Remote process changes aggregate PIDs, sort ties, ignore listeners and flag partial visibility")
func rewindCounts() throws {
    let a = try sample(0, apps: ["Z", "Z", "B", "Same"])
    let b = try sample(1, apps: ["A", "Same"], limited: true)
    let history = try #require(LiveRewind([a, b]))
    #expect(history.limited)
    #expect(history.appChanges.map(\.id) == ["Z", "A", "B"])
    #expect(history.appChanges.map(\.delta) == [-2, 1, -1])
}

@MainActor
@Test("Rewind sheet fits the minimum desktop window")
func rewindLayout() throws {
    let frames = try [sample(0), sample(1, apps: ["A"])]
    let history = try #require(LiveRewind(frames))
    let host = NSHostingView(rootView: LiveRewindView(history: history))
    let size = host.fittingSize
    #expect(size.width <= 900 && size.height <= 600)
    #expect(size.width > 0 && size.height > 0)
}
