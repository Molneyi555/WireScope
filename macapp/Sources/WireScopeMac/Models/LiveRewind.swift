import Foundation

/// A fixed selection over the retained samples. Stream sequence numbers restart
/// with the engine and also include heartbeats, so use positions within this copy.
struct LiveRewind: Identifiable {
    let id = UUID()
    let frames: [LiveSnapshot]
    let receive: [Double]
    let send: [Double]
    let changes: [Int]
    private(set) var start: Int
    private(set) var end: Int

    init?(_ frames: [LiveSnapshot]) {
        guard frames.count >= 2 else { return nil }
        self.frames = frames
        receive = frames.map(\.rates.rxBytesPerSecond)
        send = frames.map(\.rates.txBytesPerSecond)
        changes = frames.indices.dropFirst().filter { i in
            let a = frames[i - 1], b = frames[i]
            return a.status != b.status || a.dns != b.dns ||
                Self.interfaces(a) != Self.interfaces(b) ||
                Set(a.warnings.map(\.code)) != Set(b.warnings.map(\.code))
        }
        start = 0
        end = frames.count - 1
    }

    var before: LiveSnapshot { frames[start] }
    var after: LiveSnapshot { frames[end] }

    static func interfaces(_ frame: LiveSnapshot) -> [String] {
        frame.interfaces.filter { $0.status == "active" }.map(\.name).sorted()
    }

    mutating func moveStart(to index: Int) { start = max(0, min(index, end - 1)) }
    mutating func moveEnd(to index: Int) { end = min(frames.count - 1, max(start + 1, index)) }

    var previousChange: Int? {
        changes.last { $0 < end || ($0 == end && start != end - 1) }
    }

    var nextChange: Int? { changes.first { $0 > end } }

    mutating func focus(_ index: Int) {
        let i = min(frames.count - 1, max(0, index))
        start = max(0, i - 1)
        end = max(1, i)
    }

    mutating func peak(upload: Bool) {
        let values = upload ? send : receive
        if let index = values.indices.max(by: { values[$0] < values[$1] }) {
            focus(index)
        }
    }

    struct AppChange: Identifiable, Equatable {
        let id: String
        let from: Int
        let to: Int
        var delta: Int { to - from }
    }

    var limited: Bool {
        [before, after].contains { frame in
            frame.truncated || frame.connectionSummary.visible < frame.connectionSummary.total ||
                !frame.warnings.isEmpty || frame.status == "limited"
        }
    }

    var appChanges: [AppChange] {
        func counts(_ snapshot: LiveSnapshot) -> [String: Int] {
            var result: [String: Int] = [:]
            for connection in snapshot.connections where connection.remote != nil {
                result[connection.process, default: 0] += 1
            }
            return result
        }
        let a = counts(before), b = counts(after)
        return Set(a.keys).union(b.keys).compactMap { name -> AppChange? in
            let row = AppChange(id: name, from: a[name] ?? 0, to: b[name] ?? 0)
            return row.delta == 0 ? nil : row
        }.sorted {
            if abs($0.delta) == abs($1.delta) { return $0.id < $1.id }
            return abs($0.delta) > abs($1.delta)
        }
    }
}
