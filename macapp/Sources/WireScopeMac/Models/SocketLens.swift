import Darwin
import Foundation

/// A display-only projection of an existing observation. Neither matching nor replay
/// has a sensor, resolver, workspace, subprocess or persistence dependency.
enum LensField: String, CaseIterable, Identifiable {
    case process, pid, host, port, localPort, transport, state, path, family
    var id: Self { self }
    var title: String {
        switch self {
        case .process: "Application"
        case .pid: "PID"
        case .host: "Remote host / IP / CIDR"
        case .port: "Remote port"
        case .localPort: "Local port"
        case .transport: "Protocol"
        case .state: "Socket state"
        case .path: "Route"
        case .family: "IP family"
        }
    }
    var example: String {
        switch self {
        case .process: "Browser, Editor"
        case .pid: "101, 102"
        case .host: "203.0.113.0/24"
        case .port: "443"
        case .localPort: "51000"
        case .transport: "TCP, UDP"
        case .state: "ESTABLISHED"
        case .path: "direct, local-network"
        case .family: "IPv4, IPv6"
        }
    }
}

struct LensFilterError: Error, Equatable { let field: LensField }

private struct LensHost {
    let literal: String?
    let address: [UInt8]
    let prefix: Int

    private static func ip(_ raw: String) -> [UInt8]? {
        for (af, size) in [(AF_INET, 4), (AF_INET6, 16)] {
            var bytes = [UInt8](repeating: 0, count: size)
            if raw.withCString({ inet_pton(af, $0, &bytes) }) == 1 { return bytes }
        }
        return nil
    }
    private static func bits(_ bytes: [UInt8], _ n: Int, equal other: [UInt8]) -> Bool {
        guard bytes.count == other.count else { return false }
        let full = n / 8, rem = n % 8
        guard bytes.prefix(full) == other.prefix(full) else { return false }
        return rem == 0 || bytes[full] >> (8 - rem) == other[full] >> (8 - rem)
    }

    init(_ raw: String) throws {
        let error = LensFilterError(field: .host)
        guard !raw.contains("%") else { throw error }
        let parts = raw.split(separator: "/", omittingEmptySubsequences: false)
        guard (1...2).contains(parts.count) else { throw error }
        var name = String(parts[0])
        if name.hasPrefix("[") || name.hasSuffix("]") {
            guard name.hasPrefix("["), name.hasSuffix("]"), parts.count == 1 else { throw error }
            name = String(name.dropFirst().dropLast())
            guard Self.ip(name) != nil else { throw error }
        }
        if let bytes = Self.ip(name) {
            let maxBits = bytes.count * 8
            var bits = maxBits
            if parts.count == 2 {
                guard let parsed = Int(parts[1]), String(parsed) == parts[1], (0...maxBits).contains(parsed)
                else { throw error }
                bits = parsed
                // Reject host bits in a CIDR: never silently widen a filter.
                for bit in bits..<maxBits where bytes[bit / 8] & (0x80 >> (bit % 8)) != 0 { throw error }
            }
            address = bytes; prefix = bits; literal = nil
            return
        }
        if name.hasSuffix(".") { name.removeLast() }
        let labels = name.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 1, (1...253).contains(name.utf8.count),
              name.utf8.contains(where: { !(48...57).contains($0) && $0 != 46 }),
              labels.allSatisfy({ label in
                  (1...63).contains(label.utf8.count) && label.first != "-" && label.last != "-"
                      && label.utf8.allSatisfy { (97...122).contains($0) || (48...57).contains($0) || $0 == 45 }
              }) else { throw error }
        literal = name; address = []; prefix = 0
    }

    func matches(_ raw: String) -> Bool {
        var name = raw.lowercased()
        if let literal {
            if name.hasSuffix(".") { name.removeLast() }
            return name == literal // never treat a malformed host suffix as an IPv6 zone
        }
        if name.hasPrefix("[") && name.hasSuffix("]") { name = String(name.dropFirst().dropLast()) }
        if let scope = name.firstIndex(of: "%") { name = String(name[..<scope]) }
        guard let ip = Self.ip(name) else { return false }
        return Self.bits(address, prefix, equal: ip)
    }
}

struct SocketLensFilter {
    private var values: [LensField: Set<String>] = [:]
    private var hosts: [LensHost] = []
    var activeFields: [LensField] { LensField.allCases.filter { values[$0] != nil } }
    func summary(_ field: LensField) -> String { values[field]?.sorted().joined(separator: ", ") ?? "" }

    init(_ draft: [LensField: String] = [:]) throws {
        for field in LensField.allCases {
            let raw = draft[field, default: ""]
            if raw.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty { continue }
            let error = LensFilterError(field: field)
            guard raw.utf8.count <= 8_192, !raw.unicodeScalars.contains(where: { $0.value < 32 || $0.value == 127 }) else { throw error }
            let parts = raw.split(separator: ",", omittingEmptySubsequences: false)
            guard parts.count <= 32 else { throw error }
            var tokens = Set<String>()
            for part in parts {
                var value = part.trimmingCharacters(in: .whitespaces).lowercased()
                guard (1...255).contains(value.count) else { throw error }
                switch field {
                case .pid, .port, .localPort:
                    let max = field == .pid ? 2_147_483_647 : 65_535
                    guard value.utf8.allSatisfy({ (48...57).contains($0) }), let n = Int(value), (1...max).contains(n) else { throw error }
                    value = String(n)
                case .transport: guard ["tcp","udp"].contains(value) else { throw error }
                case .family: guard ["ipv4","ipv6"].contains(value) else { throw error }
                case .path: guard ["direct","loopback","local-network","vpn-default"].contains(value) else { throw error }
                case .host: hosts.append(try LensHost(value))
                case .process, .state: break
                }
                tokens.insert(value)
            }
            values[field] = tokens
        }
    }
    func matches(_ row: LiveConnection) -> Bool {
        guard let remote = row.remote else { return false } // same remote-only default as watch
        for (field, allowed) in values {
            let value: String
            switch field {
            case .process: value = row.process
            case .pid: value = String(row.pid)
            case .port: value = remote.port
            case .localPort: value = row.local.port
            case .transport: value = row.protocolName
            case .state: value = row.state
            case .path: value = row.path
            case .family: value = row.family
            case .host:
                guard hosts.contains(where: { $0.matches(remote.host) }) else { return false }
                continue
            }
            guard allowed.contains(value.lowercased()) else { return false }
        }
        return true
    }
}

struct LensFrame {
    let rows: [LiveConnection]?  // nil is unavailable, not zero
    let partial: Bool
    init(_ rows: [LiveConnection]?, partial: Bool = false) { self.rows = rows; self.partial = partial }
    init(snapshot: LiveSnapshot?) {
        guard let snapshot, !snapshot.warnings.contains(where: { $0.code == "collector_failed" }) else {
            self.init(nil); return
        }
        // A retained live frame has bounded rows. It is not a completeness or socket-close signal.
        // An empty/ambiguous native snapshot has no positive socket evidence.
        // Do not turn missing capability, parse trouble or stale state into a zero.
        guard !snapshot.connections.isEmpty else { self.init(nil); return }
        if case .object(let envelope) = snapshot.capabilities,
           case .object(let features) = envelope["capabilities"],
           case .object(let socket) = features["connections"], socket["available"] == .bool(false) {
            self.init(nil); return
        }
        self.init(snapshot.connections, partial: true)
    }
    func visible(_ filter: SocketLensFilter) -> [LiveConnection]? { rows?.filter(filter.matches) }
}

/// The same five invented samples as wirescope.watch_demo.DemoAdapter.
/// Kept in memory, rather than starting any engine or loading a saved user configuration.
enum LensDemo {
    static let frames: [LensFrame] = {
        func row(_ app: String, _ pid: Int, _ fd: String, _ host: String, _ port: String = "443",
                 _ proto: String = "TCP", _ state: String = "ESTABLISHED") -> LiveConnection {
            LiveConnection(process: app, pid: pid, user: nil, fd: fd, family: "IPv4", protocolName: proto,
                           local: .init(host: "192.0.2.10", port: "51000"), remote: .init(host: host, port: port),
                           state: state, path: "direct", connectionID: nil, appID: nil, endpointID: nil,
                           classification: nil, domain: nil, confidence: nil, evidenceIDs: nil, visibilityLimitations: nil)
        }
        let browser = row("Browser", 101, "9u", "203.0.113.8")
        let changed = row("Browser", 101, "9u", "203.0.113.8", "443", "TCP", "CLOSE_WAIT")
        let editor = row("Editor", 102, "10u", "198.51.100.5")
        let newEditor = row("Editor", 102, "11u", "198.51.100.7")
        let resolver = row("Resolver", 103, "12u", "192.0.2.53", "53", "UDP", "")
        return [LensFrame([browser, editor, resolver]), LensFrame([changed, newEditor, resolver]),
                LensFrame(nil), LensFrame([editor, resolver]), LensFrame([editor, browser, resolver])]
    }()
    struct Changes: Equatable { let appeared, disappeared, changed, leftFilter: Int }
    static func changes(at step: Int, filter: SocketLensFilter) -> Changes? {
        guard step > 0, frames.indices.contains(step),
              let before = frames[step-1].visible(filter), let after = frames[step].visible(filter),
              let allAfter = frames[step].rows else { return nil }
        let old = Dictionary(uniqueKeysWithValues: before.map { ($0.id, $0) })
        let new = Dictionary(uniqueKeysWithValues: after.map { ($0.id, $0) })
        let lost = Set(old.keys).subtracting(new.keys)
        let departed = lost.intersection(allAfter.map(\.id)).count
        return Changes(appeared: Set(new.keys).subtracting(old.keys).count,
                       disappeared: lost.count - departed,
                       changed: new.filter { k, v in old[k].map { $0 != v } ?? false }.count,
                       leftFilter: departed)
    }
}

struct LensControls {
    var draft: [LensField: String] = [:]
    private(set) var applied: SocketLensFilter
    private(set) var errorField: LensField?
    init() { applied = .empty }
    mutating func apply() {
        do { applied = try SocketLensFilter(draft); errorField = nil }
        catch { errorField = (error as? LensFilterError)?.field }
    }
    mutating func clear() { self = .init() }
}

extension SocketLensFilter {
    static var empty: Self { Self(unfiltered: ()) }
    private init(unfiltered: Void) {}
}
