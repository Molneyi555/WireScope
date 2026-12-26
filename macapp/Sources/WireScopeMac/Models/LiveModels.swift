import Foundation

struct LiveEndpoint: Codable, Hashable, Sendable {
    let host: String
    let port: String
}

struct LiveConnection: Codable, Identifiable, Hashable, Sendable {
    let process: String
    let pid: Int
    let user: String?
    let fd: String
    let family: String
    let protocolName: String
    let local: LiveEndpoint
    let remote: LiveEndpoint?
    let state: String
    let path: String
    let connectionID: String?
    let appID: String?
    let endpointID: String?
    let classification: String?
    let domain: String?
    let confidence: Double?
    let evidenceIDs: [String]?
    let visibilityLimitations: [String]?

    enum CodingKeys: String, CodingKey {
        case process, pid, user, fd, family, local, remote, state, path, domain, confidence
        case protocolName = "protocol"
        case connectionID = "connection_id"
        case appID = "app_id"
        case endpointID = "endpoint_id"
        case classification
        case evidenceIDs = "evidence_ids"
        case visibilityLimitations = "visibility_limitations"
    }

    var id: String { connectionID ?? "\(pid)|\(fd)|\(protocolName)|\(remote?.host ?? "local")|\(remote?.port ?? "")" }
    var routeClassification: String { classification ?? legacyClassification }

    private var legacyClassification: String {
        switch path.lowercased() {
        case "loopback", "local", "local-network": "local"
        case let value where value.hasPrefix("vpn"): "vpn"
        case let value where value.hasPrefix("tunnel"): "tunnel"
        case "direct", "default": "direct"
        default: "unknown"
        }
    }
}

struct LiveConnectionGroup: Codable, Identifiable, Hashable, Sendable {
    let id: String
    let appID: String
    let application: String
    let pid: Int
    let domain: String?
    let endpoint: LiveEndpoint?
    let classification: String
    let protocols: [String]
    let states: [String]
    let connectionIDs: [String]
    let connectionCount: Int
    let confidence: Double?
    let visibilityLimitations: [String]

    enum CodingKeys: String, CodingKey {
        case id, application, pid, domain, endpoint, classification, protocols, states, confidence
        case appID = "app_id"
        case connectionIDs = "connection_ids"
        case connectionCount = "connection_count"
        case visibilityLimitations = "visibility_limitations"
    }

    var destination: String {
        if let domain, !domain.isEmpty { return domain }
        if let endpoint { return endpoint.port.isEmpty ? endpoint.host : "\(endpoint.host):\(endpoint.port)" }
        return AppLocalization.string("Local activity")
    }
}

struct ActivityStory: Codable, Identifiable, Hashable, Sendable {
    let schemaVersion: Int
    let id: String
    let category: String
    let subject: String
    let startedAt: String
    let endedAt: String
    let severity: String
    let eventCount: Int
    let eventIDs: [String]
    let evidencePath: [String]
    let eventTypes: [String]
    let sources: [String]
    let confidence: Double?
    let limitations: [String]

    enum CodingKeys: String, CodingKey {
        case id, category, subject, severity, confidence, limitations, sources
        case schemaVersion = "schema_version"
        case startedAt = "started_at"
        case endedAt = "ended_at"
        case eventCount = "event_count"
        case eventIDs = "event_ids"
        case evidencePath = "evidence_path"
        case eventTypes = "event_types"
    }
}

struct LiveInterface: Codable, Identifiable, Hashable, Sendable {
    let name: String
    let flags: [String]
    let mtu: Int?
    let ipv4: [String]
    let ipv6: [String]
    let status: String
    let isVPN: Bool

    enum CodingKeys: String, CodingKey {
        case name, flags, mtu, ipv4, ipv6, status
        case isVPN = "is_vpn"
    }

    var id: String { name }
}

struct LiveRates: Codable, Hashable, Sendable {
    let rxBytesPerSecond: Double
    let txBytesPerSecond: Double
    let byInterface: [String: JSONValue]?

    enum CodingKeys: String, CodingKey {
        case rxBytesPerSecond = "rx_bytes_per_second"
        case txBytesPerSecond = "tx_bytes_per_second"
        case byInterface = "by_interface"
    }
}

struct LiveHistory: Codable, Hashable, Sendable {
    let rxBytesPerSecond: [Double]
    let txBytesPerSecond: [Double]

    enum CodingKeys: String, CodingKey {
        case rxBytesPerSecond = "rx_bytes_per_second"
        case txBytesPerSecond = "tx_bytes_per_second"
    }
}

struct LiveConnectionSummary: Codable, Hashable, Sendable {
    let visible: Int
    let total: Int
    let remote: Int
    let applications: Int
    let opened: Int
    let closed: Int
}

struct LiveWarning: Codable, Identifiable, Hashable, Sendable {
    let code: String
    let message: String
    var id: String { "\(code)|\(message)" }
}

struct LiveSnapshot: Codable, Identifiable, Hashable, Sendable {
    let sequence: Int
    let timestamp: String
    let status: String
    let lastUpdated: String?
    let collectionMS: Double
    let connections: [LiveConnection]
    let connectionGroups: [LiveConnectionGroup]?
    let activityStories: [ActivityStory]?
    let connectionSummary: LiveConnectionSummary
    let rates: LiveRates
    let history: LiveHistory
    let interfaces: [LiveInterface]
    let routes: [JSONValue]
    let dns: [JSONValue]
    let vpn: JSONValue
    let proxy: JSONValue
    let capabilities: JSONValue?
    let health: JSONValue?
    let commandDiagnostics: [JSONValue]?
    let parserDiagnostics: [JSONValue]?
    let changeSet: JSONValue?
    let warnings: [LiveWarning]
    let truncated: Bool

    enum CodingKeys: String, CodingKey {
        case sequence, timestamp, status, connections, rates, history, interfaces, routes, dns, vpn, proxy, warnings, truncated, capabilities, health
        case lastUpdated = "last_updated"
        case collectionMS = "collection_ms"
        case connectionSummary = "connection_summary"
        case connectionGroups = "connection_groups"
        case activityStories = "activity_stories"
        case commandDiagnostics = "command_diagnostics"
        case parserDiagnostics = "parser_diagnostics"
        case changeSet = "change_set"
    }

    var id: Int { sequence }
}

struct DiagnosticResult: Codable, Sendable {
    let schemaVersion: Int
    let kind: String
    let scenario: String
    let status: String
    let answer: String
    let confidence: Double?
    let evidence: [JSONValue]
    let visibilityLimitations: [String]
    let requiredProbe: DiagnosticProbe?
    let remediation: String?
    let rawReferences: [String]

    enum CodingKeys: String, CodingKey {
        case kind, scenario, status, answer, confidence, evidence, remediation
        case schemaVersion = "schema_version"
        case visibilityLimitations = "visibility_limitations"
        case requiredProbe = "required_probe"
        case rawReferences = "raw_references"
    }
}

struct DiagnosticProbe: Codable, Sendable {
    let active: Bool
    let command: String
    let contactsExternalHosts: Bool

    enum CodingKeys: String, CodingKey {
        case active, command
        case contactsExternalHosts = "contacts_external_hosts"
    }
}

struct LiveEventEnvelope: Codable, Identifiable, Hashable, Sendable {
    let schemaVersion: Int
    let eventID: String
    let sessionID: String
    let timestamp: String
    let source: String
    let eventType: String
    let severity: String
    let payload: JSONValue

    enum CodingKeys: String, CodingKey {
        case timestamp, source, severity, payload
        case schemaVersion = "schema_version"
        case eventID = "event_id"
        case sessionID = "session_id"
        case eventType = "event_type"
    }

    var id: String { eventID }
}

enum JSONValue: Codable, Hashable, Sendable {
    case string(String), number(Double), bool(Bool), object([String: JSONValue]), array([JSONValue]), null

    init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        if container.decodeNil() { self = .null }
        else if let value = try? container.decode(Bool.self) { self = .bool(value) }
        else if let value = try? container.decode(Double.self) { self = .number(value) }
        else if let value = try? container.decode(String.self) { self = .string(value) }
        else if let value = try? container.decode([String: JSONValue].self) { self = .object(value) }
        else { self = .array(try container.decode([JSONValue].self)) }
    }

    func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        switch self {
        case .string(let value): try container.encode(value)
        case .number(let value): try container.encode(value)
        case .bool(let value): try container.encode(value)
        case .object(let value): try container.encode(value)
        case .array(let value): try container.encode(value)
        case .null: try container.encodeNil()
        }
    }

    var displayText: String {
        switch self {
        case .string(let value): value
        case .number(let value): value.formatted()
        case .bool(let value): value ? "true" : "false"
        case .object(let value): value.map { "\($0.key): \($0.value.displayText)" }.sorted().joined(separator: ", ")
        case .array(let value): value.map(\.displayText).joined(separator: ", ")
        case .null: "—"
        }
    }

    var prettyPrinted: String {
        guard let encoded = try? JSONEncoder().encode(self),
              let object = try? JSONSerialization.jsonObject(with: encoded),
              let pretty = try? JSONSerialization.data(
                withJSONObject: object,
                options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
              ),
              let text = String(data: pretty, encoding: .utf8) else {
            return displayText
        }
        return text
    }
}

struct LiveWireRecord: Codable, Sendable {
    let schemaVersion: Int
    let kind: String
    let sequence: Int
    let timestamp: String
    let event: LiveEventEnvelope?

    enum CodingKeys: String, CodingKey {
        case kind, sequence, timestamp, event
        case schemaVersion = "schema_version"
    }
}

struct NetworkCheckResult: Codable, Sendable {
    let schemaVersion: Int
    let kind: String
    let timestamp: String
    let active: Bool
    let status: String
    let summary: JSONValue
    let issues: [NetworkCheckIssue]
    let activeResults: JSONValue?

    enum CodingKeys: String, CodingKey {
        case kind, timestamp, active, status, summary, issues
        case schemaVersion = "schema_version"
        case activeResults = "active_results"
    }
}

struct NetworkCheckIssue: Codable, Identifiable, Sendable {
    let code: String
    let severity: String
    let title: String
    let detail: String
    let recommendation: String
    var id: String { "\(code)|\(title)" }
}

struct GuardReport: Codable, Sendable {
    let schemaVersion: Int
    let kind: String
    let scope: GuardScope
    let summary: GuardSummary
    let events: [GuardEvent]
    let limitations: [String]

    enum CodingKeys: String, CodingKey {
        case kind, scope, summary, events, limitations
        case schemaVersion = "schema_version"
    }
}

struct GuardScope: Codable, Sendable {
    let process: String?
    let durationSeconds: Double
    let intervalSeconds: Double
    let passiveOnly: Bool
    let blocksTraffic: Bool

    enum CodingKeys: String, CodingKey {
        case process
        case durationSeconds = "duration_seconds"
        case intervalSeconds = "interval_seconds"
        case passiveOnly = "passive_only"
        case blocksTraffic = "blocks_traffic"
    }
}

struct GuardSummary: Codable, Sendable {
    let snapshots: Int
    let events: Int
    let bySeverity: [String: Int]
    let attention: Int

    enum CodingKeys: String, CodingKey {
        case snapshots, events, attention
        case bySeverity = "by_severity"
    }
}

struct GuardEvent: Codable, Identifiable, Sendable {
    let schemaVersion: Int
    let kind: String
    let timestamp: String
    let code: String
    let severity: String
    let title: String
    let detail: String
    let visibilityLimitations: [String]

    enum CodingKeys: String, CodingKey {
        case kind, timestamp, code, severity, title, detail
        case schemaVersion = "schema_version"
        case visibilityLimitations = "visibility_limitations"
    }

    var id: String { "\(timestamp)|\(code)|\(detail)" }
}
