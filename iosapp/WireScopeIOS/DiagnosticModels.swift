import Foundation
import Darwin

enum DiagnosticTool: String, CaseIterable, Identifiable, Codable {
    case dns, tcp, stability, subnet
    var id: String { rawValue }
    var title: String {
        switch self {
        case .dns: "DNS-адреса"
        case .tcp: "TCP-порт"
        case .stability: "Стабильность"
        case .subnet: "IP-калькулятор"
        }
    }
    var icon: String {
        switch self {
        case .dns: "globe"
        case .tcp: "point.3.connected.trianglepath.dotted"
        case .stability: "waveform.path.ecg"
        case .subnet: "number.square"
        }
    }
    var subtitle: String {
        switch self {
        case .dns: "IPv4 и IPv6 через DNS вашей сети"
        case .tcp: "Доступен ли нужный сервис"
        case .stability: "6 соединений и график задержки"
        case .subnet: "Маска, диапазон и адрес сети"
        }
    }
    var explanation: String {
        switch self {
        case .dns: "Получим IP-адреса через системный резолвер. Ответ может прийти из кэша. Это не просмотр всех DNS-записей домена."
        case .tcp: "Подключимся только к указанному порту. Успех означает, что TCP-соединение установлено; содержимое сервиса не проверяется."
        case .stability: "Выполним 6 TCP-подключений с паузой в 1 секунду. Время включает разрешение имени. Это не ICMP ping и не измерение скорости интернета."
        case .subnet: "Расчёт IPv4-подсети выполняется на iPhone без сетевых запросов."
        }
    }
}

enum TargetInput {
    static func httpsURL(_ input: String) -> URL? {
        let text = input.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !text.isEmpty, !text.contains(where: \.isWhitespace) else { return nil }
        let candidate = text.contains("://") ? text : "https://" + text
        guard let url = URL(string: candidate), url.scheme?.lowercased() == "https",
              let host = url.host, !host.isEmpty, url.user == nil, url.password == nil,
              url.query == nil, url.fragment == nil,
              url.port.map({ (1...65535).contains($0) }) ?? true else { return nil }
        return url
    }

    static func host(_ input: String) -> String? {
        let value = input.trimmingCharacters(in: .whitespacesAndNewlines)
        // Bare IPv6 is valid for Network.framework and getaddrinfo.
        if value.contains(":"), !value.contains("://"), !value.contains("/"),
           value.allSatisfy({ $0.isHexDigit || $0 == ":" || $0 == "." }) {
            var address = in6_addr()
            return inet_pton(AF_INET6, value, &address) == 1 ? value : nil
        }
        guard let url = httpsURL(value), url.port == nil,
              url.path.isEmpty || url.path == "/" else { return nil }
        return url.host?.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
    }
}

struct DiagnosticSample: Codable, Identifiable, Sendable {
    var id = UUID()
    let number: Int
    let milliseconds: Double?
    let error: String?

    /// Persisted records may contain contradictory or unusable measurements.
    /// Only a non-failed, finite duration displayable as whole milliseconds
    /// is evidence of a successful sample. Preserve the raw record on disk.
    var measuredLatency: Double? {
        guard error == nil, let value = milliseconds, value.isFinite,
              value >= 0, value < Double(Int.max) else { return nil }
        return value
    }
}

struct DiagnosticRecord: Codable, Identifiable {
    var id = UUID()
    var date = Date()
    let tool: DiagnosticTool
    let target: String
    let values: [String]
    let samples: [DiagnosticSample]
    let succeeded: Bool
    let advice: String

    var report: String {
        (["WireScope · \(tool.title)", target, date.formatted(), succeeded ? "Проверка выполнена" : "Нужна проверка", advice]
         + values + samples.map { "#\($0.number): " + ($0.measuredLatency.map { "\(Int($0)) мс" } ?? $0.error ?? "Нет ответа") }).joined(separator: "\n")
    }
}

struct SampleStatistics {
    let samples: [DiagnosticSample]
    var durations: [Double] { samples.compactMap(\.measuredLatency) }
    var failures: Int { samples.count - durations.count }
    var mean: Double? {
        let values = durations
        guard !values.isEmpty else { return nil }
        // A running mean stays within the valid sample range, including at the
        // Int display boundary. Avoid accumulating a rounded-out-of-range sum.
        var average = values[0]
        for (index, value) in values.enumerated().dropFirst() {
            average += (value - average) / Double(index + 1)
        }
        return average
    }
    var spread: Double? {
        guard let low = durations.min(), let high = durations.max(), durations.count > 1 else { return nil }
        return high - low
    }
}

struct IPv4Subnet {
    let address: UInt32
    let prefix: Int
    init?(_ input: String) {
        let parts = input.trimmingCharacters(in: .whitespacesAndNewlines).split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count == 2, let prefix = Int(parts[1]), (0...32).contains(prefix) else { return nil }
        let octets = parts[0].split(separator: ".", omittingEmptySubsequences: false)
        guard octets.count == 4 else { return nil }
        var address: UInt32 = 0
        for octet in octets {
            guard !octet.isEmpty, octet.allSatisfy({ $0.isASCII && $0.isNumber }), let value = UInt8(octet) else { return nil }
            address = (address << 8) | UInt32(value)
        }
        self.address = address
        self.prefix = prefix
    }
    var mask: UInt32 { prefix == 0 ? 0 : UInt32.max << (32 - prefix) }
    var network: UInt32 { address & mask }
    var broadcast: UInt32 { network | ~mask }
    var hostCount: UInt64 { prefix >= 31 ? UInt64(1) << (32 - prefix) : (UInt64(1) << (32 - prefix)) - 2 }
    var firstHost: UInt32 { prefix >= 31 ? network : network + 1 }
    var lastHost: UInt32 { prefix >= 31 ? broadcast : broadcast - 1 }
    static func format(_ value: UInt32) -> String { [24, 16, 8, 0].map { String((value >> $0) & 255) }.joined(separator: ".") }
    var values: [String] {
        ["Сеть: \(Self.format(network))/\(prefix)", "Маска: \(Self.format(mask))",
         "Wildcard: \(Self.format(~mask))", "Первый адрес: \(Self.format(firstHost))",
         "Последний адрес: \(Self.format(lastHost))", "Адресов узлов: \(hostCount)",
         prefix >= 31 ? "Broadcast: не используется для /31 и /32" : "Broadcast: \(Self.format(broadcast))"]
    }
}

// Minimized export of wirescope.sdk.review_packet_file; never a packet capture reader.
struct OfflinePacketReview: Sendable, Equatable {
    static let byteLimit = 16 * 1024
    enum ReadError: Error { case invalid, tooLarge, unreadable }
    let container: String
    let frames, truncated, headersDecoded, truncatedHeaderOnly, otherHeaders: Int
    let wall, estimated, unknown, notNormalized: Int

    static func read(_ url: URL) throws -> Self {
        try parse(readSelectedReportBytes(url))
    }

    static func readSelectedReportBytes(_ url: URL) throws -> Data {
        guard url.isFileURL else { throw ReadError.unreadable }
        // Check the opened descriptor rather than trusting a size/type obtained before open.
        let fd = url.withUnsafeFileSystemRepresentation { path in
            path.map { Darwin.open($0, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK) } ?? -1
        }
        guard fd >= 0 else { throw ReadError.unreadable }
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        defer { try? handle.close() }
        var stats = stat()
        guard fstat(fd, &stats) == 0, (stats.st_mode & S_IFMT) == S_IFREG else { throw ReadError.unreadable }
        guard stats.st_size <= byteLimit else { throw ReadError.tooLarge }
        var data = Data()
        while data.count <= byteLimit {
            guard let chunk = try handle.read(upToCount: byteLimit + 1 - data.count), !chunk.isEmpty else { break }
            data.append(chunk)
        }
        guard data.count <= byteLimit else { throw ReadError.tooLarge }
        return data
    }

    static func parse(_ data: Data) throws -> Self {
        guard data.count <= byteLimit else { throw ReadError.tooLarge }
        // SDK v1 has ASCII literals, unique field names globally, no floating-point numbers,
        // escapes or arrays. Check that compact dialect before Foundation collapses duplicate keys.
        let bytes = Array(data)
        let whitespace: Set<UInt8> = [9, 10, 13, 32]
        var cursor = 0, depth = 0, seen = Set<String>()
        while cursor < bytes.count {
            let b = bytes[cursor]
            cursor += 1
            if b == 34 {
                let start = cursor
                while cursor < bytes.count && bytes[cursor] != 34 {
                    let c = bytes[cursor]
                    guard (32...126).contains(c), c != 92 else { throw ReadError.invalid }
                    cursor += 1
                }
                guard cursor < bytes.count else { throw ReadError.invalid }
                let end = cursor
                cursor += 1
                while cursor < bytes.count && whitespace.contains(bytes[cursor]) { cursor += 1 }
                if cursor < bytes.count && bytes[cursor] == 58 {
                    guard seen.insert(String(decoding: bytes[start..<end], as: UTF8.self)).inserted else { throw ReadError.invalid }
                }
            } else if b == 123 {
                depth += 1
                guard depth <= 2 else { throw ReadError.invalid }
            } else if b == 125 {
                depth -= 1
                guard depth >= 0 else { throw ReadError.invalid }
            } else if !whitespace.contains(b) && !(48...57).contains(b) && ![44, 58, 110, 117, 108].contains(b) {
                throw ReadError.invalid
            }
        }
        typealias Obj = [String: Any]
        guard depth == 0, let doc = (try? JSONSerialization.jsonObject(with: data)) as? Obj,
              Set(doc.keys) == ["schema_version","kind","status","container","counts","header_coverage","clock_coverage","http_requests","owning_processes"],
              doc["schema_version"] as? Int == 1, doc["kind"] as? String == "wirescope-sdk-packet-review",
              doc["status"] as? String == "complete", doc["http_requests"] is NSNull, doc["owning_processes"] is NSNull,
              let name = doc["container"] as? String, ["classic-pcap-2.4","pcapng-1.0"].contains(name)
        else { throw ReadError.invalid }
        func counts(_ field: String, _ keys: [String]) throws -> [Int] {
            guard let obj = doc[field] as? Obj, Set(obj.keys) == Set(keys) else { throw ReadError.invalid }
            return try keys.map {
                guard let n = obj[$0] as? Int, (0...25_000).contains(n) else { throw ReadError.invalid }
                return n
            }
        }
        let c = try counts("counts", ["declared", "decoded", "not_decoded"])
        let h = try counts("header_coverage", ["capture_truncated_records", "headers_decoded_records", "capture_truncated_header_only_records", "other_header_status_records"])
        let t = try counts("clock_coverage", ["wall_time", "estimated_wall_time", "unknown_wall_time", "not_normalized_by_preview"])
        guard c[0] == c[1], c[2] == 0, h[0] <= c[1], h[2] <= h[0],
              h.dropFirst().reduce(0,+) == c[1], t.reduce(0,+) == c[1] else { throw ReadError.invalid }
        return Self(container: name == "classic-pcap-2.4" ? "PCAP 2.4" : "PCAPNG 1.0",
                    frames: c[1], truncated: h[0], headersDecoded: h[1], truncatedHeaderOnly: h[2], otherHeaders: h[3],
                    wall: t[0], estimated: t[1], unknown: t[2], notNormalized: t[3])
    }
}

// Local minimized SDK comparison, not a raw HAR reader. Keep integer bytes
// and counts separate from timings; 2^53 and 2^53+1 are different byte totals.
struct OfflineHARComparison: Equatable, Sendable {
    enum Invalid: Error { case report }
    enum Value: Equatable, Sendable {
        case whole(Int64), milliseconds(Double)
        var text: String {
            switch self { case .whole(let v): return String(v); case .milliseconds(let v): return String(v) }
        }
        var nonnegative: Bool {
            switch self { case .whole(let v): return v >= 0; case .milliseconds(let v): return v >= 0 }
        }
        func minus(_ old: Self) throws -> Self {
            switch (self, old) {
            case (.whole(let a), .whole(let b)):
                let (d, overflow) = a.subtractingReportingOverflow(b)
                guard !overflow else { throw Invalid.report }; return .whole(d)
            case (.milliseconds(let a), .milliseconds(let b)):
                let d = a - b; guard d.isFinite else { throw Invalid.report }; return .milliseconds(d)
            default: throw Invalid.report
            }
        }
    }
    enum Metric: String, CaseIterable, Sendable {
        case requests, errors = "http_errors", span = "request_span_ms", load = "navigation_onload_ms",
             body = "response_body_bytes", transfer = "response_transfer_bytes"
    }
    enum State: String, Sendable {
        case measured, unavailable, unconfirmed = "unconfirmed-workload", incompatible = "incompatible-basis"
    }
    enum Basis: String, Sendable { case chromium = "chromium-transfer-size", components = "har-components", mixed = "mixed-or-unavailable" }
    struct Row: Equatable, Sendable {
        let metric: Metric, state: State
        let before, after, delta: Value?
    }
    let confirmed: Bool, beforeBasis, afterBasis: Basis, rows: [Row]

    // Equivalent decimal spellings (including Python-vs-Swift exponent formatting).
    // Reject more precise non-SDK input instead of accepting it after rounding.
    private static func decimalKey(_ token: String) -> String? {
        let lower = token.lowercased()
        let parts = lower.split(separator:"e", omittingEmptySubsequences:false)
        guard let mantissa = parts.first, parts.count <= 2,
              let e = Int(parts.count == 2 ? String(parts[1]) : "0"), (-400...400).contains(e) else { return nil }
        let negative = mantissa.first == "-"
        let unsigned = negative ? mantissa.dropFirst() : mantissa[...]
        let decimal = unsigned.split(separator:".", omittingEmptySubsequences:false)
        var exponent = e - (decimal.count == 2 ? decimal[1].count : 0)
        var digits = decimal.joined().drop(while:{ $0 == "0" })
        guard !digits.isEmpty else { return "0" }
        while digits.last == "0" { digits = digits.dropLast(); exponent += 1 }
        return (negative ? "-" : "") + String(digits) + "e" + String(exponent)
    }
    static func read(_ url: URL) throws -> Self { try parse(OfflinePacketReview.readSelectedReportBytes(url)) }
    static func parse(_ data: Data) throws -> Self {
        guard data.count <= OfflinePacketReview.byteLimit else { throw OfflinePacketReview.ReadError.tooLarge }
        var scanner = ComparisonJSON(bytes: Array(data))
        let doc = try scanner.document().fields(["kind","schema_version","transfer_basis","metrics","workload"])
        guard doc["kind"] == .string("wirescope-sdk-har-comparison"), doc["schema_version"] == .number("1"),
              case .string(let workload) = doc["workload"], ["caller-confirmed","unconfirmed"].contains(workload),
              let b = try doc["transfer_basis"]?.fields(["before","after"]),
              case .string(let l) = b["before"], let left = Basis(rawValue:l),
              case .string(let r) = b["after"], let right = Basis(rawValue:r),
              let m = try doc["metrics"]?.fields(Set(Metric.allCases.map(\.rawValue))) else { throw Invalid.report }
        let confirmed = workload == "caller-confirmed"
        let rows = try Metric.allCases.map { metric -> Row in
            guard let obj = try m[metric.rawValue]?.fields(["before","after","delta","state"]) else { throw Invalid.report }
            func value(_ key: String) throws -> Value? {
                if obj[key] == .null { return nil }
                guard case .number(let lexeme) = obj[key] else { throw Invalid.report }
                if metric == .span || metric == .load {
                    guard let d = Double(lexeme), d.isFinite,
                          // The SDK emits binary floating timings. Reject underflow and
                          // huge integer timing literals instead of silently rounding them.
                          abs(d) <= 9_007_199_254_740_991,
                          let key = decimalKey(lexeme), key == decimalKey(String(d))
                    else { throw Invalid.report }
                    return .milliseconds(d)
                }
                guard let n = Int64(lexeme) else { throw Invalid.report }; return .whole(n)
            }
            let old = try value("before"), new = try value("after"), delta = try value("delta")
            guard old?.nonnegative != false, new?.nonnegative != false else { throw Invalid.report }
            if metric == .requests {
                guard case .whole(let a) = old, case .whole(let z) = new, a <= 25_000, z <= 25_000 else { throw Invalid.report }
            }
            let state: State
            if old == nil || new == nil { state = .unavailable }
            else if !confirmed { state = .unconfirmed }
            else if metric == .transfer && (left != right || left == .mixed) { state = .incompatible }
            else { state = .measured }
            guard obj["state"] == .string(state.rawValue) else { throw Invalid.report }
            if state == .measured, let old, let new {
                guard delta == (try new.minus(old)) else { throw Invalid.report }
            } else if delta != nil { throw Invalid.report }
            return Row(metric:metric, state:state, before:old, after:new, delta:delta)
        }
        guard let requests = rows.first(where: { $0.metric == .requests }), let errors = rows.first(where: { $0.metric == .errors }) else { throw Invalid.report }
        for (total, failed) in [(requests.before, errors.before), (requests.after, errors.after)] {
            if case .whole(let n) = total, case .whole(let e) = failed, e > n { throw Invalid.report }
        }
        return Self(confirmed:confirmed, beforeBasis:left, afterBasis:right, rows:rows)
    }
}

// Small producer dialect: unescaped ASCII identifiers, objects (three levels),
// null, JSON numbers. Check duplicates before a keyed decoder can collapse them.
// Never propagate report text, file names or arbitrary keys to the UI.
private struct ComparisonJSON {
    typealias Invalid = OfflineHARComparison.Invalid
    enum Node: Equatable {
        case object([String:Node]), list([Node]), boolean(Bool), string(String), number(String), null
        func fields(_ names: Set<String>) throws -> [String:Node] {
            guard case .object(let o) = self, Set(o.keys) == names else { throw Invalid.report }; return o
        }
    }
    let bytes: [UInt8]
    var budgetDialect = false // arrays and booleans occur only in minimized budget receipts
    var i = 0
    var peek: UInt8? { i < bytes.count ? bytes[i] : nil }
    mutating func space() { while let c = peek, [9,10,13,32].contains(c) { i += 1 } }
    mutating func take(_ byte: UInt8) -> Bool {
        guard peek == byte else { return false }; i += 1; return true
    }
    mutating func string() throws -> String {
        guard take(34) else { throw Invalid.report }; let start = i
        while let c = peek, c != 34 {
            guard (32...126).contains(c), c != 92, i-start < 64 else { throw Invalid.report }; i += 1
        }
        let end = i; guard take(34) else { throw Invalid.report }
        return String(decoding: bytes[start..<end], as: UTF8.self)
    }
    mutating func document() throws -> Node {
        let node = try read(0); space(); guard peek == nil else { throw Invalid.report }; return node
    }
    mutating func read(_ depth: Int) throws -> Node {
        space()
        if take(123) {
            guard depth < 3 else { throw Invalid.report }; space()
            var fields: [String:Node] = [:]
            if take(125) { return .object(fields) }
            repeat {
                space(); let key = try string(); space()
                guard fields[key] == nil, fields.count < (budgetDialect ? 9 : 8), take(58) else { throw Invalid.report }
                fields[key] = try read(depth+1); space()
                if take(125) { return .object(fields) }
            } while take(44)
            throw Invalid.report
        }
        if budgetDialect, take(91) {
            guard depth == 1 else { throw Invalid.report }
            space()
            var array: [Node] = []
            if take(93) { return .list(array) }
            repeat {
                guard array.count < 3 else { throw Invalid.report }
                array.append(try read(depth+1)); space()
                if take(93) { return .list(array) }
            } while take(44)
            throw Invalid.report
        }
        if budgetDialect, peek == 116 || peek == 102 {
            let yes = peek == 116
            for b in (yes ? "true" : "false").utf8 {
                guard take(b) else { throw Invalid.report }
            }
            return .boolean(yes)
        }
        if peek == 34 { return .string(try string()) }
        if take(110) { guard take(117), take(108), take(108) else { throw Invalid.report }; return .null }
        let start = i
        while let c = peek, (48...57).contains(c) || [43,45,46,69,101].contains(c) {
            guard i - start < 40 else { throw Invalid.report }; i += 1
        }
        let s = String(decoding: bytes[start..<i], as: UTF8.self)
        guard !s.isEmpty, s.range(of:#"^-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?$"#, options:.regularExpression) != nil
        else { throw Invalid.report }; return .number(s)
    }
}

// Validates a purposely narrow, exact-integer slice of the existing Python CLI receipt.
// A policy outside this contract is unreadable, not a pass/fail for the supported rows.
struct OfflineBudgetReceipt: Equatable, Sendable {
    enum Policy: String, CaseIterable, Sendable {
        case requests = "max_requests", errors = "max_http_errors", transfer = "max_transfer_bytes"
        var metric: String {
            switch self { case .requests: "requests"; case .errors: "http_errors"; case .transfer: "transfer_bytes" }
        }
        var label: String {
            switch self { case .requests: "Requests"; case .errors: "HTTP-error requests"; case .transfer: "Transferred bytes" }
        }
    }
    struct Check: Equatable, Sendable {
        let policy: Policy
        let actual, limit, overage: Int64
        var passed: Bool { actual <= limit }
    }
    let checks: [Check]
    var passed: Bool { checks.allSatisfy(\.passed) }

    static func read(_ url: URL) throws -> Self { try parse(OfflinePacketReview.readSelectedReportBytes(url)) }
    static func parse(_ data: Data) throws -> Self {
        typealias Bad = OfflineHARComparison.Invalid
        typealias Node = ComparisonJSON.Node
        func uint(_ v: Node?) throws -> Int64 {
            guard case .number(let s) = v, s.utf8.allSatisfy({ (48...57).contains($0) }), let n = Int64(s) else { throw Bad.report }
            return n
        }
        guard data.count <= OfflinePacketReview.byteLimit else { throw OfflinePacketReview.ReadError.tooLarge }
        var scanner = ComparisonJSON(bytes:Array(data), budgetDialect:true)
        let doc = try scanner.document().fields(["budgets","checked","checks","metrics","mode","passed","schema_version","source_type","violations"])
        guard doc["schema_version"] == .number("1"), doc["mode"] == .string("minimized-budget-summary"),
              case .string(let source) = doc["source_type"], ["har","chrome-cdp","proxy-jsonl","connection-jsonl","recording"].contains(source),
              case .list(let rows) = doc["checks"], !rows.isEmpty, try uint(doc["checked"]) == Int64(rows.count),
              case .object(let limits) = doc["budgets"], case .object(let metrics) = doc["metrics"] else { throw Bad.report }
        var checks: [Check] = [], violations: [Node] = []
        for raw in rows {
            let row = try raw.fields(["actual","label","limit","metric","operator","overage","passed","policy"])
            guard case .string(let key) = row["policy"], let k = Policy(rawValue:key),
                  checks.last.map({ $0.policy.rawValue < key }) ?? true, row["label"] == .string(k.label),
                  row["metric"] == .string(k.metric), row["operator"] == .string("<=") else { throw Bad.report }
            let actual = try uint(row["actual"]), limit = try uint(row["limit"]), overage = try uint(row["overage"])
            let check = Check(policy:k, actual:actual, limit:limit, overage:overage)
            guard try uint(limits[key]) == limit, try uint(metrics[k.metric]) == actual,
                  overage == max(0, actual - limit), row["passed"] == .boolean(check.passed) else { throw Bad.report }
            checks.append(check)
            if !check.passed { violations.append(raw) }
        }
        guard limits.count == checks.count, metrics.count == checks.count,
              doc["violations"] == .list(violations), doc["passed"] == .boolean(violations.isEmpty) else { throw Bad.report }
        if let n = checks.first(where:{ $0.policy == .requests })?.actual,
           let e = checks.first(where:{ $0.policy == .errors })?.actual, e > n { throw Bad.report }
        return Self(checks:checks)
    }
}

// Selected-file notices are fixed copy. Never put the provider's path, file
// name, localizedDescription or raw JSON in a notice or persistent state.
enum ReceiptImportIssue: Equatable {
    case unreadable, tooLarge, invalid

    init(readError: any Error) {
        switch readError {
        case OfflinePacketReview.ReadError.tooLarge: self = .tooLarge
        case OfflinePacketReview.ReadError.invalid, OfflineHARComparison.Invalid.report: self = .invalid
        default: self = .unreadable
        }
    }

    func message(invalid invalidMessage: String) -> String {
        switch self {
        case .unreadable: "Не удалось прочитать файл. Убедитесь, что он сохранён на устройстве, и выберите его снова."
        case .tooLarge: "Файл больше 16 КиБ. Выберите краткую сводку."
        case .invalid: invalidMessage
        }
    }
}

enum ReceiptSelection<Report> {
    case empty, loading(UUID), loaded(Report), failed(ReceiptImportIssue)

    init() { self = .empty }
    var busy: Bool { if case .loading = self { true } else { false } }
    var report: Report? { if case .loaded(let value) = self { value } else { nil } }
    var issue: ReceiptImportIssue? { if case .failed(let issue) = self { issue } else { nil } }

    mutating func begin() -> UUID {
        let token = UUID()
        self = .loading(token)
        return token
    }
    mutating func finish(_ token: UUID, with result: Result<Report, any Error>) {
        guard case .loading(let active) = self, active == token else { return }
        switch result {
        case .success(let value): self = .loaded(value)
        case .failure(let error): self = .failed(ReceiptImportIssue(readError: error))
        }
    }
    mutating func pickerFailed(_ error: any Error) {
        let error = error as NSError
        guard error.domain != NSCocoaErrorDomain || error.code != NSUserCancelledError else { return }
        self = .failed(.unreadable)
    }
    mutating func clear() { self = .empty }
}
