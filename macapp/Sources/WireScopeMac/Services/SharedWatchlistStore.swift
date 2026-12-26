import Darwin
import Foundation

struct SharedWatchlistLoadResult: Sendable {
    let rules: [WatchlistRule]
    let warnings: [String]
    let exists: Bool
}

private struct SharedWatchlistDocument: Codable {
    let schemaVersion: Int
    let kind: String
    let updatedAt: String
    let rules: [SharedWatchlistFileRule]

    enum CodingKeys: String, CodingKey {
        case schemaVersion = "schema_version"
        case kind
        case updatedAt = "updated_at"
        case rules
    }
}

private struct SharedWatchlistFileRule: Codable {
    let id: String
    let term: String
    let createdAt: String
    let enabled: Bool?

    enum CodingKeys: String, CodingKey {
        case id, term, enabled
        case createdAt = "created_at"
    }
}

enum SharedWatchlistError: LocalizedError {
    case invalid(String)
    case unsafe(String)

    var errorDescription: String? {
        switch self {
        case let .invalid(detail): "Invalid Watchlist: \(detail)"
        case let .unsafe(detail): "Unsafe Watchlist path: \(detail)"
        }
    }
}

enum SharedWatchlistStore {
    static let schemaVersion = 1
    static let kind = "wirescope-watchlist"
    static let maximumRules = 32
    static let maximumBytes = 1_048_576

    static var sharedURL: URL {
        if let configured = ProcessInfo.processInfo.environment["WIRESCOPE_WATCHLIST"], !configured.isEmpty {
            return URL(fileURLWithPath: (configured as NSString).expandingTildeInPath)
        }
        return FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent(".config", isDirectory: true)
            .appendingPathComponent("wirescope", isDirectory: true)
            .appendingPathComponent("watchlist.json", isDirectory: false)
    }

    static func loadShared() throws -> SharedWatchlistLoadResult {
        try load(from: sharedURL, repairPermissions: true)
    }

    static func load(from url: URL) throws -> SharedWatchlistLoadResult {
        try load(from: url, repairPermissions: false)
    }

    private static func load(from url: URL, repairPermissions: Bool) throws -> SharedWatchlistLoadResult {
        guard let data = try readRegularFile(at: url, repairPermissions: repairPermissions) else {
            return SharedWatchlistLoadResult(rules: [], warnings: [], exists: false)
        }
        let document: SharedWatchlistDocument
        do {
            document = try JSONDecoder().decode(SharedWatchlistDocument.self, from: data)
        } catch {
            throw SharedWatchlistError.invalid(error.localizedDescription)
        }
        guard document.schemaVersion == schemaVersion else {
            throw SharedWatchlistError.invalid("unsupported schema version \(document.schemaVersion)")
        }
        guard document.kind == kind else {
            throw SharedWatchlistError.invalid("unsupported kind \(document.kind)")
        }

        var rules: [WatchlistRule] = []
        var warnings: [String] = []
        var seen = Set<String>()
        for (index, stored) in document.rules.enumerated() {
            guard rules.count < maximumRules else {
                warnings.append("Rules after item \(index) were ignored because the limit is 32.")
                break
            }
            let term = WatchlistRule.normalized(stored.term)
            guard !term.isEmpty else {
                warnings.append("An empty Watchlist rule was ignored.")
                continue
            }
            let key = WatchlistRule.canonical(term)
            guard seen.insert(key).inserted else {
                warnings.append("Duplicate rule \(term) was ignored.")
                continue
            }
            let id = UUID(uuidString: stored.id) ?? UUID()
            if UUID(uuidString: stored.id) == nil {
                warnings.append("Rule \(term) received a new identifier.")
            }
            let parsedDate = parseDate(stored.createdAt)
            let createdAt = parsedDate ?? Date()
            if parsedDate == nil {
                warnings.append("Rule \(term) received a new creation date.")
            }
            rules.append(WatchlistRule(id: id, term: term, createdAt: createdAt, enabled: stored.enabled ?? true))
        }
        return SharedWatchlistLoadResult(rules: rules, warnings: warnings, exists: true)
    }

    static func saveShared(_ rules: [WatchlistRule]) throws {
        try withExclusiveLock(at: sharedURL) {
            try save(rules, to: sharedURL, protectParentDirectory: sharedURL == defaultSharedURL)
        }
    }

    static func mutateShared(
        _ mutation: ([WatchlistRule]) throws -> [WatchlistRule]
    ) throws -> SharedWatchlistLoadResult {
        try mutate(mutation, at: sharedURL, repairPermissions: true)
    }

    static func mutate(
        _ mutation: ([WatchlistRule]) throws -> [WatchlistRule],
        at url: URL
    ) throws -> SharedWatchlistLoadResult {
        try mutate(mutation, at: url, repairPermissions: false)
    }

    private static func mutate(
        _ mutation: ([WatchlistRule]) throws -> [WatchlistRule],
        at url: URL,
        repairPermissions: Bool
    ) throws -> SharedWatchlistLoadResult {
        try withExclusiveLock(at: url) {
            let current = try load(
                from: url,
                repairPermissions: repairPermissions
            )
            let updated = normalize(try mutation(current.rules))
            try save(updated, to: url, protectParentDirectory: url == defaultSharedURL)
            return SharedWatchlistLoadResult(
                rules: updated,
                warnings: current.warnings,
                exists: true
            )
        }
    }

    static func save(_ rules: [WatchlistRule], to url: URL) throws {
        try save(rules, to: url, protectParentDirectory: false)
    }

    private static var defaultSharedURL: URL {
        FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent(".config", isDirectory: true)
            .appendingPathComponent("wirescope", isDirectory: true)
            .appendingPathComponent("watchlist.json", isDirectory: false)
    }

    private static func save(_ rules: [WatchlistRule], to url: URL, protectParentDirectory: Bool) throws {
        let normalized = normalize(rules)
        let document = SharedWatchlistDocument(
            schemaVersion: schemaVersion,
            kind: kind,
            updatedAt: formatDate(Date()),
            rules: normalized.map {
                SharedWatchlistFileRule(
                    id: $0.id.uuidString.lowercased(),
                    term: $0.term,
                    createdAt: formatDate($0.createdAt),
                    enabled: $0.enabled
                )
            }
        )
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        var data = try encoder.encode(document)
        data.append(0x0A)
        try writePrivate(data, to: url, protectParentDirectory: protectParentDirectory)
    }

    private static func normalize(_ values: [WatchlistRule]) -> [WatchlistRule] {
        var result: [WatchlistRule] = []
        var seen = Set<String>()
        for value in values {
            let term = WatchlistRule.normalized(value.term)
            guard !term.isEmpty else { continue }
            let key = WatchlistRule.canonical(term)
            guard seen.insert(key).inserted else { continue }
            result.append(WatchlistRule(id: value.id, term: term, createdAt: value.createdAt, enabled: value.enabled))
            if result.count == maximumRules { break }
        }
        return result
    }

    private static func inspectRegularFile(at url: URL) throws -> Bool {
        var information = stat()
        guard lstat(url.path, &information) == 0 else {
            if errno == ENOENT { return false }
            throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
        }
        let type = information.st_mode & S_IFMT
        guard type != S_IFLNK else { throw SharedWatchlistError.unsafe("symbolic links are refused") }
        guard type == S_IFREG else { throw SharedWatchlistError.unsafe("the destination is not a regular file") }
        return true
    }

    private static func readRegularFile(at url: URL, repairPermissions: Bool) throws -> Data? {
        let descriptor = open(url.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
        guard descriptor >= 0 else {
            if errno == ENOENT { return nil }
            if errno == ELOOP { throw SharedWatchlistError.unsafe("symbolic links are refused") }
            throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
        }
        defer { close(descriptor) }
        var information = stat()
        guard fstat(descriptor, &information) == 0 else {
            throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
        }
        guard information.st_mode & S_IFMT == S_IFREG else {
            throw SharedWatchlistError.unsafe("the source is not a regular file")
        }
        guard information.st_size <= maximumBytes else {
            throw SharedWatchlistError.invalid("the file exceeds the 1 MiB limit")
        }
        if repairPermissions, fchmod(descriptor, S_IRUSR | S_IWUSR) != 0 {
            throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
        }
        let handle = FileHandle(fileDescriptor: descriptor, closeOnDealloc: false)
        let data = try handle.read(upToCount: maximumBytes + 1) ?? Data()
        guard data.count <= maximumBytes else {
            throw SharedWatchlistError.invalid("the file exceeds the 1 MiB limit")
        }
        return data
    }

    private static func writePrivate(_ data: Data, to url: URL, protectParentDirectory: Bool) throws {
        let manager = FileManager.default
        let parent = url.deletingLastPathComponent()
        try manager.createDirectory(
            at: parent,
            withIntermediateDirectories: true,
            attributes: protectParentDirectory ? [.posixPermissions: 0o700] : nil
        )
        if protectParentDirectory {
            try manager.setAttributes([.posixPermissions: 0o700], ofItemAtPath: parent.path)
        }
        _ = try inspectRegularFile(at: url)

        let temporary = parent.appendingPathComponent(".\(url.lastPathComponent).\(UUID().uuidString).tmp")
        let descriptor = open(
            temporary.path,
            O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
            S_IRUSR | S_IWUSR
        )
        guard descriptor >= 0 else {
            throw SharedWatchlistError.unsafe("could not create a private temporary file")
        }
        do {
            let handle = FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
            try handle.write(contentsOf: data)
            try handle.synchronize()
            try handle.close()
            _ = try inspectRegularFile(at: url)
            guard rename(temporary.path, url.path) == 0 else {
                throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
            }
            try enforcePrivatePermissions(at: url)
            synchronizeDirectory(parent)
        } catch {
            try? manager.removeItem(at: temporary)
            throw error
        }
    }

    private static func withExclusiveLock<Result>(
        at url: URL,
        _ operation: () throws -> Result
    ) throws -> Result {
        let manager = FileManager.default
        let parent = url.deletingLastPathComponent()
        try manager.createDirectory(
            at: parent,
            withIntermediateDirectories: true,
            attributes: url == defaultSharedURL ? [.posixPermissions: 0o700] : nil
        )
        if url == defaultSharedURL {
            try manager.setAttributes([.posixPermissions: 0o700], ofItemAtPath: parent.path)
        }

        let lockURL = parent.appendingPathComponent(url.lastPathComponent + ".lock")
        let descriptor = open(
            lockURL.path,
            O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC,
            S_IRUSR | S_IWUSR
        )
        guard descriptor >= 0 else {
            if errno == ELOOP { throw SharedWatchlistError.unsafe("symbolic lock files are refused") }
            throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
        }
        defer { close(descriptor) }

        var information = stat()
        guard fstat(descriptor, &information) == 0,
              information.st_mode & S_IFMT == S_IFREG else {
            throw SharedWatchlistError.unsafe("the lock is not a regular file")
        }
        guard fchmod(descriptor, S_IRUSR | S_IWUSR) == 0 else {
            throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
        }
        guard flock(descriptor, LOCK_EX) == 0 else {
            throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
        }
        defer { _ = flock(descriptor, LOCK_UN) }
        return try operation()
    }

    private static func enforcePrivatePermissions(at url: URL) throws {
        let descriptor = open(url.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
        guard descriptor >= 0 else {
            if errno == ELOOP { throw SharedWatchlistError.unsafe("symbolic links are refused") }
            throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
        }
        defer { close(descriptor) }
        var information = stat()
        guard fstat(descriptor, &information) == 0, information.st_mode & S_IFMT == S_IFREG else {
            throw SharedWatchlistError.unsafe("the destination is not a regular file")
        }
        guard fchmod(descriptor, S_IRUSR | S_IWUSR) == 0 else {
            throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
        }
    }

    private static func synchronizeDirectory(_ url: URL) {
        let descriptor = open(url.path, O_RDONLY | O_DIRECTORY | O_CLOEXEC)
        guard descriptor >= 0 else { return }
        _ = fsync(descriptor)
        close(descriptor)
    }

    private static func parseDate(_ value: String) -> Date? {
        let fractional = ISO8601DateFormatter()
        fractional.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return fractional.date(from: value) ?? ISO8601DateFormatter().date(from: value)
    }

    private static func formatDate(_ value: Date) -> String {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return formatter.string(from: value)
    }
}
