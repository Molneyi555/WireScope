import Darwin
import Foundation

/// Build and verify in a private directory on the destination volume.
/// Never unlink a public destination after an error: another writer can own it.
enum EvidenceFileImport {
    static var pickerMessage: String {
        AppLocalization.string("Open a .wsdb or import HAR, NetLog, QLOG, Zeek, Suricata, JSONL or Ethernet PCAP/PCAPNG. Packet imports read saved files only. PCAPNG supports one section with enhanced packets. A new private .wsdb is saved beside each input; it can contain addresses and DNS names.")
    }

    enum Failure: LocalizedError, Equatable {
        case localFile, outputExists, unverified
        var errorDescription: String? {
            switch self {
            case .localFile: AppLocalization.string("Select a local evidence file, not a remote URL or an existing session.")
            case .outputExists: AppLocalization.string("The output name or a SQLite companion is already in use. Choose another input name or folder.")
            case .unverified: AppLocalization.string("The session could not be verified and was not opened.")
            }
        }
    }

    @MainActor
    static func run(_ source: URL, execute: ([String]) async throws -> Data) async throws -> URL {
        guard source.isFileURL, (source.host ?? "").isEmpty || source.host?.lowercased() == "localhost",
              source.pathExtension.lowercased() != "wsdb" else { throw Failure.localFile }
        let destination = source.deletingPathExtension().appendingPathExtension("wsdb")
        let parent = source.deletingLastPathComponent()
        let parentFD = open(parent.path, O_RDONLY | O_DIRECTORY | O_CLOEXEC)
        guard parentFD >= 0 else { throw fileError() }
        defer { close(parentFD) }
        guard let input = try entry(parentFD, source.lastPathComponent),
              input.st_mode & S_IFMT == S_IFREG else { throw Failure.localFile }
        let target = destination.lastPathComponent
        try requireFree(parentFD, target)
        let dir = ".wirescope-import-" + UUID().uuidString
        guard mkdirat(parentFD, dir, 0o700) == 0 else { throw fileError() }
        let stageFD = openat(parentFD, dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard stageFD >= 0 else { throw fileError() }
        let file = "candidate.wsdb"
        var stageInfo = stat()
        guard fstat(stageFD, &stageInfo) == 0 else { let error = fileError(); close(stageFD); throw error }
        defer {
            // Operate in the pinned private directory, never unlink the public destination.
            for suffix in [""] + sidecars { _ = unlinkat(stageFD, file + suffix, 0) }
            if let current = try? entry(parentFD, dir), sameFile(stageInfo, current) {
                _ = unlinkat(parentFD, dir, AT_REMOVEDIR)
            }
            close(stageFD)
        }
        let candidate = parent.appendingPathComponent(dir, isDirectory: true).appendingPathComponent(file)
        func requireSelectedPaths() throws {
            // The child process gets paths, not these pinned descriptors. Reject observable
            // renames/replacements instead of publishing a result for a different selection.
            guard let namedParent = try entry(AT_FDCWD, parent.path + "/."),
                  descriptorMatches(parentFD, namedParent),
                  let namedStage = try entry(parentFD, dir), sameFile(stageInfo, namedStage),
                  let namedSource = try entry(parentFD, source.lastPathComponent),
                  unchanged(input, namedSource) else { throw Failure.unverified }
        }
        try requireSelectedPaths()
        var arguments = ["session", "import", source.path, "--output", candidate.path]
        if let selected = format(source) { arguments += ["--format", selected] }
        _ = try await execute(arguments)
        try requireSelectedPaths()
        guard let before = try entry(stageFD, file), before.st_mode & S_IFMT == S_IFREG,
              before.st_nlink == 1, before.st_uid == geteuid() else { throw Failure.unverified }
        let fd = openat(stageFD, file, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { throw fileError() }
        defer { close(fd) }
        var held = stat()
        guard fstat(fd, &held) == 0, sameFile(before, held), held.st_nlink == 1,
              fchmod(fd, 0o600) == 0 else { throw Failure.unverified }
        try ensureStandalone(stageFD, file)
        do {
            let bytes = try await execute(["session", "verify", candidate.path, "--json"])
            let result = try JSONDecoder().decode(VerificationResult.self, from: bytes)
            guard result.passed, !result.checks.isEmpty, result.checks.allSatisfy(\.passed)
                else { throw Failure.unverified }
        } catch { throw Failure.unverified }
        try Task.checkCancellation()
        try requireSelectedPaths()
        try ensureStandalone(stageFD, file)
        guard let checked = try entry(stageFD, file), unchanged(held, checked), checked.st_nlink == 1,
              checked.st_mode & 0o7777 == 0o600 else { throw Failure.unverified }
        try requireFree(parentFD, target)
        // linkat is atomic and never replaces an existing name (including dangling symlinks).
        guard linkat(stageFD, file, parentFD, target, 0) == 0 else {
            if errno == EEXIST { throw Failure.outputExists }
            throw fileError()
        }
        guard let published = try entry(parentFD, target), sameFile(held, published),
              let stillParent = try entry(AT_FDCWD, parent.path + "/."),
              descriptorMatches(parentFD, stillParent) else { throw Failure.unverified }
        // If a concurrent writer introduces a companion after the link, do NOT open or unlink.
        try ensureStandalone(parentFD, target)
        return destination
    }

    private static let sidecars = ["-wal", "-shm", "-journal"]

    private static func fileError() -> NSError {
        NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
    }

    private static func entry(_ directory: Int32, _ name: String) throws -> stat? {
        var info = stat()
        if fstatat(directory, name, &info, AT_SYMLINK_NOFOLLOW) == 0 { return info }
        if errno == ENOENT { return nil }
        throw fileError()
    }

    private static func sameFile(_ a: stat, _ b: stat) -> Bool {
        a.st_dev == b.st_dev && a.st_ino == b.st_ino
    }

    private static func unchanged(_ first: stat, _ second: stat) -> Bool {
        sameFile(first, second) && first.st_size == second.st_size &&
            first.st_mtimespec.tv_sec == second.st_mtimespec.tv_sec &&
            first.st_mtimespec.tv_nsec == second.st_mtimespec.tv_nsec
    }

    private static func descriptorMatches(_ fd: Int32, _ other: stat) -> Bool {
        var actual = stat()
        return fstat(fd, &actual) == 0 && sameFile(actual, other)
    }

    private static func ensureStandalone(_ directory: Int32, _ name: String) throws {
        for suffix in sidecars {
            if try entry(directory, name + suffix) != nil { throw Failure.outputExists }
        }
    }

    private static func requireFree(_ directory: Int32, _ name: String) throws {
        if try entry(directory, name) != nil { throw Failure.outputExists }
        try ensureStandalone(directory, name)
    }

    static func format(_ url: URL) -> String? {
        // A filename hint is not a content signature. Match whole format labels
        // ("chrome-netlog.json", "capture.eve.jsonl"), never fragments of ordinary
        // words such as "events". Unlabelled JSON is left to the engine's detector.
        let labels = Set(url.deletingPathExtension().lastPathComponent.lowercased()
            .split(whereSeparator: { !$0.isLetter && !$0.isNumber }).map(String.init))
        switch url.pathExtension.lowercased() {
        case "har": return "har"
        case "pcap", "pcapng", "cap": return "pcap"
        case "qlog": return "qlog"
        case "jsonl", "json":
            let jsonl = url.pathExtension.lowercased() == "jsonl"
            var hints: [String] = []
            if !jsonl && labels.contains("netlog") { hints.append("netlog") }
            if !jsonl && labels.contains("qlog") { hints.append("qlog") }
            if labels.contains("zeek") { hints.append("zeek-json") }
            if labels.contains("eve") || labels.contains("suricata") { hints.append("suricata-eve") }
            if hints.count > 1 { return nil } // do not impose an arbitrary parser on conflicting hints
            return hints.first ?? (jsonl ? "jsonl" : nil)
        default: return nil
        }
    }
}

/// A packet file records frames, not process ownership. Non-packet timeline
/// rows have no packet presentation, and missing byte counts are not zeros.
struct SavedPacketEvidence {
    let capturedBytes: UInt32?
    let reportedBytes: UInt32?
    let truncated: Bool?
    let decoding: String

    init?(_ event: TimelineEvent) {
        guard event.eventType == "packet.observed", event.source == "import",
              case .object(let payload) = event.payload,
              case .string("ethernet") = payload["link_type"],
              case .string(let status) = payload["pcap_decode_status"] else { return nil }
        func length(_ key: String) -> UInt32? {
            guard case .number(let value) = payload[key] else { return nil }
            return UInt32(exactly: value)
        }
        capturedBytes = length("captured_length")
        reportedBytes = length("original_length")
        if case .bool(let value) = payload["capture_truncated"] { truncated = value } else { truncated = nil }
        switch status {
        case "headers-decoded": decoding = AppLocalization.string("Headers decoded")
        case "capture-truncated-header-only": decoding = AppLocalization.string("Only available headers decoded")
        case "capture-truncated": decoding = AppLocalization.string("Capture truncated; headers unavailable")
        case "fragmented-no-reassembly": decoding = AppLocalization.string("Fragmented; not reassembled")
        default: decoding = AppLocalization.string("Headers not fully decoded; see raw metadata")
        }
    }
}
