import Darwin
import Foundation

/// A new export format, independent of the engine wire format.
/// Construct exclusively from the validated typed review/comparison. Do not retain
/// or copy raw process output, paths, response data or free-form engine text.
enum HARLocalReport: Sendable {
    case review(HARReviewReport)
    case comparison(HARCompareReport)

    var suggestedName: String {
        switch self {
        case .review: "WireScope-review.json"
        case .comparison: "WireScope-comparison.json"
        }
    }

    static let privacyNote = "Minimized local WireScope report; not anonymous. Counts, aliases, timing and size patterns can still disclose activity. Unknown measurements are null. Review before sharing. No original HAR, URL, headers or response bodies are included."

    func encoded() throws -> Data {
        func nullable<T>(_ value: T?) -> Any {
            if let value { return value }
            return NSNull()
        }
        func request(_ row: HARReviewReport.Request) -> [String:Any] {
            // Derive the ordinal, alias and category through validated/fixed fields.
            // Never encode an arbitrary resource-type value from the engine.
            let ordinal = row.id.hasPrefix("Request ") ? Int(row.id.dropFirst(8)) : nil
            return [
                "review_ordinal": nullable(ordinal),
                "host_alias": nullable(row.displayHost),
                "resource_category": nullable(row.displayResourceType),
                "offset_ms": nullable(row.offsetMs),
                "duration_ms": nullable(row.durationMs),
                "waiting_ms": nullable(row.waitingMs),
                "http_status": nullable(row.status),
                "transfer_bytes": nullable(row.transferBytes),
                "recorded_cache_hit": nullable(row.fromCache),
                "no_response_marker": nullable(row.failed)
            ]
        }
        func measure<T>(_ value: HARCompareReport.Measurement<T>) -> [String:Any] {
            ["before":nullable(value.before),"after":nullable(value.after),"delta":nullable(value.delta)]
        }
        func pair(_ row: HARCompareReport.Pair) -> [String:Any] {
            let phases = Dictionary(uniqueKeysWithValues: HARCompareReport.PhaseKey.allCases.map {
                ($0.rawValue, measure(row.phaseMs[$0]))
            })
            return [
                "before_source_ordinal":row.beforeSourceIndex,
                "after_source_ordinal":row.afterSourceIndex,
                "method":row.method.rawValue,
                "before_http_status":nullable(row.beforeStatus),
                "after_http_status":nullable(row.afterStatus),
                "before_redirect":row.beforeRedirect,
                "after_redirect":row.afterRedirect,
                "duration_ms":measure(row.durationMs),
                "phase_ms":phases,
                "paired_phases":row.pairedPhases,
                "largest_observed_increase":row.largestObservedIncrease.map(\.rawValue)
            ]
        }

        // Intentionally fixed metadata and separate version for the export format.
        var doc: [String:Any] = ["schema_version":1,
                                  "format":"wirescope-minimized-local-report",
                                  "privacy_note":Self.privacyNote]
        switch self {
        case .review(let report):
            doc["mode"] = "har-review"
            doc["status"] = report.status.rawValue
            doc["coverage"] = ["declared_requests":report.totalRequests,
                               "decoded_requests":report.summary.requests,
                               "shown_requests":report.requests.count,
                               "display_truncated":report.truncated]
            doc["summary"] = [
                "known_host_aliases":nullable(report.summary.domains),
                "transfer_bytes":nullable(report.summary.transferBytes),
                "page_span_ms":nullable(report.summary.pageSpanMs),
                "navigation_onload_ms":nullable(report.summary.navigationOnloadMs),
                "recorded_http_errors":nullable(report.summary.httpErrors),
                "recorded_cache_hits":nullable(report.summary.cached),
                "duplicate_requests":nullable(report.summary.duplicateRequests),
                "finding_count":nullable(report.findingCount)
            ]
            doc["requests"] = report.requests.map(request)
            doc["slowest_measured_request"] = nullable(report.slowestRequest.map(request))
            doc["limitations"] = [
                "Summary and longest measured request use the decoded report; request details are bounded. Review ordinals describe the chronological review order, not original source entry numbers.",
                "HTTP waiting is not isolated server processing. Findings are not diagnoses.",
                "Request span and page onLoad are different measurements."
            ]
        case .comparison(let report):
            doc["mode"] = "har-comparison"
            doc["status"] = report.status.rawValue
            doc["match_basis"] = "unique-exact-source-method-url"
            doc["coverage"] = [
                "before_requests":report.beforeRequests,"after_requests":report.afterRequests,
                "matched_pairs":report.matchedPairs,
                "ambiguous_before":report.ambiguousBefore,"ambiguous_after":report.ambiguousAfter,
                "only_before":report.onlyBefore,"only_after":report.onlyAfter,
                "unmatchable_before":report.unmatchableBefore,"unmatchable_after":report.unmatchableAfter,
                "shown_pairs":report.pairs.count,"omitted_pairs":report.omittedPairs
            ]
            doc["summary"] = [
                "requests":measure(report.summary.requests),
                "transfer_bytes":measure(report.summary.transferBytes),
                "page_span_ms":measure(report.summary.pageSpanMs),
                "navigation_onload_ms":measure(report.summary.navigationOnloadMs),
                "recorded_http_errors":measure(report.summary.httpErrors),
                "recorded_cache_hits":measure(report.summary.cached)
            ]
            doc["pairs"] = report.pairs.map(pair)
            doc["limitations"] = [
                "Change is after minus before. Unknown deltas stay null.",
                "Only unique exact source method-and-URL matches are paired; repeated and unavailable identities are not force-matched.",
                "A match does not establish identical request bodies, page contexts or cache states.",
                "Connect includes TLS. Do not sum overlapping phases. Observed increases do not prove causation.",
                "Pair details are bounded; coverage and summary include all decoded rows."
            ]
        }
        guard JSONSerialization.isValidJSONObject(doc) else { throw HARExportError.invalidReport }
        do {
            let result = try JSONSerialization.data(withJSONObject:doc, options:[.prettyPrinted,.sortedKeys,.withoutEscapingSlashes])
            guard (1...2_097_152).contains(result.count) else { throw HARExportError.invalidReport }
            return result
        } catch { throw HARExportError.invalidReport }
    }
}

enum HARExportError: Error, Equatable, Sendable {
    case invalidReport, invalidDestination, existingDestination, writeFailed
}

/// Atomically publish one private new file, never replace any existing inode.
/// Use directory descriptors and O_NOFOLLOW for every path component; do not
/// resolve symlinks or traverse a user-selected linked directory. The sole
/// temporary file lives in a private, descriptor-held staging directory on
/// the destination filesystem, mode 0700. Other-UID directory writers must not
/// be able to replace the temporary payload. Same-UID malicious code is outside
/// this filesystem isolation boundary.
enum HARLocalExportWriter {
    /// Allow a normally owned folder and harmless deny-only macOS ACLs (for
    /// example the common everyone-deny-delete ACL). Inherited allow ACLs may
    /// grant other actors access to the stage despite its POSIX permissions;
    /// fail closed on them rather than guessing their effective privileges.
    private static func denyOnlyACL(_ fd: Int32) -> Bool {
        errno = 0
        guard let acl = Darwin.acl_get_fd_np(fd,ACL_TYPE_EXTENDED) else {
            return errno == ENOENT || errno == ENOTSUP
        }
        defer { Darwin.acl_free(UnsafeMutableRawPointer(acl)) }
        guard Darwin.acl_valid(acl) == 0 else { return false }
        var entryID = Int32(ACL_FIRST_ENTRY.rawValue)
        while true {
            var entry: acl_entry_t?
            errno = 0
            let result = Darwin.acl_get_entry(acl,entryID,&entry)
            if result != 0 { return errno == EINVAL } // end of validated ACL
            guard let entry else { return false }
            var tag = ACL_UNDEFINED_TAG
            guard Darwin.acl_get_tag_type(entry,&tag) == 0, tag == ACL_EXTENDED_DENY else { return false }
            entryID = Int32(ACL_NEXT_ENTRY.rawValue)
        }
    }

    /// The caller retains the selected parent descriptor. The body's only
    /// temporary namespace is an independently opened private directory.
    /// Reject shared writable or non-owned parents before creating any stage:
    /// Darwin cannot atomically remove a directory by its open descriptor,
    /// so this restriction also protects name-based empty-directory cleanup.
    static func withPrivateStage<T>(in parent: Int32, _ body: (Int32) throws -> T) throws -> T {
        var parentInfo = stat()
        guard Darwin.fstat(parent,&parentInfo) == 0,
              parentInfo.st_uid == Darwin.geteuid(),
              parentInfo.st_mode & mode_t(0o022) == 0,
              denyOnlyACL(parent) else { throw HARExportError.invalidDestination }

        let name = ".wirescope-stage-\(UUID().uuidString)"
        guard name.withCString({ Darwin.mkdirat(parent,$0,mode_t(0o700)) }) == 0
        else { throw HARExportError.writeFailed }
        var created = stat()
        guard name.withCString({ Darwin.fstatat(parent,$0,&created,AT_SYMLINK_NOFOLLOW) }) == 0,
              created.st_mode & mode_t(S_IFMT) == mode_t(S_IFDIR),
              created.st_uid == Darwin.geteuid()
        else { throw HARExportError.writeFailed }
        // Never recursively delete or remove a name that no longer denotes our
        // directory. If someone with our own UID renames it, leave it alone.
        defer {
            var named = stat()
            if name.withCString({ Darwin.fstatat(parent,$0,&named,AT_SYMLINK_NOFOLLOW) }) == 0,
               named.st_dev == created.st_dev, named.st_ino == created.st_ino {
                _ = name.withCString { Darwin.unlinkat(parent,$0,AT_REMOVEDIR) }
            }
        }
        let stage = name.withCString { Darwin.openat(parent,$0,O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC) }
        guard stage >= 0 else { throw HARExportError.writeFailed }
        defer { Darwin.close(stage) }
        var opened = stat()
        guard Darwin.fstat(stage,&opened) == 0,
              opened.st_dev == created.st_dev, opened.st_ino == created.st_ino,
              Darwin.fchmod(stage,mode_t(0o700)) == 0,
              Darwin.fstat(stage,&opened) == 0,
              opened.st_mode & mode_t(0o777) == mode_t(0o700),
              denyOnlyACL(stage)
        else { throw HARExportError.writeFailed }
        try Task.checkCancellation()
        return try body(stage)
    }

    static func write(_ report: HARLocalReport, to url: URL) throws {
        let data = try report.encoded()
        try Task.checkCancellation()
        guard url.isFileURL, (url.host == nil || url.host == "" || url.host == "localhost"),
              url.path.hasPrefix("/"), !url.path.contains("\u{0}"),
              !url.hasDirectoryPath, url.pathExtension.lowercased() == "json"
        else { throw HARExportError.invalidDestination }
        let parts = url.path.split(separator:"/",omittingEmptySubsequences:true).map(String.init)
        guard let leaf = parts.last, !parts.isEmpty,
              parts.allSatisfy({ !$0.isEmpty && $0 != "." && $0 != ".." }) else {
            throw HARExportError.invalidDestination
        }

        let acquired = url.startAccessingSecurityScopedResource()
        defer { if acquired { url.stopAccessingSecurityScopedResource() } }
        let dirFlags = O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC
        var fd = Darwin.open("/", dirFlags)
        guard fd >= 0 else { throw HARExportError.invalidDestination }
        defer { Darwin.close(fd) }
        for directory in parts.dropLast() {
            let next = directory.withCString { Darwin.openat(fd,$0,dirFlags) }
            guard next >= 0 else { throw HARExportError.invalidDestination }
            Darwin.close(fd)
            fd = next
        }
        // File URLs can also point to a network-mounted filesystem. This
        // operation is a local export, so refuse non-local or unknown mounts.
        var info = statfs()
        guard Darwin.fstatfs(fd,&info) == 0, info.f_flags & UInt32(MNT_LOCAL) != 0
        else { throw HARExportError.invalidDestination }

        // Fast refusal before creating a temporary file. The atomic rename
        // below is still the authoritative no-replace check against races.
        var existing = stat()
        let found = leaf.withCString { Darwin.fstatat(fd,$0,&existing,AT_SYMLINK_NOFOLLOW) }
        if found == 0 { throw HARExportError.existingDestination }
        guard errno == ENOENT else { throw HARExportError.invalidDestination }

        try withPrivateStage(in:fd) { stage in
            let temporary = "report.tmp"
            let file = temporary.withCString {
                Darwin.openat(stage,$0,O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,mode_t(0o600))
            }
            guard file >= 0 else { throw HARExportError.writeFailed }
            var published = false
            defer {
                if !published {
                    // The private stage blocks other UIDs; still compare the
                    // inode before cleaning up its known payload name.
                    var opened = stat()
                    var named = stat()
                    if Darwin.fstat(file,&opened) == 0,
                       temporary.withCString({ Darwin.fstatat(stage,$0,&named,AT_SYMLINK_NOFOLLOW) }) == 0,
                       opened.st_dev == named.st_dev, opened.st_ino == named.st_ino {
                        _ = temporary.withCString { Darwin.unlinkat(stage,$0,0) }
                    }
                }
                Darwin.close(file)
            }
            guard Darwin.fchmod(file,mode_t(0o600)) == 0 else { throw HARExportError.writeFailed }
            try data.withUnsafeBytes { buffer in
                guard let start = buffer.baseAddress else { throw HARExportError.invalidReport }
                var written = 0
                while written < buffer.count {
                    try Task.checkCancellation()
                    let n = Darwin.write(file,start.advanced(by:written),buffer.count-written)
                    if n < 0 && errno == EINTR { continue }
                    guard n > 0 else { throw HARExportError.writeFailed }
                    written += n
                }
            }
            guard Darwin.fsync(file) == 0 else { throw HARExportError.writeFailed }
            var writtenFile = stat()
            var namedFile = stat()
            guard Darwin.fstat(file,&writtenFile) == 0,
                  temporary.withCString({ Darwin.fstatat(stage,$0,&namedFile,AT_SYMLINK_NOFOLLOW) }) == 0,
                  writtenFile.st_dev == namedFile.st_dev,
                  writtenFile.st_ino == namedFile.st_ino,
                  writtenFile.st_nlink == 1
            else { throw HARExportError.writeFailed }
            try Task.checkCancellation()

            // macOS RENAME_EXCL is an atomic no-replace operation. Existing files,
            // directories, hard links and symlinks all fail; we never unlink them.
            let result = temporary.withCString { from in
                leaf.withCString { to in Darwin.renameatx_np(stage,from,fd,to,UInt32(RENAME_EXCL)) }
            }
            if result != 0 {
                throw errno == EEXIST ? HARExportError.existingDestination : HARExportError.writeFailed
            }
            published = true
        }
    }
}
