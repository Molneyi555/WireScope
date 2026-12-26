import Foundation
import Darwin
import SwiftUI
import Testing
@testable import WireScopeMac

// Entirely invented inputs containing deliberate private canaries. The report
// decoder ignores unconstrained extras; the export explicitly encodes safe fields.
private func exportReviewFixture() throws -> HARLocalReport {
    let absent = NSNull()
    let row:[String:Any] = [
        "id":"Request 1","domain":"Host 1","resource_type":"untrusted-private-https://secret.example.test/path",
        "offset_ms":0,"duration_ms":100,"waiting_ms":absent,"status":200,
        "transfer_bytes":absent,"from_cache":absent,"failed":false,
        "url":"https://private.example.test/credentials"
    ]
    let summary:[String:Any] = ["requests":1,"domains":1,"transfer_bytes":absent,
        "page_span_ms":100,"navigation_onload_ms":absent,"http_errors":0,"cached":0,"duplicate_requests":0]
    let input:[String:Any] = [
        "schema_version":1,"source":"selected-local-har","status":"incomplete","summary":summary,
        "requests":[row],"slowest_request":row,"findings":[["title":"private-finding-msg"]],
        "limitations":["private-engine-prose"],"truncated":false,"total_requests":1,
        "filename":"private-filename.har"
    ]
    return .review(try HARReviewReport.decode(JSONSerialization.data(withJSONObject:input)))
}
private func exportCompareFixture() throws -> HARLocalReport {
    let unknown = ["before":NSNull(),"after":NSNull(),"delta":NSNull()]
    let same = ["before":0,"after":0,"delta":0]
    let duration = ["before":100,"after":350,"delta":250]
    let pairs:[[String:Any]] = [[
        "before_source_index":1,"after_source_index":1,"method":"GET",
        "before_status":200,"after_status":200,"before_redirect":false,"after_redirect":false,
        "duration_ms":duration,"phase_ms":["blocked":unknown,"dns":same,"connect":same,
        "tls":same,"http_send":same,"http_wait":duration,"http_receive":unknown],
        "paired_phases":5,"largest_observed_increase":["http_wait"],
        "raw_key":"private-compare-key"
    ]]
    let summary:[String:Any] = ["requests":["before":1,"after":1,"delta":0],"transfer_bytes":unknown,
        "page_span_ms":duration,"navigation_onload_ms":unknown,"http_errors":same,"cached":same]
    let input:[String:Any] = ["schema_version":1,"source":"selected-local-har-comparison","status":"incomplete",
        "match_basis":"unique-exact-source-method-url","before_requests":1,"after_requests":1,"matched_pairs":1,
        "ambiguous_before":0,"ambiguous_after":0,"only_before":0,"only_after":0,"unmatchable_before":0,
        "unmatchable_after":0,"pair_limit":100,"omitted_pairs":0,"pairs":pairs,"summary":summary,
        "limitations":["private-compare-prose"],"before_filename":"private-before.har"]
    return .comparison(try HARCompareReport.decode(JSONSerialization.data(withJSONObject:input)))
}

@Test("A local export serializes only whitelisted validated fields, preserving null and measured zero")
func localExportProjection() throws {
    let review = try exportReviewFixture().encoded()
    let comparison = try exportCompareFixture().encoded()
    for payload in [review,comparison] {
        let doc = try #require(JSONSerialization.jsonObject(with:payload) as? [String:Any])
        #expect(doc["schema_version"] as? Int == 1)
        #expect(doc["format"] as? String == "wirescope-minimized-local-report")
        #expect(doc["privacy_note"] as? String == HARLocalReport.privacyNote)
        let text = String(decoding:payload,as:UTF8.self)
        for marker in ["private.example.test","secret.example.test","private-finding-msg","private-engine-prose",
                       "private-filename","private-compare-key","private-compare-prose","private-before.har"] {
            #expect(!text.contains(marker))
        }
    }
    let a = try #require(JSONSerialization.jsonObject(with:review) as? [String:Any])
    #expect(a["mode"] as? String == "har-review")
    let row = try #require((a["requests"] as? [[String:Any]])?.first)
    #expect(row["host_alias"] as? String == "Host 1" && row["review_ordinal"] as? Int == 1 && row["source_ordinal"] == nil)
    #expect(row["resource_category"] is NSNull && row["waiting_ms"] is NSNull && row["transfer_bytes"] is NSNull)
    let b = try #require(JSONSerialization.jsonObject(with:comparison) as? [String:Any])
    #expect(b["mode"] as? String == "har-comparison")
    let pair = try #require((b["pairs"] as? [[String:Any]])?.first)
    let phases = try #require(pair["phase_ms"] as? [String:[String:Any]])
    #expect(phases["blocked"]?["delta"] is NSNull && phases["dns"]?["delta"] as? Int == 0)
    #expect(phases["http_wait"]?["delta"] as? Int == 250)
    #expect(pair["largest_observed_increase"] as? [String] == ["http_wait"])
}

private func syntheticDirectory() throws -> URL {
    // Foundation's temporary directory sometimes uses the system /var alias.
    // Resolve only the synthetic test directory, not any user-selected destination.
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString,isDirectory:true)
    try FileManager.default.createDirectory(at:directory,withIntermediateDirectories:false)
    guard let canonical = Darwin.realpath(directory.path,nil) else { throw HARExportError.invalidDestination }
    defer { Darwin.free(canonical) }
    return URL(fileURLWithPath:String(cString:canonical),isDirectory:true)
}

@Test("A new minimized report is atomically written as 0600; collisions and links never overwrite")
func localExportCollisionProtection() throws {
    let fm = FileManager.default
    let dir = try syntheticDirectory()
    defer { try? fm.removeItem(at:dir) }
    let report = try exportReviewFixture()
    let source = dir.appendingPathComponent("source.har")
    let original = Data("invented input".utf8)
    try original.write(to:source)
    let dest = dir.appendingPathComponent("chosen report.json")
    try HARLocalExportWriter.write(report,to:dest)
    #expect(try Data(contentsOf:dest) == report.encoded())
    let attrs = try fm.attributesOfItem(atPath:dest.path)
    #expect((attrs[.posixPermissions] as? NSNumber)?.intValue == 0o600)
    #expect(throws:HARExportError.existingDestination) { try HARLocalExportWriter.write(report,to:dest) }
    #expect(throws:HARExportError.invalidDestination) { try HARLocalExportWriter.write(report,to:source) }
    let hard = dir.appendingPathComponent("existing-hardlink.json")
    try fm.linkItem(at:source,to:hard)
    let link = dir.appendingPathComponent("existing-symlink.json")
    try fm.createSymbolicLink(at:link,withDestinationURL:source)
    #expect(throws:HARExportError.existingDestination) { try HARLocalExportWriter.write(report,to:hard) }
    #expect(throws:HARExportError.existingDestination) { try HARLocalExportWriter.write(report,to:link) }
    #expect(try Data(contentsOf:source) == original)
    #expect(try Data(contentsOf:hard) == original)
    #expect(try fm.destinationOfSymbolicLink(atPath:link.path) == source.path)
    let linkedFolder = dir.appendingPathComponent("folder-link")
    try fm.createSymbolicLink(at:linkedFolder,withDestinationURL:dir)
    #expect(throws:HARExportError.invalidDestination) { try HARLocalExportWriter.write(report,to:linkedFolder.appendingPathComponent("new.json")) }
    #expect(!fm.fileExists(atPath:dir.appendingPathComponent("new.json").path))
    #expect(try !fm.contentsOfDirectory(atPath:dir.path).contains(where:{$0.hasPrefix(".wirescope-")}))
}

@Test("Concurrent attempts to save different minimized reports to one new target publish exactly one whole file")
func localExportConcurrentNoOverwrite() async throws {
    let dir = try syntheticDirectory()
    defer { try? FileManager.default.removeItem(at:dir) }
    let dest = dir.appendingPathComponent("same.json")
    let reportA = try exportReviewFixture(), reportB = try exportCompareFixture()
    let results = await withTaskGroup(of:Bool.self,returning:[Bool].self) { group in
        for report in [reportA,reportB] {
            group.addTask {
                do { try HARLocalExportWriter.write(report,to:dest); return true }
                catch HARExportError.existingDestination { return false }
                catch { Issue.record("Unexpected save failure"); return false }
            }
        }
        var values:[Bool] = []
        for await value in group { values.append(value) }
        return values
    }
    #expect(results.filter{$0}.count == 1)
    let final = try Data(contentsOf:dest)
    #expect(try [reportA.encoded(),reportB.encoded()].contains(final))
    #expect(try FileManager.default.contentsOfDirectory(atPath:dir.path) == ["same.json"])
}

@MainActor
@Test("Export button is idle without a dialog or file write; error does not discard the typed report")
func localExportButtonOffscreen() async throws {
    let dir = try syntheticDirectory()
    defer { try? FileManager.default.removeItem(at:dir) }
    let report = try exportReviewFixture()
    let controller = HARExportController()
    for locale in ["en","ru"] {
        let v = NSHostingView(rootView:HARExportButton(report:report,controller:controller)
            .environment(\.locale,Locale(identifier:locale)).frame(width:650))
        #expect(v.window == nil && v.fittingSize.width == 650 && v.fittingSize.height > 0)
    }
    #expect(controller.phase == .idle)
    #expect(try FileManager.default.contentsOfDirectory(atPath:dir.path).isEmpty)
    let url = dir.appendingPathComponent("selected.json")
    await controller.save(report,to:url).value
    #expect(controller.phase == .saved)
    await controller.save(report,to:url).value
    #expect(controller.phase == .failed(.existingDestination))
    #expect(try Data(contentsOf:url) == report.encoded())
    controller.dismiss()
    #expect(controller.phase == .idle)
}

@Test("Staging uses an owned private 0700 directory and never removes a replaced stage name")
func localExportPrivateStageIdentity() throws {
    let dir = try syntheticDirectory()
    let fm = FileManager.default
    defer { try? fm.removeItem(at:dir) }
    let parent = Darwin.open(dir.path,O_RDONLY | O_DIRECTORY | O_NOFOLLOW)
    #expect(parent >= 0)
    guard parent >= 0 else { return }
    defer { Darwin.close(parent) }

    try HARLocalExportWriter.withPrivateStage(in:parent) { stage in
        var opened = stat()
        #expect(Darwin.fstat(stage,&opened) == 0)
        #expect(opened.st_mode & mode_t(0o777) == mode_t(0o700))
        #expect(opened.st_uid == Darwin.geteuid())
        let names = try fm.contentsOfDirectory(atPath:dir.path)
        #expect(names.count == 1)
        let name = try #require(names.first)
        #expect(name.hasPrefix(".wirescope-stage-"))
        var named = stat()
        #expect(name.withCString { Darwin.fstatat(parent,$0,&named,AT_SYMLINK_NOFOLLOW) } == 0)
        #expect(opened.st_dev == named.st_dev && opened.st_ino == named.st_ino)
    }
    #expect(try fm.contentsOfDirectory(atPath:dir.path).isEmpty)

    // Deliberate same-UID mutation of an invented staging path. This is outside
    // the protection boundary but the cleanup identity check must fail closed.
    var oldName = ""
    try HARLocalExportWriter.withPrivateStage(in:parent) { _ in
        oldName = try #require(fm.contentsOfDirectory(atPath:dir.path).first)
        try fm.moveItem(at:dir.appendingPathComponent(oldName),to:dir.appendingPathComponent("moved-owned-stage"))
        try fm.createDirectory(at:dir.appendingPathComponent(oldName),withIntermediateDirectories:false)
    }
    #expect(Set(try fm.contentsOfDirectory(atPath:dir.path)) == Set([oldName,"moved-owned-stage"]))
}

@Test("A shared writable parent is refused before staging; existing destination still wins as a collision")
func localExportRefusesSharedParent() throws {
    let dir = try syntheticDirectory()
    let fm = FileManager.default
    defer { try? fm.removeItem(at:dir) }
    let existing = dir.appendingPathComponent("existing.json")
    let prior = Data("invented shared destination".utf8)
    try prior.write(to:existing)
    try fm.setAttributes([.posixPermissions:0o777],ofItemAtPath:dir.path)
    let report = try exportReviewFixture()
    #expect(throws:HARExportError.existingDestination) { try HARLocalExportWriter.write(report,to:existing) }
    #expect(throws:HARExportError.invalidDestination) { try HARLocalExportWriter.write(report,to:dir.appendingPathComponent("new.json")) }
    #expect(try Data(contentsOf:existing) == prior)
    #expect(try fm.contentsOfDirectory(atPath:dir.path) == ["existing.json"])
}
