import Foundation
import SwiftUI
import Testing
@testable import WireScopeMac

private func reviewFixture(unknown: Bool = false) throws -> Data {
    let absent = NSNull()
    let row:[String:Any] = [
        "id":"Request 1","domain":"Host 1","resource_type":"Document",
        "offset_ms":0,"duration_ms":250,"waiting_ms":unknown ? absent as Any : 110 as Any,
        "status":200,"transfer_bytes":unknown ? absent as Any : 1500 as Any,
        "from_cache":absent,"failed":false
    ]
    let summary:[String:Any] = [
        "requests":1,"domains":1,"transfer_bytes":unknown ? absent as Any : 1500 as Any,
        "page_span_ms":250,"navigation_onload_ms":unknown ? absent as Any : 300 as Any,
        "http_errors":0,"cached":0,"duplicate_requests":0
    ]
    return try JSONSerialization.data(withJSONObject:[
        "schema_version":1,"source":"selected-local-har","status":unknown ? "incomplete" : "complete",
        "summary":summary,"requests":[row],"slowest_request":row,
        "findings":[["code":"fixture"]],"limitations":[],"truncated":false,"total_requests":1
    ])
}

@Test("A local review presents measured span and navigation separately and retains unknowns")
func reviewMeasurements() throws {
    let full = try HARReviewReport.decode(reviewFixture())
    #expect(full.summary.pageSpanMs == 250 && full.summary.navigationOnloadMs == 300)
    #expect(full.summary.requests == 1 && full.totalRequests == 1)
    #expect(full.summary.transferBytes == 1500 && full.slowestRequest?.waitingMs == 110)
    #expect(full.slowestRequest?.durationMs == 250 && full.slowestRequest?.displayHost == "Host 1")
    #expect(full.requests.first?.fromCache == nil && full.findingCount == 1)
    let unknown = try HARReviewReport.decode(reviewFixture(unknown:true))
    #expect(unknown.hasPartialCoverage && unknown.summary.transferBytes == nil)
    #expect(unknown.visibleCoverage == .init(shown:1,measuredTransfers:0,recordedStatuses:1,cacheMarkers:0))
    #expect(unknown.summary.navigationOnloadMs == nil && unknown.slowestRequest?.waitingMs == nil)
    #expect(unknown.slowestRequest?.durationMs == 250)
}

@Test("Review output rejects raw hostnames, malformed measurement values and inconsistent longest rows")
func reviewFailClosed() throws {
    let base = try #require(JSONSerialization.jsonObject(with: reviewFixture()) as? [String:Any])
    for (field, invalid): (String,Any) in [
        ("domain","private.example"),("id","https://private.example/path"),("duration_ms",-1),("status",0),
        ("waiting_ms",-1),("transfer_bytes",-5)
    ] {
        var object = base
        var rows = try #require(base["requests"] as? [[String:Any]])
        rows[0][field] = invalid
        object["requests"] = rows
        #expect(throws: HARReviewFailure.invalidOutput) { try HARReviewReport.decode(JSONSerialization.data(withJSONObject:object)) }
    }
    var wrong = base
    wrong["source"] = "synthetic-demo"
    #expect(throws: HARReviewFailure.invalidOutput) { try HARReviewReport.decode(JSONSerialization.data(withJSONObject:wrong)) }
    wrong = base
    wrong["slowest_request"] = NSNull()
    #expect(throws: HARReviewFailure.invalidOutput) { try HARReviewReport.decode(JSONSerialization.data(withJSONObject:wrong)) }
    wrong = base
    wrong["truncated"] = true
    #expect(throws: HARReviewFailure.invalidOutput) { try HARReviewReport.decode(JSONSerialization.data(withJSONObject:wrong)) }
    #expect(throws: HARReviewFailure.invalidOutput) { try HARReviewReport.decode(Data(repeating:0,count:2_097_153)) }
}

private actor ReviewMock {
    var calls: [[String]] = []
    let payload: Data
    init(_ payload: Data) { self.payload = payload }
    func invoke(_ args: [String]) throws -> Data {
        calls.append(args)
        guard args.count == 2, args.first == "review-har" else { throw HARReviewFailure.cannotReview }
        // Only this deliberately generated HAR is opened, proving exact selected path.
        let data = try Data(contentsOf:URL(fileURLWithPath:args[1]))
        guard String(decoding:data,as:UTF8.self).contains("https://test.example.test/") else {
            throw HARReviewFailure.cannotReview
        }
        return payload
    }
}

@MainActor
@Test("Opening the local review, then selecting a synthetic HAR invokes only the selected-file command")
func reviewExplicitInput() async throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString,isDirectory:true)
    try FileManager.default.createDirectory(at:dir,withIntermediateDirectories:false)
    defer { try? FileManager.default.removeItem(at:dir) }
    let url = dir.appendingPathComponent("fixture ' with space.har")
    let har = #"{"log":{"version":"1.2","creator":{"name":"Fixture","version":"1"},"entries":[{"startedDateTime":"2026-01-01T00:00:00Z","time":250,"request":{"method":"GET","url":"https://test.example.test/","headers":[],"httpVersion":"HTTP/1.1","cookies":[],"queryString":[],"headersSize":-1,"bodySize":0},"response":{"status":200,"statusText":"OK","httpVersion":"HTTP/1.1","headers":[],"cookies":[],"content":{"size":1500,"mimeType":"text/html"},"redirectURL":"","headersSize":-1,"bodySize":1500},"cache":{},"timings":{"send":20,"wait":110,"receive":120}}]}}"#
    try Data(har.utf8).write(to:url)

    let payload = try reviewFixture()
    let mock = ReviewMock(payload)
    let model = HARReviewController(service:.init(invoke:{ args in try await mock.invoke(args) }))
    var flow = WorkspaceEntryFlow<String>()
    var factoryCalls = 0
    flow.select(.reviewHAR,loadDemo:{ throw HARReviewFailure.cannotReview },makeWorkspace:{ _ in factoryCalls += 1; return "unexpected" })
    #expect(flow.isHARReview && flow.demo == nil && flow.workspace == nil && !flow.monitorOnAppear)
    #expect(factoryCalls == 0 && model.phase == .idle)
    #expect(await mock.calls.isEmpty)
    await model.choose(url).value
    #expect(await mock.calls == [["review-har",url.path]])
    guard case .result(let report) = model.phase else { Issue.record("Expected reviewed synthetic input"); return }
    #expect(report.summary.pageSpanMs == 250 && report.slowestRequest?.waitingMs == 110)
    model.cancel()
    #expect(model.phase == .idle)
}

@MainActor
@Test("A late failure or stale result does not replace a newer review; invalid file type calls no engine")
func reviewCancellationAndFailures() async throws {
    let payload = try reviewFixture()
    let model = HARReviewController(service:.init(invoke:{ args in
        if args.last?.hasSuffix("slow.har") == true {
            try? await Task.sleep(for:.milliseconds(50))
            return payload
        }
        throw WireScopeCLIError.commandFailed(code:2,message:"private-file and token must not escape")
    }))
    let invalid = model.choose(URL(fileURLWithPath:"/tmp/fixture.txt"))
    await invalid.value
    #expect(model.phase == .failed(.selectHAR))
    let slow = model.choose(URL(fileURLWithPath:"/tmp/slow.har"))
    let newer = model.choose(URL(fileURLWithPath:"/tmp/newer.har"))
    await newer.value
    await slow.value
    #expect(model.phase == .failed(.cannotReview))
    let cleared = model.choose(URL(fileURLWithPath:"/tmp/slow.har"))
    model.cancel()
    await cleared.value
    #expect(model.phase == .idle)
}

@MainActor
@Test("The local review route lays out in English and Russian; merely displaying it invokes nothing")
func localReviewOffscreen() throws {
    let model = HARReviewController(service:.init(invoke:{ _ in
        Issue.record("Unexpected review process")
        throw HARReviewFailure.cannotReview
    }))
    for lng in ["en","ru"] {
        let v = NSHostingView(rootView:HARReviewView(back:{},controller:model)
            .environment(\.locale,Locale(identifier:lng)).frame(width:900,height:600))
        #expect(v.window == nil && v.fittingSize.width == 900 && v.fittingSize.height == 600)
    }
    #expect(model.phase == .idle)
}


@Test("Actual engine projection of a deliberately invented three-request HAR decodes without guessing missing timings")
func reviewEngineProjectionCompatibility() throws {
    // Captured from review-har on an independently generated, non-private fixture.
    let bytes = Data(#"""
    {
      "schema_version": 1,
      "source": "selected-local-har",
      "status": "incomplete",
      "total_requests": 3,
      "truncated": false,
      "summary": {
        "requests": 3,
        "domains": 1,
        "transfer_bytes": null,
        "page_span_ms": null,
        "navigation_onload_ms": 300.0,
        "http_errors": 1,
        "cached": 1,
        "duplicate_requests": 0
      },
      "requests": [
        {
          "id": "Request 1",
          "domain": "Host 1",
          "resource_type": "Document",
          "offset_ms": 0.0,
          "duration_ms": 100.0,
          "waiting_ms": 25.0,
          "status": 200,
          "transfer_bytes": 100,
          "from_cache": null,
          "failed": false
        },
        {
          "id": "Request 2",
          "domain": "Host 1",
          "resource_type": "Document",
          "offset_ms": 100.0,
          "duration_ms": 500.0,
          "waiting_ms": 25.0,
          "status": 404,
          "transfer_bytes": 100,
          "from_cache": true,
          "failed": false
        },
        {
          "id": "Request 3",
          "domain": "Host 1",
          "resource_type": "Document",
          "offset_ms": 200.0,
          "duration_ms": null,
          "waiting_ms": null,
          "status": null,
          "transfer_bytes": null,
          "from_cache": null,
          "failed": true
        }
      ],
      "slowest_request": {
        "id": "Request 2",
        "domain": "Host 1",
        "resource_type": "Document",
        "offset_ms": 100.0,
        "duration_ms": 500.0,
        "waiting_ms": 25.0,
        "status": 404,
        "transfer_bytes": 100,
        "from_cache": true,
        "failed": false
      },
      "findings": [
        {
          "code": "request-errors",
          "severity": "warning",
          "title": "HTTP errors or no-response markers",
          "recommendation": "Inspect the original recording locally for the affected requests."
        }
      ],
      "limitations": [
        "Only the selected local HAR was read; no live capture, DNS lookup or active probe.",
        "All host labels and request IDs are local aliases; URLs, paths, query values, headers, IPs, file names and raw findings are omitted.",
        "Unknown measurements remain null. HTTP status and cache counts reflect recorded evidence only; a no-response marker is not proof of a transport fault.",
        "Request span and the sole HAR page's navigation onLoad use different clocks. Repeated-target counts use the analyzer's redacted targets, not identical request content.",
        "Summary and slowest request describe all decoded rows. Only the first 200 chronological rows are shown.",
        "This projection is minimized, not anonymous: counts, relative timing, sizes and patterns can still reveal activity."
      ]
    }
    """#.utf8)
    let review = try HARReviewReport.decode(bytes)
    #expect(review.summary.requests == 3 && review.summary.httpErrors == 1)
    #expect(review.summary.pageSpanMs == nil && review.summary.navigationOnloadMs == 300)
    #expect(review.summary.transferBytes == nil && review.hasPartialCoverage)
    #expect(review.slowestRequest?.id == "Request 2" && review.slowestRequest?.durationMs == 500 && review.slowestRequest?.waitingMs == 25)
    #expect(review.requests[2].status == nil && review.requests[2].failed == true)
}

@Test("Actual controlled localhost Chrome HAR projection decodes and identifies the third request")
func reviewControlledBrowserCapture() throws {
    let payload = #"{"schema_version":1,"source":"selected-local-har","status":"complete","total_requests":3,"truncated":false,"summary":{"requests":3,"domains":1,"transfer_bytes":669,"page_span_ms":310.7,"navigation_onload_ms":15.0,"http_errors":0,"cached":0,"duplicate_requests":0},"requests":[{"id":"Request 1","domain":"Host 1","resource_type":"Document","offset_ms":0.0,"duration_ms":6.1,"waiting_ms":0.367,"status":200,"transfer_bytes":282,"from_cache":null,"failed":false},{"id":"Request 2","domain":"Host 1","resource_type":"Data","offset_ms":26.04,"duration_ms":11.11,"waiting_ms":0.539,"status":302,"transfer_bytes":177,"from_cache":null,"failed":false},{"id":"Request 3","domain":"Host 1","resource_type":"Data","offset_ms":37.07,"duration_ms":273.63,"waiting_ms":251.88,"status":200,"transfer_bytes":210,"from_cache":null,"failed":false}],"slowest_request":{"id":"Request 3","domain":"Host 1","resource_type":"Data","offset_ms":37.07,"duration_ms":273.63,"waiting_ms":251.88,"status":200,"transfer_bytes":210,"from_cache":null,"failed":false},"findings":[{"code":"clean-session","severity":"ok","title":"No flagged rule in recorded evidence","recommendation":"This limited report does not prove security or complete capture."}],"limitations":["Only the selected local HAR was read; no live capture, DNS lookup or active probe.","All host labels and request IDs are local aliases; URLs, paths, query values, headers, IPs, file names and raw findings are omitted.","Unknown measurements remain null. HTTP status and cache counts reflect recorded evidence only; a no-response marker is not proof of a transport fault.","Request span and the sole HAR page's navigation onLoad use different clocks. Repeated-target counts use the analyzer's redacted targets, not identical request content.","Summary and slowest request describe all decoded rows. Only the first 200 chronological rows are shown.","This projection is minimized, not anonymous: counts, relative timing, sizes and patterns can still reveal activity."]}"#
    let result = try HARReviewReport.decode(Data(payload.utf8))
    #expect(result.summary.requests == 3)
    #expect(result.summary.pageSpanMs == 310.7)
    #expect(result.summary.navigationOnloadMs == 15)
    #expect(result.requests.map(\.status) == [200, 302, 200])
    #expect(result.slowestRequest?.id == "Request 3")
    #expect(result.slowestRequest?.waitingMs == 251.88)
}

@Test("Complete single HAR review requires complete essential visible measurements but not optional navigation/cache")
func reviewCompleteRequiresEssentialEvidence() throws {
    var base = try #require(JSONSerialization.jsonObject(with: reviewFixture()) as? [String:Any])
    var totals = try #require(base["summary"] as? [String:Any])
    totals["navigation_onload_ms"] = NSNull()
    base["summary"] = totals
    let valid = try HARReviewReport.decode(JSONSerialization.data(withJSONObject:base))
    #expect(valid.status == .complete && valid.summary.navigationOnloadMs == nil && valid.requests.first?.fromCache == nil)
    for field in ["transfer_bytes","page_span_ms"] {
        var changed = base; var summary = totals
        summary[field] = NSNull()
        changed["summary"] = summary
        #expect(throws:HARReviewFailure.invalidOutput) { try HARReviewReport.decode(JSONSerialization.data(withJSONObject:changed)) }
    }
    for field in ["offset_ms","duration_ms","waiting_ms","status","transfer_bytes"] {
        var changed = base
        var rows = try #require(base["requests"] as? [[String:Any]])
        rows[0][field] = NSNull()
        changed["requests"] = rows
        changed["slowest_request"] = field == "duration_ms" ? NSNull() as Any : rows[0] as Any
        #expect(throws:HARReviewFailure.invalidOutput) { try HARReviewReport.decode(JSONSerialization.data(withJSONObject:changed)) }
        changed["status"] = "incomplete"
        // In the producer, one unknown row size also makes the total unknown.
        if field == "transfer_bytes" {
            var partialTotals = totals; partialTotals["transfer_bytes"] = NSNull()
            changed["summary"] = partialTotals
        }
        #expect(try HARReviewReport.decode(JSONSerialization.data(withJSONObject:changed)).status == .incomplete)
    }
    // A long report may omit later details from the view. Its actual longest
    // request is nevertheless part of the core complete-measurement contract.
    var truncated = base
    totals["requests"] = 201; totals["transfer_bytes"] = 201 * 1500
    truncated["summary"] = totals; truncated["total_requests"] = 201; truncated["truncated"] = true
    let row = try #require((base["requests"] as? [[String:Any]])?.first)
    truncated["requests"] = (1...200).map { i in var value = row; value["id"] = "Request \(i)"; return value }
    var longest = row; longest["id"] = "Request 201"; longest["duration_ms"] = 500
    totals["page_span_ms"] = 500; truncated["summary"] = totals
    truncated["slowest_request"] = longest
    #expect(try HARReviewReport.decode(JSONSerialization.data(withJSONObject:truncated)).status == .complete)
    longest["waiting_ms"] = NSNull(); truncated["slowest_request"] = longest
    #expect(throws:HARReviewFailure.invalidOutput) { try HARReviewReport.decode(JSONSerialization.data(withJSONObject:truncated)) }
}

@Test("A local HAR summary cannot contradict the evidence available to the native client")
func reviewSummaryMatchesAvailableEvidence() throws {
    func payload(_ rows: [[String:Any]], total: Int, bytes: Any, errors: Int, cached: Int,
                 domains: Int, slowest: [String:Any]? = nil) throws -> Data {
        try JSONSerialization.data(withJSONObject: [
            "schema_version":1,"source":"selected-local-har","status":"incomplete",
            "total_requests":total,"truncated":rows.count < total,"requests":rows,
            "slowest_request":slowest ?? rows.first as Any,
            "summary":["requests":total,"domains":domains,"transfer_bytes":bytes,"http_errors":errors,"cached":cached]
        ] as [String:Any])
    }
    let missing = NSNull()
    let row:[String:Any] = ["id":"Request 1","domain":"Host 1","status":503,
                             "transfer_bytes":1500,"from_cache":true,"duration_ms":50]
    for (bytes, errors, hits, domains) in [(0,1,1,1),(1500,0,1,1),(1500,1,0,1),(1500,1,1,0)] {
        let data = try payload([row],total:1,bytes:bytes,errors:errors,cached:hits,domains:domains)
        #expect(throws: HARReviewFailure.invalidOutput) { try HARReviewReport.decode(data) }
    }
    let measured = try HARReviewReport.decode(payload([row],total:1,bytes:1500,errors:1,cached:1,domains:1))
    #expect(measured.summary.transferBytes == 1500)
    #expect(measured.visibleCoverage == .init(shown:1,measuredTransfers:1,recordedStatuses:1,cacheMarkers:1))
    var zero = row
    zero["transfer_bytes"] = 0
    #expect(try HARReviewReport.decode(payload([zero],total:1,bytes:0,errors:1,cached:1,domains:1)).summary.transferBytes == 0)
    var unknown = row
    unknown["transfer_bytes"] = missing
    #expect(try HARReviewReport.decode(payload([unknown],total:1,bytes:missing,errors:1,cached:1,domains:1)).summary.transferBytes == nil)
    #expect(throws: HARReviewFailure.invalidOutput) {
        try HARReviewReport.decode(payload([unknown],total:1,bytes:0,errors:1,cached:1,domains:1))
    }
    // The independently reported slowest row, if outside the displayed prefix,
    // is one more observed row, not evidence for every unshown row.
    let prefix = (1...200).map { index in
        var item = row; item["id"] = "Request \(index)"; return item
    }
    var later = row
    later["id"] = "Request 202"; later["domain"] = "Host 2"; later["duration_ms"] = 100
    let partial = try HARReviewReport.decode(payload(prefix,total:202,bytes:301600,errors:201,cached:201,domains:2,slowest:later))
    #expect(partial.truncated && partial.summary.transferBytes == 301600)
    #expect(partial.visibleCoverage == .init(shown:200,measuredTransfers:200,recordedStatuses:200,cacheMarkers:200))
    for (bytes, domains) in [(301499,2), (301600,4)] {
        #expect(throws: HARReviewFailure.invalidOutput) {
            try HARReviewReport.decode(payload(prefix,total:202,bytes:bytes,errors:201,cached:201,domains:domains,slowest:later))
        }
    }
    var large = row
    large["id"] = "Request 2"; large["transfer_bytes"] = Int64.max
    #expect(throws: HARReviewFailure.invalidOutput) {
        try HARReviewReport.decode(payload([row, large],total:2,bytes:Int64.max,errors:2,cached:2,domains:1))
    }
    #expect(try HARReviewReport.decode(payload([row, large],total:2,bytes:missing,errors:2,cached:2,domains:1)).summary.transferBytes == nil)
}

@MainActor
@Test("A partial HAR result lays out its bounded evidence coverage offline in English and Russian")
func localPartialReviewCoverageOffscreen() async throws {
    let payload = try reviewFixture(unknown:true)
    let model = HARReviewController(service:.init(invoke:{ _ in payload }))
    await model.choose(URL(fileURLWithPath:"/tmp/selected-synthetic.har")).value
    guard case .result(let report) = model.phase else { Issue.record("Expected an offline review"); return }
    #expect(report.visibleCoverage == .init(shown:1,measuredTransfers:0,recordedStatuses:1,cacheMarkers:0))
    for language in ["en","ru"] {
        let view = NSHostingView(rootView:HARReviewView(back:{},controller:model)
            .environment(\.locale,Locale(identifier:language)).frame(width:900,height:600))
        #expect(view.window == nil && view.fittingSize.width == 900 && view.fittingSize.height == 600)
    }
}
