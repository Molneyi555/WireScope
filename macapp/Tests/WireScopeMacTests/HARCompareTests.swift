import Foundation
import SwiftUI
import Testing
@testable import WireScopeMac

// Actual engine output from an independently generated, entirely fictional pair.
private let golden = Data(#"""
    {
      "schema_version": 1,
      "source": "selected-local-har-comparison",
      "status": "incomplete",
      "match_basis": "unique-exact-source-method-url",
      "before_requests": 6,
      "after_requests": 5,
      "matched_pairs": 3,
      "ambiguous_before": 2,
      "ambiguous_after": 1,
      "only_before": 1,
      "only_after": 1,
      "unmatchable_before": 0,
      "unmatchable_after": 0,
      "pair_limit": 100,
      "omitted_pairs": 0,
      "pairs": [
        {
          "before_source_index": 2,
          "after_source_index": 2,
          "method": "GET",
          "before_status": 200,
          "after_status": 200,
          "before_redirect": false,
          "after_redirect": false,
          "duration_ms": {
            "before": 130.0,
            "after": 380.0,
            "delta": 250.0
          },
          "phase_ms": {
            "blocked": {
              "before": null,
              "after": null,
              "delta": null
            },
            "dns": {
              "before": 5.0,
              "after": 5.0,
              "delta": 0.0
            },
            "connect": {
              "before": 20.0,
              "after": 20.0,
              "delta": 0.0
            },
            "tls": {
              "before": 15.0,
              "after": 15.0,
              "delta": 0.0
            },
            "http_send": {
              "before": 1.0,
              "after": 1.0,
              "delta": 0.0
            },
            "http_wait": {
              "before": 100.0,
              "after": 350.0,
              "delta": 250.0
            },
            "http_receive": {
              "before": 4.0,
              "after": 4.0,
              "delta": 0.0
            }
          },
          "paired_phases": 6,
          "largest_observed_increase": [
            "http_wait"
          ]
        },
        {
          "before_source_index": 1,
          "after_source_index": 3,
          "method": "GET",
          "before_status": 302,
          "after_status": 302,
          "before_redirect": true,
          "after_redirect": true,
          "duration_ms": {
            "before": 25.0,
            "after": 25.0,
            "delta": 0.0
          },
          "phase_ms": {
            "blocked": {
              "before": null,
              "after": null,
              "delta": null
            },
            "dns": {
              "before": 5.0,
              "after": 5.0,
              "delta": 0.0
            },
            "connect": {
              "before": 20.0,
              "after": 20.0,
              "delta": 0.0
            },
            "tls": {
              "before": 15.0,
              "after": 15.0,
              "delta": 0.0
            },
            "http_send": {
              "before": 1.0,
              "after": 1.0,
              "delta": 0.0
            },
            "http_wait": {
              "before": 5.0,
              "after": 5.0,
              "delta": 0.0
            },
            "http_receive": {
              "before": 4.0,
              "after": 4.0,
              "delta": 0.0
            }
          },
          "paired_phases": 6,
          "largest_observed_increase": []
        },
        {
          "before_source_index": 6,
          "after_source_index": 1,
          "method": "GET",
          "before_status": 200,
          "after_status": 200,
          "before_redirect": false,
          "after_redirect": false,
          "duration_ms": {
            "before": null,
            "after": 30.0,
            "delta": null
          },
          "phase_ms": {
            "blocked": {
              "before": null,
              "after": null,
              "delta": null
            },
            "dns": {
              "before": null,
              "after": 0.0,
              "delta": null
            },
            "connect": {
              "before": 20.0,
              "after": 20.0,
              "delta": 0.0
            },
            "tls": {
              "before": 15.0,
              "after": 15.0,
              "delta": 0.0
            },
            "http_send": {
              "before": 1.0,
              "after": 1.0,
              "delta": 0.0
            },
            "http_wait": {
              "before": null,
              "after": 0.0,
              "delta": null
            },
            "http_receive": {
              "before": 4.0,
              "after": 4.0,
              "delta": 0.0
            }
          },
          "paired_phases": 4,
          "largest_observed_increase": []
        }
      ],
      "summary": {
        "requests": {
          "before": 6,
          "after": 5,
          "delta": -1
        },
        "transfer_bytes": {
          "before": 180,
          "after": 150,
          "delta": -30
        },
        "page_span_ms": {
          "before": null,
          "after": 380.0,
          "delta": null
        },
        "navigation_onload_ms": {
          "before": 140.0,
          "after": 400.0,
          "delta": 260.0
        },
        "http_errors": {
          "before": 0,
          "after": 0,
          "delta": 0
        },
        "cached": {
          "before": 0,
          "after": 0,
          "delta": 0
        }
      },
      "limitations": [
        "Only the two selected local HARs were read; no live capture, DNS lookup or active probe.",
        "Matches require unique exact original method and URL in both archives; known redaction placeholders are excluded. Ambiguous duplicates are not paired.",
        "Other producer-specific placeholder conventions may not be detectable. A match does not establish identical request bodies, page contexts or cache states.",
        "Entry numbers are one-based source ordinals, not original request IDs. URLs, paths, identifiers, private comparison keys and file names are not returned.",
        "Unknown measurements remain null. Phase deltas require both recorded measurements. Connect includes TLS; do not sum overlapping phases.",
        "Summary counts describe all decoded rows. Cache hits are explicit markers only. Request span and navigation onLoad are different measurements.",
        "Only up to 100 prioritized pair details are displayed. Match counts include omitted pairs. The largest observed increase is descriptive, not proof of cause.",
        "This projection is minimized, not anonymous: counts, relative timing, sizes and patterns can still reveal activity."
      ]
    }
    """#.utf8)

@Test("Native comparison decodes actual engine phase deltas, ambiguous duplicates and unknown zero distinctions")
func compareEngineGolden() throws {
    let r = try HARCompareReport.decode(golden)
    #expect(r.status == .incomplete && r.beforeRequests == 6 && r.afterRequests == 5)
    #expect(r.matchedPairs == 3 && r.ambiguousBefore == 2 && r.ambiguousAfter == 1)
    #expect(r.onlyBefore == 1 && r.onlyAfter == 1)
    let slowdown = try #require(r.pairs.first)
    #expect(slowdown.beforeSourceIndex == 2 && slowdown.afterSourceIndex == 2)
    #expect(slowdown.durationMs.delta == 250 && slowdown.phaseMs[.wait].delta == 250)
    #expect(slowdown.phaseMs[.dns].delta == 0 && slowdown.phaseMs[.tls].delta == 0)
    #expect(slowdown.largestObservedIncrease == [.wait])
    #expect(r.pairs[1].beforeRedirect && r.pairs[1].afterRedirect)
    #expect(r.pairs[2].phaseMs[.wait].before == nil && r.pairs[2].phaseMs[.wait].after == 0 && r.pairs[2].phaseMs[.wait].delta == nil)
    #expect(r.summary.pageSpanMs.delta == nil && r.summary.navigationOnloadMs.delta == 260)
}

@Test("A local comparison rejects false coverage, a fabricated delta, duplicate pair identity, and unsafe method text")
func compareValidator() throws {
    let base = try #require(JSONSerialization.jsonObject(with:golden) as? [String:Any])
    for (field, invalid): (String,Any) in [
        ("source","synthetic-demo"),("matched_pairs",4),("omitted_pairs",8),("status","complete"),
        ("matched_pairs",-1),("pair_limit",1000)
    ] {
        var changed = base; changed[field] = invalid
        #expect(throws:HARReviewFailure.invalidOutput) { try HARCompareReport.decode(JSONSerialization.data(withJSONObject:changed)) }
    }
    for (field,invalid): (String,Any) in [
        ("method","https://private.example/path"),
        ("before_source_index",1),
        ("after_status",0),
        ("paired_phases",7),
        ("largest_observed_increase",["http_wait","dns"]),
        ("duration_ms",["before":130,"after":380,"delta":0]),
        ("duration_ms",["before":NSNull(),"after":380,"delta":380])
    ] {
        var changed = base
        var rows = try #require(base["pairs"] as? [[String:Any]])
        rows[0][field] = invalid
        changed["pairs"] = rows
        #expect(throws:HARReviewFailure.invalidOutput) { try HARCompareReport.decode(JSONSerialization.data(withJSONObject:changed)) }
    }
    #expect(throws:HARReviewFailure.invalidOutput) { try HARCompareReport.decode(Data(repeating:0,count:2_097_153)) }
}

@Test("Zero unique pairs stay incomplete; display truncation does not change all-row coverage")
func compareCoverageAndLimit() throws {
    var base = try #require(JSONSerialization.jsonObject(with:golden) as? [String:Any])
    let pair = try #require((base["pairs"] as? [[String:Any]])?.first)
    base["matched_pairs"] = 0
    base["ambiguous_before"] = 0; base["ambiguous_after"] = 0
    base["only_before"] = 6; base["only_after"] = 5
    base["pairs"] = [[String:Any]]()
    let unmatched = try HARCompareReport.decode(JSONSerialization.data(withJSONObject:base))
    #expect(unmatched.pairs.isEmpty && unmatched.status == .incomplete)
    base["before_requests"] = 101; base["after_requests"] = 101
    base["matched_pairs"] = 101; base["only_before"] = 0; base["only_after"] = 0
    base["omitted_pairs"] = 1; base["status"] = "complete"
    var summary = try #require(base["summary"] as? [String:Any])
    summary["requests"] = ["before":101,"after":101,"delta":0]
    summary["page_span_ms"] = ["before":130,"after":380,"delta":250]
    base["summary"] = summary
    base["pairs"] = (1...100).map { i in
        var next = pair; next["before_source_index"] = i; next["after_source_index"] = i; return next
    }
    let limited = try HARCompareReport.decode(JSONSerialization.data(withJSONObject:base))
    #expect(limited.status == .complete && limited.matchedPairs == 101 && limited.pairs.count == 100 && limited.omittedPairs == 1)
}

@Test("Complete comparison cannot assert essential measurements are present when decoded evidence says unknown")
func compareCompleteRequiresEssentialEvidence() throws {
    var complete = try #require(JSONSerialization.jsonObject(with:golden) as? [String:Any])
    var row = try #require((complete["pairs"] as? [[String:Any]])?.first)
    row["before_source_index"] = 1; row["after_source_index"] = 1
    var phases = try #require(row["phase_ms"] as? [String:[String:Any]])
    let unknown = ["before":NSNull(),"after":NSNull(),"delta":NSNull()]
    // Optional DNS, TLS and navigation timing may be unknown in a complete review.
    phases["dns"] = unknown; phases["tls"] = unknown
    row["phase_ms"] = phases; row["paired_phases"] = 4
    complete["pairs"] = [row]
    complete["status"] = "complete"
    complete["before_requests"] = 1; complete["after_requests"] = 1
    complete["matched_pairs"] = 1
    complete["ambiguous_before"] = 0; complete["ambiguous_after"] = 0
    complete["only_before"] = 0; complete["only_after"] = 0
    var summary = try #require(complete["summary"] as? [String:Any])
    summary["requests"] = ["before":1,"after":1,"delta":0]
    summary["page_span_ms"] = ["before":130,"after":380,"delta":250]
    summary["navigation_onload_ms"] = unknown
    complete["summary"] = summary
    let valid = try HARCompareReport.decode(JSONSerialization.data(withJSONObject:complete))
    #expect(valid.status == .complete && valid.summary.navigationOnloadMs.delta == nil)
    #expect(valid.pairs.first?.phaseMs.dns.delta == nil && valid.pairs.first?.phaseMs.tls.delta == nil)

    for key in ["transfer_bytes","page_span_ms"] {
        var changed = complete; var totals = summary
        totals[key] = unknown; changed["summary"] = totals
        #expect(throws:HARReviewFailure.invalidOutput) { try HARCompareReport.decode(JSONSerialization.data(withJSONObject:changed)) }
    }
    for (field, replacement): (String,Any) in [
        ("before_status",NSNull()),("after_status",NSNull()),("duration_ms",unknown)
    ] {
        var changed = complete; var altered = row
        altered[field] = replacement; changed["pairs"] = [altered]
        #expect(throws:HARReviewFailure.invalidOutput) { try HARCompareReport.decode(JSONSerialization.data(withJSONObject:changed)) }
    }
    var changed = complete; var altered = row
    phases["http_wait"] = unknown; altered["phase_ms"] = phases; altered["paired_phases"] = 3
    altered["largest_observed_increase"] = [String](); changed["pairs"] = [altered]
    #expect(throws:HARReviewFailure.invalidOutput) { try HARCompareReport.decode(JSONSerialization.data(withJSONObject:changed)) }
    changed["status"] = "incomplete"
    #expect(try HARCompareReport.decode(JSONSerialization.data(withJSONObject:changed)).pairs.first?.phaseMs.httpWait.delta == nil)
}

private actor PairMock {
    var calls:[[String]] = []
    func invoke(_ args:[String]) throws -> Data {
        calls.append(args)
        guard args.count == 3, args[0] == "review-compare",
              let a = try? Data(contentsOf:URL(fileURLWithPath:args[1])),
              let b = try? Data(contentsOf:URL(fileURLWithPath:args[2])),
              a != b,
              String(decoding:a,as:UTF8.self).contains("test.example.test"),
              String(decoding:b,as:UTF8.self).contains("test.example.test")
        else { throw HARReviewFailure.cannotReview }
        return golden
    }
}

@MainActor
@Test("Selecting two files never runs a process until compare; command uses exact baseline and candidate order")
func compareExplicitChoice() async throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString,isDirectory:true)
    try FileManager.default.createDirectory(at:dir,withIntermediateDirectories:false)
    defer { try? FileManager.default.removeItem(at:dir) }
    let a = dir.appendingPathComponent("Before ' file.har"), b = dir.appendingPathComponent("After ' file.har")
    func write(_ url:URL,_ wait:Int) throws {
        let har = """
        {"log":{"version":"1.2","creator":{"name":"Fixture","version":"1"},"entries":[{"startedDateTime":"2026-01-01T00:00:00Z","time":\(wait + 20),"request":{"method":"GET","url":"https://test.example.test/","headers":[],"httpVersion":"HTTP/1.1","cookies":[],"queryString":[],"headersSize":-1,"bodySize":0},"response":{"status":200,"statusText":"OK","httpVersion":"HTTP/1.1","headers":[],"cookies":[],"content":{"size":100,"mimeType":"text/html"},"redirectURL":"","headersSize":-1,"bodySize":100},"cache":{},"timings":{"send":10,"wait":\(wait),"receive":10}}]}}
        """
        try Data(har.utf8).write(to:url)
    }
    try write(a,100); try write(b,350)
    let mock = PairMock()
    let model = HARCompareController(service:.init(invoke:{ args in try await mock.invoke(args) }))
    var flow = WorkspaceEntryFlow<String>()
    var workspaceCalls = 0
    flow.select(.compareHAR,loadDemo:{ throw HARReviewFailure.cannotReview },makeWorkspace:{ _ in workspaceCalls += 1; return "unexpected" })
    #expect(flow.isHARCompare && flow.workspace == nil && flow.demo == nil && !flow.monitorOnAppear)
    #expect(workspaceCalls == 0 && model.state == .idle && model.compare() == nil)
    model.choose(a,role:.baseline)
    #expect(model.compare() == nil && model.selected(.baseline))
    model.choose(a,role:.candidate)
    #expect(model.sameSelection && model.compare() == nil)
    model.choose(b,role:.candidate)
    #expect(await mock.calls.isEmpty && model.canCompare)
    let task = try #require(model.compare())
    await task.value
    #expect(await mock.calls == [["review-compare",a.path,b.path]])
    guard case .result(let report) = model.state else { Issue.record("Expected comparison"); return }
    #expect(report.matchedPairs == 3)
    model.swap()
    #expect(model.state == .idle && model.selectedName(.baseline) == b.lastPathComponent)
    let swapped = try #require(model.compare()); await swapped.value
    #expect(await mock.calls == [["review-compare",a.path,b.path],["review-compare",b.path,a.path]])
    model.clear()
    #expect(model.state == .idle && !model.canCompare && !model.selected(.baseline) && !model.selected(.candidate))
}

@MainActor
@Test("Comparison cancellation and replacement cannot publish a stale result or raw process error")
func compareCancellation() async throws {
    let service = HARCompareService(invoke:{ args in
        if args[1].hasSuffix("slow.har") {
            try? await Task.sleep(for:.milliseconds(45))
            return golden
        }
        throw WireScopeCLIError.commandFailed(code:2,message:"private endpoint and token")
    })
    let model = HARCompareController(service:service)
    model.choose(URL(fileURLWithPath:"/tmp/slow.har"),role:.baseline)
    model.choose(URL(fileURLWithPath:"/tmp/after.har"),role:.candidate)
    let old = try #require(model.compare())
    model.choose(URL(fileURLWithPath:"/tmp/replacement.har"),role:.baseline)
    let new = try #require(model.compare())
    await new.value; await old.value
    #expect(model.state == .failed(.cannotReview))
    model.choose(URL(fileURLWithPath:"/tmp/wrong.txt"),role:.baseline)
    #expect(model.state == .failed(.selectHAR) && !model.selected(.baseline) && model.compare() == nil)
    model.choose(URL(fileURLWithPath:"/tmp/slow.har"),role:.baseline)
    let cancelled = try #require(model.compare())
    model.clear(); await cancelled.value
    #expect(model.state == .idle && !model.canCompare)
}

@MainActor
@Test("Native compare input and measured result lay out at minimum window in English and Russian")
func compareOffscreen() async throws {
    let model = HARCompareController(service:.init(invoke:{ _ in golden }))
    func layout() {
        for language in ["en","ru"] {
            let v = NSHostingView(rootView:HARCompareView(back:{},controller:model)
                .environment(\.locale,Locale(identifier:language)).frame(width:900,height:600))
            #expect(v.window == nil && v.fittingSize.width == 900 && v.fittingSize.height == 600)
        }
    }
    layout()
    #expect(model.state == .idle)
    model.choose(URL(fileURLWithPath:"/tmp/baseline.har"),role:.baseline)
    model.choose(URL(fileURLWithPath:"/tmp/candidate.har"),role:.candidate)
    let task = try #require(model.compare()); await task.value
    guard case .result = model.state else { Issue.record("Expected result"); return }
    layout()
    model.clear()
}
