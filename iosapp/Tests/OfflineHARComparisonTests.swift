import Foundation
import XCTest
@testable import WireScopeDiagnostics

final class OfflineHARComparisonTests: XCTestCase {
    typealias H = OfflineHARComparison
    func source(_ name: String) throws -> String {
        let url = try XCTUnwrap(Bundle.module.url(forResource:name, withExtension:"json", subdirectory:"HARCompareFixtures"))
        return try String(contentsOf:url, encoding:.utf8)
    }
    func parse(_ s: String) throws -> H { try H.parse(Data(s.utf8)) }
    func row(_ r:H, _ m:H.Metric) throws -> H.Row { try XCTUnwrap(r.rows.first { $0.metric == m }) }
    func testRealSDKConfirmedAndExactLargeIntegers() throws {
        let r = try parse(source("confirmed"))
        XCTAssertTrue(r.confirmed); XCTAssertEqual(r.rows.count, 6)
        XCTAssertEqual(try row(r,.requests).delta, .whole(-1))
        XCTAssertEqual(try row(r,.load).delta, .milliseconds(-32.375))
        XCTAssertEqual(try row(r,.span).delta, .milliseconds(-1005))
        XCTAssertEqual(try row(r,.errors).delta, .whole(-1))
        XCTAssertEqual(try row(r,.body).delta, .whole(-40))
        XCTAssertEqual(try row(r,.transfer).delta, .whole(-47))
        let t = try row(parse(source("large")),.transfer)
        XCTAssertEqual(t.before,.whole(9_007_199_254_740_992)); XCTAssertEqual(t.after,.whole(9_007_199_254_740_993)); XCTAssertEqual(t.delta,.whole(1))
    }
    func testUnconfirmedWorkloadDoesNotEraseEndpointsOrManufactureDelta() throws {
        let r = try parse(source("unconfirmed")), t = try row(r,.errors)
        XCTAssertFalse(r.confirmed); XCTAssertEqual(t.before, .whole(1)); XCTAssertEqual(t.after,.whole(0))
        XCTAssertTrue(r.rows.allSatisfy { $0.delta == nil && $0.state == .unconfirmed })
    }
    func testUnavailableVersusMeasuredZeroAndIncompatibleBases() throws {
        let r = try parse(source("missing"))
        for k: H.Metric in [.span,.load,.errors,.transfer] {
            let item = try row(r,k)
            XCTAssertEqual(item.state,.unavailable); XCTAssertNil(item.before); XCTAssertNotNil(item.after); XCTAssertNil(item.delta)
        }
        let d = try parse(source("different")), t = try row(d,.transfer)
        XCTAssertEqual(d.beforeBasis,.chromium); XCTAssertEqual(d.afterBasis,.components)
        XCTAssertEqual(t.before,.whole(20)); XCTAssertEqual(t.after,.whole(0)); XCTAssertEqual(t.state,.incompatible); XCTAssertNil(t.delta)
        let e = try parse(source("empty"))
        XCTAssertEqual(try row(e,.requests).delta,.whole(0)); XCTAssertNil(try row(e,.span).delta)
    }
    func testRejectsExtraPrivateFieldsDuplicateKeysAndFalseEvidence() throws {
        let s = try source("confirmed")
        for (old,new) in [
            (#""kind":"#,#""private_url":"CANARY","kind":"#),
            (#""before":2"#,#""before":2,"before":2"#),
            (#""schema_version":1"#,#""schema_version":2"#),
            (#""delta":-40"#,#""delta":0"#),
            (#""before":2,"delta":-1"#,#""before":true,"delta":-1"#),
            (#""before":2,"delta":-1"#,#""before":null,"delta":-1"#),
            (#""caller-confirmed""#,#""unconfirmed""#),
            (#""state":"measured""#,#""state":"unavailable""#),
            (#""before":32.375"#,#""before":1e-999"#),
            (#""before":32.375"#,#""before":32.37500000000000000001"#),
            (#""before":40"#,#""before":9223372036854775808"#),
            (#""response_body_bytes""#,#""response\u005fbody_bytes""#),
            (#""before":2,"delta":-1"#,#""before":01,"delta":-1"#)
        ] {
            let changed = s.replacingOccurrences(of:old,with:new)
            XCTAssertNotEqual(changed,s,old); XCTAssertThrowsError(try parse(changed),old)
        }
        XCTAssertThrowsError(try parse(#"{"log":{"entries":[]}}"#))
        XCTAssertThrowsError(try parse(s + " null"))
    }
    func testSuppressedDeltasStayNullAndCountsRespectEvidence() throws {
        for name in ["unconfirmed","missing","different"] {
            let source = try source(name)
            let forged = source.replacingOccurrences(of:#""delta":null"#,with:#""delta":0"#)
            XCTAssertNotEqual(forged,source); XCTAssertThrowsError(try parse(forged))
        }
        let s = try source("confirmed")
        for (old,new) in [
            (#""after":1,"before":2,"delta":-1"#,#""after":1,"before":25001,"delta":-25000"#),
            (#""after":0,"before":1,"delta":-1"#,#""after":2,"before":1,"delta":1"#),
            (#""after":0,"before":40,"delta":-40"#,#""after":0,"before":-40,"delta":40"#),
            (#""kind":"#,#""x":{"x":{"x":{}}},"kind":"#)
        ] {
            let forged = s.replacingOccurrences(of:old,with:new)
            XCTAssertNotEqual(forged,s); XCTAssertThrowsError(try parse(forged))
        }
        let equivalent = s.replacingOccurrences(of:"32.375",with:"3.23750e+1")
        XCTAssertEqual(try parse(equivalent),try parse(s))
    }
    func testFileBoundsNoAliasAndBadSources() throws {
        let s = try source("confirmed"), dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at:dir,withIntermediateDirectories:false)
        defer { try? FileManager.default.removeItem(at:dir) }
        let url = dir.appendingPathComponent("pair.json"), link = dir.appendingPathComponent("alias.json")
        let padded = s + String(repeating:" ",count:16*1024-s.utf8.count)
        try Data(padded.utf8).write(to:url)
        XCTAssertEqual(try H.read(url),try parse(s))
        try FileManager.default.createSymbolicLink(at:link,withDestinationURL:url)
        XCTAssertThrowsError(try H.read(link)); XCTAssertThrowsError(try H.read(dir))
        XCTAssertThrowsError(try H.read(URL(string:"https://example.invalid/x.json")!))
        try Data((padded+" ").utf8).write(to:url); XCTAssertThrowsError(try H.read(url))
    }
}
