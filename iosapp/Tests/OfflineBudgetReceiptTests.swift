import Foundation
import XCTest
@testable import WireScopeDiagnostics

final class OfflineBudgetReceiptTests: XCTestCase {
    typealias B = OfflineBudgetReceipt
    func fixture(_ name: String) throws -> String {
        let u = try XCTUnwrap(Bundle.module.url(forResource:name, withExtension:"json", subdirectory:"BudgetFixtures"))
        return try String(contentsOf:u,encoding:.utf8)
    }
    func parse(_ s:String) throws -> B { try B.parse(Data(s.utf8)) }
    func testRealCLIEqualityZeroAndTwoViolations() throws {
        let a = try parse(fixture("equal")), b = try parse(fixture("over")), z = try parse(fixture("zero"))
        XCTAssertTrue(a.passed); XCTAssertEqual(a.checks.map(\.actual),[1,1,120])
        XCTAssertTrue(a.checks.allSatisfy { $0.actual == $0.limit })
        XCTAssertFalse(b.passed); XCTAssertEqual(b.checks.filter { !$0.passed }.map(\.overage), [1,1])
        XCTAssertTrue(z.passed); XCTAssertEqual(z.checks.map(\.actual),[0,0])
    }
    func testRejectsFakePassAndDisagreement() throws {
        let s = try fixture("over")
        for (old,new) in [
            (#""overage":1"#,#""overage":0"#), (#""checked":3"#,#""checked":2"#),
            (#""passed":false"#,#""passed":true"#), (#""max_requests":0"#,#""max_requests":1"#),
            (#""requests":1"#,#""requests":0"#), (#""operator":"<=""#,#""operator":"<""#),
            (#""label":"Requests""#,#""label":"Private CANARY""#),
            (#""violations":["#,#""violations":[null,"#)
        ] {
            let changed = s.replacingOccurrences(of:old,with:new)
            XCTAssertNotEqual(changed,s); XCTAssertThrowsError(try parse(changed))
        }
    }
    func testRejectsNonProducerPrivateAndAmbiguousData() throws {
        let s = try fixture("equal")
        for (old,new) in [
            (#""checked":3"#,#""checked":true"#), (#""checked":3"#,#""checked":3,"checked":3"#),
            (#""checked":3"#,#""checked":3,"source":"CANARY""#),
            (#""schema_version":1"#,#""schema_version":2"#),
            (#""source_type":"har""#,#""source_type":"CANARY""#), (#""limit":1"#,#""limit":null"#),
            (#""actual":1,"#,#""actual":1.0,"#), (#""actual":1,"#,#""actual":-1,"#),
            (#""actual":1,"#,#""actual":9223372036854775808,"#),
            (#""max_requests""#,#""max_errors""#), (#""metric":"requests""#,#""metric":"reques\u0074s""#)
        ] {
            let changed = s.replacingOccurrences(of:old,with:new)
            XCTAssertNotEqual(changed,s); XCTAssertThrowsError(try parse(changed))
        }
        XCTAssertThrowsError(try parse(String(repeating:" ",count:16_385)))
        XCTAssertThrowsError(try parse("{}")); XCTAssertThrowsError(try parse(s + "{}"))
    }
    func testCrossFieldPlausibilityAndExactLargeIntegers() throws {
        let input = try fixture("equal")
        let tooManyErrors = input.replacingOccurrences(of:#""max_http_errors":1"#,with:#""max_http_errors":2"#)
            .replacingOccurrences(of:#""http_errors":1"#,with:#""http_errors":2"#)
            .replacingOccurrences(of:#""actual":1,"label":"HTTP-error requests","limit":1"#,with:#""actual":2,"label":"HTTP-error requests","limit":2"#)
        XCTAssertThrowsError(try parse(tooManyErrors))
        let large = input.replacingOccurrences(of:"120",with:"9007199254740993")
        XCTAssertEqual(try parse(large).checks.last?.actual,9_007_199_254_740_993)
    }

    func testRowsAndViolationsMustCorrespondInProducerOrder() throws {
        let doc = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(fixture("over").utf8)) as? [String:Any])
        let rows = try XCTUnwrap(doc["checks"] as? [[String:Any]])
        let failed = try XCTUnwrap(doc["violations"] as? [[String:Any]])
        let cases: [(String, Any)] = [
            ("checks", [rows[1], rows[0], rows[2]]), ("checks", [rows[0], rows[0], rows[2]]),
            ("checks", [] as [Any]), ("checks", rows + [rows[2]]),
            ("violations", Array(failed.reversed())), ("violations", [failed[0]]),
            ("violations", [failed[0], failed[0]]), ("violations", rows)
        ]
        for (key,value) in cases {
            var changed = doc; changed[key] = value
            XCTAssertThrowsError(try B.parse(JSONSerialization.data(withJSONObject:changed)))
        }
    }
    func testSelectedLocalFileOnly() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at:dir,withIntermediateDirectories:false)
        defer { try? FileManager.default.removeItem(at:dir) }
        let file = dir.appendingPathComponent("receipt.json"), link = dir.appendingPathComponent("alias.json")
        try Data(fixture("equal").utf8).write(to:file)
        XCTAssertTrue(try B.read(file).passed)
        try FileManager.default.createSymbolicLink(at:link,withDestinationURL:file)
        XCTAssertThrowsError(try B.read(link)); XCTAssertThrowsError(try B.read(dir))
        XCTAssertThrowsError(try B.read(dir.appendingPathComponent("empty.json")))
        XCTAssertThrowsError(try B.read(XCTUnwrap(URL(string:"https://synthetic.invalid/receipt.json"))))
    }
}
