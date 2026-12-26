import Foundation
import XCTest
@testable import WireScopeDiagnostics

final class OfflinePacketReviewTests: XCTestCase {
    // Canonical schema-v1 SDK output from two synthetic captures and an empty classic header.
    private let classic = #"{"clock_coverage":{"estimated_wall_time":0,"not_normalized_by_preview":0,"unknown_wall_time":0,"wall_time":5},"container":"classic-pcap-2.4","counts":{"declared":5,"decoded":5,"not_decoded":0},"header_coverage":{"capture_truncated_header_only_records":0,"capture_truncated_records":0,"headers_decoded_records":5,"other_header_status_records":0},"http_requests":null,"kind":"wirescope-sdk-packet-review","owning_processes":null,"schema_version":1,"status":"complete"}"#
    private let ng = #"{"clock_coverage":{"estimated_wall_time":0,"not_normalized_by_preview":0,"unknown_wall_time":0,"wall_time":3},"container":"pcapng-1.0","counts":{"declared":3,"decoded":3,"not_decoded":0},"header_coverage":{"capture_truncated_header_only_records":0,"capture_truncated_records":1,"headers_decoded_records":2,"other_header_status_records":1},"http_requests":null,"kind":"wirescope-sdk-packet-review","owning_processes":null,"schema_version":1,"status":"complete"}"#
    private let empty = #"{"clock_coverage":{"estimated_wall_time":0,"not_normalized_by_preview":0,"unknown_wall_time":0,"wall_time":0},"container":"classic-pcap-2.4","counts":{"declared":0,"decoded":0,"not_decoded":0},"header_coverage":{"capture_truncated_header_only_records":0,"capture_truncated_records":0,"headers_decoded_records":0,"other_header_status_records":0},"http_requests":null,"kind":"wirescope-sdk-packet-review","owning_processes":null,"schema_version":1,"status":"complete"}"#
    private func parse(_ s: String) throws -> OfflinePacketReview { try .parse(Data(s.utf8)) }

    func testSDKClassicPCAPAndPCAPNG() throws {
        let c = try parse(classic), n = try parse(ng)
        XCTAssertEqual(c.container, "PCAP 2.4"); XCTAssertEqual(c.frames, 5); XCTAssertEqual(c.headersDecoded, 5)
        XCTAssertEqual(n.container, "PCAPNG 1.0"); XCTAssertEqual(n.frames,3); XCTAssertEqual(n.truncated,1)
        XCTAssertEqual(n.headersDecoded,2); XCTAssertEqual(n.otherHeaders,1); XCTAssertEqual(n.wall,3)
    }
    func testZeroFramesAndUnavailableFields() throws {
        XCTAssertEqual(try parse(empty).frames,0)
        for key in ["http_requests","owning_processes"] {
            XCTAssertThrowsError(try parse(empty.replacingOccurrences(of: "\"\(key)\":null", with: "\"\(key)\":0")))
            XCTAssertThrowsError(try parse(empty.replacingOccurrences(of: key, with: "missing")))
        }
    }
    func testVersionInputTypeAndMinimizedShape() {
        for (old,new) in [("\"schema_version\":1","\"schema_version\":2"),("complete","incomplete"),("classic-pcap-2.4","future"),("wirescope-sdk-packet-review","har"),("\"decoded\":5","\"decoded\":true"),("\"decoded\":5","\"decoded\":5e0"),("\"decoded\":5","\"decoded\":\"5\""),("\"decoded\":5","\"decoded\":5,\"decoded\":5"),("\"decoded\":5","\"decoded\":5,\"private\":\"data\"")] {
            XCTAssertThrowsError(try parse(classic.replacingOccurrences(of: old, with:new)),new)
        }
        XCTAssertThrowsError(try OfflinePacketReview.parse(Data([0xa1,0xb2,0xc3,0xd4])))
    }
    func testCoverageMustAddUpIncludingUnknownClock() throws {
        for (a,b) in [("\"declared\":3","\"declared\":4"),("\"not_decoded\":0","\"not_decoded\":3"),("\"wall_time\":3","\"wall_time\":1"),("\"other_header_status_records\":1","\"other_header_status_records\":0"),("\"capture_truncated_records\":1","\"capture_truncated_records\":4")] {
            XCTAssertThrowsError(try parse(ng.replacingOccurrences(of:a, with:b)))
        }
        let unknown = try parse(ng.replacingOccurrences(of:"\"wall_time\":3",with:"\"wall_time\":0").replacingOccurrences(of:"\"unknown_wall_time\":0",with:"\"unknown_wall_time\":3"))
        XCTAssertEqual(unknown.unknown,3); XCTAssertEqual(unknown.wall,0)
    }
    func testSizeBoundaryAndOversizedCount() throws {
        let padded = empty + String(repeating:" ",count: OfflinePacketReview.byteLimit - empty.utf8.count)
        XCTAssertEqual(try parse(padded).frames,0)
        XCTAssertThrowsError(try parse(padded + " "))
        XCTAssertThrowsError(try parse(classic.replacingOccurrences(of:":5",with:":25001")))
    }
    func testReadsOnlySelectedLocalRegularFile() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at:dir,withIntermediateDirectories:false)
        defer { try? FileManager.default.removeItem(at:dir) }
        let url = dir.appendingPathComponent("review.json"), link = dir.appendingPathComponent("link.json")
        try Data(ng.utf8).write(to:url)
        XCTAssertEqual(try OfflinePacketReview.read(url),try parse(ng))
        try FileManager.default.createSymbolicLink(at:link,withDestinationURL:url)
        XCTAssertThrowsError(try OfflinePacketReview.read(link))
        XCTAssertThrowsError(try OfflinePacketReview.read(dir))
        XCTAssertThrowsError(try OfflinePacketReview.read(URL(string:"https://example.invalid/report.json")!))
        try Data(repeating:32,count:OfflinePacketReview.byteLimit + 1).write(to:url)
        XCTAssertThrowsError(try OfflinePacketReview.read(url))
    }
}
