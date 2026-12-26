import Foundation
import XCTest
@testable import WireScopeDiagnostics

final class OfflineReceiptSelectionTests: XCTestCase {
    func testReadErrorsDoNotMisreportSchemaOrDiscloseURLs() throws {
        let missing = FileManager.default.temporaryDirectory.appendingPathComponent("private-name-\(UUID()).json")
        for read in [
            { _ = try OfflinePacketReview.read(missing) },
            { _ = try OfflineHARComparison.read(missing) },
            { _ = try OfflineBudgetReceipt.read(missing) }
        ] {
            XCTAssertThrowsError(try read()) {
                XCTAssertEqual(ReceiptImportIssue(readError: $0), .unreadable)
            }
        }
        let io = NSError(domain: NSCocoaErrorDomain, code: NSFileReadUnknownError,
                         userInfo: [NSLocalizedDescriptionKey: missing.path])
        XCTAssertEqual(ReceiptImportIssue(readError: io), .unreadable)
        XCTAssertFalse(ReceiptImportIssue.unreadable.message(invalid: "format").contains(missing.lastPathComponent))
    }

    func testPickerCancellationUsesDomainAndPreservesCurrentReport() {
        var selection = ReceiptSelection<Int>()
        let token = selection.begin()
        selection.finish(token, with: .success(0))
        selection.pickerFailed(NSError(domain: NSCocoaErrorDomain, code: NSUserCancelledError))
        XCTAssertEqual(selection.report, 0)
        selection.pickerFailed(NSError(domain: "local.test", code: NSUserCancelledError))
        XCTAssertNil(selection.report)
        XCTAssertEqual(selection.issue, .unreadable)
    }

    func testStaleReadCannotReplaceCurrentErrorOrReopenClearedReport() {
        var selection = ReceiptSelection<Int>()
        let first = selection.begin(), second = selection.begin()
        selection.finish(first, with: .success(99))
        XCTAssertNil(selection.report); XCTAssertTrue(selection.busy)
        selection.finish(second, with: .failure(OfflinePacketReview.ReadError.tooLarge))
        XCTAssertEqual(selection.issue, .tooLarge); XCTAssertFalse(selection.busy)
        selection.finish(second, with: .success(4))
        XCTAssertNil(selection.report)
        let third = selection.begin()
        selection.clear()
        selection.finish(third, with: .success(42))
        XCTAssertNil(selection.report); XCTAssertNil(selection.issue); XCTAssertFalse(selection.busy)
    }

    func testMalformedReceiptsRemainFormatErrorsNotReadFailures() {
        for parse in [
            { _ = try OfflinePacketReview.parse(Data("{}".utf8)) },
            { _ = try OfflineHARComparison.parse(Data("{}".utf8)) },
            { _ = try OfflineBudgetReceipt.parse(Data("{}".utf8)) }
        ] {
            XCTAssertThrowsError(try parse()) { XCTAssertEqual(ReceiptImportIssue(readError: $0), .invalid) }
        }
    }
}
