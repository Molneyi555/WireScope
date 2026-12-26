import Foundation
import UniformTypeIdentifiers

enum SessionExportAction: String, CaseIterable, Identifiable, Sendable {
    case shareSafeReport
    case privateReport
    case shareSafeJSON
    case shareSafeJSONL
    case shareSafeBundle
    case privateBundle
    case sarif

    var id: String { rawValue }

    var title: String {
        switch self {
        case .shareSafeReport: AppLocalization.string("Share-Safe Report")
        case .privateReport: AppLocalization.string("Private Offline Report")
        case .shareSafeJSON: AppLocalization.string("Share-Safe JSON")
        case .shareSafeJSONL: AppLocalization.string("Share-Safe JSONL")
        case .shareSafeBundle: AppLocalization.string("Share-Safe Support Bundle")
        case .privateBundle: AppLocalization.string("Private Support Bundle")
        case .sarif: AppLocalization.string("SARIF Findings")
        }
    }

    var detail: String {
        switch self {
        case .shareSafeReport:
            AppLocalization.string("Interactive offline evidence with strict second-pass sanitization. Review before publishing.")
        case .privateReport:
            AppLocalization.string("Full local evidence for your Mac. Not prepared for sharing.")
        case .shareSafeJSON:
            AppLocalization.string("Structured sanitized session data for tools and teammates.")
        case .shareSafeJSONL:
            AppLocalization.string("Sanitized event stream for bounded downstream processing.")
        case .shareSafeBundle:
            AppLocalization.string("Verified ZIP with a sanitized report, manifest, capability summary, hashes, and a review guide.")
        case .privateBundle:
            AppLocalization.string("Verified ZIP including the raw private session for trusted local support workflows.")
        case .sarif:
            AppLocalization.string("Evidence-backed findings for local CI and code-scanning workflows.")
        }
    }

    var systemImage: String {
        switch self {
        case .shareSafeReport: "lock.shield"
        case .privateReport: "doc.richtext"
        case .shareSafeJSON: "curlybraces.square"
        case .shareSafeJSONL: "list.bullet.rectangle"
        case .shareSafeBundle: "shippingbox.and.arrow.backward"
        case .privateBundle: "shippingbox.fill"
        case .sarif: "checkmark.shield"
        }
    }

    var contentType: UTType {
        switch self {
        case .shareSafeReport, .privateReport: .html
        case .shareSafeJSON: .json
        case .shareSafeJSONL: .plainText
        case .shareSafeBundle, .privateBundle: .zip
        case .sarif: UTType(filenameExtension: "sarif") ?? .json
        }
    }

    var fileExtension: String {
        switch self {
        case .shareSafeReport, .privateReport: "html"
        case .shareSafeJSON: "json"
        case .shareSafeJSONL: "jsonl"
        case .shareSafeBundle, .privateBundle: "zip"
        case .sarif: "sarif"
        }
    }

    var isShareSafe: Bool {
        switch self {
        case .shareSafeReport, .shareSafeJSON, .shareSafeJSONL, .shareSafeBundle: true
        case .privateReport, .privateBundle, .sarif: false
        }
    }

    var opensAfterExport: Bool {
        self == .shareSafeReport || self == .privateReport
    }

    func defaultFilename(for sessionURL: URL) -> String {
        let base = sessionURL.deletingPathExtension().lastPathComponent
        return switch self {
        case .shareSafeReport: "\(base)-share-safe.html"
        case .privateReport: "\(base)-private.html"
        case .shareSafeJSON: "\(base)-share-safe.json"
        case .shareSafeJSONL: "\(base)-share-safe.jsonl"
        case .shareSafeBundle: "\(base)-share-safe-support.zip"
        case .privateBundle: "\(base)-private-support.zip"
        case .sarif: "\(base)-findings.sarif"
        }
    }

    func arguments(sessionPath: String, outputPath: String) -> [String] {
        switch self {
        case .shareSafeReport:
            ["session", "report", sessionPath, "--output", outputPath, "--share-safe"]
        case .privateReport:
            ["session", "report", sessionPath, "--output", outputPath]
        case .shareSafeJSON:
            ["session", "export", sessionPath, "--output", outputPath, "--format", "json", "--share-safe"]
        case .shareSafeJSONL:
            ["session", "export", sessionPath, "--output", outputPath, "--format", "jsonl", "--share-safe"]
        case .shareSafeBundle:
            ["session", "bundle", "create", sessionPath, "--output", outputPath, "--share-safe", "--json"]
        case .privateBundle:
            ["session", "bundle", "create", sessionPath, "--output", outputPath, "--include-raw-private", "--json"]
        case .sarif:
            ["session", "findings", sessionPath, "--format", "sarif", "--output", outputPath]
        }
    }
}

enum SessionClipboardSummary {
    static func make(
        summary: SessionSummary,
        sessionURL: URL?,
        verification: VerificationResult?
    ) -> String? {
        guard let session = summary.sessions.last else { return nil }
        let verificationText: String
        if let verification {
            verificationText = verification.passed
                ? AppLocalization.string("verified")
                : AppLocalization.string("needs attention")
        } else {
            verificationText = AppLocalization.string("not checked")
        }
        return [
            "WireScope · \(session.title)",
            "\(AppLocalization.string("Status")): \(session.status)",
            "\(AppLocalization.string("Evidence")): \(summary.counts.events) \(AppLocalization.string("events")) · \(summary.counts.entities) \(AppLocalization.string("entities")) · \(summary.counts.relations) \(AppLocalization.string("relations"))",
            "\(AppLocalization.string("Findings")): \(summary.counts.findings)",
            "\(AppLocalization.string("Integrity")): \(verificationText)",
            "\(AppLocalization.string("File")): \(sessionURL?.lastPathComponent ?? URL(fileURLWithPath: summary.path).lastPathComponent)",
            AppLocalization.string("Local evidence only · no telemetry or cloud upload")
        ].joined(separator: "\n")
    }
}
