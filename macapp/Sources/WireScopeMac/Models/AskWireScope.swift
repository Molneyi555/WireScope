import Foundation

/// A navigation suggestion, never a diagnosis. No DNS, sockets, shell or model.
struct AskWireScopeResult: Sendable {
    let destination: AppSection
    let scenario: String?
    let focus: String?
    let requiresActiveCheck: Bool
}

enum AskWireScope {
    static func interpret(_ question: String) -> AskWireScopeResult {
        let q = String(question.prefix(512)).lowercased()
        if q.contains("vpn") || q.contains("впн") {
            return .init(destination: .explore, scenario: "vpn-bypass", focus: nil, requiresActiveCheck: false)
        }
        if q.contains("slow") || q.contains("медлен") {
            return .init(destination: .health, scenario: "slow-internet", focus: nil, requiresActiveCheck: true)
        }
        // Accept an isolated hostname, not a URL, credential, command or path.
        // This is a local list filter, never a target for a connection.
        for word in q.split(whereSeparator: { $0.isWhitespace }) {
            let name = String(word).trimmingCharacters(in: CharacterSet(charactersIn: ".,!?()"))
            let labels = name.split(separator: ".", omittingEmptySubsequences: false)
            guard name.utf8.count <= 253, labels.count > 1, let last = labels.last,
                  last.count >= 2, last.allSatisfy({ $0.isASCII && $0.isLetter }),
                  labels.allSatisfy({ label in
                      !label.isEmpty && label.count <= 63 && label.first != "-" && label.last != "-"
                      && label.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-") }
                  }) else { continue }
            return .init(destination: .explore, scenario: nil, focus: name, requiresActiveCheck: false)
        }
        return .init(destination: .explore, scenario: nil, focus: nil, requiresActiveCheck: false)
    }
}
