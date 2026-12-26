import Foundation
import ActivityKit

struct ProbeActivityAttributes: ActivityAttributes {
    struct ContentState: Codable, Hashable {
        var status: String
        var milliseconds: Int?
        var successful: Bool? = nil
    }
    var host: String
    var startedAt: Date
}
