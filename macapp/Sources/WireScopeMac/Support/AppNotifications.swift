import Foundation
import UserNotifications

extension Notification.Name {
    static let wireScopeSelectSection = Notification.Name("WireScope.selectSection")
    static let wireScopeCaptureIncident = Notification.Name("WireScope.captureIncident")
    static let wireScopeRunActiveInternetCheck = Notification.Name("WireScope.runActiveInternetCheck")
    static let wireScopeSetLiveMonitoring = Notification.Name("WireScope.setLiveMonitoring")
    static let wireScopeSetRecording = Notification.Name("WireScope.setRecording")
    static let wireScopeCommandPalette = Notification.Name("WireScope.commandPalette")
    static let wireScopeShowInspector = Notification.Name("WireScope.showInspector")
    static let wireScopeSaveRecent = Notification.Name("WireScope.saveRecent")
    static let wireScopeRunPassiveCheck = Notification.Name("WireScope.runPassiveCheck")
}

enum LocalNetworkNotifications {
    static func requestAuthorization() {
        Task { _ = try? await UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound]) }
    }

    static func post(code: String, title: String, body: String) {
        guard UserDefaults.standard.bool(forKey: "notificationsEnabled") else { return }
        let content = UNMutableNotificationContent()
        content.title = title
        content.body = body
        content.sound = .default
        content.userInfo = ["code": code]
        let request = UNNotificationRequest(identifier: "wirescope.\(code).\(UUID().uuidString)", content: content, trigger: nil)
        UNUserNotificationCenter.current().add(request)
    }
}
