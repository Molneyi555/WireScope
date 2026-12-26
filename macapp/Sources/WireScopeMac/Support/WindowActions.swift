import SwiftUI

struct WireScopeWindowActions {
    let isRecording: Bool
    let canSaveRecent: Bool
    let canCaptureIncident: Bool
    let canExportSession: Bool
    let canCopySummary: Bool
    let canNavigateBack: Bool
    let canNavigateForward: Bool
    let commandPalette: () -> Void
    let toggleInspector: () -> Void
    let openSession: () -> Void
    let importEvidence: () -> Void
    let refresh: () -> Void
    let toggleRecording: () -> Void
    let saveRecent: () -> Void
    let captureIncident: () -> Void
    let runPassiveCheck: () -> Void
    let exportShareSafeReport: () -> Void
    let copySessionSummary: () -> Void
    let navigateBack: () -> Void
    let navigateForward: () -> Void
    let selectSection: (AppSection) -> Void
}

private struct WireScopeWindowActionsKey: FocusedValueKey {
    typealias Value = WireScopeWindowActions
}

extension FocusedValues {
    var wireScopeWindowActions: WireScopeWindowActions? {
        get { self[WireScopeWindowActionsKey.self] }
        set { self[WireScopeWindowActionsKey.self] = newValue }
    }
}
