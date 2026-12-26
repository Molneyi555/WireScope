import SwiftUI

@main
struct WireScopeApp: App {
    @State private var network = NetworkObserver()
    @State private var journal = ProbeJournal()
    @State private var diagnostics = DiagnosticStore()
    @Environment(\.scenePhase) private var scenePhase

    var body: some Scene {
        WindowGroup {
            RootView()
                .environment(network)
                .environment(journal)
                .environment(diagnostics)
                .onChange(of: scenePhase, initial: true) { _, phase in
                    if phase == .active { network.start() } else { network.stop(); diagnostics.cancel() }
                }
        }
    }
}
