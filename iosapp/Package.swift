// swift-tools-version: 6.0
import PackageDescription

// Run the platform-independent models and real Network.framework adapters on macOS.
let package = Package(
    name: "WireScopeDiagnostics",
    platforms: [.macOS(.v14)],
    targets: [
        .target(name: "WireScopeDiagnostics", path: "WireScopeIOS",
                exclude: ["WireScopeApp.swift", "RootView.swift", "ProbeJournal.swift", "NetworkObserver.swift", "DiagnosticStore.swift", "DiagnosticViews.swift"],
                sources: ["DiagnosticModels.swift", "DiagnosticNetwork.swift"]),
        .testTarget(name: "WireScopeDiagnosticsTests", dependencies: ["WireScopeDiagnostics"], path: "Tests", resources: [.copy("HARCompareFixtures"), .copy("BudgetFixtures")])
    ]
)
