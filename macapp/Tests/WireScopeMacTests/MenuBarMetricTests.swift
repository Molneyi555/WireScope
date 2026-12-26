import Testing
@testable import WireScopeMac

@Test("Menu bar metrics stay compact and expose aggregate choices")
func menuBarMetricContract() {
    let metrics = MenuBarMetrics(
        networkStatus: "connected",
        receiveRate: 2_400_000,
        sendRate: 640_000,
        remoteConnections: 42,
        applications: 7,
        warningCount: 2,
        vpnActive: true
    )

    #expect(MenuBarMetric.allCases.map(\.rawValue) == [
        "icon", "network", "traffic", "connections", "applications", "vpn", "warnings"
    ])
    #expect(MenuBarMetric.icon.label(for: metrics).isEmpty)
    #expect(MenuBarMetric.traffic.label(for: metrics).contains("↓2.40M"))
    #expect(MenuBarMetric.traffic.label(for: metrics).contains("↑640K"))
    #expect(MenuBarMetric.connections.label(for: metrics).contains("42"))
    #expect(MenuBarMetric.connections.label(for: metrics).contains("7"))
    #expect(MenuBarMetric.vpn.label(for: metrics).contains("VPN"))
    #expect(MenuBarMetric.warnings.label(for: metrics) == "⚠ 2")
    #expect(MenuBarMetric.traffic.terminalStatusCommand == "wirescope status --watch --metric traffic")
    #expect(MenuBarMetric.icon.terminalStatusCommand == "wirescope status --watch --metric all")
    #expect(MenuBarMetric.allCases.allSatisfy { $0.label(for: metrics).count <= 30 })
}

@Test("Menu bar status labels cover every live collector state")
func menuBarNetworkStateContract() {
    for status in ["connected", "limited", "offline", "checking", "stopped"] {
        let metrics = MenuBarMetrics(
            networkStatus: status,
            receiveRate: 0,
            sendRate: 0,
            remoteConnections: 0,
            applications: 0,
            warningCount: 0,
            vpnActive: false
        )
        #expect(!metrics.networkLabel.isEmpty)
        #expect(MenuBarMetric.network.label(for: metrics).count <= 30)
    }
}
