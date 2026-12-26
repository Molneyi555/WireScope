import AppKit
import SwiftUI
import Testing
@testable import WireScopeMac

private let english = Locale(identifier: "en_US")
private let russian = Locale(identifier: "ru_RU")
private let sampleDate = Date(timeIntervalSince1970: 1792922400) // 2026-10-25 10:00:00Z

/// A decoded local wire fixture, not a LiveStore, EngineProcess, or collector.
private func menuFrame(status: String = "connected", reported: Bool = true, warning: Bool = false,
                       timestamp: String = "2026-10-25T10:00:00Z", rate: Double = 0) throws -> LiveSnapshot {
    let rates: [String: Any] = ["rx_bytes_per_second": rate, "tx_bytes_per_second": 0,
        "by_interface": reported ? ["fixture": ["rx":rate, "tx":0.0]] : [:]]
    let frame: [String: Any] = ["sequence":1,"timestamp":timestamp,"status":status,"collection_ms":1,
        "connections":[],"connection_summary":["visible":0,"total":0,"remote":0,"applications":0,"opened":0,"closed":0],
        "rates":rates,"history":["rx_bytes_per_second":[],"tx_bytes_per_second":[]],
        "interfaces":[],"routes":[],"dns":[],"vpn":[:],"proxy":[:],"warnings":warning ? [["code":"synthetic","message":"fixture"]] : [],
        "truncated":false]
    return try JSONDecoder().decode(LiveSnapshot.self, from: JSONSerialization.data(withJSONObject:frame))
}

@Suite("Native menu bar distinguishes retained, absent and observed evidence")
struct MenuBarEvidenceTests {
    @Test func noSnapshotIsNotMeasuredZero() {
        for running in [false,true] {
            let item = MenuBarObservation(running:running, paused:false, frame:nil, sensorErrors:2)
            #expect(item.metrics == nil && item.sampledAt == nil && item.retainedSensorErrors == 2)
            for metric in MenuBarMetric.allCases where metric != .icon {
                #expect(item.pinned(metric, locale:english) == (running ? "Waiting for first sample":"Monitoring stopped"))
                #expect(item.pinned(metric, locale:russian) == (running ? "Ожидание первого замера":"Мониторинг остановлен"))
            }
            #expect(item.pinned(.icon, locale:russian).isEmpty)
            #expect(item.symbol(recording:false) == (running ? "hourglass":"stop.circle"))
        }
    }

    @Test func retainedSampleDoesNotMasqueradeAsCurrent() throws {
        let offline = try menuFrame(status:"offline", warning:true)
        for (running,paused,phase) in [(false,false,MenuBarObservation.Phase.stopped),
                                        (false,true,.stopped),(true,true,.frozen),(true,false,.sampled)] {
            let item = MenuBarObservation(running:running, paused:paused, frame:offline, sensorErrors:3, now:sampleDate)
            #expect(item.phase == phase && item.sampledAt != nil)
            #expect(item.metrics?.warningCount == 1 && item.retainedSensorErrors == 3)
            #expect(item.symbol(recording:true) == "record.circle.fill")
            let spoken = item.accessibility(metric:.icon, recording:true, locale:russian)
            #expect(spoken.contains("Запись") && spoken.contains(item.title(locale:russian)))
            if phase == .sampled {
                #expect(item.pinned(.network,locale:english) == "No path observed")
                #expect(item.pinned(.warnings,locale:russian) == "⚠ 1")
            } else {
                #expect(item.pinned(.warnings,locale:english) == item.title(locale:english))
                #expect(!spoken.contains("маршрут"))
            }
        }
    }

    @Test func observedZeroRequiresRateEvidenceAndRange() throws {
        func make(_ frame: LiveSnapshot) -> MenuBarObservation {
            MenuBarObservation(running:true, paused:false, frame:frame, sensorErrors:0, now:sampleDate)
        }
        let zero = make(try menuFrame())
        #expect(zero.pinned(.traffic,locale:english) == "↓0B ↑0B")
        #expect(zero.pinned(.warnings,locale:english) == "✓ 0")
        #expect(zero.pinned(.vpn,locale:russian) == "VPN не обнаружен")
        let spokenTraffic = zero.accessibility(metric:.traffic, recording:false, locale:russian)
        #expect(spokenTraffic.contains("Загрузка:") && !spokenTraffic.contains("↓"))
        let spokenCounts = zero.accessibility(metric:.connections, recording:false, locale:english)
        #expect(spokenCounts.contains("Remote connections: 0") && spokenCounts.contains("Applications: 0"))
        for frame in try [menuFrame(reported:false),menuFrame(rate:-1),menuFrame(rate:1.0e120)] {
            #expect(make(frame).pinned(.traffic,locale:russian) == "Нет данных")
        }
        let unknown = make(try menuFrame(status:"UNREVIEWED free text", timestamp:"n/a"))
        #expect(unknown.sampledAt == nil && unknown.pinned(.network,locale:english) == "Sample age unknown")
    }

    @Test func aStalledFrameStopsPinningMetricsEvenWithoutANewFrame() throws {
        let frame = try menuFrame(timestamp:"2026-10-25T13:00:00+03:00")
        for (elapsed, phase) in [(0.0, MenuBarObservation.Phase.sampled), (29.999, .sampled),
                                   (30, .stale), (600, .stale), (-0.1, .unknownAge)] {
            let item = MenuBarObservation(running:true, paused:false, frame:frame, sensorErrors:0,
                                          now:sampleDate.addingTimeInterval(elapsed))
            #expect(item.phase == phase)
            #expect(item.nextAgeTransition == (phase == .sampled ? sampleDate.addingTimeInterval(30) : nil))
            #expect(item.metrics?.remoteConnections == 0)  // historical details retained, not live counts
            if phase != .sampled {
                #expect(item.pinned(.traffic, locale:russian) == item.title(locale:russian))
                #expect(!item.accessibility(metric:.traffic,recording:false,locale:english).contains("Download"))
                #expect(item.symbol(recording:false) != "scope")
            }
        }
        let old = sampleDate.addingTimeInterval(300)
        for (run,pause,phase) in [(false,false,MenuBarObservation.Phase.stopped),(true,true,.frozen)] {
            let item = MenuBarObservation(running:run, paused:pause, frame:frame, sensorErrors:0, now:old)
            #expect(item.phase == phase && item.nextAgeTransition == nil)
        }
    }

    @Test func invalidOrUnzonedSampleCannotMasqueradeAsMeasured() throws {
        for stamp in ["n/a", "2026-10-25T10:00:00", "2026-10-25T10:00:00Zjunk",
                      "2026-02-30T12:00:00Z", "2026-10-25T25:50:22Z", "1900-02-29T00:00:00Z"] {
            let frame = try menuFrame(timestamp:stamp)
            let item = MenuBarObservation(running:true, paused:false, frame:frame, sensorErrors:0, now:sampleDate)
            #expect(item.phase == .unknownAge && item.nextAgeTransition == nil)
            #expect(item.pinned(.connections,locale:russian) == "Время замера не подтверждено")
        }
    }

    @MainActor @Test func passiveRowsLayOutOfflineInBothLanguages() throws {
        for locale in [english,russian] {
            for evidence in [MenuBarObservation(running:false,paused:false,frame:nil,sensorErrors:0),
                             MenuBarObservation(running:true,paused:true,frame:try menuFrame(),sensorErrors:4)] {
                let host = NSHostingView(rootView:VStack { MenuBarObservationRows(evidence:evidence) }
                    .environment(\.locale,locale))
                #expect(host.window == nil)
                #expect(host.fittingSize.width > 0 && host.fittingSize.width < 600)
                #expect(host.fittingSize.height > 0)
            }
        }
    }
}
