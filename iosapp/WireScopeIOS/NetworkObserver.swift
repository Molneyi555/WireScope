import Foundation
import Network
import Observation

struct NetworkEvent: Identifiable {
    let id = UUID()
    let date = Date()
    let summary: String
}

@MainActor @Observable
final class NetworkObserver {
    private(set) var status = "Ожидание данных"
    private(set) var interface = "—"
    private(set) var expensive = false
    private(set) var constrained = false
    private(set) var supportsDNS = false
    private(set) var supportsIPv6 = false
    private(set) var isConnected = false
    private(set) var updatedAt: Date?
    private(set) var events: [NetworkEvent] = []
    private var monitor: NWPathMonitor?
    private var generation = UUID()
    private var previousSummary: String?

    func start() {
        guard monitor == nil else { return }
        let token = UUID()
        generation = token
        let monitor = NWPathMonitor()
        self.monitor = monitor
        monitor.pathUpdateHandler = { [weak self] path in
            let status = switch path.status {
            case .satisfied: "Сетевой путь доступен"
            case .requiresConnection: "Требуется подключение"
            case .unsatisfied: "Нет сетевого пути"
            @unknown default: "Неизвестно"
            }
            let interface = path.usesInterfaceType(.wifi) ? "Wi-Fi" :
                path.usesInterfaceType(.cellular) ? "Сотовая сеть" :
                path.usesInterfaceType(.wiredEthernet) ? "Ethernet" : "Другое / отсутствует"
            let expensive = path.isExpensive
            let constrained = path.isConstrained
            let dns = path.supportsDNS
            let ipv6 = path.supportsIPv6
            let connected = path.status == .satisfied
            Task { @MainActor [weak self] in
                guard let self, self.generation == token else { return }
                self.status = status
                self.interface = interface
                self.expensive = expensive
                self.constrained = constrained
                self.supportsDNS = dns
                self.supportsIPv6 = ipv6
                self.isConnected = connected
                self.updatedAt = Date()
                let summary = "\(status) · \(interface) · лимитный: \(expensive ? "да" : "нет") · экономия: \(constrained ? "да" : "нет") · DNS: \(dns ? "доступен" : "недоступен")"
                if summary != self.previousSummary {
                    self.events.insert(NetworkEvent(summary: summary), at: 0)
                    self.events = Array(self.events.prefix(200))
                    self.previousSummary = summary
                }
            }
        }
        monitor.start(queue: DispatchQueue(label: "WireScope.NetworkPath"))
    }

    func stop() {
        generation = UUID()
        monitor?.cancel()
        monitor = nil
    }
}
