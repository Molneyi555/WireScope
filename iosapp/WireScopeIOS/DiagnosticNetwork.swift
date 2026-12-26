import Foundation
import Network
import dnssd
import Darwin

enum DiagnosticFailure: LocalizedError {
    case message(String)
    var errorDescription: String? { if case .message(let message) = self { return message }; return nil }
}

// Each operation confines mutable state, completion and teardown to one serial queue.
// Cancellation before start, timeout and network completion all converge on finish().
final class TCPCheck: @unchecked Sendable {
    private let queue = DispatchQueue(label: "WireScope.TCP")
    private var connection: NWConnection?
    private var continuation: CheckedContinuation<Double, Error>?
    private var finished = false
    private var started = ContinuousClock.now

    func run(host: String, port: UInt16, timeout: TimeInterval = 5) async throws -> Double {
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                queue.async { [self] in
                    guard !self.finished else { continuation.resume(throwing: CancellationError()); return }
                    self.continuation = continuation
                    self.started = .now
                    guard let endpointPort = NWEndpoint.Port(rawValue: port) else {
                        self.finish(.failure(DiagnosticFailure.message("Порт должен быть от 1 до 65535.")))
                        return
                    }
                    let connection = NWConnection(host: NWEndpoint.Host(host), port: endpointPort, using: .tcp)
                    self.connection = connection
                    connection.stateUpdateHandler = { [weak self] state in
                        guard let self else { return }
                        switch state {
                        case .ready:
                            let duration = self.started.duration(to: .now).components
                            self.finish(.success(Double(duration.seconds) * 1000 + Double(duration.attoseconds) / 1e15))
                        case .failed(let error): self.finish(.failure(error))
                        case .waiting(let error): self.finish(.failure(error))
                        case .cancelled: self.finish(.failure(CancellationError()))
                        default: break
                        }
                    }
                    connection.start(queue: self.queue)
                    self.queue.asyncAfter(deadline: .now() + timeout) { [weak self] in
                        self?.finish(.failure(DiagnosticFailure.message("Нет ответа за \(Int(timeout)) с. Порт может фильтроваться или узел недоступен.")))
                    }
                }
            }
        } onCancel: {
            self.queue.async { self.finish(.failure(CancellationError())) }
        }
    }

    private func finish(_ result: Result<Double, Error>) {
        guard !finished else { return }
        finished = true
        connection?.stateUpdateHandler = nil
        connection?.cancel()
        connection = nil
        continuation?.resume(with: result)
        continuation = nil
    }
}

final class DNSQuery: @unchecked Sendable {
    private let queue = DispatchQueue(label: "WireScope.DNS")
    private var service: DNSServiceRef?
    private var continuation: CheckedContinuation<[String], Error>?
    private var finished = false
    private var addresses: [String] = []

    func run(host: String, ipv6: Bool, timeout: TimeInterval = 6) async throws -> [String] {
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                queue.async { [self] in
                    guard !self.finished else { continuation.resume(throwing: CancellationError()); return }
                    self.continuation = continuation
                    let code = DNSServiceQueryRecord(&self.service, DNSServiceFlags(kDNSServiceFlagsReturnIntermediates), 0,
                        host, UInt16(ipv6 ? kDNSServiceType_AAAA : kDNSServiceType_A), UInt16(kDNSServiceClass_IN),
                        { _, flags, _, error, _, type, _, length, data, _, context in
                            guard let context else { return }
                            let query = Unmanaged<DNSQuery>.fromOpaque(context).takeUnretainedValue()
                            if error == kDNSServiceErr_NoSuchRecord { query.finish(.success(query.addresses)); return }
                            guard error == kDNSServiceErr_NoError else {
                                query.finish(.failure(DiagnosticFailure.message("DNS не ответил (код \(error)). Проверьте домен и подключение.")))
                                return
                            }
                            if let data, (type == kDNSServiceType_A && length == 4) || (type == kDNSServiceType_AAAA && length == 16) {
                                var buffer = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
                                if inet_ntop(type == kDNSServiceType_A ? AF_INET : AF_INET6, data, &buffer, socklen_t(buffer.count)) != nil {
                                    let address = String(decoding: buffer.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
                                    if !query.addresses.contains(address) { query.addresses.append(address) }
                                }
                            }
                            if flags & DNSServiceFlags(kDNSServiceFlagsMoreComing) == 0 { query.finish(.success(query.addresses)) }
                        }, Unmanaged.passUnretained(self).toOpaque())
                    guard code == kDNSServiceErr_NoError, let service = self.service else {
                        self.finish(.failure(DiagnosticFailure.message("Не удалось запустить DNS (код \(code)).")))
                        return
                    }
                    let scheduleCode = DNSServiceSetDispatchQueue(service, self.queue)
                    guard scheduleCode == kDNSServiceErr_NoError else {
                        self.finish(.failure(DiagnosticFailure.message("Не удалось подключиться к системному DNS.")))
                        return
                    }
                    self.queue.asyncAfter(deadline: .now() + timeout) { [weak self] in
                        self?.finish(.failure(DiagnosticFailure.message("DNS не ответил за \(Int(timeout)) с. Проверьте сеть или повторите запрос.")))
                    }
                }
            }
        } onCancel: {
            self.queue.async { self.finish(.failure(CancellationError())) }
        }
    }

    private func finish(_ result: Result<[String], Error>) {
        guard !finished else { return }
        finished = true
        if let service { DNSServiceRefDeallocate(service) }
        service = nil
        continuation?.resume(with: result)
        continuation = nil
    }
}
