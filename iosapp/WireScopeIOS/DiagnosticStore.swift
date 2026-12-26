import Foundation
import Observation

@MainActor @Observable
final class DiagnosticStore {
    private(set) var records: [DiagnosticRecord] = []
    private(set) var runningTool: DiagnosticTool?
    private(set) var samples: [DiagnosticSample] = []
    private(set) var progress = ""
    private(set) var latest: DiagnosticRecord?
    var message: String?
    private var task: Task<Void, Never>?
    private let location = URL.applicationSupportDirectory.appending(path: "WireScope/diagnostics.json")

    init() {
        if FileManager.default.fileExists(atPath: location.path) {
            do { records = Array(try JSONDecoder().decode([DiagnosticRecord].self, from: Data(contentsOf: location)).prefix(200)) }
            catch { message = "Не удалось прочитать историю инструментов: \(error.localizedDescription)" }
        }
    }

    func start(tool: DiagnosticTool, input: String, port: String) {
        guard runningTool == nil else { return }
        message = nil
        if tool == .subnet {
            guard let subnet = IPv4Subnet(input) else { message = "Введите IPv4 и префикс, например 192.168.1.10/24 (от /0 до /32)."; return }
            save(DiagnosticRecord(tool: tool, target: input, values: subnet.values, samples: [], succeeded: true,
                                  advice: "Для /31 оба адреса используются в соединении точка-точка; /32 описывает один узел."))
            return
        }
        guard let host = TargetInput.host(input) else { message = "Введите домен или IP без пути и порта, например example.com. Порт задаётся отдельно."; return }
        guard tool == .dns || UInt16(port).map({ $0 > 0 }) == true else { message = "Порт должен быть целым числом от 1 до 65535."; return }
        let portNumber = UInt16(port) ?? 443
        runningTool = tool
        samples = []
        latest = nil
        progress = tool == .dns ? "Запрашиваем A и AAAA…" : "Устанавливаем соединение…"
        task = Task {
            defer { runningTool = nil; task = nil; progress = "" }
            if tool == .dns {
                // Preserve partial success: a missing/unavailable family must not hide the other answer.
                async let v4 = Self.resolve(host: host, ipv6: false)
                async let v6 = Self.resolve(host: host, ipv6: true)
                let answers = await (v4, v6)
                guard !Task.isCancelled else { return }
                let values = answers.0.values.map { "IPv4 · \($0)" } + answers.1.values.map { "IPv6 · \($0)" }
                let failures = [answers.0.error, answers.1.error].compactMap { $0 }
                save(DiagnosticRecord(tool: tool, target: host, values: values + failures, samples: [],
                                      succeeded: !values.isEmpty && failures.isEmpty,
                                      advice: values.isEmpty ? "Адреса не получены. Проверьте написание домена и повторите в другой сети." :
                                        failures.isEmpty ? "Имя разрешается. Если сайт не открывается, проверьте TCP-порт 443 и HTTPS." : "Получен частичный ответ. Одна из проверок DNS завершилась ошибкой."))
            } else {
                let count = tool == .stability ? 6 : 1
                for number in 1...count {
                    guard !Task.isCancelled else { return }
                    progress = "Соединение \(number) из \(count)"
                    do {
                        let milliseconds = try await TCPCheck().run(host: host, port: portNumber)
                        guard !Task.isCancelled else { return }
                        samples.append(DiagnosticSample(number: number, milliseconds: milliseconds, error: nil))
                    } catch {
                        guard !Task.isCancelled else { return }
                        samples.append(DiagnosticSample(number: number, milliseconds: nil, error: error.localizedDescription))
                    }
                    if number < count { do { try await Task.sleep(for: .seconds(1)) } catch { return } }
                }
                guard !Task.isCancelled else { return }
                let failures = SampleStatistics(samples: samples).failures
                save(DiagnosticRecord(tool: tool, target: "\(host):\(portNumber)", values: [], samples: samples,
                                      succeeded: failures == 0, advice: failures == 0 ?
                                        "TCP-соединение установлено. Это подтверждает доступность порта, но не исправность приложения или TLS." :
                                        "Неудачных соединений: \(failures) из \(count). Проверьте адрес, порт и работу сервиса. Тайм-аут не доказывает, что порт закрыт."))
            }
        }
    }

    private static func resolve(host: String, ipv6: Bool) async -> (values: [String], error: String?) {
        do { return (try await DNSQuery().run(host: host, ipv6: ipv6), nil) }
        catch { return ([], "\(ipv6 ? "AAAA" : "A"): \(error.localizedDescription)") }
    }

    func cancel() { task?.cancel() }
    func delete(ids: Set<UUID>) { records.removeAll { ids.contains($0.id) }; persist() }
    private func save(_ record: DiagnosticRecord) {
        latest = record
        records.insert(record, at: 0)
        records = Array(records.prefix(200))
        persist()
    }
    private func persist() {
        do {
            try FileManager.default.createDirectory(at: location.deletingLastPathComponent(), withIntermediateDirectories: true)
            try JSONEncoder().encode(records).write(to: location, options: [.atomic, .completeFileProtection])
        } catch { message = "Результат виден на экране, но не сохранён: \(error.localizedDescription)" }
    }
}
