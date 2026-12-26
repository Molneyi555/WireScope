import Foundation
import ActivityKit
import UIKit
import Observation

struct ProbeResult: Codable, Identifiable {
    let id: UUID
    let date: Date
    let host: String
    let statusCode: Int?
    let elapsedMilliseconds: Double
    let failure: String?

    var isSuccessful: Bool { statusCode.map { (200..<400).contains($0) } ?? false }

    var report: String {
        "\(date.formatted(date: .numeric, time: .standard)) · \(summary)\(failure.map { " · \($0)" } ?? "")"
    }

    var summary: String {
        "\(host) · \(statusCode.map { "HTTP \($0)" } ?? "Ошибка") · \(Int(elapsedMilliseconds)) мс"
    }
}

// No redirects: a probe only contacts the HTTPS origin the user entered.
private final class RedirectPolicy: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    func urlSession(_ session: URLSession, task: URLSessionTask,
                    willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest,
                    completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(nil)
    }
}

@MainActor @Observable
final class ProbeJournal {
    private(set) var results: [ProbeResult] = []
    private(set) var isRunning = false
    var message: String?
    private let location: URL

    init() {
        location = URL.applicationSupportDirectory.appending(path: "WireScope/probes.json")
        do {
            if FileManager.default.fileExists(atPath: location.path) {
                results = Array(try JSONDecoder().decode([ProbeResult].self, from: Data(contentsOf: location)).prefix(200))
            }
        } catch { message = "Не удалось прочитать журнал: \(error.localizedDescription)" }
    }

    func run(_ input: String) async {
        guard !isRunning, !Task.isCancelled else { return }
        guard let url = TargetInput.httpsURL(input), let host = url.host else {
            message = "Введите домен или HTTPS-адрес без логина, пароля, параметров и фрагмента."
            return
        }
        isRunning = true
        message = nil
        defer { isRunning = false }
        let configuration = URLSessionConfiguration.ephemeral
        configuration.timeoutIntervalForRequest = 15
        configuration.timeoutIntervalForResource = 20
        configuration.urlCache = nil
        configuration.httpCookieStorage = nil
        configuration.urlCredentialStorage = nil
        let session = URLSession(configuration: configuration, delegate: RedirectPolicy(), delegateQueue: nil)
        let backgroundTask = UIApplication.shared.beginBackgroundTask(withName: "Finish HTTPS probe") {
            session.invalidateAndCancel()
        }
        defer {
            session.invalidateAndCancel()
            if backgroundTask != .invalid { UIApplication.shared.endBackgroundTask(backgroundTask) }
        }
        var request = URLRequest(url: url)
        request.httpMethod = "HEAD"
        request.cachePolicy = .reloadIgnoringLocalCacheData
        let activity: Activity<ProbeActivityAttributes>?
        if ActivityAuthorizationInfo().areActivitiesEnabled {
            activity = try? Activity.request(
                attributes: ProbeActivityAttributes(host: host, startedAt: Date()),
                content: ActivityContent(state: .init(status: "Проверяем HTTPS…", milliseconds: nil), staleDate: Date().addingTimeInterval(25)),
                pushType: nil)
        } else { activity = nil }
        let started = ContinuousClock.now
        var code: Int?
        var failure: String?
        do {
            let (_, response) = try await session.data(for: request)
            code = (response as? HTTPURLResponse)?.statusCode
        } catch {
            if Task.isCancelled {
                await activity?.end(ActivityContent(state: .init(status: "Проверка отменена", milliseconds: nil), staleDate: nil), dismissalPolicy: .immediate)
                return
            }
            failure = Self.explain(error)
        }
        let duration = started.duration(to: .now).components
        guard !Task.isCancelled else {
            await activity?.end(nil, dismissalPolicy: .immediate)
            return
        }
        let milliseconds = Double(duration.seconds) * 1000 + Double(duration.attoseconds) / 1e15
        await activity?.end(
            ActivityContent(state: .init(status: code.map { "HTTP \($0)" } ?? "Запрос не выполнен", milliseconds: Int(milliseconds), successful: code.map { (200..<400).contains($0) } ?? false), staleDate: nil),
            dismissalPolicy: .after(Date().addingTimeInterval(60)))
        results.insert(ProbeResult(id: UUID(), date: Date(), host: host, statusCode: code,
                                   elapsedMilliseconds: milliseconds, failure: failure), at: 0)
        results = Array(results.prefix(200))
        persist()
    }

    private static func explain(_ error: Error) -> String {
        switch (error as NSError).code {
        case NSURLErrorNotConnectedToInternet: "Нет подключения к интернету. Включите Wi-Fi или сотовые данные."
        case NSURLErrorCannotFindHost, NSURLErrorDNSLookupFailed: "Не удалось найти сайт. Проверьте имя через инструмент DNS."
        case NSURLErrorCannotConnectToHost: "Сервер не принимает соединение. Проверьте TCP-порт сайта."
        case NSURLErrorTimedOut: "Сервер не ответил вовремя. Повторите проверку или сравните результат в другой сети."
        case NSURLErrorSecureConnectionFailed, NSURLErrorServerCertificateUntrusted, NSURLErrorServerCertificateHasBadDate:
            "Не удалось установить доверенное TLS-соединение. Проверьте дату на iPhone и сертификат сайта."
        default: "Запрос не выполнен (код \((error as NSError).code)). Проверьте адрес и повторите попытку."
        }
    }

    func delete(at offsets: IndexSet) {
        for index in offsets.sorted(by: >) { results.remove(at: index) }
        persist()
    }

    func delete(ids: Set<UUID>) {
        results.removeAll { ids.contains($0.id) }
        persist()
    }

    private func persist() {
        do {
            try FileManager.default.createDirectory(at: location.deletingLastPathComponent(), withIntermediateDirectories: true)
            try JSONEncoder().encode(results).write(to: location, options: [.atomic, .completeFileProtection])
        } catch { message = "Не удалось сохранить журнал: \(error.localizedDescription)" }
    }
}
