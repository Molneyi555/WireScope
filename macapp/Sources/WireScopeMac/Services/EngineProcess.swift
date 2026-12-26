import Foundation
import Observation

enum EngineProcessError: LocalizedError {
    case alreadyRunning
    case malformedFrame(String)
    case stoppedRepeatedly(status: Int32, diagnostic: String)

    var errorDescription: String? {
        switch self {
        case .alreadyRunning: "The live engine is already running."
        case .malformedFrame(let detail): "The live engine returned a malformed frame: \(detail)"
        case .stoppedRepeatedly(let status, let diagnostic):
            "The live engine stopped repeatedly (exit \(status)). \(diagnostic)"
        }
    }
}

struct EngineRunGeneration: Sendable {
    private(set) var current: UInt64 = 0

    mutating func advance() -> UInt64 {
        current &+= 1
        return current
    }

    func matches(_ generation: UInt64) -> Bool {
        current == generation
    }
}

enum EngineTerminationAction: Equatable, Sendable {
    case stop
    case restart
    case fail
}

enum EngineTerminationKind: Equatable, Sendable {
    case exited(status: Int32)
    case malformedFrame(status: Int32)
    case readerFailure

    func action(requestedStop: Bool) -> EngineTerminationAction {
        guard !requestedStop else { return .stop }
        return switch self {
        case .exited, .malformedFrame: .restart
        case .readerFailure: .fail
        }
    }
}

struct JSONLFramer: Sendable {
    static let defaultMaximumRecordBytes = 1_048_576

    private(set) var buffer = Data()
    let maximumRecordBytes: Int

    init(maximumRecordBytes: Int = Self.defaultMaximumRecordBytes) {
        precondition(maximumRecordBytes > 0)
        self.maximumRecordBytes = maximumRecordBytes
    }

    mutating func append(_ chunk: Data) throws -> [Data] {
        var records: [Data] = []
        var cursor = chunk.startIndex

        while cursor < chunk.endIndex,
              let newline = chunk[cursor...].firstIndex(of: 0x0A) {
            let fragment = chunk[cursor..<newline]
            try ensureCapacity(for: fragment.count)
            if buffer.isEmpty {
                if !fragment.isEmpty { records.append(Data(fragment)) }
            } else {
                buffer.append(contentsOf: fragment)
                records.append(buffer)
                buffer.removeAll(keepingCapacity: true)
            }
            cursor = chunk.index(after: newline)
        }

        let tail = chunk[cursor..<chunk.endIndex]
        try ensureCapacity(for: tail.count)
        buffer.append(contentsOf: tail)
        return records
    }

    private mutating func ensureCapacity(for additionalBytes: Int) throws {
        guard additionalBytes <= maximumRecordBytes - buffer.count else {
            buffer.removeAll(keepingCapacity: false)
            throw EngineProcessError.malformedFrame(
                "JSONL record exceeds \(maximumRecordBytes) bytes"
            )
        }
    }

    mutating func finish() throws {
        guard !buffer.isEmpty else { return }
        let byteCount = buffer.count
        buffer.removeAll(keepingCapacity: false)
        throw EngineProcessError.malformedFrame(
            "unterminated JSONL record (\(byteCount) bytes)"
        )
    }
}

@MainActor
@Observable
final class EngineProcess {
    private(set) var isRunning = false
    private(set) var restartCount = 0
    private var process: Process?
    private var readerTask: Task<Void, Never>?
    private var stderrTask: Task<Void, Never>?
    private var stabilityTask: Task<Void, Never>?
    private var restartTask: Task<Void, Never>?
    private var requestedStop = false
    private var runGeneration = EngineRunGeneration()
    private var arguments: [String] = []
    private var recordHandler: ((Data) -> Void)?
    private var failureHandler: ((Error) -> Void)?
    private var diagnosticHandler: ((String) -> Void)?
    private var lastDiagnostic = ""
    private let maximumRestarts = 3

    func start(
        arguments: [String],
        onRecord: @escaping (Data) -> Void,
        onDiagnostic: @escaping (String) -> Void = { _ in },
        onFailure: @escaping (Error) -> Void
    ) throws {
        guard !isRunning else { throw EngineProcessError.alreadyRunning }
        restartTask?.cancel()
        restartTask = nil
        restartCount = 0
        lastDiagnostic = ""
        self.arguments = arguments
        recordHandler = onRecord
        diagnosticHandler = onDiagnostic
        failureHandler = onFailure
        requestedStop = false
        try launch()
    }

    func stop() {
        requestedStop = true
        _ = runGeneration.advance()
        readerTask?.cancel()
        stderrTask?.cancel()
        stabilityTask?.cancel()
        restartTask?.cancel()
        readerTask = nil
        stderrTask = nil
        stabilityTask = nil
        restartTask = nil
        let child = process
        process = nil
        isRunning = false
        if let child, child.isRunning {
            child.terminate()
        }
    }

    private func launch() throws {
        readerTask?.cancel()
        stderrTask?.cancel()
        stabilityTask?.cancel()
        readerTask = nil
        stderrTask = nil
        stabilityTask = nil
        restartTask = nil
        let generation = runGeneration.advance()
        let executable = try WireScopeCLI.resolveExecutable()
        let child = Process()
        let output = Pipe()
        let errors = Pipe()
        child.executableURL = executable
        child.arguments = arguments
        child.standardOutput = output
        child.standardError = errors
        child.environment = ProcessInfo.processInfo.environment.merging([
            "LANG": "C", "LC_ALL": "C", "PYTHONUNBUFFERED": "1"
        ]) { _, new in new }
        let exit = try ProcessIO.launch(child)
        process = child
        isRunning = true

        let stderr = errors.fileHandleForReading
        stderrTask = Task.detached { [weak self, stderr, child] in
            while !Task.isCancelled {
                guard let chunk = try? await ProcessIO.read(stderr, upToCount: 16 * 1024), !chunk.isEmpty else { break }
                let message = String(decoding: chunk, as: UTF8.self)
                    .trimmingCharacters(in: .whitespacesAndNewlines)
                guard !message.isEmpty else { continue }
                await MainActor.run {
                    guard let self,
                          self.runGeneration.matches(generation),
                          self.process === child else { return }
                    self.lastDiagnostic = String(message.suffix(2_048))
                    self.diagnosticHandler?(message)
                }
            }
        }

        stabilityTask?.cancel()
        stabilityTask = Task { [weak self] in
            try? await Task.sleep(for: .seconds(30))
            guard let self,
                  self.runGeneration.matches(generation),
                  self.process === child,
                  child.isRunning else { return }
            self.restartCount = 0
        }

        let stdout = output.fileHandleForReading
        readerTask = Task.detached { [weak self, stdout, child] in
            var framer = JSONLFramer()
            var streamFailure: Error?
            do {
                while !Task.isCancelled {
                    let chunk = try await ProcessIO.read(stdout, upToCount: 64 * 1024) ?? Data()
                    if chunk.isEmpty { break }
                    let records = try framer.append(chunk)
                    await MainActor.run {
                        guard let self,
                              self.runGeneration.matches(generation),
                              self.process === child else { return }
                        for record in records {
                            guard self.runGeneration.matches(generation), self.process === child else { break }
                            self.recordHandler?(record)
                        }
                    }
                }
                if !Task.isCancelled {
                    try framer.finish()
                }
            } catch {
                streamFailure = error
            }

            if child.isRunning {
                child.terminate()
            }
            await exit.wait()
            let status = child.terminationStatus
            await MainActor.run {
                guard let self,
                      self.runGeneration.matches(generation),
                      self.process === child else { return }
                self.process = nil
                self.isRunning = false
                self.readerTask = nil
                self.stderrTask?.cancel()
                self.stderrTask = nil
                self.stabilityTask?.cancel()
                self.stabilityTask = nil

                let kind: EngineTerminationKind
                if let processError = streamFailure as? EngineProcessError,
                   case .malformedFrame = processError {
                    kind = .malformedFrame(status: status)
                } else if streamFailure != nil {
                    kind = .readerFailure
                } else {
                    kind = .exited(status: status)
                }

                switch kind.action(requestedStop: self.requestedStop) {
                case .stop:
                    return
                case .restart:
                    self.scheduleRestart(
                        after: status,
                        diagnostic: streamFailure?.localizedDescription,
                        for: generation
                    )
                case .fail:
                    if let streamFailure {
                        self.failureHandler?(streamFailure)
                    } else {
                        self.failureHandler?(EngineProcessError.malformedFrame("unknown reader failure"))
                    }
                }
            }
        }
    }

    private func scheduleRestart(after status: Int32, diagnostic: String?, for generation: UInt64) {
        guard runGeneration.matches(generation), !requestedStop else { return }
        if let diagnostic, !diagnostic.isEmpty {
            lastDiagnostic = String(diagnostic.suffix(2_048))
        } else if status == 0 && lastDiagnostic.isEmpty {
            lastDiagnostic = "The process exited before completing the live stream."
        }
        guard restartCount < maximumRestarts else {
            failureHandler?(EngineProcessError.stoppedRepeatedly(status: status, diagnostic: lastDiagnostic))
            return
        }
        restartCount += 1
        let attempt = restartCount
        restartTask?.cancel()
        restartTask = Task { [weak self] in
            let delay = min(4.0, pow(2.0, Double(max(0, attempt - 1))))
            do {
                try await Task.sleep(for: .seconds(delay))
            } catch {
                return
            }
            guard let self,
                  self.runGeneration.matches(generation),
                  !self.requestedStop,
                  self.process == nil else { return }
            do {
                try self.launch()
            } catch {
                guard !self.requestedStop else { return }
                self.failureHandler?(error)
            }
        }
    }
}
