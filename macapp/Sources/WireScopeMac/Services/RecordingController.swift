import Foundation
import Observation

enum RecordingTermination: Equatable, Sendable {
    case completedNormally
    case requestedStop
    case interrupted(status: Int32)

    static func classify(
        requestedStop: Bool,
        reason: Process.TerminationReason,
        status: Int32
    ) -> Self {
        if requestedStop { return .requestedStop }
        guard reason == .exit, status == 0 else { return .interrupted(status: status) }
        return .completedNormally
    }

    var completedNormally: Bool {
        self == .completedNormally
    }

    var shouldVerify: Bool {
        switch self {
        case .completedNormally, .requestedStop: true
        case .interrupted: false
        }
    }
}

@MainActor
@Observable
final class RecordingController {
    enum State: String {
        case idle
        case recording
        case stopping
        case verifying
        case complete
        case interrupted
        case failed
    }

    private(set) var state: State = .idle
    private(set) var destination: URL?
    private(set) var startedAt: Date?
    private(set) var privacyMode = "private-metadata"
    private(set) var diagnostic: String?
    private var process: Process?
    private var readerTask: Task<Void, Never>?
    private var requestedStop = false

    var isRecording: Bool { state == .recording || state == .stopping }
    var elapsed: TimeInterval { startedAt.map { Date().timeIntervalSince($0) } ?? 0 }

    func start(
        destination: URL,
        duration: Int,
        title: String,
        onFinished: @escaping @MainActor (URL, Bool) -> Void
    ) throws {
        guard !isRecording else { throw WireScopeCLIError.launchFailed("A recording is already active.") }
        let executable = try WireScopeCLI.resolveExecutable()
        let child = Process()
        let output = Pipe()
        let errors = Pipe()
        child.executableURL = executable
        child.arguments = [
            "session", "record", "--duration", String(duration),
            "--output", destination.path,
            "--title", title,
        ]
        child.standardOutput = output
        child.standardError = errors
        child.environment = ProcessInfo.processInfo.environment.merging([
            "LANG": "C", "LC_ALL": "C", "PYTHONUNBUFFERED": "1",
        ]) { _, new in new }
        requestedStop = false
        let exit = try ProcessIO.launch(child)
        process = child
        self.destination = destination
        startedAt = Date()
        diagnostic = nil
        state = .recording

        readerTask = Task.detached { [weak self, child, output, errors] in
            let outputTask = Task.detached { try? await ProcessIO.readTail(output.fileHandleForReading) }
            let errorTask = Task.detached { try? await ProcessIO.readTail(errors.fileHandleForReading) }
            await exit.wait()
            let stdout = await outputTask.value
            let stderr = await errorTask.value
            let message = String(data: stderr ?? stdout ?? Data(), encoding: .utf8)?
                .trimmingCharacters(in: .whitespacesAndNewlines)
            await MainActor.run {
                guard let self, self.process === child else { return }
                self.process = nil
                self.readerTask = nil
                self.diagnostic = message?.isEmpty == false ? message : nil
                let termination = RecordingTermination.classify(
                    requestedStop: self.requestedStop,
                    reason: child.terminationReason,
                    status: child.terminationStatus
                )
                self.requestedStop = false
                self.state = termination.shouldVerify ? .verifying : .interrupted
                onFinished(destination, termination.completedNormally)
            }
        }
    }

    func stop() {
        guard let process, process.isRunning else { return }
        requestedStop = true
        state = .stopping
        process.interrupt()
    }

    func markVerified(_ passed: Bool) {
        state = passed ? .complete : .interrupted
    }

    func markFailed(_ message: String) {
        diagnostic = message
        state = .failed
    }
}
