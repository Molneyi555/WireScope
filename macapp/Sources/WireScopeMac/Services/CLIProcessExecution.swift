import Foundation

/// A single finite CLI operation. Pipe readers run concurrently, retain bounded
/// output, and terminate the child on cancellation, timeout or output overflow.
final class CLIProcessExecution: @unchecked Sendable {
    struct Limits: Sendable {
        var timeout: TimeInterval = 120
        var stdoutBytes = 32 * 1024 * 1024
        var stderrBytes = 256 * 1024
    }

    enum Failure: LocalizedError, Sendable {
        case timedOut
        case outputLimit

        var errorDescription: String? {
            switch self {
            case .timedOut: "The WireScope operation exceeded its time limit. Try a smaller investigation or repeat the check."
            case .outputLimit: "The WireScope operation exceeded its output limit. Narrow the query or export the evidence to a file."
            }
        }
    }

    private enum StopReason { case cancelled, timeout, outputLimit, readerFailure }
    private let lock = NSLock()
    private var process: Process?
    private var stopReason: StopReason?
    private var finished = false

    func run(
        executable: URL,
        arguments: [String],
        environment: [String: String],
        accepting acceptedExitCodes: Set<Int32> = [0],
        limits: Limits = Limits()
    ) async throws -> Data {
        precondition(limits.timeout.isFinite && limits.timeout > 0)
        precondition(limits.stdoutBytes > 0 && limits.stderrBytes > 0)
        return try await withTaskCancellationHandler {
            try Task.checkCancellation()
            return try await Task.detached(priority: .userInitiated) { [self] in
                let child = Process()
                let output = Pipe()
                let errors = Pipe()
                child.executableURL = executable
                child.arguments = arguments
                child.environment = environment
                child.standardInput = FileHandle.nullDevice
                child.standardOutput = output
                child.standardError = errors

                let exit: ProcessIO.ExitReceipt
                do { exit = try launch(child) } catch let error as CancellationError { throw error } catch {
                    throw WireScopeCLIError.launchFailed(error.localizedDescription)
                }
                let deadline = DispatchWorkItem { [self] in stop(.timeout) }
                DispatchQueue.global().asyncAfter(deadline: .now() + limits.timeout, execute: deadline)
                defer {
                    deadline.cancel()
                    markFinished()
                }

                let stdout = Task.detached { [self] in
                    try await read(output.fileHandleForReading, maximum: limits.stdoutBytes)
                }
                let stderr = Task.detached { [self] in
                    try await read(errors.fileHandleForReading, maximum: limits.stderrBytes)
                }
                await exit.wait()
                // Always join both readers, including when one fails.
                let outputResult = await stdout.result
                let errorResult = await stderr.result
                switch reason() {
                case .cancelled: throw CancellationError()
                case .timeout: throw Failure.timedOut
                case .outputLimit: throw Failure.outputLimit
                case .readerFailure:
                    _ = try outputResult.get()
                    _ = try errorResult.get()
                    throw WireScopeCLIError.invalidOutput("Could not read process output.")
                case nil: break
                }
                let data = try outputResult.get()
                let errorData = try errorResult.get()
                guard acceptedExitCodes.contains(child.terminationStatus) else {
                    let message = String(decoding: errorData, as: UTF8.self)
                        .trimmingCharacters(in: .whitespacesAndNewlines)
                    throw WireScopeCLIError.commandFailed(
                        code: child.terminationStatus,
                        message: message.isEmpty ? "No diagnostic output was returned." : String(message.suffix(4_096))
                    )
                }
                return data
            }.value
        } onCancel: {
            self.stop(.cancelled)
        }
    }

    private func launch(_ child: Process) throws -> ProcessIO.ExitReceipt {
        lock.lock()
        defer { lock.unlock() }
        guard stopReason == nil else { throw CancellationError() }
        let exit = try ProcessIO.launch(child)
        process = child
        return exit
    }

    private func read(_ handle: FileHandle, maximum: Int) async throws -> Data {
        defer { try? handle.close() }
        var data = Data()
        do {
            while let chunk = try await ProcessIO.read(handle, upToCount: 64 * 1024), !chunk.isEmpty {
                guard chunk.count <= maximum - data.count else {
                    stop(.outputLimit)
                    throw Failure.outputLimit
                }
                data.append(chunk)
            }
        } catch {
            // A broken pipe reader must also release a child blocked on writing.
            stop(.readerFailure)
            throw error
        }
        return data
    }

    private func reason() -> StopReason? {
        lock.lock()
        defer { lock.unlock() }
        return stopReason
    }

    private func markFinished() {
        lock.lock()
        defer { lock.unlock() }
        finished = true
        process = nil
    }

    private func stop(_ reason: StopReason) {
        lock.lock()
        guard !finished, stopReason == nil else { lock.unlock(); return }
        stopReason = reason
        let child = process
        lock.unlock()
        guard let child, child.isRunning else { return }
        child.terminate()
        DispatchQueue.global().asyncAfter(deadline: .now() + 0.5) {
            if child.isRunning { kill(child.processIdentifier, SIGKILL) }
        }
    }
}
