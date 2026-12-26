import Foundation
import Testing
@testable import WireScopeMac

@Test("Finite CLI operations preserve argument boundaries and exact bounded output")
func finiteCLIOutput() async throws {
    let output = try await CLIProcessExecution().run(
        executable: URL(fileURLWithPath: "/usr/bin/printf"),
        arguments: ["%s", "a b;$HOME"], environment: [:],
        limits: .init(timeout: 5, stdoutBytes: 10, stderrBytes: 10)
    )
    #expect(String(decoding: output, as: UTF8.self) == "a b;$HOME")
}

@Test("A flooding CLI process fails at the output bound")
func finiteCLIOutputBound() async throws {
    do {
        _ = try await CLIProcessExecution().run(
            executable: URL(fileURLWithPath: "/usr/bin/yes"), arguments: [], environment: [:],
            limits: .init(timeout: 5, stdoutBytes: 1_024, stderrBytes: 1_024)
        )
        Issue.record("Expected the output limit to stop the process")
    } catch CLIProcessExecution.Failure.outputLimit { }
}

@Test("A blocked CLI process stops at its deadline")
func finiteCLITimeout() async throws {
    let started = ContinuousClock.now
    do {
        _ = try await CLIProcessExecution().run(
            executable: URL(fileURLWithPath: "/bin/sleep"), arguments: ["10"], environment: [:],
            limits: .init(timeout: 0.05)
        )
        Issue.record("Expected the process deadline to fail")
    } catch CLIProcessExecution.Failure.timedOut { }
    #expect(started.duration(to: .now) < .seconds(3))
}

@Test("Cancelling a CLI task terminates its process and returns CancellationError")
func finiteCLICancellation() async throws {
    let task = Task {
        try await CLIProcessExecution().run(
            executable: URL(fileURLWithPath: "/bin/sleep"), arguments: ["10"], environment: [:]
        )
    }
    try await Task.sleep(for: .milliseconds(50))
    task.cancel()
    do {
        _ = try await task.value
        Issue.record("Expected cancellation to terminate the process")
    } catch is CancellationError { }
}

@Test("CLI command exit codes remain explicit")
func finiteCLIExitPolicy() async throws {
    let output = try await CLIProcessExecution().run(
        executable: URL(fileURLWithPath: "/usr/bin/false"), arguments: [], environment: [:], accepting: [1]
    )
    #expect(output.isEmpty)
    do {
        _ = try await CLIProcessExecution().run(
            executable: URL(fileURLWithPath: "/usr/bin/false"), arguments: [], environment: [:]
        )
        Issue.record("Expected an unaccepted exit code to fail")
    } catch WireScopeCLIError.commandFailed(let code, let message) {
        #expect(code == 1)
        #expect(!message.isEmpty)
    }
}

@Test("Parallel commands drain pipes without starving Swift's cooperative executor")
func parallelCLIProcessesDrainLargeOutputs() async throws {
    let expected = String(repeating: "x", count: 64 * 1024)
    try await withThrowingTaskGroup(of: Data.self) { group in
        for _ in 0..<24 {
            group.addTask {
                try await CLIProcessExecution().run(
                    executable: URL(fileURLWithPath: "/usr/bin/printf"),
                    arguments: ["%s", expected], environment: [:],
                    limits: .init(timeout: 10, stdoutBytes: 128 * 1024)
                )
            }
        }
        var completed = 0
        for try await data in group {
            #expect(data.count == expected.utf8.count)
            completed += 1
        }
        #expect(completed == 24)
    }
}

@Test("Timeout and cancellation reap an identified single synthetic child, leaving no extra files")
func finiteCLIReapsSyntheticChild() async throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent("ws-child-test-" + UUID().uuidString)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: false)
    defer { try? FileManager.default.removeItem(at: dir) }
    for cancel in [false, true] {
        let marker = dir.appendingPathComponent(cancel ? "cancel.pid" : "timeout.pid")
        // The script is fixed; its sole argument is our temporary file, not interpolated code.
        // exec replaces the shell rather than creating a detached grandchild.
        let task = Task {
            try await CLIProcessExecution().run(executable: URL(fileURLWithPath: "/bin/sh"),
                arguments: ["-c", #"printf '%s' "$$" > "$1"; exec /bin/sleep 10"#, "fixture", marker.path], environment: [:],
                limits: .init(timeout: cancel ? 10 : 1))
        }
        let clock = ContinuousClock()
        let deadline = clock.now.advanced(by: .seconds(3))
        var childPID: Int32?
        while clock.now < deadline, childPID == nil {
            if let text = try? String(contentsOf: marker, encoding: .utf8) { childPID = Int32(text) }
            if childPID == nil { try await Task.sleep(for: .milliseconds(5)) }
        }
        guard let pid = childPID, pid > 1 else {
            task.cancel()
            _ = try? await task.value
            Issue.record("The fixture failed to identify its own child")
            return
        }
        if cancel { task.cancel() }
        do {
            _ = try await task.value
            Issue.record("Expected explicit termination")
        } catch is CancellationError {
            #expect(cancel)
        } catch CLIProcessExecution.Failure.timedOut {
            #expect(!cancel)
        }
        let status = kill(pid, 0)
        let code = errno
        #expect(status == -1 && code == ESRCH)
        try FileManager.default.removeItem(at: marker)
        #expect(try FileManager.default.contentsOfDirectory(atPath: dir.path).isEmpty)
    }
}

@Test("A rapid child exit can be observed repeatedly after termination")
func processExitReceiptReplays() async throws {
    // Includes both registration orders: once the first wait finishes, the
    // second and all other late observers must return without another exit.
    for _ in 0..<32 {
        let child = Process()
        child.executableURL = URL(fileURLWithPath: "/usr/bin/false")
        let exit = try ProcessIO.launch(child)
        async let first: Void = exit.wait()
        async let second: Void = exit.wait()
        _ = await (first, second)
        await exit.wait()
        #expect(child.terminationStatus == 1)
        #expect(!child.isRunning)
    }
}

@Test("A cancelled wait observes the same real exit as a noncancelled waiter")
func processExitReceiptWaitsDespiteTaskCancellation() async throws {
    let child = Process()
    child.executableURL = URL(fileURLWithPath: "/bin/cat")
    let input = Pipe()
    child.standardInput = input
    child.standardOutput = FileHandle.nullDevice
    let exit = try ProcessIO.launch(child)
    let waiter = Task { await exit.wait(); return child.terminationStatus }
    waiter.cancel()
    // EOF is a deterministic gate; this fixture has no grandchildren.
    try input.fileHandleForWriting.close()
    #expect(await waiter.value == 0)
    await exit.wait()
    #expect(!child.isRunning)
}

@Test("Launch failure does not fabricate a receipt or poison the next launch")
func processExitReceiptLaunchFailure() async throws {
    let missing = Process()
    missing.executableURL = FileManager.default.temporaryDirectory
        .appendingPathComponent("ws-missing-" + UUID().uuidString)
    do {
        _ = try ProcessIO.launch(missing)
        Issue.record("Missing fixture unexpectedly launched")
    } catch { #expect(!missing.isRunning) }
    let next = Process()
    next.executableURL = URL(fileURLWithPath: "/usr/bin/true")
    let exit = try ProcessIO.launch(next)
    await exit.wait()
    #expect(next.terminationStatus == 0)
}
