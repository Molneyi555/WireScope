import Foundation

/// Pipe reads are blocking; process exit is delivered by Foundation's termination
/// callback. Never park a utility worker in a process run loop to wait for exit.
enum ProcessIO {
    static func readTail(_ handle: FileHandle, maximumBytes: Int = 64 * 1024) async throws -> Data {
        defer { try? handle.close() }
        var tail = Data()
        while let chunk = try await read(handle, upToCount: 16 * 1024), !chunk.isEmpty {
            tail.append(chunk)
            if tail.count > maximumBytes { tail.removeFirst(tail.count - maximumBytes) }
        }
        return tail
    }

    static func read(_ handle: FileHandle, upToCount count: Int) async throws -> Data? {
        try await withCheckedThrowingContinuation { continuation in
            DispatchQueue.global(qos: .utility).async {
                continuation.resume(with: Result { try handle.read(upToCount: count) })
            }
        }
    }

    /// A replayable exit notification. The child is not retained by this receipt.
    /// Cancelling a waiter must not skip reaping or permit premature status access.
    struct ExitReceipt: Sendable {
        fileprivate let group: DispatchGroup

        func wait() async {
            await withCheckedContinuation { continuation in
                group.notify(queue: .global(qos: .utility)) {
                    continuation.resume()
                }
            }
        }
    }

    /// Register before launch: a short-lived child can exit before run() returns
    /// or before either pipe reader has been scheduled.
    static func launch(_ child: Process) throws -> ExitReceipt {
        let group = DispatchGroup()
        group.enter()
        child.terminationHandler = { _ in group.leave() }
        do {
            try child.run()
        } catch {
            child.terminationHandler = nil
            group.leave()
            throw error
        }
        return ExitReceipt(group: group)
    }
}
