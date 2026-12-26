import Foundation

enum WireScopeCLIError: LocalizedError {
    case executableNotFound
    case launchFailed(String)
    case commandFailed(code: Int32, message: String)
    case invalidOutput(String)

    var errorDescription: String? {
        switch self {
        case .executableNotFound:
            "The bundled WireScope engine was not found. Enable Developer override to use an external engine."
        case .launchFailed(let message):
            "Could not launch WireScope: \(message)"
        case .commandFailed(let code, let message):
            "WireScope exited with code \(code): \(message)"
        case .invalidOutput(let message):
            "WireScope returned invalid data: \(message)"
        }
    }
}

struct WireScopeCLI: Sendable {
    struct ExecutableFileStatus: Equatable, Sendable {
        let isDirectory: Bool
        let isExecutable: Bool
    }

    func run(_ arguments: [String], accepting acceptedExitCodes: Set<Int32> = [0]) async throws -> Data {
        let executable = try Self.resolveExecutable()
        return try await CLIProcessExecution().run(
            executable: executable,
            arguments: arguments,
            environment: ProcessInfo.processInfo.environment.merging([
                "LANG": "C", "LC_ALL": "C", "PYTHONUNBUFFERED": "1"
            ]) { _, new in new },
            accepting: acceptedExitCodes
        )
    }

    func decode<T: Decodable & Sendable>(
        _ type: T.Type,
        arguments: [String],
        accepting acceptedExitCodes: Set<Int32> = [0]
    ) async throws -> T {
        let data = try await run(arguments, accepting: acceptedExitCodes)
        do {
            return try JSONDecoder().decode(type, from: data)
        } catch {
            throw WireScopeCLIError.invalidOutput(error.localizedDescription)
        }
    }

    func decodeAndPretty<T: Decodable & Sendable>(
        _ type: T.Type,
        arguments: [String],
        accepting acceptedExitCodes: Set<Int32> = [0]
    ) async throws -> (value: T, pretty: String) {
        let data = try await run(arguments, accepting: acceptedExitCodes)
        do {
            let value = try JSONDecoder().decode(type, from: data)
            let object = try JSONSerialization.jsonObject(with: data)
            guard JSONSerialization.isValidJSONObject(object),
                  let prettyData = try? JSONSerialization.data(withJSONObject: object, options: [.prettyPrinted, .sortedKeys]),
                  let pretty = String(data: prettyData, encoding: .utf8) else {
                throw WireScopeCLIError.invalidOutput("Expected a JSON object")
            }
            return (value, pretty)
        } catch let error as WireScopeCLIError {
            throw error
        } catch {
            throw WireScopeCLIError.invalidOutput(error.localizedDescription)
        }
    }

    func prettyJSON(arguments: [String]) async throws -> String {
        let data = try await run(arguments)
        guard let object = try? JSONSerialization.jsonObject(with: data),
              let pretty = try? JSONSerialization.data(withJSONObject: object, options: [.prettyPrinted, .sortedKeys]),
              let text = String(data: pretty, encoding: .utf8) else {
            throw WireScopeCLIError.invalidOutput("Expected a JSON object")
        }
        return text
    }

    static func resolveExecutable(allowDeveloperOverride: Bool = true) throws -> URL {
        let manager = FileManager.default
        let configured = allowDeveloperOverride ? (UserDefaults.standard.string(forKey: "cliPath") ?? "") : ""
        let candidates = executableCandidates(
            resourceURL: Bundle.main.resourceURL,
            bundleURL: Bundle.main.bundleURL,
            currentDirectoryURL: URL(fileURLWithPath: manager.currentDirectoryPath, isDirectory: true),
            configuredPath: configured,
            allowExternalEngine: allowDeveloperOverride && UserDefaults.standard.bool(forKey: "allowExternalEngine")
        )
        let match = firstExecutableFile(in: candidates) { candidate in
            var isDirectory = ObjCBool(false)
            guard manager.fileExists(atPath: candidate.path, isDirectory: &isDirectory) else { return nil }
            return ExecutableFileStatus(
                isDirectory: isDirectory.boolValue,
                isExecutable: manager.isExecutableFile(atPath: candidate.path)
            )
        }
        if let match {
            return match
        }
        throw WireScopeCLIError.executableNotFound
    }

    static func executableCandidates(
        resourceURL: URL?,
        bundleURL: URL,
        currentDirectoryURL: URL,
        configuredPath: String,
        allowExternalEngine: Bool
    ) -> [URL] {
        var candidates: [URL] = []
        if let resourceURL {
            candidates.append(resourceURL.appendingPathComponent("wirescope-engine/wirescope-engine"))
            candidates.append(resourceURL.appendingPathComponent("wirescope-engine"))
            candidates.append(resourceURL.appendingPathComponent("wirescope"))
        }

        guard allowExternalEngine else { return candidates }

        let configuredPath = configuredPath.trimmingCharacters(in: .whitespacesAndNewlines)
        if !configuredPath.isEmpty {
            candidates.append(URL(fileURLWithPath: configuredPath))
        }
        let repositoryFromBundle = bundleURL
            .deletingLastPathComponent()
            .deletingLastPathComponent()
        candidates.append(repositoryFromBundle.appendingPathComponent("bin/wirescope"))
        candidates.append(currentDirectoryURL.appendingPathComponent("bin/wirescope"))
        candidates.append(URL(fileURLWithPath: "/opt/homebrew/bin/wirescope"))
        candidates.append(URL(fileURLWithPath: "/usr/local/bin/wirescope"))
        return candidates
    }

    static func firstExecutableFile(
        in candidates: [URL],
        status: (URL) -> ExecutableFileStatus?
    ) -> URL? {
        candidates.first { candidate in
            guard let status = status(candidate) else { return false }
            return !status.isDirectory && status.isExecutable
        }
    }
}
