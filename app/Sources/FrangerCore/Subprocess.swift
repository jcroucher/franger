import Foundation

public struct CommandResult: Sendable {
    public let status: Int32
    public let stdout: String
    public let stderr: String
    public let timedOut: Bool
    public var truncated = false
}

/// Runs system tools safely: absolute executable path, explicit arguments, minimal environment,
/// no shell, no stdin, bounded runtime and output (PLAN §7).
public enum Subprocess {
    private final class Buffer: @unchecked Sendable { var data = Data() }

    public static let defaultEnvironment = ["PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LANG": "C", "LC_ALL": "C"]

    public static func run(_ executable: String, _ args: [String], timeout: TimeInterval = 10,
                           maxOutput: Int = 1 << 20, environment: [String: String] = defaultEnvironment,
                           currentDirectory: String? = nil) -> CommandResult {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: executable)
        process.arguments = args
        process.environment = environment
        if let currentDirectory { process.currentDirectoryURL = URL(fileURLWithPath: currentDirectory) }
        process.standardInput = FileHandle.nullDevice
        let outPipe = Pipe(), errPipe = Pipe()
        process.standardOutput = outPipe
        process.standardError = errPipe
        do { try process.run() } catch {
            return CommandResult(status: -1, stdout: "", stderr: "\(error)", timedOut: false)
        }
        let out = Buffer(), err = Buffer()
        let group = DispatchGroup()
        for (pipe, buf) in [(outPipe, out), (errPipe, err)] {
            group.enter()
            DispatchQueue.global().async {
                buf.data = pipe.fileHandleForReading.readDataToEndOfFile()
                group.leave()
            }
        }
        let deadline = Date().addingTimeInterval(timeout)
        var timedOut = false
        while process.isRunning {
            if Date() > deadline { process.terminate(); timedOut = true; break }
            usleep(10_000)
        }
        _ = group.wait(timeout: .now() + 2)
        if process.isRunning { kill(process.processIdentifier, SIGKILL) }
        process.waitUntilExit()
        func text(_ d: Data) -> String { String(decoding: d.prefix(maxOutput), as: UTF8.self) }
        return CommandResult(status: process.terminationStatus, stdout: text(out.data), stderr: text(err.data),
                             timedOut: timedOut, truncated: out.data.count > maxOutput || err.data.count > maxOutput)
    }
}
