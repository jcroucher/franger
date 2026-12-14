import Darwin
import Foundation

/// Runs a trusted command on a pseudo-terminal so it can ask for a passphrase with its own prompts (docs/ssh/plan.md
/// §6.1): argument array, no shell, a fixed small environment, its own session (so it can't reach the terminal
/// Franger was started from), and a deadline.
///
/// The caller sees the output only to recognise prompts, and answers each one. Nothing is logged or kept: the
/// buffer is cleared after every answer, and the program turns echo off before it asks for a passphrase.
enum PTYProcess {
    enum Reply {
        case wait               // not a complete prompt yet
        case send([UInt8])      // answer (bytes, so the caller can wipe its copy)
        case abort(String)      // stop the program: unexpected prompt or answer
    }

    struct Result {
        let exitStatus: Int32?  // nil if it was stopped
        let abortReason: String?
        let timedOut: Bool
        let tail: String        // last bit of output, sanitised, for error messages
    }

    static func run(_ executable: String, _ arguments: [String], environment: [String: String], timeout: TimeInterval,
                    respond: (String) -> Reply) -> Result {
        var master: Int32 = -1, slave: Int32 = -1
        guard openpty(&master, &slave, nil, nil, nil) == 0 else {
            return Result(exitStatus: nil, abortReason: "Couldn't open a terminal for the command.", timedOut: false, tail: "")
        }
        defer { close(master) }

        var actions: posix_spawn_file_actions_t?
        posix_spawn_file_actions_init(&actions)
        defer { posix_spawn_file_actions_destroy(&actions) }
        for fd: Int32 in [0, 1, 2] { posix_spawn_file_actions_adddup2(&actions, slave, fd) }
        var attr: posix_spawnattr_t?
        posix_spawnattr_init(&attr)
        defer { posix_spawnattr_destroy(&attr) }
        // New session (no controlling terminal), only the three descriptors above, default signal handling.
        posix_spawnattr_setflags(&attr, Int16(POSIX_SPAWN_SETSID | POSIX_SPAWN_CLOEXEC_DEFAULT | POSIX_SPAWN_SETSIGDEF | POSIX_SPAWN_SETSIGMASK))
        var all = sigset_t(), none = sigset_t()
        sigfillset(&all); sigemptyset(&none)
        posix_spawnattr_setsigdefault(&attr, &all)
        posix_spawnattr_setsigmask(&attr, &none)

        let argv = ([executable] + arguments).map { strdup($0) } + [nil]
        let envp = environment.map { strdup("\($0.key)=\($0.value)") } + [nil]
        defer { (argv + envp).forEach { free($0) } }
        var pid: pid_t = 0
        let spawned = posix_spawn(&pid, executable, &actions, &attr, argv, envp)
        close(slave)
        guard spawned == 0 else {
            return Result(exitStatus: nil, abortReason: "Couldn't start \((executable as NSString).lastPathComponent).", timedOut: false, tail: "")
        }

        var buffer = [UInt8](), tail = [UInt8]()
        var abortReason: String?, timedOut = false
        let deadline = Date().addingTimeInterval(timeout)
        var status: Int32 = 0, exited = false
        var chunk = [UInt8](repeating: 0, count: 4096)

        while true {
            var pfd = pollfd(fd: master, events: Int16(POLLIN), revents: 0)
            let ready = poll(&pfd, 1, 100)
            if ready > 0 {
                let n = read(master, &chunk, chunk.count)
                if n > 0 {
                    buffer += chunk[0..<n]
                    tail = Array((tail + chunk[0..<n]).suffix(400))
                    if buffer.count > 64 << 10 { abortReason = "The command printed far more than expected."; break }
                    switch respond(String(decoding: buffer, as: UTF8.self)) {
                    case .wait: break
                    case .send(var bytes):
                        let written = bytes.withUnsafeBytes { write(master, $0.baseAddress, bytes.count) }
                        for i in bytes.indices { bytes[i] = 0 }
                        buffer.removeAll(keepingCapacity: false)
                        if written < 0 { abortReason = "Couldn't answer the command." }
                    case .abort(let why): abortReason = why
                    }
                    if abortReason != nil { break }
                    continue
                }
                // EOF or EIO: the program closed the terminal (usually because it exited).
            }
            if waitpid(pid, &status, WNOHANG) == pid { exited = true; break }
            if ready != 0 && pfd.revents & Int16(POLLHUP | POLLERR) != 0 {
                // Terminal closed but the process hasn't been reaped yet: wait briefly.
                usleep(20_000)
            }
            if Date() > deadline { timedOut = true; break }
        }
        for i in chunk.indices { chunk[i] = 0 }
        for i in buffer.indices { buffer[i] = 0 }
        if !exited {
            kill(pid, SIGKILL)
            waitpid(pid, &status, 0)
        }
        let code: Int32? = exited && (status & 0x7f) == 0 ? (status >> 8) & 0xff : nil
        let text = String(decoding: tail, as: UTF8.self)
        return Result(exitStatus: abortReason == nil && !timedOut ? code : nil, abortReason: abortReason, timedOut: timedOut,
                      tail: SSHInventory.display(text, limit: 300))
    }
}
