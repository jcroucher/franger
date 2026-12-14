import Darwin
import Foundation
import FrangerCore

/// The agent's UNIX socket: in a folder only the user can open (700), the socket itself 600. Connections from
/// another user are closed at once. Messages are length-prefixed and capped at 256 KB; a partial message must
/// complete within 10 seconds, and an idle connection is closed after 10 minutes. At most 16 connections.
public final class AgentServer: @unchecked Sendable {
    public let socketPath: String
    let agent: SigningAgent
    private var listenFD: Int32 = -1
    private let lock = NSLock()
    private var active = 0
    private var stopped = false
    static let maxConnections = 16
    static let maxMessage = 256 << 10

    public init(socketPath: String, agent: SigningAgent) {
        self.socketPath = socketPath
        self.agent = agent
    }

    public static var defaultSocketPath: String { HistoryStore.defaultDirectory + "/agent/ssh-agent.sock" }

    public func start() throws {
        let dir = (socketPath as NSString).deletingLastPathComponent
        var st = stat()
        if lstat(dir, &st) != 0 {
            try FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        }
        guard lstat(dir, &st) == 0, st.st_mode & S_IFMT == S_IFDIR, st.st_uid == getuid() else { throw AgentError("The agent folder isn't a folder of yours.") }
        chmod(dir, 0o700)
        if lstat(socketPath, &st) == 0 {
            // A leftover socket of ours from a previous run is removed; anything else is left alone.
            guard st.st_mode & S_IFMT == S_IFSOCK, st.st_uid == getuid() else { throw AgentError("Something else is at the agent's socket path.") }
            if case .success = SSHInventory.listIdentities(socket: socketPath, timeout: 0.5) { throw AgentError("Another agent is already running there.") }
            unlink(socketPath)
        }
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw AgentError("Couldn't open a socket.") }
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let bytes = Array(socketPath.utf8)
        guard bytes.count < MemoryLayout.size(ofValue: addr.sun_path) else { close(fd); throw AgentError("The socket path is too long.") }
        withUnsafeMutableBytes(of: &addr.sun_path) { buf in for (i, b) in bytes.enumerated() { buf[i] = b } }
        let old = umask(0o177)
        let bound = withUnsafePointer(to: &addr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) } }
        umask(old)
        guard bound == 0, chmod(socketPath, 0o600) == 0, listen(fd, 16) == 0 else { close(fd); throw AgentError("Couldn't listen on the socket.") }
        lock.withLock { listenFD = fd; stopped = false }
        let thread = Thread { [weak self] in self?.acceptLoop(fd) }
        thread.name = "franger-agent-accept"
        thread.start()
    }

    public func stop() {
        let fd: Int32 = lock.withLock { stopped = true; let f = listenFD; listenFD = -1; return f }
        if fd >= 0 { shutdown(fd, SHUT_RDWR); close(fd) }
        var st = stat()
        if lstat(socketPath, &st) == 0, st.st_mode & S_IFMT == S_IFSOCK, st.st_uid == getuid() { unlink(socketPath) }
    }

    public var isRunning: Bool { lock.withLock { listenFD >= 0 && !stopped } }

    private func acceptLoop(_ fd: Int32) {
        while true {
            let c = accept(fd, nil, nil)
            if c < 0 {
                if errno == EINTR { continue }
                return  // closed by stop()
            }
            var one: Int32 = 1
            setsockopt(c, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
            guard let peer = PeerIdentity.of(socket: c), peer.uid == getuid() else { close(c); continue }
            let admitted: Bool = lock.withLock {
                guard active < Self.maxConnections, !stopped else { return false }
                active += 1
                return true
            }
            guard admitted else { close(c); continue }
            let t = Thread { [weak self] in
                self?.serve(c, peer: peer)
                close(c)
                self?.lock.withLock { self?.active -= 1 }
            }
            t.name = "franger-agent-conn"
            t.start()
        }
    }

    private func serve(_ fd: Int32, peer: PeerIdentity) {
        let connection = SigningAgent.Connection(peer: peer)
        while !lock.withLock({ stopped }) {
            guard let header = read(fd, 4, firstByteTimeout: 600), header.count == 4 else { return }
            let n = Int(header[0]) << 24 | Int(header[1]) << 16 | Int(header[2]) << 8 | Int(header[3])
            guard n >= 1, n <= Self.maxMessage, let body = read(fd, n, firstByteTimeout: 10) else { return }
            let reply = Wire.encode(agent.handle(body, connection: connection))
            var sent = 0
            while sent < reply.count {
                let w = reply.withUnsafeBytes { Darwin.write(fd, $0.baseAddress! + sent, reply.count - sent) }
                guard w > 0 else { return }
                sent += w
            }
        }
    }

    /// Reads exactly n bytes: the first within `firstByteTimeout`, the rest within 10 seconds.
    private func read(_ fd: Int32, _ n: Int, firstByteTimeout: Int) -> [UInt8]? {
        var out = [UInt8](repeating: 0, count: n), got = 0
        var deadline = Date().addingTimeInterval(TimeInterval(firstByteTimeout))
        while got < n {
            let left = deadline.timeIntervalSinceNow
            guard left > 0 else { return nil }
            var p = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
            let r = poll(&p, 1, Int32(min(left, 1) * 1000))
            if r == 0 { if lock.withLock({ stopped }) { return nil }; continue }
            guard r > 0 else { return nil }
            let total = n
            let k = out.withUnsafeMutableBytes { Darwin.read(fd, $0.baseAddress! + got, total - got) }
            guard k > 0 else { return nil }
            if got == 0 { deadline = Date().addingTimeInterval(10) }
            got += k
        }
        return out
    }
}
