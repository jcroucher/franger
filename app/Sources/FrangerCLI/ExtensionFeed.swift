import Foundation
import FrangerMonitor

/// `frangerctl monitor --native`: subscribes to Franger's system extension over XPC and hands the monitor a pipe
/// carrying the same native stream `franger-es stream` writes, so everything after that is unchanged.
///
/// XPC checks that the other side is Franger's extension signed by CCFuse (ExtensionLink.extensionRequirement);
/// the extension checks this frangerctl the same way, and that the home folder is ours.
final class ExtensionFeed: NSObject, FrangerExtensionSink, @unchecked Sendable {
    private let fd: Int32
    private let lock = NSLock()
    private var closed = false
    nonisolated(unsafe) static var current: (ExtensionFeed, NSXPCConnection)? // kept alive for the process's life

    init(writing fd: Int32) { self.fd = fd }

    /// Returns the read end of the pipe. Errors that come later (the extension refusing, or going away) arrive on
    /// the stream as a final health line, so the monitor records why it stopped.
    static func connect(home: String, data: String, watch: [String]) throws -> Int32 {
        var ends: [Int32] = [0, 0]
        guard pipe(&ends) == 0 else { throw CLIError("couldn't create a pipe: \(String(cString: strerror(errno)))") }
        _ = fcntl(ends[0], F_SETFD, FD_CLOEXEC)
        _ = fcntl(ends[1], F_SETFD, FD_CLOEXEC)
        let feed = ExtensionFeed(writing: ends[1])
        let c = NSXPCConnection(machServiceName: ExtensionLink.machService, options: .privileged)
        c.setCodeSigningRequirement(ExtensionLink.extensionRequirement)
        c.remoteObjectInterface = NSXPCInterface(with: FrangerExtensionService.self)
        c.exportedInterface = NSXPCInterface(with: FrangerExtensionSink.self)
        c.exportedObject = feed
        let gone = "Franger's Endpoint Security extension isn't running, or isn't the one Franger installed. Open Franger › Live Monitor to install or allow it."
        c.invalidationHandler = { [weak feed] in feed?.finish(gone) }
        c.interruptionHandler = { [weak feed] in feed?.finish("Franger's Endpoint Security extension stopped (macOS may be updating it).") }
        c.resume()
        current = (feed, c)
        let service = c.remoteObjectProxyWithErrorHandler { [weak feed] error in
            feed?.finish(gone + " (\(error.localizedDescription))")
        } as? FrangerExtensionService
        guard let service else { feed.finish(gone); return ends[0] }
        service.subscribe(home: home, data: data, watch: watch) { [weak feed] error, ignored in
            for p in ignored {
                FileHandle.standardError.write(Data("frangerctl monitor: the extension won't watch \(p): it isn't in your home folder or yours.\n".utf8))
            }
            if let error { feed?.finish(error) }
        }
        return ends[0]
    }

    func receive(_ lines: Data, reply: @escaping @Sendable () -> Void) {
        defer { reply() } // after writing: a slow monitor slows the extension's sends, which then buffers and counts drops
        lock.lock(); defer { lock.unlock() }
        guard !closed else { return }
        if !writeAll(lines) { closeLocked() }
    }

    /// Ends the stream with a health line saying why, so the monitor records it as failed rather than stopped.
    func finish(_ why: String) {
        lock.lock(); defer { lock.unlock() }
        guard !closed else { return }
        var c = NativeStream.Counters()
        c.stopped = why
        _ = writeAll(NativeStream.encode(.init(counters: c)))
        closeLocked()
    }

    private func closeLocked() {
        closed = true
        close(fd)
    }

    private func writeAll(_ d: Data) -> Bool {
        d.withUnsafeBytes { buf -> Bool in
            var off = 0
            while off < buf.count {
                let n = Darwin.write(fd, buf.baseAddress! + off, buf.count - off)
                if n < 0 { if errno == EINTR { continue }; return false }
                off += n
            }
            return true
        }
    }
}
