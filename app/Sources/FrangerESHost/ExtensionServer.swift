import CryptoKit
import Foundation
import FrangerES
import FrangerMonitor
import os

/// The system extension (full mode): macOS starts it as root and keeps it running. It serves
/// ExtensionLink.machService to Franger's own signed app and frangerctl only, and streams each subscriber the
/// pre-filtered events that concern them. It holds no keys, writes nothing to disk and has no UI.
///
/// Locking: `lock` guards the subscriber table and is only ever taken on its own (never while calling into the
/// Endpoint Security client), because the client calls `interesting` and `route` while holding its own lock.
/// Starting and stopping the client happens on `control`, outside `lock`.
final class ExtensionServer: NSObject, NSXPCListenerDelegate, @unchecked Sendable {
    final class Subscriber: @unchecked Sendable {
        let subscription: ExtensionSubscription
        let rules: RuleSet
        let sink: FrangerExtensionSink
        var buffer = Data()
        var inFlight = false
        var dropped = 0

        init(_ s: ExtensionSubscription, sink: FrangerExtensionSink) {
            subscription = s
            rules = s.rules
            self.sink = sink
        }
    }

    static let maxPerUser = 4
    static let maxTotal = 32
    let listener = NSXPCListener(machServiceName: ExtensionLink.machService)
    let client = NativeClient()
    /// For ExtensionRouting.hiddenProgram. Held only in memory; a new one each time macOS starts the extension.
    let pathKey = SymmetricKey(size: .bits256)
    let mode: RunMode
    private let lock = NSLock()
    private var subscribers: [ObjectIdentifier: Subscriber] = [:]
    private let control = DispatchQueue(label: "franger-es.control")
    private let out = DispatchQueue(label: "franger-es.out")
    private var running = false
    private var timers: [DispatchSourceTimer] = []

    init(mode: RunMode) {
        self.mode = mode
        super.init()
        listener.delegate = self
    }

    func run() -> Never {
        listener.resume()
        // Batches go out every 0.2 s; health every 2 s.
        for (interval, health) in [(0.2, false), (2.0, true)] {
            let t = DispatchSource.makeTimerSource(queue: out)
            t.schedule(deadline: .now() + interval, repeating: interval)
            t.setEventHandler { [weak self] in
                guard let self else { return }
                if health { self.queueHealth() }
                self.flush()
            }
            t.resume()
            timers.append(t)
        }
        log("running (\(mode.title.lowercased())); waiting for Franger to connect")
        dispatchMain()
    }

    // MARK: connections

    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection c: NSXPCConnection) -> Bool {
        // Messages from anything but Franger's own signed app or frangerctl are refused by XPC itself.
        c.setCodeSigningRequirement(ExtensionLink.clientRequirement)
        c.exportedInterface = NSXPCInterface(with: FrangerExtensionService.self)
        c.remoteObjectInterface = NSXPCInterface(with: FrangerExtensionSink.self)
        c.exportedObject = Session(server: self, connection: c)
        let id = ObjectIdentifier(c)
        c.invalidationHandler = { [weak self] in self?.remove(id) }
        c.interruptionHandler = { [weak self] in self?.remove(id) }
        c.resume()
        return true
    }

    final class Session: NSObject, FrangerExtensionService, @unchecked Sendable {
        weak var server: ExtensionServer?
        weak var connection: NSXPCConnection?

        init(server: ExtensionServer, connection: NSXPCConnection) {
            self.server = server
            self.connection = connection
        }

        func subscribe(home: String, data: String?, watch: [String], reply: @escaping @Sendable (String?, [String]) -> Void) {
            guard let server, let connection else { return reply("The connection closed.", []) }
            server.subscribe(connection, home: home, data: data, watch: watch, reply: reply)
        }
    }

    func subscribe(_ c: NSXPCConnection, home: String, data: String?, watch: [String], reply: @escaping @Sendable (String?, [String]) -> Void) {
        let uid = c.effectiveUserIdentifier
        let s: ExtensionSubscription
        do {
            s = try ExtensionSubscription.validate(uid: uid, home: home, data: data, watch: watch,
                                                   userHome: Self.home(of:), owner: Self.owner(of:))
        } catch {
            log("refused a subscription from uid \(uid): \(error)")
            return reply("\(error)", [])
        }
        guard let sink = c.remoteObjectProxyWithErrorHandler({ [weak self] _ in self?.remove(ObjectIdentifier(c)) }) as? FrangerExtensionSink else {
            return reply("The connection closed.", [])
        }
        let id = ObjectIdentifier(c)
        control.async { [self] in
            if !running {
                let status = client.start(mode: mode, interest: { [weak self] in self?.interesting($0) ?? false }) { [weak self] e, users in
                    self?.route(e, users)
                }
                guard status == .available else {
                    log("couldn't start Endpoint Security: \(status.code)")
                    return reply(status.explanation, s.ignored)
                }
                running = true
            }
            lock.lock()
            // Each subscriber may hold up to maxBuffered; a few per account is plenty (the app's monitor, a terminal).
            let theirs = subscribers.filter { $0.key != id && $0.value.subscription.uid == uid }.count
            guard theirs < Self.maxPerUser, subscribers.count < Self.maxTotal else {
                lock.unlock()
                return reply("Too many Franger monitors are connected already; stop one first.", s.ignored)
            }
            subscribers[id] = Subscriber(s, sink: sink)
            lock.unlock()
            log("streaming to uid \(uid)")
            reply(nil, s.ignored)
        }
    }

    func remove(_ id: ObjectIdentifier) {
        control.async { [self] in
            lock.lock()
            let removed = subscribers.removeValue(forKey: id) != nil
            let empty = subscribers.isEmpty
            lock.unlock()
            if removed, empty, running {
                // Nobody is listening: stop watching until someone subscribes again.
                client.stop()
                running = false
                log("no subscribers; Endpoint Security client stopped")
            }
        }
    }

    // MARK: events (Endpoint Security's queue)

    func interesting(_ path: String) -> Bool {
        lock.lock(); defer { lock.unlock() }
        return subscribers.values.contains { $0.rules.isInteresting(path) }
    }

    /// No file system calls here: owners come from the message (ProcessUsers.owners).
    func route(_ e: AccessEvent, _ users: ProcessUsers) {
        lock.lock(); defer { lock.unlock() }
        var encoded: [AccessEvent: Data] = [:] // usually one shape for everyone
        for sub in subscribers.values {
            guard let out = ExtensionRouting.deliver(e, euid: users.euid, ruid: users.ruid, owners: users.owners,
                                                     to: sub.subscription, rules: sub.rules, key: pathKey) else { continue }
            let line = encoded[out] ?? NativeStream.encode(.init(event: out))
            encoded[out] = line
            if sub.buffer.count + line.count > ExtensionLink.maxBuffered { sub.dropped += 1 } else { sub.buffer.append(line) }
        }
    }

    // MARK: delivery (`out`)

    func queueHealth() {
        let counters = client.snapshot() // the client's lock, taken before ours, never inside it
        lock.lock(); defer { lock.unlock() }
        for sub in subscribers.values {
            var c = counters
            c.dropped += sub.dropped // events this subscriber missed because it fell behind
            sub.buffer.append(NativeStream.encode(.init(counters: c)))
        }
    }

    /// One batch in flight per subscriber; the rest waits in its buffer (up to maxBuffered).
    func flush() {
        lock.lock()
        var sends: [(Subscriber, Data)] = []
        for sub in subscribers.values where !sub.inFlight && !sub.buffer.isEmpty {
            sub.inFlight = true
            sends.append((sub, sub.buffer))
            sub.buffer = Data()
        }
        lock.unlock()
        for (sub, data) in sends {
            sub.sink.receive(data) { [weak self] in
                guard let self else { return }
                self.lock.lock()
                sub.inFlight = false
                self.lock.unlock()
            }
        }
    }

    // MARK: accounts

    static func home(of uid: uid_t) -> String? {
        var pw = passwd()
        var result: UnsafeMutablePointer<passwd>?
        var buf = [CChar](repeating: 0, count: 16384)
        guard getpwuid_r(uid, &pw, &buf, buf.count, &result) == 0, result != nil, let dir = pw.pw_dir else { return nil }
        return String(cString: dir)
    }

    static func owner(of path: String) -> uid_t? {
        var st = stat()
        return lstat(path, &st) == 0 ? st.st_uid : nil
    }

    /// To the unified log (Console, or `log stream --predicate 'subsystem == "com.shincro.franger.es"'`). Never paths.
    func log(_ s: String) { logger.log("\(s, privacy: .public)") }
    let logger = Logger(subsystem: ExtensionLink.extensionID, category: "extension")
}
