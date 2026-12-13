import Foundation

/// The line format between Franger's native Endpoint Security client (`franger-es`, root) and the monitor
/// (`frangerctl monitor --native-stdin`, the user). One JSON object per line: an event that passed the
/// client's pre-filter, or a health report. Like eslogger's output it carries paths and signing identity only,
/// never file contents or command-line arguments.
public enum NativeStream {
    public struct Line: Codable, Sendable {
        public var e: AccessEvent?
        public var h: Counters?
        public init(event: AccessEvent) { e = event }
        public init(counters: Counters) { h = counters }
    }

    /// Running totals from the client, sent every couple of seconds and when it stops.
    public struct Counters: Codable, Sendable, Equatable {
        public var startedAt = Date()
        public var events = 0                     // every message ES delivered
        public var byType: [String: Int] = [:]
        public var dropped = 0                    // gaps in ES sequence numbers
        public var truncatedPaths = 0
        public var forwarded = 0                  // passed the pre-filter
        public var mode = ""                      // RunMode raw value as the client sees it
        public var stopped: String?               // set on the last report: why the client stopped
        public init() {}
    }

    public static func encode(_ line: Line) -> Data {
        var d = (try? encoder.encode(line)) ?? Data()
        d.append(0x0A)
        return d
    }

    nonisolated(unsafe) static let encoder: JSONEncoder = {
        let e = JSONEncoder()
        e.dateEncodingStrategy = .millisecondsSince1970
        e.outputFormatting = .withoutEscapingSlashes
        return e
    }()
    nonisolated(unsafe) static let decoder: JSONDecoder = {
        let d = JSONDecoder()
        d.dateDecodingStrategy = .millisecondsSince1970
        return d
    }()
}

/// Reads the native client's lines from a file descriptor. Events were already filtered by the client, so this
/// only re-checks them with the user's full rule set.
public final class NativeStreamProvider: EventProvider {
    public let name = "endpoint-security"
    public private(set) var health = MonitorHealth()
    let fd: Int32
    let interest: (String) -> Bool
    public let lock: NSLock?
    static let maxLine = 1 << 20

    public init(fileDescriptor: Int32, interest: @escaping (String) -> Bool, lock: NSLock? = nil) {
        fd = fileDescriptor
        self.interest = interest
        self.lock = lock
        health.provider = MonitorHealth.nativeProvider
        health.schemaVersions = ["franger-es 1"]
    }

    public func touch() { health.updatedAt = Date() }

    public func markEnded(error: String?) {
        if health.state == .running { health.state = error == nil ? .stopped : .failed }
        if let error, health.lastError == nil { health.lastError = error }
        health.updatedAt = Date()
    }

    public func run(_ handle: (AccessEvent) -> Void) {
        let input = FileHandle(fileDescriptor: fd, closeOnDealloc: false)
        var buffer = Data()
        while true {
            let chunk = input.availableData
            if chunk.isEmpty { break }
            buffer.append(chunk)
            while let nl = buffer.firstIndex(of: 0x0A) {
                let line = buffer[buffer.startIndex..<nl]
                buffer.removeSubrange(buffer.startIndex...nl)
                consume(line, handle)
            }
            if buffer.count > Self.maxLine {
                lock?.lock(); health.oversizeLines += 1; lock?.unlock()
                buffer.removeAll()
            }
        }
    }

    func consume(_ line: Data, _ handle: (AccessEvent) -> Void) {
        lock?.lock()
        defer { lock?.unlock() }
        guard !line.isEmpty else { return }
        guard let l = try? NativeStream.decoder.decode(NativeStream.Line.self, from: line) else {
            health.parseFailures += 1
            return
        }
        if let c = l.h { apply(c) }
        if let e = l.e {
            health.lastEventAt = e.time
            health.fullParses += 1
            if e.kind == .exec || e.kind == .fork || e.kind == .create || e.paths.contains(where: { interest($0.path) }) { handle(e) }
        }
    }

    func apply(_ c: NativeStream.Counters) {
        health.startedAt = c.startedAt
        health.lines = c.events
        health.byType = c.byType
        health.droppedGlobal = c.dropped
        health.truncatedPaths = c.truncatedPaths
        if let why = c.stopped {
            health.state = why == "stopped" ? .stopped : .failed
            health.lastError = why == "stopped" ? nil : why
        }
    }
}
