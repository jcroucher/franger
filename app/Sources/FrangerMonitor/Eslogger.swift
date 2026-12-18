import Foundation

/// Monitoring health and coverage, shown prominently in the app (PLAN §5.5: "show monitoring health and
/// coverage gaps"). Counters only; no paths or process details.
public struct MonitorHealth: Sendable, Codable, Hashable {
    public enum State: String, Sendable, Codable { case running, stopped, failed }

    public var provider = "eslogger"
    public var state = State.running
    public var startedAt = Date()
    public var updatedAt = Date()
    public var lastEventAt: Date?
    public var lastError: String?

    public var lines = 0
    public var parseFailures = 0
    public var oversizeLines = 0
    public var byType: [String: Int] = [:]
    public var unknownShape: [String: Int] = [:]   // event types whose JSON didn't have the fields we expect
    public var droppedByType: [String: Int] = [:]  // from seq_num gaps
    public var droppedGlobal = 0                    // from global_seq_num gaps
    public var schemaVersions: [String] = []        // e.g. "schema 1 / version 11"
    public var truncatedPaths = 0
    public var ownEvents = 0
    public var execWithArguments = 0                // counted, never stored
    public var fullParses = 0                       // lines decoded completely (the rest were skipped cheaply)
    public var sensitive = 0
    public var repeatsSuppressed = 0
    public var incidents = 0

    public init() {}

    /// Versions the parser was checked against in a live run (docs/m0/eslogger.md).
    public static let verifiedSchemas: Set<String> = ["schema 1 / version 11", "franger-es 1"]
    /// `provider` value for Franger's own Endpoint Security client.
    public static let nativeProvider = "endpoint-security"
    public var isNative: Bool { provider == Self.nativeProvider }
    /// Event shapes seen in a live run; the rest are parsed from the ES headers' field names and unverified.
    /// M4 live run (2026-12-12): clone (ditto), rename (mv), create and unlink parsed with no unknown shapes.
    /// copyfile was subscribed but never fired.
    public static let verifiedKinds: Set<EventKind> = [.open, .exec, .close, .create, .rename, .unlink, .clone]

    public var dropped: Int { droppedGlobal + droppedByType.values.reduce(0, +) }
    public var schemaDrift: [String] { schemaVersions.filter { !Self.verifiedSchemas.contains($0) } }

    public var eventsPerSecond: Double {
        let span = (lastEventAt ?? updatedAt).timeIntervalSince(startedAt)
        return span > 0 ? Double(lines) / span : 0
    }

    /// No update for a while while "running": the monitor process died without saying so.
    public func isStale(now: Date = Date(), after: TimeInterval = 20) -> Bool {
        state == .running && now.timeIntervalSince(updatedAt) > after
    }
}

/// Parses eslogger's newline-delimited JSON (`eslogger ... --format json`).
///
/// eslogger has no path filter, so it serialises every open on the system (M0: ~8,800 events/s). Most lines
/// are opens of files nobody cares about, so for `open` and `close` the parser first pulls the `"path"`
/// strings and sequence numbers out of the raw bytes, and decodes the full JSON only if a path is
/// interesting. Every 1,000th line is decoded anyway so schema and shape drift still show up.
public final class EsloggerParser {
    public internal(set) var health = MonitorHealth()
    let interest: (String) -> Bool
    let ownPid: Int
    let sampleEvery: Int
    var lastSeq: [String: Int] = [:]
    var lastGlobalSeq: Int?
    var schemas: Set<String> = []

    public init(interest: @escaping (String) -> Bool, ownPid: Int = Int(getpid()), sampleEvery: Int = 1000) {
        self.interest = interest
        self.ownPid = ownPid
        self.sampleEvery = sampleEvery
    }

    public func markEnded(error: String? = nil) {
        health.state = error == nil ? .stopped : .failed
        if let error { health.lastError = error }
        health.updatedAt = Date()
    }

    public func touch() { health.updatedAt = Date() }

    /// One line (without the newline). Returns an event when the line was decoded and is relevant
    /// (any path is interesting, or it is an exec, which the engine uses to know process names).
    public func consume(_ line: UnsafeRawBufferPointer) -> AccessEvent? {
        health.lines += 1
        health.lastEventAt = Date()
        let bytes = line.bindMemory(to: UInt8.self)
        guard let (type, eventStart) = Self.eventType(bytes) else {
            health.parseFailures += 1
            return nil
        }
        health.byType[type, default: 0] += 1
        trackSequence(type: type, Self.int(after: Self.seqKey, in: bytes), Self.int(after: Self.globalSeqKey, in: bytes))

        let sampled = health.lines % sampleEvery == 0
        if (type == "open" || type == "close") && !sampled {
            guard bytes.last == UInt8(ascii: "}") else { // cut-off line: not worth a full decode to say so
                health.parseFailures += 1
                return nil
            }
            // Only the event body's paths decide relevance (the process block's executable path doesn't), so skip
            // the process block when it comes first, as it does in eslogger's output.
            switch Self.paths(UnsafeBufferPointer(rebasing: bytes[eventStart...])) {
            // No path at all in an open/close is odd: decode fully, which counts it as an unknown shape.
            case .some(let paths) where !paths.isEmpty && !paths.contains(where: interest): return nil
            default: break // interesting, or escapes we don't decode by hand: fall through to the full parse
            }
        }
        return fullParse(Data(line), type: type)
    }

    // MARK: - Full decode

    func fullParse(_ data: Data, type: String) -> AccessEvent? {
        health.fullParses += 1
        guard let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              let event = obj["event"] as? [String: Any], let body = event[type] as? [String: Any] else {
            health.parseFailures += 1
            return nil
        }
        if let s = Self.number(obj["schema_version"]) {
            let v = "schema \(s) / version \(Self.number(obj["version"]).map(String.init) ?? "?")"
            if schemas.insert(v).inserted { health.schemaVersions = schemas.sorted() }
        }
        guard let kind = EventKind(rawValue: type) else { return nil } // a type we didn't ask for
        guard let process = Self.process(obj["process"] as? [String: Any]) else {
            health.unknownShape[type, default: 0] += 1
            return nil
        }
        if process.pid == ownPid { health.ownEvents += 1; return nil }

        var paths: [EventPath] = []
        var write = false
        func file(_ v: Any?) -> String? {
            guard let f = v as? [String: Any], let p = f["path"] as? String else { return nil }
            if (f["path_truncated"] as? Bool) == true { health.truncatedPaths += 1 }
            return p
        }
        /// `destination` of create/rename: an existing file, or a directory plus a new name.
        func destination(_ v: Any?) -> String? {
            guard let d = v as? [String: Any] else { return nil }
            if let p = file(d["existing_file"]) { return p }
            if let n = d["new_path"] as? [String: Any], let dir = file(n["dir"]), let name = n["filename"] as? String {
                return dir + "/" + name
            }
            return nil
        }
        var behaviour: Behaviour?
        var cwd: String?
        var childPid: Int?
        var agent: String?
        var loginShell = false
        switch kind {
        case .open:
            if let p = file(body["file"]) { paths = [EventPath(role: .file, path: p)] }
            // ES open.fflag holds kernel FFLAGs (FREAD=0x1, FWRITE=0x2), not O_* flags.
            write = ((Self.number(body["fflag"]) ?? 0) & 0x2) != 0
        case .close:
            if let p = file(body["target"]) { paths = [EventPath(role: .file, path: p)] }
            write = (body["modified"] as? Bool) == true
        case .exec:
            if let t = body["target"] as? [String: Any], let p = file(t["executable"]) { paths = [EventPath(role: .file, path: p)] }
            cwd = file(body["cwd"])
            // Arguments are classified here and dropped: only the behaviour label leaves this function.
            if let args = body["args"] as? [Any], !args.isEmpty {
                health.execWithArguments += 1
                if let exe = paths.first?.path {
                    let target = body["target"] as? [String: Any]
                    let signing = (target?["is_platform_binary"] as? Bool) == true ? target?["signing_id"] as? String : nil
                    if exe == "/bin/sh", let argv = args as? [String], argv.count == 3, argv[1] == "-c" {
                        // No substitutions, redirects, pipelines or extra shell commands.
                        loginShell = argv[2].wholeMatch(of: #/security find-generic-password -a "[A-Za-z0-9._-]+" -w -s "Claude Code-credentials"/#) != nil
                    }
                    behaviour = StealerRules.classify(executable: exe, signingID: signing, args: args.compactMap { $0 as? String })
                    agent = AgentRules.agent(executable: exe, args: args.compactMap { $0 as? String })
                }
            } else if let exe = paths.first?.path {
                agent = AgentRules.agent(executable: exe)
            }
        case .unlink:
            if let p = file(body["target"]) { paths = [EventPath(role: .file, path: p)] }
            write = true
        case .fork:
            if let child = body["child"] as? [String: Any], let c = Self.process(child) {
                paths = [EventPath(role: .file, path: c.executablePath)]
                childPid = c.pid
            }
        case .create:
            if let p = destination(body["destination"]) { paths = [EventPath(role: .destination, path: p)] }
            write = true
        case .rename:
            if let s = file(body["source"]) {
                paths = [EventPath(role: .source, path: s)]
                if let d = destination(body["destination"]) { paths.append(EventPath(role: .destination, path: d)) }
            }
            write = true
        case .clone:
            if let s = file(body["source"]) {
                paths = [EventPath(role: .source, path: s)]
                if let dir = file(body["target_dir"]), let name = body["target_name"] as? String {
                    paths.append(EventPath(role: .destination, path: dir + "/" + name))
                }
            }
            write = true
        case .copyfile:
            if let s = file(body["source"]) {
                paths = [EventPath(role: .source, path: s)]
                if let t = file(body["target_file"]) {
                    paths.append(EventPath(role: .destination, path: t))
                } else if let dir = file(body["target_dir"]), let name = body["target_name"] as? String {
                    paths.append(EventPath(role: .destination, path: dir + "/" + name))
                }
            }
            write = true
        }
        if paths.isEmpty {
            health.unknownShape[type, default: 0] += 1
            return nil
        }
        let time = (obj["time"] as? String).flatMap(Self.date) ?? Date()
        var e = AccessEvent(kind: kind, time: time, process: process, paths: paths, write: write, behaviour: behaviour, cwd: cwd, childPid: childPid, agent: agent)
        if loginShell { e.claudeLoginShell = true }
        // Creates go to the engine too (they are rare): `cp` copies with read + create + write, no clone event, so
        // "read a credential file, then create a file" is the only sign of that copy.
        return kind == .exec || kind == .fork || kind == .create || paths.contains(where: { interest($0.path) }) ? e : nil
    }

    static func process(_ p: [String: Any]?) -> ProcessIdentity? {
        guard let p, let exe = (p["executable"] as? [String: Any])?["path"] as? String,
              let pid = number((p["audit_token"] as? [String: Any])?["pid"]) else { return nil }
        let flags = number(p["codesigning_flags"])
        let cdhash = p["cdhash"] as? String
        let adhoc = flags.map { $0 & 0x2 != 0 || $0 & 0x1 == 0 } ?? (p["team_id"] is NSNull || p["team_id"] == nil)
        return ProcessIdentity(
            executablePath: exe,
            signingID: (p["signing_id"] as? String).flatMap { $0.isEmpty ? nil : $0 },
            teamID: (p["team_id"] as? String).flatMap { $0.isEmpty ? nil : $0 },
            platformBinary: (p["is_platform_binary"] as? Bool) ?? false,
            adhocSigned: adhoc && (p["is_platform_binary"] as? Bool) != true,
            cdhash: cdhash.flatMap { $0.isEmpty || $0.allSatisfy { $0 == "0" } ? nil : $0 },
            pid: pid,
            ppid: number(p["ppid"]),
            responsiblePid: number((p["responsible_audit_token"] as? [String: Any])?["pid"]))
    }

    static func number(_ v: Any?) -> Int? { (v as? NSNumber)?.intValue }

    /// eslogger times look like 2026-12-11T04:18:53.383008914Z.
    static func date(_ s: String) -> Date? {
        let parts = s.split(separator: ".", maxSplits: 1)
        let base = parts[0].hasSuffix("Z") ? String(parts[0]) : String(parts[0]) + "Z"
        guard let d = isoFormatter.date(from: base) else { return nil }
        guard parts.count == 2 else { return d }
        let digits = parts[1].prefix { $0.isNumber }
        guard !digits.isEmpty, let frac = Double("0." + digits) else { return d }
        return d.addingTimeInterval(frac)
    }

    nonisolated(unsafe) static let isoFormatter: ISO8601DateFormatter = {
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime]
        return f
    }()

    // MARK: - Sequence numbers (dropped events)

    func trackSequence(type: String, _ seq: Int?, _ global: Int?) {
        if let seq {
            if let last = lastSeq[type], seq > last + 1 { health.droppedByType[type, default: 0] += seq - last - 1 }
            lastSeq[type] = seq // a smaller number means eslogger restarted; start counting again
        }
        if let global {
            if let last = lastGlobalSeq, global > last + 1 { health.droppedGlobal += global - last - 1 }
            lastGlobalSeq = global
        }
    }

    // MARK: - Cheap byte scanning

    static let eventKey = Array(#""event""#.utf8)
    static let seqKey = Array(#""seq_num""#.utf8)
    static let globalSeqKey = Array(#""global_seq_num""#.utf8)
    static let pathKey = Array(#""path""#.utf8)

    static func find(_ needle: [UInt8], in b: UnsafeBufferPointer<UInt8>, from: Int = 0) -> Int? {
        guard let base = b.baseAddress, from < b.count else { return nil }
        return needle.withUnsafeBytes { n -> Int? in
            guard let hit = memmem(base + from, b.count - from, n.baseAddress, n.count) else { return nil }
            return base.distance(to: hit.assumingMemoryBound(to: UInt8.self))
        }
    }

    /// Index just past `"key"` followed by optional spaces, a colon, optional spaces and `opener`, or nil.
    static func value(after keyEnd: Int, in b: UnsafeBufferPointer<UInt8>, opener: UInt8?) -> Int? {
        var j = keyEnd
        func spaces() { while j < b.count, b[j] == 0x20 || b[j] == 0x09 { j += 1 } }
        spaces()
        guard j < b.count, b[j] == UInt8(ascii: ":") else { return nil }
        j += 1
        spaces()
        if let opener {
            guard j < b.count, b[j] == opener else { return nil }
            j += 1
        }
        return j
    }

    /// The event's type and the offset of its body, from `"event":{"<type>":`.
    static func eventType(_ b: UnsafeBufferPointer<UInt8>) -> (String, Int)? {
        var from = 0
        while let i = find(eventKey, in: b, from: from) {
            from = i + 1
            guard var j = value(after: i + eventKey.count, in: b, opener: UInt8(ascii: "{")) else { continue }
            while j < b.count, b[j] == 0x20 || b[j] == 0x09 { j += 1 }
            guard j < b.count, b[j] == UInt8(ascii: "\"") else { continue }
            let start = j + 1
            guard start < b.count, let q = memchr(b.baseAddress! + start, Int32(UInt8(ascii: "\"")), b.count - start) else { return nil }
            let end = b.baseAddress!.distance(to: q.assumingMemoryBound(to: UInt8.self))
            guard end > start, end - start < 40 else { return nil }
            return (String(decoding: UnsafeBufferPointer(rebasing: b[start..<end]), as: UTF8.self), end)
        }
        return nil
    }

    static func int(after key: [UInt8], in b: UnsafeBufferPointer<UInt8>) -> Int? {
        guard let i = find(key, in: b), var j = value(after: i + key.count, in: b, opener: nil) else { return nil }
        var n = 0, digits = 0
        while j < b.count, b[j] >= 48, b[j] <= 57, digits < 19 { n = n * 10 + Int(b[j] - 48); j += 1; digits += 1 }
        return digits > 0 ? n : nil
    }

    /// Every `"path":"…"` string value. Nil if one holds an escape other than `\/`, so the caller decodes properly.
    static func paths(_ b: UnsafeBufferPointer<UInt8>) -> [String]? {
        guard let base = b.baseAddress else { return [] }
        var out: [String] = []
        var from = 0
        while let i = find(pathKey, in: b, from: from) {
            // A "path" key whose value isn't a plain string: let the full decoder deal with it.
            guard let start = value(after: i + pathKey.count, in: b, opener: UInt8(ascii: "\"")) else { return nil }
            // The value ends at the first quote not preceded by a backslash.
            var end = start
            var escaped = false
            while true {
                guard end < b.count, let q = memchr(base + end, Int32(UInt8(ascii: "\"")), b.count - end) else { return nil }
                end = base.distance(to: q.assumingMemoryBound(to: UInt8.self))
                if end > start && b[end - 1] == UInt8(ascii: "\\") { escaped = true; end += 1; continue }
                break
            }
            let raw = UnsafeBufferPointer(rebasing: b[start..<end])
            var hasBackslash = escaped
            if !hasBackslash, raw.count > 0, memchr(raw.baseAddress!, Int32(UInt8(ascii: "\\")), raw.count) != nil { hasBackslash = true }
            var s = String(decoding: raw, as: UTF8.self)
            if hasBackslash {
                s = s.replacingOccurrences(of: "\\/", with: "/")
                if s.contains("\\") { return nil }
            }
            out.append(s)
            from = end + 1
        }
        return out
    }
}

/// A source of normalised events. eslogger today; a native Endpoint Security client (M6) can implement the
/// same protocol, and use the same `interest` test for inverted path muting instead of a firehose.
public protocol EventProvider: AnyObject {
    var name: String { get }
    var health: MonitorHealth { get }
    /// The lock held while each event is parsed and handled (see `EsloggerProvider.init`).
    var lock: NSLock? { get }
    /// Marks the health as current (called by the session's timer, under the lock).
    func touch()
    /// Records that the stream ended, with an error if it never worked.
    func markEnded(error: String?)
    /// Reads until the source ends. `handle` runs on the calling thread, for relevant events only.
    func run(_ handle: (AccessEvent) -> Void)
}

/// Reads eslogger's JSON lines from a file descriptor (stdin when piped from `sudo eslogger`, or a saved file).
/// Never runs eslogger itself: the only privileged process stays Apple's signed binary.
public final class EsloggerProvider: EventProvider {
    public let name = "eslogger"
    public let parser: EsloggerParser
    let fd: Int32
    public let lock: NSLock?
    static let maxLine = 1 << 20

    /// `lock`, when given, is held while each line is parsed and handled, so another thread can read
    /// `health` or flush the engine safely.
    public init(fileDescriptor: Int32, interest: @escaping (String) -> Bool, lock: NSLock? = nil, label: String = "eslogger") {
        fd = fileDescriptor
        parser = EsloggerParser(interest: interest)
        parser.health.provider = label
        self.lock = lock
    }

    public var health: MonitorHealth { parser.health }
    public func touch() { parser.touch() }
    public func markEnded(error: String?) { parser.markEnded(error: error) }

    public func run(_ handle: (AccessEvent) -> Void) {
        let chunk = 1 << 16
        var buffer = [UInt8]()
        buffer.reserveCapacity(chunk * 2)
        var skipping = false // inside a line longer than maxLine
        var read = [UInt8](repeating: 0, count: chunk)
        while true {
            let n = read.withUnsafeMutableBytes { Darwin.read(fd, $0.baseAddress, chunk) }
            if n < 0 && errno == EINTR { continue }
            if n <= 0 { break }
            autoreleasepool { read.withUnsafeBufferPointer { r in
                let base = r.baseAddress!
                var start = 0
                while start < n, let nl = memchr(base + start, 0x0A, n - start) {
                    let i = base.distance(to: nl.assumingMemoryBound(to: UInt8.self))
                    if skipping {
                        skipping = false
                    } else if buffer.isEmpty {
                        if i > start { emit(UnsafeRawBufferPointer(start: base + start, count: i - start), handle) }
                    } else {
                        buffer.append(contentsOf: UnsafeBufferPointer(start: base + start, count: i - start))
                        buffer.withUnsafeBytes { emit($0, handle) }
                        buffer.removeAll(keepingCapacity: true)
                    }
                    start = i + 1
                }
                if start < n && !skipping {
                    buffer.append(contentsOf: UnsafeBufferPointer(start: base + start, count: n - start))
                    if buffer.count > Self.maxLine {
                        parser.health.oversizeLines += 1
                        buffer.removeAll(keepingCapacity: true)
                        skipping = true
                    }
                }
            } } // Foundation bridging inside the parser autoreleases; drain per chunk so memory stays flat
        }
        if !buffer.isEmpty && !skipping { buffer.withUnsafeBytes { emit($0, handle) } }
    }

    func emit(_ line: UnsafeRawBufferPointer, _ handle: (AccessEvent) -> Void) {
        lock?.lock()
        defer { lock?.unlock() }
        if let e = parser.consume(line) { handle(e) }
    }
}
