import EndpointSecurity
import Foundation
import FrangerMonitor

/// Franger's native Endpoint Security client (PLAN §5.5, §7.1). The same code runs in both modes that have one:
/// signed with Apple's entitlement (full), or built from source on a Mac with SIP off (developer).
/// Notifications only for now; AUTH (blocking) comes with the gatekeeper (M6/M7).
/// The users a process runs as (from its audit token), for routing events in the system extension.
public struct ProcessUsers: Sendable, Equatable {
    public let euid: uid_t
    public let ruid: uid_t
    /// Each path's owner as Endpoint Security reported it in the message (for a file being created, the folder's
    /// owner): no later lookup, so nothing can change in between.
    public var owners: [String: uid_t] = [:]
}

public final class NativeClient: @unchecked Sendable {
    /// Why a client couldn't be created, in terms of the run modes.
    public enum Status: Sendable, Equatable {
        case available
        case notEntitled      // no valid entitlement for this binary on this Mac
        case notPermitted     // needs Full Disk Access
        case notPrivileged    // needs root
        case tooManyClients
        case failed(String)

        public var code: String {
            switch self {
            case .available: "available"
            case .notEntitled: "not-entitled"
            case .notPermitted: "not-permitted"
            case .notPrivileged: "not-privileged"
            case .tooManyClients: "too-many-clients"
            case .failed: "failed"
            }
        }

        public var explanation: String {
            switch self {
            case .available:
                "Endpoint Security is available: Franger can run its native monitor."
            case .notEntitled:
                "This build isn't allowed to use Endpoint Security on this Mac. Use the signed release (full mode), or turn System Integrity Protection off to run a build from source (developer mode)."
            case .notPermitted:
                "Endpoint Security needs Full Disk Access. Give it to the app running franger-es (for example, your terminal) in System Settings › Privacy & Security › Full Disk Access."
            case .notPrivileged:
                "Endpoint Security clients must run as root. Run the installed copy with sudo: /Library/PrivilegedHelperTools/com.shincro.franger.es (see docs/run-modes.md)."
            case .tooManyClients:
                "macOS has too many Endpoint Security clients running."
            case .failed(let why):
                "Endpoint Security couldn't start: \(why)."
            }
        }

        init(_ r: es_new_client_result_t) {
            switch r {
            case ES_NEW_CLIENT_RESULT_SUCCESS: self = .available
            case ES_NEW_CLIENT_RESULT_ERR_NOT_ENTITLED: self = .notEntitled
            case ES_NEW_CLIENT_RESULT_ERR_NOT_PERMITTED: self = .notPermitted
            case ES_NEW_CLIENT_RESULT_ERR_NOT_PRIVILEGED: self = .notPrivileged
            case ES_NEW_CLIENT_RESULT_ERR_TOO_MANY_CLIENTS: self = .tooManyClients
            case ES_NEW_CLIENT_RESULT_ERR_INVALID_ARGUMENT: self = .failed("invalid argument")
            default: self = .failed("internal error \(r.rawValue)")
            }
        }
    }

    /// The events the monitor needs, as notifications.
    static let subscriptions: [es_event_type_t] = [
        ES_EVENT_TYPE_NOTIFY_OPEN, ES_EVENT_TYPE_NOTIFY_EXEC, ES_EVENT_TYPE_NOTIFY_FORK, ES_EVENT_TYPE_NOTIFY_CREATE, ES_EVENT_TYPE_NOTIFY_RENAME,
        ES_EVENT_TYPE_NOTIFY_UNLINK, ES_EVENT_TYPE_NOTIFY_CLONE, ES_EVENT_TYPE_NOTIFY_COPYFILE,
    ]

    /// Tries to create (and immediately deletes) a client.
    public static func probe() -> Status {
        var c: OpaquePointer?
        let r = es_new_client(&c) { _, _ in }
        if r == ES_NEW_CLIENT_RESULT_SUCCESS, let c { es_delete_client(c) }
        return Status(r)
    }

    private var client: OpaquePointer?
    private let lock = NSLock()
    private var counters = NativeStream.Counters()
    private var lastGlobalSeq: UInt64?

    public init() {}

    /// Starts delivering events. `interest` is the pre-filter (path → keep?); exec and create events are always
    /// passed on, as eslogger's are, because the monitor uses them for process lineage and possible copies.
    /// `handle` runs on Endpoint Security's queue and must be quick.
    public func start(mode: RunMode, interest: @escaping @Sendable (String) -> Bool,
                      handle: @escaping @Sendable (AccessEvent, ProcessUsers) -> Void) -> Status {
        counters.mode = mode.rawValue
        var c: OpaquePointer?
        let r = es_new_client(&c) { [weak self] _, message in
            guard let self else { return }
            self.receive(message, interest: interest, handle: handle)
        }
        let status = Status(r)
        guard status == .available, let c else { return status }
        client = c
        // Never report Franger's own activity.
        if let exe = Bundle.main.executablePath { _ = es_mute_path(c, exe, ES_MUTE_PATH_TYPE_LITERAL) }
        var events = Self.subscriptions
        guard es_subscribe(c, &events, UInt32(events.count)) == ES_RETURN_SUCCESS else {
            es_delete_client(c)
            client = nil
            return .failed("subscribing to events was refused")
        }
        return .available
    }

    public func stop() {
        lock.lock()
        let c = client
        client = nil
        lastGlobalSeq = nil // a later start isn't a gap
        lock.unlock()
        // Outside the lock: deleting the client can wait for a message being handled, and the handler takes it.
        if let c {
            _ = es_unsubscribe_all(c)
            es_delete_client(c)
        }
    }

    public func snapshot() -> NativeStream.Counters {
        lock.lock(); defer { lock.unlock() }
        return counters
    }

    // MARK: - Messages

    private func receive(_ m: UnsafePointer<es_message_t>, interest: (String) -> Bool, handle: (AccessEvent, ProcessUsers) -> Void) {
        let msg = m.pointee
        guard let kind = Self.kind(msg.event_type) else { return }
        var truncated = 0
        var owners: [String: uid_t] = [:]
        let paths = Self.paths(msg, kind: kind, truncated: &truncated, owners: &owners)

        lock.lock()
        counters.events += 1
        counters.byType[kind.rawValue, default: 0] += 1
        counters.truncatedPaths += truncated
        if msg.version >= 4 {
            if let last = lastGlobalSeq, msg.global_seq_num > last + 1 { counters.dropped += Int(msg.global_seq_num - last - 1) }
            lastGlobalSeq = msg.global_seq_num
        }
        let keep = !paths.isEmpty && (kind == .exec || kind == .fork || kind == .create || paths.contains { interest($0.path) })
        if keep { counters.forwarded += 1 }
        lock.unlock()
        guard keep else { return }

        let write: Bool
        if kind == .open { write = (msg.event.open.fflag & 0x2) != 0 } // FWRITE
        else { write = kind != .exec && kind != .fork }
        let t = msg.time
        let time = Date(timeIntervalSince1970: TimeInterval(t.tv_sec) + TimeInterval(t.tv_nsec) / 1e9)
        var behaviour: Behaviour?
        var cwd: String?
        var agent: String?
        if kind == .exec, let exe = paths.first?.path {
            let dir = Self.string(msg.event.exec.cwd.pointee.path)
            cwd = dir.isEmpty ? nil : dir
            // Arguments are classified here, in the root process, and never leave it: only the label is streamed.
            var exec = msg.event.exec
            // Every argument: the kernel already caps their total size (ARG_MAX, 1 MB), so a long argv can't push
            // the telling one out of reach.
            let count = Int(es_exec_arg_count(&exec))
            let args = (0..<count).map { Self.string(es_exec_arg(&exec, UInt32($0))) }
            let target = exec.target.pointee
            let signing = target.is_platform_binary ? Self.string(target.signing_id) : nil
            behaviour = StealerRules.classify(executable: exe, signingID: signing, args: args)
            agent = AgentRules.agent(executable: exe, args: args)
        }
        let childPid = kind == .fork ? Self.pid(msg.event.fork.child.pointee.audit_token) : nil
        let token = msg.process.pointee.audit_token
        handle(AccessEvent(kind: kind, time: time, process: Self.identity(msg.process.pointee, version: msg.version),
                           paths: paths, write: write, behaviour: behaviour, cwd: cwd, childPid: childPid, agent: agent),
               ProcessUsers(euid: uid_t(token.val.1), ruid: uid_t(token.val.3), owners: owners))
    }

    static func kind(_ t: es_event_type_t) -> EventKind? {
        switch t {
        case ES_EVENT_TYPE_NOTIFY_OPEN: .open
        case ES_EVENT_TYPE_NOTIFY_EXEC: .exec
        case ES_EVENT_TYPE_NOTIFY_FORK: .fork
        case ES_EVENT_TYPE_NOTIFY_CREATE: .create
        case ES_EVENT_TYPE_NOTIFY_RENAME: .rename
        case ES_EVENT_TYPE_NOTIFY_UNLINK: .unlink
        case ES_EVENT_TYPE_NOTIFY_CLONE: .clone
        case ES_EVENT_TYPE_NOTIFY_COPYFILE: .copyfile
        default: nil
        }
    }

    /// The same paths, with the same roles, as the eslogger parser produces (Eslogger.swift).
    static func paths(_ msg: es_message_t, kind: EventKind, truncated: inout Int) -> [EventPath] {
        var owners: [String: uid_t] = [:]
        return paths(msg, kind: kind, truncated: &truncated, owners: &owners)
    }

    static func paths(_ msg: es_message_t, kind: EventKind, truncated: inout Int, owners: inout [String: uid_t]) -> [EventPath] {
        func file(_ f: UnsafeMutablePointer<es_file_t>?) -> String? {
            guard let f else { return nil }
            if f.pointee.path_truncated { truncated += 1 }
            let s = string(f.pointee.path)
            if !s.isEmpty { owners[s] = f.pointee.stat.st_uid }
            return s.isEmpty ? nil : s
        }
        func joined(_ dir: UnsafeMutablePointer<es_file_t>?, _ name: es_string_token_t) -> String? {
            guard let d = file(dir) else { return nil }
            let n = string(name)
            guard !n.isEmpty else { return nil }
            owners[d + "/" + n] = owners[d] // a new file: its folder's owner
            return d + "/" + n
        }
        let e = msg.event
        switch kind {
        case .open:
            return file(e.open.file).map { [EventPath(role: .file, path: $0)] } ?? []
        case .exec:
            return file(e.exec.target.pointee.executable).map { [EventPath(role: .file, path: $0)] } ?? []
        case .fork:
            return file(e.fork.child.pointee.executable).map { [EventPath(role: .file, path: $0)] } ?? []
        case .unlink:
            return file(e.unlink.target).map { [EventPath(role: .file, path: $0)] } ?? []
        case .create:
            let c = e.create
            let dest = c.destination_type == ES_DESTINATION_TYPE_EXISTING_FILE
                ? file(c.destination.existing_file)
                : joined(c.destination.new_path.dir, c.destination.new_path.filename)
            return dest.map { [EventPath(role: .destination, path: $0)] } ?? []
        case .rename:
            let r = e.rename
            guard let s = file(r.source) else { return [] }
            let dest = r.destination_type == ES_DESTINATION_TYPE_EXISTING_FILE
                ? file(r.destination.existing_file)
                : joined(r.destination.new_path.dir, r.destination.new_path.filename)
            return [EventPath(role: .source, path: s)] + (dest.map { [EventPath(role: .destination, path: $0)] } ?? [])
        case .clone:
            let c = e.clone
            guard let s = file(c.source) else { return [] }
            return [EventPath(role: .source, path: s)]
                + (joined(c.target_dir, c.target_name).map { [EventPath(role: .destination, path: $0)] } ?? [])
        case .copyfile:
            let c = e.copyfile
            guard let s = file(c.source) else { return [] }
            let dest = file(c.target_file) ?? joined(c.target_dir, c.target_name)
            return [EventPath(role: .source, path: s)] + (dest.map { [EventPath(role: .destination, path: $0)] } ?? [])
        case .close:
            return []
        }
    }

    static func identity(_ p: es_process_t, version: UInt32) -> ProcessIdentity {
        let flags = p.codesigning_flags
        let team = string(p.team_id)
        let signing = string(p.signing_id)
        let cdhash = withUnsafeBytes(of: p.cdhash) { $0.map { String(format: "%02x", $0) }.joined() }
        let adhoc = flags & 0x2 != 0 || flags & 0x1 == 0 // CS_ADHOC, or not CS_VALID
        return ProcessIdentity(
            executablePath: string(p.executable.pointee.path),
            signingID: signing.isEmpty ? nil : signing,
            teamID: team.isEmpty ? nil : team,
            platformBinary: p.is_platform_binary,
            adhocSigned: adhoc && !p.is_platform_binary,
            cdhash: cdhash.allSatisfy { $0 == "0" } ? nil : cdhash,
            pid: pid(p.audit_token),
            ppid: Int(p.ppid),
            responsiblePid: version >= 4 ? pid(p.responsible_audit_token) : nil)
    }

    /// audit_token_t.val[5] is the pid (as audit_token_to_pid reads it).
    static func pid(_ t: audit_token_t) -> Int { Int(t.val.5) }

    static func string(_ t: es_string_token_t) -> String {
        guard t.length > 0, let d = t.data else { return "" }
        return String(decoding: UnsafeRawBufferPointer(start: d, count: t.length), as: UTF8.self)
    }
}
