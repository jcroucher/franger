import Foundation
import FrangerCore

/// Franger's SSH agent, phase 4 of docs/ssh/plan.md: a separate, minimal signing service on its own socket, used only
/// where the user points ssh at it. It lists its keys and signs; every other request (adding, removing, locking
/// keys, unknown extensions) is refused. Each signature goes through the key's policy: approval every time or
/// for a time window, forwarding, destination host keys and requesting programs. Missing context means denial.
/// Approvals are dropped on screen lock, sleep, policy change and lockdown. Every request is logged without its data.

public typealias Wire = SSHInventory.Wire

// MARK: Keys

public struct AgentIdentity: Sendable, Hashable, Identifiable {
    public let id: String          // stable provider-specific id
    public let blob: [UInt8]       // public key, wire format
    public let comment: String
    public let provider: String    // "Secure Enclave", …
    public var fingerprint: String { SSHInventory.fingerprint(blob) }

    public init(id: String, blob: [UInt8], comment: String, provider: String) {
        self.id = id; self.blob = blob; self.comment = comment; self.provider = provider
    }
}

/// Where keys live. `sign` returns the complete SSH signature blob (string algorithm, string signature).
public protocol KeyProvider: Sendable {
    var name: String { get }
    func identities() -> [AgentIdentity]
    func sign(_ identity: AgentIdentity, data: [UInt8], flags: UInt32, approval: ApprovalContext?) throws -> [UInt8]
}

/// Whatever the approval produced that signing can reuse (an authenticated LAContext for Secure Enclave keys),
/// so the user isn't asked twice.
public protocol ApprovalContext: AnyObject, Sendable {}

public struct AgentError: Error, Sendable, CustomStringConvertible {
    public let description: String
    public init(_ d: String) { description = d }
}

// MARK: Policy

public struct KeyPolicy: Codable, Sendable, Hashable {
    public enum Approval: Codable, Sendable, Hashable {
        case everyUse
        case window(seconds: Int)
        case none                  // unattended automation: only ever set explicitly
    }
    public var approval: Approval = .everyUse
    public var allowForwarded = false
    /// SHA256 fingerprints of server host keys this key may be used for. Empty: any destination.
    public var allowedHostKeys: [String] = []
    /// Programs that may ask, as "apple:<identifier>" (Apple's own), "<TEAMID>:<identifier>" or "team:<TEAMID>"
    /// (any program from that developer). Only peers whose signature chains to Apple can match. Empty: any program.
    public var allowedClients: [String] = []

    public init() {}

    public static let presets: [(String, KeyPolicy)] = [
        ("Personal development: approve once for 15 minutes", { var p = KeyPolicy(); p.approval = .window(seconds: 900); return p }()),
        ("Production and admin: approve every use", KeyPolicy()),
    ]
}

/// Policies by key id, in a 600 file in Franger's data folder. Changing one drops cached approvals.
public final class PolicyStore: @unchecked Sendable {
    public let path: String
    private let lock = NSLock()
    private var cache: [String: KeyPolicy]

    public init(path: String = HistoryStore.defaultDirectory + "/ssh-agent-policies.json") {
        self.path = path
        cache = (FileManager.default.contents(atPath: path).flatMap { try? JSONDecoder().decode([String: KeyPolicy].self, from: $0) }) ?? [:]
    }

    public func policy(for id: String) -> KeyPolicy { lock.withLock { cache[id] ?? KeyPolicy() } }

    public func set(_ p: KeyPolicy, for id: String) {
        let data: Data? = lock.withLock {
            cache[id] = p
            return try? JSONEncoder().encode(cache)
        }
        guard let data else { return }
        try? FileManager.default.createDirectory(atPath: (path as NSString).deletingLastPathComponent, withIntermediateDirectories: true,
                                                 attributes: [.posixPermissions: 0o700])
        let temp = path + ".tmp-\(UUID().uuidString.prefix(6))"
        FileManager.default.createFile(atPath: temp, contents: data, attributes: [.posixPermissions: 0o600])
        if rename(temp, path) != 0 { unlink(temp) }
    }
}

// MARK: Requests

/// What ssh told the agent about the connection (session-bind@openssh.com). The host key comes from ssh, which
/// checked it against known_hosts; Franger also checks the host's signature over the session when it can.
public struct SessionBinding: Sendable, Hashable {
    public let hostKey: [UInt8]
    public let sessionID: [UInt8]
    public let forwarding: Bool
    public let signatureVerified: Bool?   // nil: key type Franger can't verify
    public let hostSignature: [UInt8]     // kept so a paired device can check the server itself
    public var hostKeyFingerprint: String { SSHInventory.fingerprint(hostKey) }
}

public struct SigningRequest: Sendable {
    public enum Purpose: Sendable, Hashable {
        case login(user: String)          // SSH user authentication
        case fileSignature(namespace: String)  // ssh-keygen -Y sign (commits, files)
        case unknown
    }
    public let key: AgentIdentity
    public let client: PeerIdentity
    public let purpose: Purpose
    public let destination: SessionBinding?
    public let forwarded: Bool
    public let approvalWindow: Int?       // seconds, when approving opens a window

    public var summary: String {
        let what: String = switch purpose {
        case .login(let user): "log in" + (user.isEmpty ? "" : " as \(user)")
        case .fileSignature(let ns): "sign a file (\(ns))"
        case .unknown: "sign data"
        }
        let whereTo = destination.map { " to the server with host key \($0.hostKeyFingerprint)" } ?? ""
        // Verified or not comes first, then the key and purpose; the (attacker-chosen) program name comes last.
        let keyName = SSHInventory.display(key.comment.isEmpty ? key.fingerprint : key.comment, limit: 60)
        return (client.verified ? "" : "UNVERIFIED PROGRAM. ") + "Use \(keyName) to \(what)\(whereTo)"
            + (forwarded ? ", through a forwarded agent" : "") + ". Asked by: \(client.displayName)."
    }
}

public protocol Approver: Sendable {
    /// Ask the user. Must return within the timeout; no answer means no.
    func approve(_ request: SigningRequest, timeout: TimeInterval) -> (approved: Bool, context: ApprovalContext?)
}

public enum Decision: String, Codable, Sendable {
    case approved, approvedByWindow = "approved (window)", approvedByPolicy = "approved (no approval needed)"
    case deniedByUser = "denied", deniedByPolicy = "blocked by policy", deniedLockdown = "blocked (lockdown)", failed
}

// MARK: Agent

public final class SigningAgent: @unchecked Sendable {
    public let providers: [KeyProvider]
    public let policies: PolicyStore
    public let approver: Approver
    public let log: SigningLog?
    public var approvalTimeout: TimeInterval = 60

    private let lock = NSLock()
    private var windows: [String: ContinuousClock.Instant] = [:]  // key id + client → expiry (monotonic, runs during sleep)
    private var lockedDown = false
    private var paused: [String: ContinuousClock.Instant] = [:]
    private let approvalGate = NSLock()                             // one approval prompt at a time

    public init(providers: [KeyProvider], policies: PolicyStore, approver: Approver, log: SigningLog?) {
        self.providers = providers; self.policies = policies; self.approver = approver; self.log = log
    }

    public var isLockedDown: Bool { lock.withLock { lockedDown } }

    /// Lock down: refuse every new signature and forget approvals until `unlock`.
    public func lockdown() { lock.withLock { lockedDown = true; windows.removeAll() } }
    public func unlock() { lock.withLock { lockedDown = false } }
    /// Forget approval windows (screen lock, sleep, policy change).
    public func revokeApprovals() { lock.withLock { windows.removeAll() } }

    public func identities() -> [(AgentIdentity, KeyProvider)] {
        providers.flatMap { p in p.identities().map { ($0, p) } }
    }

    /// One request in, one reply out (message bodies without the length prefix).
    public func handle(_ message: [UInt8], connection: Connection) -> [UInt8] {
        guard let type = message.first else { return [5] }
        var w = Wire(Array(message.dropFirst()))
        switch type {
        case 11: // REQUEST_IDENTITIES
            let ids = identities().map(\.0)
            var out: [UInt8] = [12] + u32(ids.count)
            for id in ids { out += Wire.encode(id.blob) + Wire.encode(Array(id.comment.utf8)) }
            return out
        case 13: // SIGN_REQUEST
            guard let blob = w.string(), let data = w.string(), let flags = w.u32(), w.remaining == 0 else { return [5] }
            return sign(blob: blob, data: data, flags: UInt32(flags), connection: connection)
        case 27: // EXTENSION
            guard let name = w.string() else { return [5] }
            if String(decoding: name, as: UTF8.self) == "session-bind@openssh.com" {
                guard let hostKey = w.string(), let sid = w.string(), let sig = w.string(), let fwd = w.take(1), w.remaining == 0,
                      !hostKey.isEmpty, !sid.isEmpty, sid.count <= 128 else { return [5] }
                let verified = HostSignature.verify(hostKey: hostKey, signature: sig, data: sid)
                if verified == false { return [5] }  // a binding that doesn't verify is refused, as OpenSSH's agent does
                connection.bind(SessionBinding(hostKey: hostKey, sessionID: sid, forwarding: fwd[0] != 0, signatureVerified: verified, hostSignature: sig))
                return [6]
            }
            return [5]
        default:
            // Adding, removing or locking keys, smartcards, unknown requests: not supported here.
            return [5]
        }
    }

    func sign(blob: [UInt8], data: [UInt8], flags: UInt32, connection: Connection) -> [UInt8] {
        guard let (identity, provider) = identities().first(where: { $0.0.blob == blob }) else { return [5] }
        let policy = policies.policy(for: identity.id)
        let bindings = connection.bindings
        let forwarded = bindings.contains { $0.forwarding }
        let destination = bindings.last
        let purpose = Self.purpose(of: data)
        // Windows only for programs with a verified identity: an unverified process is asked every time (a PID can be
        // reused, and a name can be claimed).
        // Windows only for programs with a verified identity, and for a login only when ssh said which server: a
        // window covers that program, that server (or that kind of file signature), nothing wider.
        var windowSeconds: Int? = if case .window(let s) = policy.approval, connection.peer.clientKey != nil { s } else { nil }
        if case .login = Self.purpose(of: data), bindings.last == nil { windowSeconds = nil }
        if case .unknown = Self.purpose(of: data) { windowSeconds = nil }
        let request = SigningRequest(key: identity, client: connection.peer, purpose: purpose, destination: destination,
                                     forwarded: forwarded, approvalWindow: windowSeconds)
        func finish(_ d: Decision, _ reason: String, _ reply: [UInt8]) -> [UInt8] {
            log?.record(request, decision: d, reason: reason)
            return reply
        }

        if isLockedDown { return finish(.deniedLockdown, "SSH signing is locked down.", [5]) }
        // A login signature must be for the session ssh bound to this connection (OpenSSH's own rule).
        if case .login = purpose, let destination {
            var dw = Wire(data)
            guard dw.string() == destination.sessionID else { return finish(.deniedByPolicy, "The request isn't for the session this connection is bound to.", [5]) }
        }
        if forwarded && !policy.allowForwarded { return finish(.deniedByPolicy, "Forwarded requests aren't allowed for this key.", [5]) }
        if !policy.allowedHostKeys.isEmpty {
            guard let destination, case .login = purpose else { return finish(.deniedByPolicy, "This key is limited to certain servers, and the request didn't say which server it's for.", [5]) }
            guard destination.signatureVerified == true else {
                return finish(.deniedByPolicy, "The server's key type can't be checked, so a server-limited key isn't used.", [5])
            }
            guard policy.allowedHostKeys.contains(destination.hostKeyFingerprint) else {
                return finish(.deniedByPolicy, "This key isn't allowed for the server \(destination.hostKeyFingerprint).", [5])
            }
            if forwarded || bindings.count > 1 {
                // Through a jump host the last binding is the real destination, but every hop must be allowed.
                guard bindings.allSatisfy({ policy.allowedHostKeys.contains($0.hostKeyFingerprint) }) else {
                    return finish(.deniedByPolicy, "A hop on the way isn't an allowed server.", [5])
                }
            }
        }
        if !policy.allowedClients.isEmpty {
            let c = connection.peer
            let ok = c.clientKey.map { policy.allowedClients.contains($0) } == true
                || (c.verified && !c.isPlatform && c.teamID.map { policy.allowedClients.contains("team:" + $0) } == true)
            guard ok else { return finish(.deniedByPolicy, "\(c.displayName) isn't an allowed program for this key, or its signature couldn't be checked.", [5]) }
        }

        var decision = Decision.approved
        var context: ApprovalContext?
        let scopeKey: String = switch purpose {
        case .login: destination?.hostKeyFingerprint ?? "?"
        case .fileSignature(let ns): "file:" + ns
        case .unknown: "?"
        }
        let windowKey = identity.id + "|" + (connection.peer.clientKey ?? "") + "|" + scopeKey
        let pauseKey = connection.peer.clientKey ?? "unverified:" + (connection.peer.path ?? "?")
        if let until = lock.withLock({ paused[pauseKey] }), ContinuousClock.now < until {
            return finish(.deniedByUser, "Paused after a recent denial.", [5])
        }
        switch policy.approval {
        case .none:
            decision = .approvedByPolicy
        case .window:
            if windowSeconds != nil, let until = lock.withLock({ windows[windowKey] }), ContinuousClock.now < until {
                decision = .approvedByWindow
            } else {
                fallthrough
            }
        case .everyUse:
            approvalGate.lock()
            let answer = isLockedDown ? (approved: false, context: nil) : approver.approve(request, timeout: approvalTimeout)
            approvalGate.unlock()
            guard answer.approved, !isLockedDown else {
                // After a "no", requests from an unverified program aren't shown again for a while: no prompt flooding.
                if connection.peer.clientKey == nil { lock.withLock { paused[pauseKey] = ContinuousClock.now.advanced(by: .seconds(30)) } }
                return finish(isLockedDown ? .deniedLockdown : .deniedByUser, "Not approved.", [5])
            }
            context = answer.context
            if let s = windowSeconds { lock.withLock { windows[windowKey] = ContinuousClock.now.advanced(by: .seconds(s)) } }
        }
        do {
            let signature: [UInt8]
            if let remote = provider as? RemoteProvider {
                // The paired device checks the server's signature and the session itself, and asks its user.
                signature = try remote.sign(identity, data: data,
                                            binding: destination.map { .init(hostKey: Data($0.hostKey), sessionID: Data($0.sessionID), signature: Data($0.hostSignature)) },
                                            client: connection.peer.displayName, forwarded: forwarded)
            } else {
                signature = try provider.sign(identity, data: data, flags: flags, approval: context)
            }
            return finish(decision, "", [14] + Wire.encode(signature))
        } catch {
            return finish(.failed, "\(error)", [5])
        }
    }

    /// What the data is: an SSH login (session id, then SSH_MSG_USERAUTH_REQUEST) or an SSHSIG file signature.
    static func purpose(of data: [UInt8]) -> SigningRequest.Purpose {
        if data.starts(with: Array("SSHSIG".utf8)) {
            var w = Wire(Array(data.dropFirst(6)))
            let ns = w.string().map { String(decoding: $0, as: UTF8.self) } ?? "?"
            return .fileSignature(namespace: SSHInventory.display(ns, limit: 60))
        }
        var w = Wire(data)
        guard w.string() != nil, w.take(1) == [50], let user = w.string(), w.string() != nil,
              w.string().map({ String(decoding: $0, as: UTF8.self) }) == "publickey" else { return .unknown }
        return .login(user: SSHInventory.display(String(decoding: user, as: UTF8.self), limit: 60))
    }

    func u32(_ n: Int) -> [UInt8] { [UInt8(n >> 24 & 0xff), UInt8(n >> 16 & 0xff), UInt8(n >> 8 & 0xff), UInt8(n & 0xff)] }

    /// Per-connection state: the peer, and the sessions ssh bound to it.
    public final class Connection: @unchecked Sendable {
        public let peer: PeerIdentity
        private let lock = NSLock()
        private var _bindings: [SessionBinding] = []
        public init(peer: PeerIdentity) { self.peer = peer }
        public var bindings: [SessionBinding] { lock.withLock { _bindings } }
        func bind(_ b: SessionBinding) { lock.withLock { if _bindings.count < 16 { _bindings.append(b) } } }
    }
}

// MARK: Log

/// Every signing request: when, which key, which program (and whether its signature checked out), what for,
/// which server, the decision. Never the data being signed. JSON lines, 600, in Franger's data folder.
public struct SigningLog: Sendable {
    public let path: String
    public init(path: String = HistoryStore.defaultDirectory + "/ssh-agent-log.jsonl") { self.path = path }

    public struct Entry: Codable, Sendable, Hashable {
        public let time: Date
        public let key: String
        public let keyComment: String
        public let client: String
        public let clientVerified: Bool
        public let purpose: String
        public let destination: String?
        public let forwarded: Bool
        public let decision: String
        public let reason: String
    }

    func record(_ r: SigningRequest, decision: Decision, reason: String) {
        let purpose: String = switch r.purpose {
        case .login(let u): "login as \(u)"
        case .fileSignature(let ns): "file signature (\(ns))"
        case .unknown: "other"
        }
        let e = Entry(time: Date(), key: r.key.fingerprint, keyComment: r.key.comment, client: r.client.displayName + (r.client.signingID.map { " (\($0))" } ?? ""),
                      clientVerified: r.client.verified, purpose: purpose, destination: r.destination?.hostKeyFingerprint, forwarded: r.forwarded,
                      decision: decision.rawValue, reason: reason)
        let enc = JSONEncoder()
        enc.dateEncodingStrategy = .iso8601
        guard var line = try? enc.encode(e) else { return }
        line.append(10)
        try? FileManager.default.createDirectory(atPath: (path as NSString).deletingLastPathComponent, withIntermediateDirectories: true,
                                                 attributes: [.posixPermissions: 0o700])
        let fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW, 0o600)
        guard fd >= 0 else { return }
        _ = line.withUnsafeBytes { write(fd, $0.baseAddress, line.count) }
        close(fd)
    }

    public func entries(limit: Int = 200) -> [Entry] {
        guard let data = FileManager.default.contents(atPath: path) else { return [] }
        let dec = JSONDecoder()
        dec.dateDecodingStrategy = .iso8601
        return data.split(separator: 10).suffix(limit).compactMap { try? dec.decode(Entry.self, from: Data($0)) }
    }
}

extension SigningLog {
    public struct Usage: Sendable {
        public let firstRequest: Date
        public let lastSignature: Entry?
    }

    /// Use the whole available log, including signatures older than the recent activity list.
    /// A denied request establishes that Franger saw the key, but never counts as a use.
    public func usage() -> [String: Usage] {
        var result: [String: Usage] = [:]
        // Stream a fixed snapshot of the append-only log. Keep one summary per key.
        let fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else { return result }
        let file = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        defer { try? file.close() }
        var st = stat()
        guard fstat(fd, &st) == 0, st.st_mode & S_IFMT == S_IFREG else { return result }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        func consume(_ line: Data) {
            guard let entry = try? decoder.decode(Entry.self, from: line) else { return }
            let old = result[entry.key]
            var last = old?.lastSignature
            switch Decision(rawValue: entry.decision) {
            case .approved, .approvedByPolicy, .approvedByWindow:
                if entry.time >= (last?.time ?? .distantPast) { last = entry }
            default: break
            }
            result[entry.key] = Usage(firstRequest: min(old?.firstRequest ?? entry.time, entry.time), lastSignature: last)
        }
        var remaining = Int(st.st_size)
        var line = Data()
        var oversized = false
        while remaining > 0, let chunk = try? file.read(upToCount: min(remaining, 65536)), !chunk.isEmpty {
            remaining -= chunk.count
            var start = chunk.startIndex
            for end in chunk.indices where chunk[end] == 10 {
                if !oversized {
                    line.append(chunk[start..<end])
                    consume(line)
                }
                oversized = false
                line.removeAll(keepingCapacity: true)
                start = end + 1
            }
            if line.count + chunk.count - start > 65536 { oversized = true }
            if !oversized { line.append(chunk[start...]) }
        }
        return result
    }

    public enum UsageFilter: String, CaseIterable, Sendable {
        case all = "All keys"
        case days90 = "No use observed · 90 days"
        case months6 = "No use observed · 6 months"
        case months12 = "No use observed · 12 months"
        case unobserved = "No recorded signatures"

        public func includes(firstSeen: Date?, lastUse: Date?, now: Date = Date(), calendar: Calendar = .current) -> Bool {
            let offset: DateComponents
            switch self {
            case .all: return true
            case .unobserved: return lastUse == nil
            case .days90: offset = DateComponents(day: -90)
            case .months6: offset = DateComponents(month: -6)
            case .months12: offset = DateComponents(month: -12)
            }
            guard let cutoff = calendar.date(byAdding: offset, to: now), let observed = lastUse ?? firstSeen else { return false }
            return observed <= cutoff
        }
    }
}
