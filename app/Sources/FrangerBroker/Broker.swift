import CryptoKit
import Foundation
import FrangerAgent
import FrangerCore

/// The session broker's decision core (PLAN §6, M5). A request names the exact action: which secrets, for which
/// project, run by which executable (by its code hash). The broker:
/// 1. identifies the caller from the kernel and its code signature (never a PID or path alone);
/// 2. issues a fresh challenge bound to that action and that caller;
/// 3. after the required factor answers the challenge, returns a grant for exactly that action, single-use or for
///    a session, as the action's policy allows;
/// 4. redeems a grant only for the same action from the same caller, and records redacted evidence.
///
/// No transport here: the XPC service that carries requests needs Developer ID signing on both sides (so each can
/// check the other's signature requirement) and comes with the signed release. Design: docs/m5/broker.md.
public final class Broker: @unchecked Sendable {
    public enum Action: Codable, Sendable, Hashable {
        /// Start `executable` (with that code hash) with these secrets of a project in its environment.
        case launch(project: String, items: [String], executable: String, executableHash: String)
        case reveal(project: String, item: String)
        case export(project: String)
        case changePolicy(what: String)
        case disableMonitoring
        case unlockVault(name: String)

        public var kind: String {
            switch self {
            case .launch: "launch"
            case .reveal: "reveal"
            case .export: "export"
            case .changePolicy: "change policy"
            case .disableMonitoring: "turn off monitoring"
            case .unlockVault: "unlock vault"
            }
        }

        /// Exactly what is approved. Item lists are sorted, so the same set is the same action.
        public var digest: Data {
            let enc = JSONEncoder()
            enc.outputFormatting = [.sortedKeys]
            let canonical: Action = if case .launch(let p, let items, let e, let h) = self {
                .launch(project: p, items: Array(Set(items)).sorted(), executable: e, executableHash: h)
            } else { self }
            return Data(SHA256.hash(data: (try? enc.encode(canonical)) ?? Data()))
        }

        /// For the prompt and the evidence log: names only, never values. `Broker.validate` has already refused
        /// anything that isn't a canonical path or a plain name, so everything is shown in full: nothing is cut short.
        /// (`display` is a second line of defence against control characters.)
        public var summary: String {
            func c(_ s: String, _ n: Int = 1100) -> String { SSHInventory.display(s, limit: n) }
            switch self {
            case .launch(let p, let items, let e, let h):
                return "run \(c(e)) (SHA-256 \(c(h, 16))…) in \(c(p)) with these secrets:\n"
                    + Array(Set(items)).sorted().map { "  • " + c($0) }.joined(separator: "\n")
            case .reveal(let p, let i): return "reveal \(c(i, 80)) of \(c(p, 300))"
            case .export(let p): return "export \(c(p, 300))"
            case .changePolicy(let w): return "change policy: \(c(w))"
            case .disableMonitoring: return "turn off monitoring"
            case .unlockVault(let n): return "unlock vault \(c(n, 80))"
            }
        }
    }

    /// What the action needs (PLAN §6 table): a fresh strong factor, the existing factor, or a confirmation.
    public enum Requirement: String, Codable, Sendable, Comparable {
        case confirmation, existingFactor, freshStrong
        public static func < (a: Self, b: Self) -> Bool { a.rank < b.rank }
        var rank: Int { switch self { case .confirmation: 0; case .existingFactor: 1; case .freshStrong: 2 } }
    }

    public enum Scope: Codable, Sendable, Hashable {
        case once
        case session(seconds: Int)
    }

    public struct Rule: Sendable {
        public var requirement: Requirement
        /// `.session(seconds:)` here is the longest session allowed.
        public var allowedScopes: [Scope]
        public func allows(_ scope: Scope) -> Bool {
            switch scope {
            case .once: allowedScopes.contains(.once)
            case .session(let s): s > 0 && allowedScopes.contains { if case .session(let max) = $0 { s <= max } else { false } }
            }
        }
        public init(requirement: Requirement, allowedScopes: [Scope]) { self.requirement = requirement; self.allowedScopes = allowedScopes }
    }

    /// Defaults from the plan: revealing, exporting and turning monitoring off are always single-use.
    public static func defaultRule(for a: Action) -> Rule {
        switch a {
        case .launch: Rule(requirement: .existingFactor, allowedScopes: [.once, .session(seconds: 8 * 3600)])
        case .reveal, .export, .disableMonitoring: Rule(requirement: .freshStrong, allowedScopes: [.once])
        case .changePolicy: Rule(requirement: .existingFactor, allowedScopes: [.once])
        case .unlockVault: Rule(requirement: .existingFactor, allowedScopes: [.once, .session(seconds: 8 * 3600)])
        }
    }

    public struct Challenge: Sendable, Hashable {
        public let id: String
        public let nonce: Data
        public let action: Action
        public let requirement: Requirement
        public let scope: Scope
        public let caller: String
        public let expires: Date
        /// What the factor signs or is shown: binds the approval to this action, caller and scope.
        public var bytes: Data {
            var d = Data("franger-broker-challenge-v1".utf8) + nonce + action.digest + Data(caller.utf8)
            d += Data((scope == .once ? "once" : "session").utf8)
            return d
        }
    }

    /// Checks the user's answer to a challenge (Touch ID with an LAContext, a YubiKey assertion over
    /// `challenge.bytes`, …). Must meet `challenge.requirement`.
    public protocol Authenticator: Sendable {
        func authenticate(_ challenge: Challenge, reason: String) -> Bool
    }

    public struct Grant: Sendable, Hashable {
        public let id: String
        public let action: Action
        public let caller: String
        public let scope: Scope
        public let expires: Date
    }

    public struct Refusal: Error, Sendable, Equatable, CustomStringConvertible {
        public let description: String
        init(_ d: String) { description = d }
    }

    public struct Evidence: Codable, Sendable {
        public let time: Date
        public let caller: String
        public let callerName: String
        public let action: String
        public let event: String
        public let detail: String
    }

    let authenticator: Authenticator
    let rules: (Action) -> Rule
    /// Developer builds are ad-hoc signed: allow them, bound to their exact code hash. Off in the release.
    public let allowUnverifiedCallers: Bool
    let logPath: String?
    var now: () -> Date = Date.init
    private let lock = NSLock()
    private var challenges: [String: Challenge] = [:]
    private var grants: [String: Grant] = [:]
    static let challengeLifetime: TimeInterval = 60

    public init(authenticator: Authenticator, rules: @escaping (Action) -> Rule = Broker.defaultRule, allowUnverifiedCallers: Bool = false,
                logPath: String? = HistoryStore.defaultDirectory + "/broker-log.jsonl") {
        self.authenticator = authenticator; self.rules = rules; self.allowUnverifiedCallers = allowUnverifiedCallers; self.logPath = logPath
    }

    /// The caller's identity for binding: its signing identity if verified, else (developer builds only) its cdhash.
    public func callerKey(_ p: PeerIdentity) -> String? {
        if let k = p.clientKey { return k }
        if allowUnverifiedCallers, let h = p.cdhash { return "cdhash:" + h }
        return nil
    }

    /// Step 1: a fresh challenge for exactly this action, caller and scope.
    public func challenge(for action: Action, scope: Scope, from caller: PeerIdentity) throws -> Challenge {
        guard let key = callerKey(caller) else {
            log(caller, action, "refused", "The caller's code signature couldn't be verified.")
            throw Refusal("Franger can't verify the program asking, so it won't approve anything for it.")
        }
        if let problem = Self.validate(action) {
            log(caller, action, "refused", problem)
            throw Refusal(problem)
        }
        // The executable named must be the file that's there now: its SHA-256 must match, and it must not be a link.
        if case .launch(_, _, let exe, let hash) = action {
            guard Self.fileSHA256(exe) == hash.lowercased() else {
                log(caller, action, "refused", "The executable doesn't match its hash.")
                throw Refusal("The program to run doesn't match what was asked for.")
            }
        }
        let rule = rules(action)
        guard rule.allows(scope) else {
            log(caller, action, "refused", "Scope not allowed for this action.")
            throw Refusal("This action can only be approved \(rule.allowedScopes == [.once] ? "for one use" : "with a shorter scope").")
        }
        var nonce = [UInt8](repeating: 0, count: 32)
        guard SecRandomCopyBytes(kSecRandomDefault, nonce.count, &nonce) == errSecSuccess else { throw Refusal("No randomness available.") }
        let c = Challenge(id: UUID().uuidString, nonce: Data(nonce), action: action, requirement: rule.requirement, scope: scope,
                          caller: key, expires: now().addingTimeInterval(Self.challengeLifetime))
        lock.withLock {
            challenges = challenges.filter { $0.value.expires > now() }
            challenges[c.id] = c
        }
        return c
    }

    /// Step 2: the user answers the challenge with the required factor. Returns a grant, or throws.
    public func approve(_ challengeID: String, from caller: PeerIdentity) throws -> Grant {
        guard let c = lock.withLock({ challenges.removeValue(forKey: challengeID) }) else { throw Refusal("No such request (it may have expired or been used).") }
        guard c.expires > now() else { log(caller, c.action, "refused", "Challenge expired."); throw Refusal("The request expired. Try again.") }
        guard callerKey(caller) == c.caller else {
            log(caller, c.action, "refused", "Approved by a different program than the one that asked.")
            throw Refusal("A different program is answering this request.")
        }
        let reason = "\(caller.displayName) wants to \(c.action.summary)" + (c.scope == .once ? "." : " for this session.")
        guard authenticator.authenticate(c, reason: reason) else {
            log(caller, c.action, "denied", "")
            throw Refusal("Not approved.")
        }
        let expires: Date = switch c.scope {
        case .once: now().addingTimeInterval(Self.challengeLifetime)
        case .session(let s): now().addingTimeInterval(TimeInterval(s))
        }
        let g = Grant(id: UUID().uuidString, action: c.action, caller: c.caller, scope: c.scope, expires: expires)
        lock.withLock { grants[g.id] = g }
        log(caller, c.action, "approved", c.scope == .once ? "single use" : "session")
        return g
    }

    /// Step 3: use a grant. Only for the same action, from the same caller, before it expires; a single-use grant
    /// is gone afterwards.
    public func redeem(_ grantID: String, for action: Action, from caller: PeerIdentity) throws {
        let key = callerKey(caller)
        let result: Result<Grant, Refusal> = lock.withLock {
            guard let g = grants[grantID] else { return .failure(Refusal("No such approval.")) }
            guard g.expires > now() else { grants[grantID] = nil; return .failure(Refusal("The approval expired.")) }
            guard g.caller == key else { return .failure(Refusal("This approval belongs to another program.")) }
            guard g.action.digest == action.digest else { return .failure(Refusal("This approval is for a different action.")) }
            // The executable may have been replaced since approval: check it again now. (The launcher hashes the
            // file again through the descriptor it runs from; see docs/m5/broker.md.)
            if case .launch(_, _, let exe, let hash) = action, Self.fileSHA256(exe) != hash.lowercased() {
                grants[grantID] = nil
                return .failure(Refusal("The program changed since it was approved."))
            }
            if g.scope == .once { grants[grantID] = nil }
            return .success(g)
        }
        switch result {
        case .success(let g): log(caller, action, "used", g.scope == .once ? "single use" : "session")
        case .failure(let r): log(caller, action, "refused", r.description); throw r
        }
    }

    /// Refuses (rather than shortens) anything that couldn't be shown in full and unambiguously: paths must be
    /// absolute and canonical (equal to their realpath, so no links, ".", ".." or "//"), at most 1024 bytes;
    /// secret and vault names must be plain identifiers; at most 200 secrets. Nil when fine.
    public static func validate(_ a: Action) -> String? {
        func canonical(_ p: String) -> Bool {
            guard p.hasPrefix("/"), p.utf8.count <= 1024, !p.unicodeScalars.contains(where: { $0.value < 0x20 || $0.value == 0x7f || $0 == "\u{2028}" || $0 == "\u{2029}" }),
                  let r = realpath(p, nil) else { return false }
            defer { free(r) }
            return String(cString: r) == p
        }
        func name(_ n: String) -> Bool {
            guard let first = n.unicodeScalars.first, n.unicodeScalars.count <= 128, CharacterSet.letters.contains(first) || first == "_" else { return false }
            let ok = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-")
            return n.unicodeScalars.allSatisfy(ok.contains)
        }
        switch a {
        case .launch(let p, let items, let e, let h):
            guard canonical(p), canonical(e) else { return "Paths must be full, without links or \".\" parts." }
            guard !items.isEmpty, Set(items).count <= 200, items.allSatisfy(name) else { return "Secret names must be plain names (letters, digits, _ . -), at most 200." }
            guard h.count == 64, h.allSatisfy(\.isHexDigit) else { return "The program's hash is malformed." }
        case .reveal(let p, let i):
            guard canonical(p), name(i) else { return "The project path or secret name isn't acceptable." }
        case .export(let p):
            guard canonical(p) else { return "The project path isn't acceptable." }
        case .changePolicy(let w):
            guard w.count <= 200, !w.unicodeScalars.contains(where: { $0.value < 0x20 }) else { return "The policy description isn't acceptable." }
        case .unlockVault(let n):
            guard name(n) else { return "The vault name isn't acceptable." }
        case .disableMonitoring:
            break
        }
        return nil
    }

    /// SHA-256 of a regular file (not followed through a link), or nil.
    public static func fileSHA256(_ path: String) -> String? {
        var st = stat()
        guard path.hasPrefix("/"), lstat(path, &st) == 0, st.st_mode & S_IFMT == S_IFREG,
              let h = FileHandle(forReadingAtPath: path) else { return nil }
        defer { try? h.close() }
        var hasher = SHA256()
        while true {
            let chunk = h.readData(ofLength: 1 << 20)
            if chunk.isEmpty { break }
            hasher.update(data: chunk)
        }
        return hasher.finalize().map { String(format: "%02x", $0) }.joined()
    }

    /// Drops every session grant and pending challenge (screen lock, sleep, policy change, lockdown).
    public func revokeAll() { lock.withLock { grants.removeAll(); challenges.removeAll() } }

    func log(_ caller: PeerIdentity, _ action: Action, _ event: String, _ detail: String) {
        guard let logPath else { return }
        let e = Evidence(time: now(), caller: callerKey(caller) ?? "unverified", callerName: caller.displayName, action: action.summary, event: event, detail: detail)
        let enc = JSONEncoder()
        enc.dateEncodingStrategy = .iso8601
        guard var line = try? enc.encode(e) else { return }
        line.append(10)
        try? FileManager.default.createDirectory(atPath: (logPath as NSString).deletingLastPathComponent, withIntermediateDirectories: true,
                                                 attributes: [.posixPermissions: 0o700])
        let fd = open(logPath, O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW, 0o600)
        guard fd >= 0 else { return }
        _ = line.withUnsafeBytes { write(fd, $0.baseAddress, line.count) }
        close(fd)
    }
}
