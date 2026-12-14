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
        /// Start `executable` (with that SHA-256) with exactly these arguments, in that folder, with these secrets of a
        /// project and these other environment variables (names only) passed through. All of it is approved: a
        /// grant for `node app.js` doesn't cover `node -e …` or `NODE_OPTIONS=…`.
        case launch(project: String, items: [String], executable: String, executableHash: String,
                    arguments: [String] = [], workingDirectory: String = "/", environmentNames: [String] = [])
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
            let canonical: Action = if case .launch(let p, let items, let e, let h, let a, let w, let env) = self {
                .launch(project: p, items: Array(Set(items)).sorted(), executable: e, executableHash: h.lowercased(),
                        arguments: a, workingDirectory: w, environmentNames: Array(Set(env)).sorted())
            } else { self }
            return Data(SHA256.hash(data: (try? enc.encode(canonical)) ?? Data()))
        }

        /// For the prompt and the evidence log: names only, never values. `Broker.validate` has already refused
        /// anything that isn't a canonical path or a plain name, so everything is shown in full: nothing is cut short.
        /// (`display` is a second line of defence against control characters.)
        /// One short line for the system dialog, built from capped parts so it never needs cutting: the program's
        /// file name and who could have put it there (`Broker.location`),
        /// its hash prefix, the argument and secret counts, and the project's name.
        public var headline: String {
            func cap(_ t: String, _ n: Int) -> String { t.count <= n ? t : String(t.prefix(n - 1)) + "…" }
            func plural(_ n: Int, _ w: String) -> String { "\(n) \(w)\(n == 1 ? "" : "s")" }
            func base(_ p: String) -> String { cap((p as NSString).lastPathComponent, 24) }
            switch self {
            case .launch(let p, let items, let e, let h, let a, _, let env):
                return "run \(base(e)) [\(Broker.location(of: e)), \(h.prefix(8))]"
                    + (a.isEmpty ? " with no arguments" : " WITH \(plural(a.count, "argument"))")
                    + ", giving \(plural(Set(items).count, "secret"))" + (env.isEmpty ? "" : " + \(plural(Set(env).count, "setting"))")
                    + " of \(base(p))"
            case .reveal(let p, let i): return "reveal \(cap(i, 40)) of \(base(p))"
            case .export(let p): return "export all secrets of \(base(p))"
            case .changePolicy: return "change a security policy"
            case .disableMonitoring: return "turn off monitoring"
            case .unlockVault(let n): return "unlock vault \(cap(n, 40))"
            }
        }

        public var summary: String {
            func c(_ s: String, _ n: Int = 1100) -> String { SSHInventory.display(s, limit: n) }
            switch self {
            case .launch(let p, let items, let e, let h, let a, let w, let env):
                let secrets = Array(Set(items)).sorted()
                let others = Array(Set(env)).sorted()
                // The program and exactly how it's run first, then which secrets and settings it gets.
                return "run \(c(e)) (SHA-256 \(c(h, 16))…)"
                    + (a.isEmpty ? " with no arguments" : " with \(a.count) argument\(a.count == 1 ? "" : "s"): " + a.map { "\"" + c($0) + "\"" }.joined(separator: " "))
                    + "\nin \(c(w))\ngiving it \(secrets.count) secret\(secrets.count == 1 ? "" : "s") of project \(c(p)):\n"
                    + secrets.map { "  • " + c($0) }.joined(separator: "\n")
                    + (others.isEmpty ? "" : "\nand passing through: " + others.map { c($0) }.joined(separator: ", "))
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
        public let anchor: String?
        public let expires: Date
        /// What the factor signs or is shown: binds the approval to this action, caller, session and scope
        /// (including a session's length).
        public var bytes: Data {
            let scopeText: String = switch scope { case .once: "once"; case .session(let s): "session:\(s)" }
            var d = Data("franger-broker-challenge-v2".utf8) + nonce + action.digest
            for part in [caller, anchor ?? "", scopeText] { d += Data("\u{0}".utf8) + Data(part.utf8) }
            return d
        }
    }

    /// Checks the user's answer to a challenge (Touch ID with an LAContext, a YubiKey assertion over
    /// `challenge.bytes`, …). Must meet `challenge.requirement`.
    ///
    /// The broker calls `confirm` first, with the full request, which must be shown in full in Franger's own window
    /// (scrollable, nothing cut); only if the user confirms there does it call `authenticate`, whose `headline` (at
    /// most `headlineLimit` characters) goes in the system's Touch ID dialog, which cuts long text short.
    public protocol Authenticator: Sendable {
        func confirm(_ challenge: Challenge, details: String) -> Bool
        func authenticate(_ challenge: Challenge, headline: String) -> Bool
    }
    public static let headlineLimit = 200

    public struct Grant: Sendable, Hashable {
        public let id: String
        public let action: Action
        public let caller: String
        public let anchor: String?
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
        if case .launch(_, _, let exe, let hash, _, _, _) = action {
            guard Self.fileSHA256(exe) == hash.lowercased() else {
                log(caller, action, "refused", "The executable doesn't match its hash.")
                throw Refusal("The program to run doesn't match what was asked for.")
            }
        }
        let rule = rules(action)
        // A session grant is tied to the caller's parent process (the shell or app it runs in), so no other
        // process can reuse it, even one running the same signed program.
        if case .session = scope, caller.sessionAnchor == nil {
            log(caller, action, "refused", "No session to bind to.")
            throw Refusal("Franger can't tell which session this is, so it can only approve one use.")
        }
        guard rule.allows(scope) else {
            log(caller, action, "refused", "Scope not allowed for this action.")
            throw Refusal("This action can only be approved \(rule.allowedScopes == [.once] ? "for one use" : "with a shorter scope").")
        }
        var nonce = [UInt8](repeating: 0, count: 32)
        guard SecRandomCopyBytes(kSecRandomDefault, nonce.count, &nonce) == errSecSuccess else { throw Refusal("No randomness available.") }
        let c = Challenge(id: UUID().uuidString, nonce: Data(nonce), action: action, requirement: rule.requirement, scope: scope,
                          caller: key, anchor: scope == .once ? nil : caller.sessionAnchor, expires: now().addingTimeInterval(Self.challengeLifetime))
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
        guard callerKey(caller) == c.caller, c.anchor == nil || caller.sessionAnchor == c.anchor else {
            log(caller, c.action, "refused", "Approved by a different program than the one that asked.")
            throw Refusal("A different program is answering this request.")
        }
        let scopeText: String = switch c.scope {
        case .once: "Once."
        case .session(let s): "For this session, up to \(s / 3600 > 0 ? "\(s / 3600) hour\(s / 3600 == 1 ? "" : "s")" : "\(s / 60) minutes")."
        }
        // Fixed, security-relevant parts first (verified or not, scope); only the capped action line can vary.
        let headline = (caller.clientKey == nil ? "UNVERIFIED program. " : "") + scopeText + " " + c.action.headline
        precondition(headline.count <= Self.headlineLimit)
        let details = "\(scopeText)\n\(c.action.summary)\nAsked by: \(caller.displayName)\(caller.clientKey == nil ? " (UNVERIFIED)" : "")."
        guard authenticator.confirm(c, details: details) else {
            log(caller, c.action, "denied", "Not confirmed in the details window.")
            throw Refusal("Not approved.")
        }
        guard authenticator.authenticate(c, headline: headline) else {
            log(caller, c.action, "denied", "")
            throw Refusal("Not approved.")
        }
        let expires: Date = switch c.scope {
        case .once: now().addingTimeInterval(Self.challengeLifetime)
        case .session(let s): now().addingTimeInterval(TimeInterval(s))
        }
        let g = Grant(id: UUID().uuidString, action: c.action, caller: c.caller, anchor: c.anchor, scope: c.scope, expires: expires)
        lock.withLock { grants[g.id] = g }
        log(caller, c.action, "approved", c.scope == .once ? "single use" : "session")
        return g
    }

    /// Step 3: use a grant. Only for the same action, from the same caller, before it expires; a single-use grant
    /// is gone afterwards.
    public func redeem(_ grantID: String, for action: Action, from caller: PeerIdentity) throws {
        let key = callerKey(caller)
        func check(_ g: Grant?) -> Refusal? {
            guard let g else { return Refusal("No such approval.") }
            guard g.expires > now() else { return Refusal("The approval expired.") }
            guard g.caller == key, g.anchor == nil || g.anchor == caller.sessionAnchor else { return Refusal("This approval belongs to another program or session.") }
            guard g.action.digest == action.digest else { return Refusal("This approval is for a different action.") }
            return nil
        }
        do {
            if let r = check(lock.withLock({ grants[grantID] })) { throw r }
            // The executable may have been replaced since approval: hash it again, outside the lock (it's file I/O).
            // The launcher hashes it once more through the descriptor it runs from; see docs/m5/broker.md.
            if case .launch(_, _, let exe, let hash, _, _, _) = action, Self.fileSHA256(exe) != hash.lowercased() {
                lock.withLock { grants[grantID] = nil }
                throw Refusal("The program changed since it was approved.")
            }
            let g: Grant = try lock.withLock {
                let g = grants[grantID]
                if let r = check(g) { throw r }
                if g!.scope == .once { grants[grantID] = nil }
                return g!
            }
            log(caller, action, "used", g.scope == .once ? "single use" : "session")
        } catch let r as Refusal {
            log(caller, action, "refused", r.description)
            throw r
        }
    }

    /// Refuses (rather than shortens) anything that couldn't be shown in full and unambiguously: paths must be
    /// absolute and canonical (equal to their realpath, so no links, ".", ".." or "//"), at most 1024 bytes;
    /// secret and vault names must be plain identifiers; at most 200 secrets. Nil when fine.
    public static func validate(_ a: Action) -> String? {
        /// Shown exactly as it is: no control, format, separator, private-use or unassigned characters, no space but
        /// U+0020, and nothing the display would change.
        func plain(_ s: String) -> Bool {
            s.unicodeScalars.allSatisfy { u in
                switch u.properties.generalCategory {
                case .control, .format, .lineSeparator, .paragraphSeparator, .privateUse, .unassigned, .surrogate: return false
                case .spaceSeparator: return u == " "
                default: return true
                }
            } && SSHInventory.display(s, limit: Int.max) == s
        }
        func canonical(_ p: String) -> Bool {
            guard p.hasPrefix("/"), p.utf8.count <= 1024, plain(p), let r = realpath(p, nil) else { return false }
            defer { free(r) }
            return String(cString: r) == p
        }
        func name(_ n: String) -> Bool {
            guard let first = n.unicodeScalars.first, n.unicodeScalars.count <= 128, CharacterSet.letters.contains(first) || first == "_" else { return false }
            let ok = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-")
            return n.unicodeScalars.allSatisfy(ok.contains)
        }
        switch a {
        case .launch(let p, let items, let e, let h, let a, let w, let env):
            guard canonical(p), canonical(e), canonical(w) else { return "Paths must be full, without links or \".\" parts." }
            guard a.count <= 64, a.reduce(0, { $0 + $1.utf8.count }) <= 2048, a.allSatisfy(plain) else {
                return "The program's arguments can't be shown plainly (at most 64, 2 KB in all, plain text)."
            }
            guard env.count <= 64, env.allSatisfy(name) else { return "Passed-through setting names must be plain names." }
            guard !items.isEmpty, Set(items).count <= 200, items.allSatisfy(name) else { return "Secret names must be plain names (letters, digits, _ . -), at most 200." }
            guard h.count == 64, h.allSatisfy(\.isHexDigit) else { return "The program's hash is malformed." }
        case .reveal(let p, let i):
            guard canonical(p), name(i) else { return "The project path or secret name isn't acceptable." }
        case .export(let p):
            guard canonical(p) else { return "The project path isn't acceptable." }
        case .changePolicy(let w):
            guard w.count <= 200, plain(w) else { return "The policy description isn't acceptable." }
        case .unlockVault(let n):
            guard name(n) else { return "The vault name isn't acceptable." }
        case .disableMonitoring:
            break
        }
        // The whole request must fit an approval dialog.
        guard a.summary.count <= 4096 else { return "The request is too long to show in full." }
        return nil
    }

    /// Who could have put the program there, decided from the file system, not from the path's text (an
    /// attacker can shape a path, e.g. /System/Volumes/Data/…, but not the volume or the ownership):
    /// - "macOS, read-only": on the sealed system volume (the read-only root file system mounted at "/");
    /// - "replaceable by you": the file or any folder above it is yours or writable by you, so any program running
    ///   as you could have put it there (home folder, Homebrew, most of /Applications);
    /// - "admin-installed": anything else.
    public static func location(of path: String) -> String {
        var fs = statfs()
        guard path.hasPrefix("/"), statfs(path, &fs) == 0 else { return "unknown location" }
        let flags = fs.f_flags
        let mountPoint = withUnsafeBytes(of: fs.f_mntonname) { String(decoding: $0.prefix(while: { $0 != 0 }), as: UTF8.self) }
        // Only the sealed system volume itself: mounted at "/", the root file system, read-only. A read-only disk
        // image you mounted isn't it.
        if mountPoint == "/", flags & UInt32(MNT_ROOTFS) != 0, flags & UInt32(MNT_RDONLY) != 0 { return "macOS, read-only" }
        // Volumes you mounted, network volumes and volumes that ignore ownership: anyone could have put it there.
        if fs.f_owner == getuid() || flags & UInt32(MNT_LOCAL) == 0 || flags & UInt32(MNT_IGNORE_OWNERSHIP) != 0 { return "replaceable by you" }
        var p = path
        while true {
            var st = stat()
            if lstat(p, &st) != 0 || st.st_uid == getuid() || access(p, W_OK) == 0 { return "replaceable by you" }
            if p == "/" { return "admin-installed" }
            p = (p as NSString).deletingLastPathComponent
            if p.isEmpty { p = "/" }
        }
    }

    /// SHA-256 of a regular file, read through one descriptor opened without following links and checked with
    /// fstat (so a FIFO or a swapped-in link can't stall or redirect it). At most 1 GB. Nil otherwise.
    public static func fileSHA256(_ path: String) -> String? {
        guard path.hasPrefix("/") else { return nil }
        let fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else { return nil }
        defer { close(fd) }
        var st = stat()
        guard fstat(fd, &st) == 0, st.st_mode & S_IFMT == S_IFREG, st.st_size <= 1 << 30 else { return nil }
        var hasher = SHA256()
        var buf = [UInt8](repeating: 0, count: 1 << 20)
        while true {
            let n = buf.withUnsafeMutableBytes { read(fd, $0.baseAddress, $0.count) }
            if n == 0 { break }
            guard n > 0 else { return nil }
            hasher.update(data: buf[0..<n])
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
