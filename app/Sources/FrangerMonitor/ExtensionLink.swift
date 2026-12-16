import CryptoKit
import Foundation

/// How the app and frangerctl talk to Franger's Endpoint Security system extension (full mode, PLAN §7.1).
///
/// macOS starts the extension as root and registers its XPC service. The extension accepts a connection only from
/// Franger's app or frangerctl, signed with CCFuse's Developer ID; the caller accepts only the extension, signed the
/// same way. Each connection subscribes for its own user: the extension checks the home folder against the
/// connecting user, and passes on only events about that user's files and processes.
public enum ExtensionLink {
    public static let teamID = "W6G9R6W5R8"
    public static let appID = "com.shincro.franger"
    public static let extensionID = "com.shincro.franger.es"
    public static let frangerctlID = "com.shincro.franger.frangerctl"
    /// NSEndpointSecurityMachServiceName in the extension's Info.plist (build-app.sh). Starts with the team ID.
    public static let machService = teamID + "." + extensionID + ".xpc"

    /// Apple-issued Developer ID, this team, one of these identifiers.
    static func requirement(identifiers: [String]) -> String {
        let ids = identifiers.map { "identifier \"\($0)\"" }.joined(separator: " or ")
        return "anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] and certificate leaf[field.1.2.840.113635.100.6.1.13]"
            + " and certificate leaf[subject.OU] = \"\(teamID)\" and (\(ids))"
    }

    /// Who the extension talks to.
    public static var clientRequirement: String { requirement(identifiers: [appID, frangerctlID]) }
    /// Who the app and frangerctl talk to.
    public static var extensionRequirement: String { requirement(identifiers: [extensionID]) }

    /// Most native-stream bytes the extension holds for one subscriber that isn't keeping up; beyond it, events are
    /// dropped and counted (reported as dropped in the next health line).
    public static let maxBuffered = 4 << 20
}

/// The extension's side: one subscription per connection.
@objc public protocol FrangerExtensionService {
    /// Starts streaming to the caller's sink. `error` is nil when streaming started; otherwise why not.
    /// `ignored`: watch paths that were left out because they aren't the caller's.
    func subscribe(home: String, data: String?, watch: [String],
                   reply: @escaping @Sendable (_ error: String?, _ ignored: [String]) -> Void)
}

/// The caller's side.
@objc public protocol FrangerExtensionSink: Sendable { // XPC proxies may be used from any thread
    /// Native stream lines (NativeStream.encode). One batch in flight at a time: the extension waits for the reply.
    func receive(_ lines: Data, reply: @escaping @Sendable () -> Void)
}

/// A subscription as the extension accepts it: every path canonical, and the caller's own.
public struct ExtensionSubscription: Sendable, Equatable {
    public let uid: uid_t
    public let home: String
    public let data: String?
    public let watch: [String]
    public let ignored: [String]

    public static let maxWatch = 512
    public static let maxPath = 4096

    public enum Refusal: Error, Equatable, CustomStringConvertible {
        case root, unknownUser, notYourHome, dataNotYours, tooMany

        public var description: String {
            switch self {
            case .root: "Franger's monitor runs as you, not as root."
            case .unknownUser: "The extension couldn't look up your account."
            case .notYourHome: "That isn't your home folder."
            case .dataNotYours: "Franger's data folder must be in your home folder, or yours."
            case .tooMany: "Too many folders to watch (at most \(maxWatch))."
            }
        }
    }

    /// Checks a request from user `uid`. A path is the caller's when, once symlinks are resolved, it is inside their
    /// home folder or owned by them. The home folder must be exactly theirs; a watch path that isn't theirs is left
    /// out (and listed in `ignored`) rather than refusing everything.
    public static func validate(uid: uid_t, home: String, data: String?, watch: [String],
                                userHome: (uid_t) -> String?, owner: (String) -> uid_t?,
                                canonical: (String) -> String = PathDisplay.canonical) throws -> ExtensionSubscription {
        guard uid != 0 else { throw Refusal.root }
        guard let real = userHome(uid).map(canonical), real.hasPrefix("/"), real != "/" else { throw Refusal.unknownUser }
        guard home.count <= maxPath, canonical(home) == real else { throw Refusal.notYourHome }
        guard watch.count <= maxWatch else { throw Refusal.tooMany }
        func isTheirs(_ given: String) -> String? {
            guard given.hasPrefix("/"), given.count <= maxPath, !given.contains("\0") else { return nil }
            let p = canonical(given)
            if p == real || p.hasPrefix(real + "/") { return p }
            return owner(p) == uid ? p : nil
        }
        var d: String?
        if let data {
            guard let p = isTheirs(data) else { throw Refusal.dataNotYours }
            d = p
        }
        var kept: [String] = []
        var ignored: [String] = []
        for w in watch {
            if let p = isTheirs(w) { if !kept.contains(p) { kept.append(p) } } else { ignored.append(w) }
        }
        return ExtensionSubscription(uid: uid, home: real, data: d, watch: kept, ignored: ignored)
    }

    /// The same pre-filter rules `franger-es stream` uses. The monitor re-checks everything with its full rules.
    public var rules: RuleSet { RuleSet.defaults(home: home, frangerData: data, watched: watch) }
}

/// What a subscriber gets of an event, if anything. The subscriber's own processes (by effective or real user) are
/// theirs in full: matching paths, process lineage (exec, fork) and possible copies (create). Another account's
/// process reaches them only through a matching path that is theirs: inside their home, data folder or accepted
/// watch paths, in the shared persistence folders, or a file they own (as Endpoint Security reported it). Every
/// other path in such an event is replaced by `hidden`, keeping its role, so a rename or copy between accounts
/// never shows where the other account's file is. Rules that match by name anywhere (.env, .env.keys, *.kdbx)
/// therefore never show one account what another does with its own files.
public enum ExtensionRouting {
    /// Folders every account shares; a new launch agent or daemon there affects them all.
    public static let sharedScopes = ["/Library/LaunchAgents/", "/Library/LaunchDaemons/"]
    /// Stands in for a path that isn't the subscriber's. Not absolute, so no rule matches it.
    public static let hidden = "(another account's file)"

    /// Stands in for another account's program: a code derived from its path with the extension's in-memory key
    /// (stable while it runs, different for each program, and not reversible to the path), so baselines and
    /// exclusions don't merge different programs. A script runtime keeps its name (node, python, ...), which the
    /// monitor's lineage rules go by.
    public static func hiddenProgram(_ path: String, key: SymmetricKey) -> String {
        let mac = HMAC<SHA256>.authenticationCode(for: Data(path.utf8), using: key)
        let code = mac.prefix(8).map { String(format: "%02x", $0) }.joined()
        let label = "(another account's program " + code + ")"
        return StealerRules.runtime(forExecutable: path).map { label + "/" + $0 } ?? label
    }

    /// - owners: each path's owner from the event itself (never looked up afterwards).
    /// - key: the extension's in-memory key for `hiddenProgram`.
    public static func deliver(_ e: AccessEvent, euid: uid_t, ruid: uid_t, owners: [String: uid_t],
                               to s: ExtensionSubscription, rules: RuleSet, key: SymmetricKey) -> AccessEvent? {
        if euid == s.uid || ruid == s.uid {
            if e.paths.contains(where: { rules.isInteresting($0.path) }) { return e }
            switch e.kind {
            case .exec, .fork, .create: return e
            default: return nil
            }
        }
        func theirs(_ p: String) -> Bool { inScope(p, of: s) || owners[p] == s.uid }
        guard e.paths.contains(where: { rules.isInteresting($0.path) && theirs($0.path) }) else { return nil }
        // Built from an explicit list of fields, so a field added to AccessEvent later isn't passed on by accident.
        // The program keeps its signing identity and code hash (who did it), but its path only when it isn't inside
        // some other account's home folder; the working folder only when it's the subscriber's; the launch details
        // (behaviour, agent, child) never.
        var process = e.process
        if !theirs(process.executablePath), inOtherHome(process.executablePath, of: s) {
            process.executablePath = hiddenProgram(process.executablePath, key: key)
        }
        return AccessEvent(kind: e.kind, time: e.time, process: process,
                           paths: e.paths.map { theirs($0.path) ? $0 : EventPath(role: $0.role, path: hidden) },
                           write: e.write, behaviour: nil, cwd: e.cwd.flatMap { theirs($0) ? $0 : nil }, childPid: nil, agent: nil)
    }

    /// Inside a home folder that isn't the subscriber's (macOS keeps them in /Users).
    static func inOtherHome(_ path: String, of s: ExtensionSubscription) -> Bool {
        path.hasPrefix("/Users/") && !(path == s.home || path.hasPrefix(s.home + "/")) || path.hasPrefix("/var/root/") || path.hasPrefix("/private/var/root/")
    }

    static func inScope(_ path: String, of s: ExtensionSubscription) -> Bool {
        func under(_ dir: String) -> Bool { path == dir || path.hasPrefix(dir.hasSuffix("/") ? dir : dir + "/") }
        return under(s.home) || s.data.map(under) == true || s.watch.contains(where: under) || sharedScopes.contains(where: under)
    }
}
