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

/// Which subscriber gets an event. A path the subscriber's rules care about always goes to them, whoever opened
/// it. Process lineage (exec, fork) and possible copies (create) go only to the user the process runs as, so one
/// account never sees what another runs.
public enum ExtensionRouting {
    public static func delivers(_ e: AccessEvent, euid: uid_t, ruid: uid_t, to uid: uid_t, rules: RuleSet) -> Bool {
        if e.paths.contains(where: { rules.isInteresting($0.path) }) { return true }
        switch e.kind {
        case .exec, .fork, .create: return euid == uid || ruid == uid
        default: return false
        }
    }
}
