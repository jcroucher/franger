import Foundation

/// File-system event types Franger asks eslogger (or, later, a native Endpoint Security client) for.
/// Only `open` and `exec` shapes were seen in the M0 live run; the others are parsed leniently.
public enum EventKind: String, Sendable, Codable, CaseIterable {
    case open, exec, close, create, rename, unlink, clone, copyfile

    /// What `eslogger` is started with. Not `close`: it doubles the firehose (half of all events in the M4 live run)
    /// and adds little over `open`, whose flags already say whether a file was opened for writing. The parser still
    /// reads `close` if a capture has it.
    public static var esloggerArguments: [String] { allCases.filter { $0 != .close }.map(\.rawValue) }

    /// Events that duplicate a file (or move it), so a credential file may now exist somewhere unwatched.
    public var isCopyOrMove: Bool { self == .clone || self == .copyfile || self == .rename }
}

/// Who did something, as reported by the OS. Never the command line: arguments can hold secrets (PLAN §3).
public struct ProcessIdentity: Sendable, Hashable, Codable {
    public var executablePath: String
    public var signingID: String?
    public var teamID: String?
    public var platformBinary: Bool
    public var adhocSigned: Bool   // CS_ADHOC, or no signature flags at all
    public var cdhash: String?
    public var pid: Int
    public var ppid: Int?
    public var responsiblePid: Int?

    public init(executablePath: String, signingID: String? = nil, teamID: String? = nil, platformBinary: Bool = false,
                adhocSigned: Bool = false, cdhash: String? = nil, pid: Int, ppid: Int? = nil, responsiblePid: Int? = nil) {
        self.executablePath = executablePath
        self.signingID = signingID
        self.teamID = teamID
        self.platformBinary = platformBinary
        self.adhocSigned = adhocSigned
        self.cdhash = cdhash
        self.pid = pid
        self.ppid = ppid
        self.responsiblePid = responsiblePid
    }

    /// Stable identity used for baselines and exclusions: signer when there is one, otherwise the exact binary.
    /// A team ID or platform signature says who built it, not that it is safe (PLAN §5.5).
    public var accessorKey: String {
        if platformBinary, let s = signingID { return "apple:\(s)" }
        if let t = teamID, let s = signingID { return "team:\(t):\(s)" }
        return "binary:\(executablePath)#\(cdhash ?? "unknown")"
    }

    /// Unsigned or ad-hoc signed, and not part of macOS: nobody vouches for who made it.
    public var isUnattributed: Bool { !platformBinary && teamID == nil }

    public var displayName: String { (executablePath as NSString).lastPathComponent }
}

/// One file path an event touched, and how.
public struct EventPath: Sendable, Hashable, Codable {
    public enum Role: String, Sendable, Codable { case file, source, destination }
    public var role: Role
    public var path: String

    public init(role: Role, path: String) {
        self.role = role
        self.path = path
    }
}

/// A normalised event from any provider.
public struct AccessEvent: Sendable, Hashable, Codable {
    public var kind: EventKind
    public var time: Date
    public var process: ProcessIdentity
    public var paths: [EventPath]
    public var write: Bool          // open for writing / close after modification
    public var behaviour: Behaviour? // exec only: what the launch does, from its arguments (which are not kept)

    public init(kind: EventKind, time: Date, process: ProcessIdentity, paths: [EventPath], write: Bool, behaviour: Behaviour? = nil) {
        self.kind = kind
        self.time = time
        self.process = process
        self.paths = paths
        self.write = write
        self.behaviour = behaviour
    }
}

/// Kinds of credential asset. Grouping matters for correlation: one process reading two different
/// kinds (say SSH keys and browser cookies) is more interesting than one reading many of the same.
public enum AssetCategory: String, Sendable, Codable, CaseIterable {
    case frangerData = "franger-data"
    case protectedEnv = "protected-env"
    case envKeys = "env-keys"
    case sshKey = "ssh-key"
    case cloudCredentials = "cloud-credentials"
    case containerConfig = "container-config"
    case packageTokens = "package-tokens"
    case dotenv
    case keychainFile = "keychain-file"
    case browserSecrets = "browser-secrets"
    case passwordManager = "password-manager"
    case startupItem = "startup-item"
    case watched

    public var label: String {
        switch self {
        case .frangerData: "Franger key store"
        case .protectedEnv: "Protected env file"
        case .envKeys: ".env.keys file"
        case .sshKey: "SSH key"
        case .cloudCredentials: "Cloud credentials"
        case .containerConfig: "Kubernetes / Docker config"
        case .packageTokens: "Package / Git tokens"
        case .dotenv: "Plain .env file"
        case .keychainFile: "Keychain file"
        case .browserSecrets: "Browser passwords / cookies"
        case .passwordManager: "Password manager vault"
        case .startupItem: "Startup item"
        case .watched: "Watched folder"
        }
    }

    /// Plain `.env` files are read by every dev tool all day; only baseline changes are reported for them.
    public var isCredentialStore: Bool { self != .dotenv && self != .watched && self != .startupItem }
}

/// A sensitive access after filtering, ready to store. Paths and identity only, no contents or arguments.
public struct SensitiveAccess: Sendable, Hashable, Identifiable {
    public var id: Int64 = 0
    public var time: Date
    public var kind: EventKind
    public var path: String           // canonical, as the kernel reported it
    public var destination: String?   // for copies and renames
    public var rules: [String]        // every matching rule, highest priority first
    public var category: AssetCategory
    public var write: Bool
    public var process: ProcessIdentity
    public var responsiblePath: String? // "launched from", when the responsible process was seen
    public var trust: Trust

    public var displayPath: String { PathDisplay.familiar(path) }
}

/// Why an access is expected. Keyed on code-signing identity, never on path.
public enum Trust: Sendable, Hashable, Codable {
    case none
    case owner(String)            // the app that owns this store (e.g. Bitwarden opening its vault)
    case platformIndexer(String)  // Spotlight and similar, Apple-signed
    case securitySoftware(String) // antivirus / backup tools that scan files on write
    case franger                  // Franger itself

    public var label: String? {
        switch self {
        case .none: nil
        case .owner(let n): "\(n) opening its own data"
        case .platformIndexer(let n): "macOS indexer (\(n))"
        case .securitySoftware(let n): "known security software (\(n))"
        case .franger: "Franger"
        }
    }

    public var isExpected: Bool { self != .none }

    var storageValue: String {
        switch self {
        case .none: ""
        case .owner(let n): "owner:" + n
        case .platformIndexer(let n): "indexer:" + n
        case .securitySoftware(let n): "security:" + n
        case .franger: "franger"
        }
    }

    init(storageValue s: String) {
        let parts = s.split(separator: ":", maxSplits: 1).map(String.init)
        switch parts.first {
        case "owner": self = .owner(parts.count > 1 ? parts[1] : "")
        case "indexer": self = .platformIndexer(parts.count > 1 ? parts[1] : "")
        case "security": self = .securitySoftware(parts.count > 1 ? parts[1] : "")
        case "franger": self = .franger
        default: self = .none
        }
    }
}

public struct Incident: Sendable, Hashable, Identifiable {
    public enum Kind: String, Sendable, Codable {
        case multiCategory = "multi-category"   // one process tree touching unrelated credential stores
        case unattributed                       // unsigned/ad-hoc code opening a credential store
        case copied                             // a credential file was cloned, copied or renamed
        case frangerStore = "franger-store"     // something other than Franger opened Franger's key store
        case newAccessor = "new-accessor"       // first time this program touched this kind of asset (after learning)
        case binaryChanged = "binary-changed"   // same signer, different binary hash
        case stealerBehaviour = "stealer-behaviour" // a launch that matches what infostealers do (PLAN §5.5)
        case packageScript = "package-script"   // code started by a script runtime opened a credential store
        case newPersistence = "new-persistence" // code started by a script runtime added a startup item
    }
    public enum Severity: Int, Sendable, Codable, Comparable {
        case low = 1, medium, high
        public static func < (a: Self, b: Self) -> Bool { a.rawValue < b.rawValue }
        public var label: String { ["", "Low", "Medium", "High"][rawValue] }
    }

    public var id: Int64 = 0
    public var kind: Kind
    public var severity: Severity
    public var title: String
    public var detail: String
    public var firstSeen: Date
    public var lastSeen: Date
    public var count: Int
    public var accessorKey: String
    public var categories: [AssetCategory]
    public var paths: [String]        // canonical
    public var process: ProcessIdentity
    public var responsiblePath: String?
}

/// Paths as people know them. The kernel reports resolved paths (`/private/tmp`, not `/tmp`).
public enum PathDisplay {
    public static func familiar(_ path: String, home: String = NSHomeDirectory()) -> String {
        var p = path
        for prefix in ["/private/tmp/", "/private/var/", "/private/etc/"] where p.hasPrefix(prefix) {
            p = String(p.dropFirst("/private".count))
        }
        if p == home { return "~" }
        if p.hasPrefix(home + "/") { return "~" + p.dropFirst(home.count) }
        return p
    }

    /// The form the kernel reports, for matching configured roots against events.
    public static func canonical(_ path: String) -> String {
        if let r = realpath(path, nil) { defer { free(r) }; return String(cString: r) }
        for (from, to) in [("/tmp/", "/private/tmp/"), ("/var/", "/private/var/"), ("/etc/", "/private/etc/")] where path.hasPrefix(from) {
            return to + path.dropFirst(from.count)
        }
        return path
    }
}
