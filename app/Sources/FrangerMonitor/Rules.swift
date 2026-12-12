import Foundation

/// A sensitive-asset rule. Rules carry an explicit priority; every matching rule is recorded and the
/// highest-priority one sets the category (M0 lesson: `.env` matched `dotenv` before `watch:`).
public struct AssetRule: Sendable {
    public let id: String
    public let category: AssetCategory
    public let priority: Int
    let matches: @Sendable (String) -> Bool

    public init(id: String, category: AssetCategory, priority: Int, matches: @escaping @Sendable (String) -> Bool) {
        self.id = id
        self.category = category
        self.priority = priority
        self.matches = matches
    }
}

public struct RuleSet: Sendable {
    public private(set) var rules: [AssetRule]
    /// Fast gate for the firehose: when set, a path can only match if it is under one of these folders or its
    /// name is a `.env*` / `.kdbx` file. `defaults` sets it; custom rule sets check every rule.
    let roots: [String]?

    public init(rules: [AssetRule], roots: [String]? = nil) {
        self.rules = rules.sorted { $0.priority > $1.priority }
        self.roots = roots.map { $0.map { $0.hasSuffix("/") ? $0 : $0 + "/" } }
    }

    /// All matching rules, highest priority first.
    public func match(_ path: String) -> [AssetRule] { rules.filter { $0.matches(path) } }

    public func isInteresting(_ path: String) -> Bool {
        if let roots, !roots.contains(where: { path.hasPrefix($0) }) {
            guard let slash = path.lastIndex(of: "/") else { return false }
            let name = path[path.index(after: slash)...]
            guard name.hasPrefix(".env") || name.hasSuffix(".kdbx") else { return false }
        }
        return rules.contains { $0.matches(path) }
    }

    /// Adds another rule set's rules (e.g. the defaults for a simulated home folder in the live check).
    public func merged(with other: RuleSet) -> RuleSet {
        RuleSet(rules: rules + other.rules, roots: roots.flatMap { r in other.roots.map { r + $0 } })
    }

    /// Default rules for this user. Paths must be canonical (`/private/tmp/...`), as ES reports them.
    /// - frangerData: Franger's data folder (key store, history, monitor database).
    /// - protectedEnvFiles: env files whose keys Franger holds.
    /// - watched: extra folders to watch (tests and the live check use these).
    public static func defaults(home: String = NSHomeDirectory(), frangerData: String?, protectedEnvFiles: [String] = [],
                                watched: [String] = []) -> RuleSet {
        func under(_ dir: String) -> @Sendable (String) -> Bool {
            let prefix = dir.hasSuffix("/") ? dir : dir + "/"
            return { $0.hasPrefix(prefix) }
        }
        let h = home
        var rules: [AssetRule] = [
            AssetRule(id: "ssh-key", category: .sshKey, priority: 60) { p in
                guard p.hasPrefix(h + "/.ssh/") else { return false }
                let name = (p as NSString).lastPathComponent
                return !["known_hosts", "known_hosts.old", "config", "authorized_keys"].contains(name) && !name.hasSuffix(".pub")
            },
            AssetRule(id: "aws", category: .cloudCredentials, priority: 60, matches: under(h + "/.aws")),
            AssetRule(id: "gcloud", category: .cloudCredentials, priority: 60, matches: under(h + "/.config/gcloud")),
            AssetRule(id: "azure", category: .cloudCredentials, priority: 60, matches: under(h + "/.azure")),
            AssetRule(id: "kube-config", category: .containerConfig, priority: 60, matches: under(h + "/.kube")),
            AssetRule(id: "docker-config", category: .containerConfig, priority: 60) { $0 == h + "/.docker/config.json" },
            AssetRule(id: "gh-cli", category: .packageTokens, priority: 60) { $0 == h + "/.config/gh/hosts.yml" },
            AssetRule(id: "netrc", category: .packageTokens, priority: 60) { $0 == h + "/.netrc" },
            AssetRule(id: "npmrc", category: .packageTokens, priority: 60) { $0 == h + "/.npmrc" },
            AssetRule(id: "gem-credentials", category: .packageTokens, priority: 60) { $0 == h + "/.gem/credentials" },
            AssetRule(id: "git-credentials", category: .packageTokens, priority: 60) { $0 == h + "/.git-credentials" },
            AssetRule(id: "env-keys", category: .envKeys, priority: 80) { ($0 as NSString).lastPathComponent == ".env.keys" },
            AssetRule(id: "dotenv", category: .dotenv, priority: 40) { p in
                let name = (p as NSString).lastPathComponent
                guard name == ".env" || name.hasPrefix(".env.") else { return false }
                return ![".example", ".sample", ".template", ".dist", ".defaults"].contains { name.hasSuffix($0) } && name != ".env.keys"
            },
            AssetRule(id: "keychain-file", category: .keychainFile, priority: 50, matches: under(h + "/Library/Keychains")),
            AssetRule(id: "chromium-secrets", category: .browserSecrets, priority: 50) { p in
                (p.contains("/Google/Chrome/") || p.contains("/BraveSoftware/") || p.contains("/Microsoft Edge/")
                    || p.contains("/Arc/User Data/") || p.contains("/Chromium/"))
                    && (p.hasSuffix("/Login Data") || p.hasSuffix("/Cookies") || p.hasSuffix("/Web Data") || p.hasSuffix("/Local State"))
            },
            AssetRule(id: "firefox-secrets", category: .browserSecrets, priority: 50) { p in
                p.contains("/Firefox/Profiles/") && (p.hasSuffix("/logins.json") || p.hasSuffix("/key4.db") || p.hasSuffix("/cookies.sqlite"))
            },
            AssetRule(id: "safari-cookies", category: .browserSecrets, priority: 50) { $0.hasSuffix("/Cookies/Cookies.binarycookies") },
            AssetRule(id: "password-manager", category: .passwordManager, priority: 50) { p in
                p.contains("/Group Containers/2BUA8C4S2C.com.1password") || p.contains("/Application Support/Bitwarden/")
                    || p.contains("/Application Support/KeePassXC/") || p.hasSuffix(".kdbx")
            },
        ]
        if let frangerData {
            rules.append(AssetRule(id: "franger-data", category: .frangerData, priority: 100, matches: under(frangerData)))
        }
        let protected = Set(protectedEnvFiles)
        if !protected.isEmpty {
            rules.append(AssetRule(id: "protected-env", category: .protectedEnv, priority: 90) { protected.contains($0) })
        }
        for w in watched {
            rules.append(AssetRule(id: "watch:" + PathDisplay.familiar(w, home: h), category: .watched, priority: 10, matches: under(w)))
        }
        // Everything but the name-based rules (.env*, .kdbx) lives under one of these.
        let roots = [h] + [frangerData].compactMap { $0 } + watched + protected.map { ($0 as NSString).deletingLastPathComponent }
        return RuleSet(rules: rules, roots: roots)
    }
}

/// Expected accessors, keyed on code-signing identity (M0: Spotlight, Intego and Bitwarden were the benign
/// matches in a live run). Team IDs here were checked with `codesign -dv` against apps installed on the
/// development Mac on 2026-12-12; others are left out rather than guessed.
public struct TrustPolicy: Sendable {
    /// Apple indexers and services that read everything. Trusted only when Apple-signed (platform binary).
    public var platformIndexers: [String: String] = [
        "com.apple.mds": "Spotlight", "com.apple.mdworker_shared": "Spotlight", "com.apple.mdworker": "Spotlight",
        "com.apple.mds_stores": "Spotlight", "com.apple.backupd": "Time Machine", "com.apple.quicklook.ThumbnailsAgent": "Quick Look",
    ]
    /// Security and backup software that opens files after they change, by team ID.
    public var securitySoftware: [String: String] = [
        "TCG22P5KE4": "Intego",     // verified: /Applications/Intego.app
        "G4K4BQ7S8J": "Backblaze",  // verified: /Applications/Backblaze.app
    ]
    /// Owner apps per category, by team ID (an app opening its own store).
    public var owners: [AssetCategory: [String: String]] = [
        .passwordManager: ["LTZ2PFU5D6": "Bitwarden"],     // verified: /Applications/Bitwarden.app
        .browserSecrets: ["EQHXZ8M8AV": "Google Chrome"],  // verified: /Applications/Google Chrome.app
    ]
    /// Apple-signed owners per category (Safari for its cookies, Keychain users for keychain files).
    public var platformOwners: [AssetCategory: [String: String]] = [
        .browserSecrets: ["com.apple.Safari": "Safari", "com.apple.WebKit.Networking": "Safari",
                          "com.apple.Safari.SafeBrowsing.Service": "Safari"],
        .keychainFile: ["com.apple.security": "security", "com.apple.securityd": "securityd", "com.apple.secd": "secd",
                        "com.apple.trustd": "trustd", "com.apple.keychainaccess": "Keychain Access"],
    ]
    /// Franger's own binaries: the folder the running monitor lives in. Matching by path is acceptable here only
    /// because the folder is the user's own build/app bundle; a signed build (M5) should check the team ID instead.
    public var frangerExecutableDirs: [String] = []

    public init() {}

    public func classify(_ p: ProcessIdentity, category: AssetCategory) -> Trust {
        if frangerExecutableDirs.contains(where: { p.executablePath.hasPrefix($0.hasSuffix("/") ? $0 : $0 + "/") }) {
            return .franger
        }
        if p.platformBinary, let s = p.signingID, let n = platformIndexers[s] { return .platformIndexer(n) }
        if let t = p.teamID, !p.platformBinary, let n = securitySoftware[t] { return .securitySoftware(n) }
        if category == .frangerData { return .none } // no app other than Franger owns Franger's key store
        if p.platformBinary, let s = p.signingID, let n = platformOwners[category]?[s] { return .owner(n) }
        if let t = p.teamID, !p.platformBinary, let n = owners[category]?[t] { return .owner(n) }
        return .none
    }
}
