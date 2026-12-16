import Foundation
import Security

/// A sensitive-asset rule. Rules carry an explicit priority; every matching rule is recorded and the
/// highest-priority one sets the category (M0 lesson: `.env` matched `dotenv` before `watch:`).
public struct AssetRule: Sendable {
    /// Where a rule can match, checked on raw bytes before its (slower) closure runs. Most of the firehose is
    /// opens under the home folder, so "anywhere under home" is not a useful gate; each rule names its own folders.
    public enum Scope: Sendable {
        case anywhere                 // custom rules: always ask the closure
        case under([String])          // the path starts with one of these (folders end in "/", files are exact)
        case name                     // name-based (.env*, .kdbx): any folder
    }

    public let id: String
    public let category: AssetCategory
    public let priority: Int
    public let scope: Scope
    let prefixes: [[UInt8]]
    let matches: @Sendable (String) -> Bool

    public init(id: String, category: AssetCategory, priority: Int, scope: Scope = .anywhere,
                matches: @escaping @Sendable (String) -> Bool) {
        self.id = id
        self.category = category
        self.priority = priority
        self.scope = scope
        if case .under(let p) = scope { prefixes = p.map { Array($0.utf8) } } else { prefixes = [] }
        self.matches = matches
    }

    func applies(to path: String, nameGate: Bool) -> Bool {
        switch scope {
        case .anywhere: return matches(path)
        case .name: return nameGate && matches(path)
        case .under:
            var hit = false
            path.utf8.withContiguousStorageIfAvailable { b in
                hit = prefixes.contains { p in p.count <= b.count && memcmp(b.baseAddress!, p, p.count) == 0 }
            } ?? { hit = prefixes.contains { path.utf8.starts(with: $0) } }()
            return hit && matches(path)
        }
    }
}

public struct RuleSet: Sendable {
    public private(set) var rules: [AssetRule]

    public init(rules: [AssetRule]) {
        self.rules = rules.sorted { $0.priority > $1.priority }
    }

    /// The file name starts with ".env" or ends with ".kdbx": the only rules that can match in any folder.
    static func nameGate(_ path: String) -> Bool {
        let u = path.utf8
        guard let slash = u.lastIndex(of: UInt8(ascii: "/")) else { return false }
        let name = u[u.index(after: slash)...]
        return name.starts(with: ".env".utf8) || name.reversed().starts(with: "xbdk.".utf8)
    }

    /// All matching rules, highest priority first.
    public func match(_ path: String) -> [AssetRule] {
        let gate = Self.nameGate(path)
        return rules.filter { $0.applies(to: path, nameGate: gate) }
    }

    /// Called for every path in the firehose; must stay cheap for paths no rule can match.
    public func isInteresting(_ path: String) -> Bool {
        let gate = Self.nameGate(path)
        return rules.contains { $0.applies(to: path, nameGate: gate) }
    }

    /// Adds another rule set's rules (e.g. the defaults for a simulated home folder in the live check).
    public func merged(with other: RuleSet) -> RuleSet {
        RuleSet(rules: rules + other.rules)
    }

    /// Default rules for this user. Paths must be canonical (`/private/tmp/...`), as ES reports them.
    /// - frangerData: Franger's data folder (key store, history, monitor database).
    /// - protectedEnvFiles: env files whose keys Franger holds.
    /// - watched: extra folders to watch (tests and the live check use these).
    /// - canaries: decoy credential files Franger planted (any access is an alert).
    public static func defaults(home: String = NSHomeDirectory(), frangerData: String?, protectedEnvFiles: [String] = [],
                                watched: [String] = [], canaries: [String] = []) -> RuleSet {
        let h = home
        let appSupport = h + "/Library/Application Support/"
        func rule(_ id: String, _ c: AssetCategory, _ priority: Int, under dir: String) -> AssetRule {
            AssetRule(id: id, category: c, priority: priority, scope: .under([dir + "/"]), matches: { _ in true })
        }
        func exact(_ id: String, _ c: AssetCategory, _ path: String) -> AssetRule {
            AssetRule(id: id, category: c, priority: 60, scope: .under([path])) { $0 == path }
        }
        var rules: [AssetRule] = [
            AssetRule(id: "ssh-key", category: .sshKey, priority: 60, scope: .under([h + "/.ssh/"])) { p in
                guard p.hasPrefix(h + "/.ssh/") else { return false }
                let name = (p as NSString).lastPathComponent
                return !["known_hosts", "known_hosts.old", "config", "authorized_keys"].contains(name) && !name.hasSuffix(".pub")
            },
            rule("aws", .cloudCredentials, 60, under: h + "/.aws"),
            rule("gcloud", .cloudCredentials, 60, under: h + "/.config/gcloud"),
            rule("azure", .cloudCredentials, 60, under: h + "/.azure"),
            rule("kube-config", .containerConfig, 60, under: h + "/.kube"),
            exact("docker-config", .containerConfig, h + "/.docker/config.json"),
            exact("gh-cli", .packageTokens, h + "/.config/gh/hosts.yml"),
            exact("netrc", .packageTokens, h + "/.netrc"),
            exact("npmrc", .packageTokens, h + "/.npmrc"),
            exact("gem-credentials", .packageTokens, h + "/.gem/credentials"),
            exact("git-credentials", .packageTokens, h + "/.git-credentials"),
            AssetRule(id: "env-keys", category: .envKeys, priority: 80, scope: .name) { ($0 as NSString).lastPathComponent == ".env.keys" },
            AssetRule(id: "dotenv", category: .dotenv, priority: 40, scope: .name) { p in
                let name = (p as NSString).lastPathComponent
                guard name == ".env" || name.hasPrefix(".env.") else { return false }
                return ![".example", ".sample", ".template", ".dist", ".defaults"].contains { name.hasSuffix($0) } && name != ".env.keys"
            },
            rule("keychain-file", .keychainFile, 50, under: h + "/Library/Keychains"),
            AssetRule(id: "chromium-secrets", category: .browserSecrets, priority: 50, scope: .under([appSupport])) { p in
                (p.contains("/Google/Chrome/") || p.contains("/BraveSoftware/") || p.contains("/Microsoft Edge/")
                    || p.contains("/Arc/User Data/") || p.contains("/Chromium/"))
                    && (p.hasSuffix("/Login Data") || p.hasSuffix("/Cookies") || p.hasSuffix("/Web Data") || p.hasSuffix("/Local State"))
            },
            AssetRule(id: "firefox-secrets", category: .browserSecrets, priority: 50, scope: .under([appSupport + "Firefox/Profiles/"])) { p in
                p.contains("/Firefox/Profiles/") && (p.hasSuffix("/logins.json") || p.hasSuffix("/key4.db") || p.hasSuffix("/cookies.sqlite"))
            },
            AssetRule(id: "safari-cookies", category: .browserSecrets, priority: 50, scope: .under([h + "/Library/"])) { $0.hasSuffix("/Cookies/Cookies.binarycookies") },
            AssetRule(id: "password-manager", category: .passwordManager, priority: 50,
                      scope: .under([h + "/Library/Group Containers/2BUA8C4S2C.com.1password", appSupport + "Bitwarden/",
                                     appSupport + "KeePassXC/"])) { _ in true },
            // Writes only matter here (the engine ignores reads): new launch agents, edited shell profiles, new SSH login keys.
            AssetRule(id: "startup-item", category: .startupItem, priority: 30,
                      scope: .under([h + "/Library/LaunchAgents/", "/Library/LaunchAgents/", "/Library/LaunchDaemons/",
                                     h + "/.ssh/authorized_keys"] + ["/.zshenv", "/.zprofile", "/.zshrc", "/.zlogin", "/.bash_profile", "/.bashrc", "/.profile"].map { h + $0 })) { _ in true },
            AssetRule(id: "keepass-db", category: .passwordManager, priority: 50, scope: .name) { $0.hasSuffix(".kdbx") },
        ]
        if let frangerData {
            rules.append(rule("franger-data", .frangerData, 100, under: frangerData.hasSuffix("/") ? String(frangerData.dropLast()) : frangerData))
        }
        let protected = Set(protectedEnvFiles)
        if !protected.isEmpty {
            rules.append(AssetRule(id: "protected-env", category: .protectedEnv, priority: 90, scope: .under(Array(protected))) { protected.contains($0) })
        }
        // Below Franger's data (100), protected env files (90) and .env.keys (80), so a decoy list naming one of those
        // can never replace its own rule; above the ordinary credential rules (60) it shares folders with.
        let decoys = Set(canaries)
        if !decoys.isEmpty {
            rules.append(AssetRule(id: "canary", category: .canary, priority: 70, scope: .under(Array(decoys))) { decoys.contains($0) })
        }
        for w in watched {
            rules.append(rule("watch:" + PathDisplay.familiar(w, home: h), .watched, 10, under: w.hasSuffix("/") ? String(w.dropLast()) : w))
        }
        return RuleSet(rules: rules)
    }
}

/// Expected accessors, keyed on code-signing identity (M0: Spotlight, Intego and Bitwarden were the benign
/// matches in a live run). Team IDs here were checked with `codesign -dv` against apps installed on the
/// development Mac on 2026-12-12; others are left out rather than guessed.
public struct TrustPolicy: Sendable {
    /// Whose sandbox containers count as "own" (<home>/Library/Containers/<id>/).
    public var home: String = NSHomeDirectory()
    /// The developer team of the installed app a sandbox container belongs to, or nil when unknown or ambiguous
    /// (then no program counts as its owner). frangerctl looks it up from the installed app (ContainerTeams).
    public var containerTeam: @Sendable (String) -> String? = { _ in nil }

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
    /// Franger's own binaries, by path and code hash (cdhash), recorded when the monitor starts. A process is Franger
    /// only if both match: a program copied into Franger's folder, or a binary replaced there while monitoring, has
    /// a different cdhash. (The folder is the user's own, so a path alone would let malware running as the user
    /// borrow Franger's trust.) A Developer ID build (M5) can check the team ID as well.
    public var frangerBinaries: [String: String] = [:] // canonical path → lowercase hex cdhash

    /// The binaries Franger ships next to each other in Contents/MacOS (or a build folder).
    public static let frangerBinaryNames = ["Franger", "frangerctl", "franger-es", "gitleaks", "osv-scanner", "opengrep"]

    /// Records the cdhash of each Franger binary in `folder` that has a valid signature (ad hoc counts: on Apple
    /// silicon every binary is at least ad-hoc signed).
    public static func frangerBinaries(inFolder folder: String) -> [String: String] {
        var out: [String: String] = [:]
        for name in frangerBinaryNames {
            let path = folder + "/" + name
            if let hash = CodeHash.cdhash(ofFileAt: path) { out[path] = hash }
        }
        return out
    }

    public func isFranger(_ p: ProcessIdentity) -> Bool {
        guard let expected = frangerBinaries[p.executablePath], let actual = p.cdhash?.lowercased() else { return false }
        return actual == expected
    }

    public init() {}

    /// The app itself (not frangerctl, whose `run` and `install` start the user's own code).
    public func isFrangerApp(_ p: ProcessIdentity) -> Bool {
        (p.executablePath as NSString).lastPathComponent == "Franger" && isFranger(p)
    }

    /// Homebrew's gitleaks, which the secret scan uses when the app has no bundled copy (a bundled copy is one of
    /// `frangerBinaries` already). Homebrew's folder is the user's, so it's pinned like Franger's own binaries: the
    /// cdhash must be one recorded when the monitor started, not just the path.
    public var scannerHashes: Set<String> = []
    /// Homebrew's installed gh, path → cdhash, taken when the monitor starts (ghBuilds()).
    public var ghBuilds: [String: String] = [:]
    public static let scannerCellars = ["/opt/homebrew/Cellar/gitleaks/", "/usr/local/Cellar/gitleaks/"]

    public func isFrangerScanner(_ p: ProcessIdentity) -> Bool {
        let path = p.executablePath
        guard Self.scannerCellars.contains(where: { path.hasPrefix($0) }), (path as NSString).lastPathComponent == "gitleaks",
              !path.contains("/../"), let hash = p.cdhash?.lowercased() else { return false }
        return scannerHashes.contains(hash)
    }

    public static let keychainAPI = Trust.owner("the macOS keychain")
    public static let securityTool = Trust.owner("Apple's security tool (its command is checked when it starts)")

    /// Apple-signed tools that read or send arbitrary files: never keychain API use.
    public static let generalPurposeTools: Set<String> = [
        "com.apple.curl", "com.apple.nc", "com.apple.scp", "com.apple.sftp", "com.apple.ssh", "com.apple.rsync", "com.apple.cp",
        "com.apple.cat", "com.apple.ditto", "com.apple.bsdtar", "com.apple.zip", "com.apple.gzip", "com.apple.dd", "com.apple.base64",
        "com.apple.openssl", "com.apple.sqlite3", "com.apple.xxd", "com.apple.hexdump", "com.apple.strings", "com.apple.tee",
        "com.apple.mv", "com.apple.osascript", "com.apple.security", "com.apple.ftp", "com.apple.mail.cli", "com.apple.pax",
        "com.apple.cpio", "com.apple.head", "com.apple.tail", "com.apple.less", "com.apple.more", "com.apple.od", "com.apple.uuencode",
    ]

    /// Where Apple's apps and services live, protected by System Integrity Protection (the sealed system volume).
    /// /usr/libexec also holds helpers that read any path they're given (sftp-server), so there only the named
    /// keychain daemons count.
    static func isSystemLocation(_ path: String, id: String) -> Bool {
        let p = (path as NSString).standardizingPath
        if p.hasPrefix("/usr/libexec/") { return libexecKeychainDaemons[id] == p }
        return p.hasPrefix("/System/Library/") || p.hasPrefix("/System/Applications/") || p.hasPrefix("/System/Cryptexes/")
            || p.hasPrefix("/Applications/Safari.app/")
    }

    static let libexecKeychainDaemons: [String: String] = [
        "com.apple.secd": "/usr/libexec/secd", "com.apple.trustd": "/usr/libexec/trustd", "com.apple.sharingd": "/usr/libexec/sharingd",
        "com.apple.securityd": "/usr/libexec/securityd", "com.apple.akd": "/usr/libexec/akd",
        "com.apple.keychainsharingmessagingd": "/usr/libexec/keychainsharingmessagingd",
    ]

    /// Folders that hold Apple's command-line tools (and Xcode's), as opposed to its apps and services.
    public static func isCommandLineTool(_ path: String) -> Bool {
        let dir = (path as NSString).deletingLastPathComponent
        if ["/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/local/bin", "/opt/homebrew/bin"].contains(dir) { return true }
        if dir.hasPrefix("/System/Cryptexes/"), dir.hasSuffix("/usr/bin") || dir.hasSuffix("/usr/sbin") || dir.hasSuffix("/bin") { return true }
        return path.hasPrefix("/Library/Developer/CommandLineTools/") || path.contains(".app/Contents/Developer/")
    }

    public static func isInterpreter(_ id: String) -> Bool {
        ["com.apple.perl", "com.apple.python", "com.apple.ruby", "com.apple.bash", "com.apple.zsh", "com.apple.sh", "com.apple.ksh",
         "com.apple.tcsh", "com.apple.csh", "com.apple.dash", "com.apple.osascript", "com.apple.jsc", "com.apple.tclsh"]
            .contains { id == $0 || (id.hasPrefix($0) && id.dropFirst($0.count).first.map { $0.isNumber || $0 == "." } == true) }
    }

    /// An app reading inside its own sandbox container (<home>/Library/Containers/<its ID>/), or a helper of it
    /// (com.microsoft.teams2.helper in com.microsoft.teams2's). A signing ID alone proves nothing (any developer can
    /// pick any ID, and ad-hoc programs any at all), so the program's team must match the team of the installed
    /// app the container belongs to. Apple's own programs count only for com.apple.* containers.
    public func ownContainer(of p: ProcessIdentity, path: String) -> String? {
        let prefix = home + "/Library/Containers/"
        guard path.hasPrefix(prefix), let id = p.signingID else { return nil }
        let rest = path.dropFirst(prefix.count)
        guard let slash = rest.firstIndex(of: "/") else { return nil }
        let container = String(rest[..<slash])
        guard !container.isEmpty, container != ".", container != "..", id == container || id.hasPrefix(container + ".") else { return nil }
        if p.platformBinary { return container.hasPrefix("com.apple.") ? container : nil }
        guard let team = p.teamID, !p.adhocSigned, containerTeam(container) == team else { return nil }
        return container
    }

    /// Homebrew's gh as installed now: the links resolved into the Cellar, with their cdhash.
    public static func homebrewGhBuilds() -> [String: String] {
        var out: [String: String] = [:]
        for link in ["/opt/homebrew/bin/gh", "/usr/local/bin/gh"] {
            let real = (link as NSString).resolvingSymlinksInPath
            if real.hasPrefix("/opt/homebrew/Cellar/gh/") || real.hasPrefix("/usr/local/Cellar/gh/"),
               let h = CodeHash.cdhash(ofFileAt: real) { out[real] = h }
        }
        return out
    }

    /// The cdhash of Homebrew's gitleaks as installed now (the links resolved into the Cellar).
    public static func homebrewScannerHashes() -> Set<String> {
        var out: Set<String> = []
        for link in ["/opt/homebrew/bin/gitleaks", "/usr/local/bin/gitleaks"] {
            let real = (link as NSString).resolvingSymlinksInPath
            if scannerCellars.contains(where: { real.hasPrefix($0) }), let h = CodeHash.cdhash(ofFileAt: real) { out.insert(h) }
        }
        return out
    }

    /// What the app's secret scan may read on Franger's behalf: project env files. Only for gitleaks forked by the
    /// app; anything else it opens is judged like any other program.
    public static let readOnFrangersBehalf: Set<AssetCategory> = [.dotenv, .envKeys, .protectedEnv]

    public func classify(_ p: ProcessIdentity, category: AssetCategory, path: String? = nil) -> Trust {
        if isFranger(p) { return .franger }
        if let path, category != .frangerData, let id = ownContainer(of: p, path: path) { return .owner(id) }
        // Apple's apps and services open the keychain file through the keychain API all the time, and macOS asks
        // before an app reads an item it hasn't been allowed. Apple's general-purpose tools (which could carry the
        // raw file away: curl -F file=@…, nc, scp) and script interpreters are not API use, nor is any third-party
        // program (a stealer can be Developer ID signed). Copies (possibleCopy) and dump-keychain-style launches
        // (StealerRules) are reported either way.
        // Fails closed: only Apple apps and services where macOS keeps them (SIP-protected system folders; a copy
        // of an Apple binary elsewhere keeps Apple's signature), never a command-line tool, whatever its name.
        // Apple's `security` tool at its real path opens the keychain file to do whatever its command asks. The
        // command is what matters, and StealerRules judges it at launch: a dump is always reported, printing a
        // password from a script runtime too. Claude Code, gh and others run it to look up their own tokens.
        if category == .keychainFile, p.platformBinary, p.signingID == "com.apple.security", p.executablePath == "/usr/bin/security" {
            return Self.securityTool
        }
        if category == .keychainFile, p.platformBinary, let id = p.signingID {
            if Self.generalPurposeTools.contains(id) || Self.isInterpreter(id) || Self.isCommandLineTool(p.executablePath)
                || StealerRules.runtime(forExecutable: p.executablePath) != nil || !Self.isSystemLocation(p.executablePath, id: id) { return .none }
            return Self.keychainAPI
        }
        if p.platformBinary, let s = p.signingID, let n = platformIndexers[s] { return .platformIndexer(n) }
        if let t = p.teamID, !p.platformBinary, let n = securitySoftware[t] { return .securitySoftware(n) }
        if category == .frangerData { return .none } // no app other than Franger owns Franger's key store
        if p.platformBinary, let s = p.signingID, let n = platformOwners[category]?[s] { return .owner(n) }
        if let t = p.teamID, !p.platformBinary, let n = owners[category]?[t] { return .owner(n) }
        return .none
    }
}

/// The code-directory hash macOS reports for a running process (Endpoint Security's `cdhash`), computed for a file.
public enum CodeHash {
    public static func cdhash(ofFileAt path: String) -> String? {
        var code: SecStaticCode?
        guard SecStaticCodeCreateWithPath(URL(fileURLWithPath: path) as CFURL, [], &code) == errSecSuccess, let code,
              SecStaticCodeCheckValidity(code, SecCSFlags(rawValue: kSecCSBasicValidateOnly), nil) == errSecSuccess
        else { return nil }
        var info: CFDictionary?
        guard SecCodeCopySigningInformation(code, [], &info) == errSecSuccess,
              let dict = info as? [String: Any], let unique = dict[kSecCodeInfoUnique as String] as? Data, unique.count == 20
        else { return nil }
        return unique.map { String(format: "%02x", $0) }.joined()
    }
}
