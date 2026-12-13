import Foundation

/// What a program launch does, recognised from its executable and arguments at the moment the event is parsed
/// (PLAN §5.5, stealer-behaviour rules). Only this label is kept: the arguments themselves are dropped
/// unread beyond the check, because they can hold secrets (PLAN §4).
public enum Behaviour: String, Sendable, Codable, CaseIterable {
    case passwordPrompt = "password-prompt"         // osascript showing a dialog with a hidden answer
    case keychainDump = "keychain-dump"             // security dump-keychain
    case keychainSecretRead = "keychain-secret-read" // security find-*-password -w/-g, or security export
    case passwordCheck = "password-check"           // dscl . -authonly: testing a password someone typed
    case quarantineRemoval = "quarantine-removal"   // xattr removing com.apple.quarantine
    case shellFromRuntime = "shell-from-runtime"    // a script runtime starting curl/wget piped to a shell, or base64-decoding code

    public var title: String {
        switch self {
        case .passwordPrompt: "Fake password prompt"
        case .keychainDump: "Keychain dump"
        case .keychainSecretRead: "Keychain password read from the command line"
        case .passwordCheck: "Login password checked from the command line"
        case .quarantineRemoval: "Quarantine removed from a download"
        case .shellFromRuntime: "Downloaded code run by a script"
        }
    }

    public var explanation: String {
        switch self {
        case .passwordPrompt:
            "A script showed a dialog asking for a password. Infostealers (Atomic, Poseidon, Banshee) do this to get your login password, which unlocks the Keychain."
        case .keychainDump:
            "`security dump-keychain` lists every Keychain item, and with your password, their values. Legitimate tools almost never do this."
        case .keychainSecretRead:
            "A command printed a Keychain password. Fine when you run it yourself; a stealer does the same to collect saved passwords."
        case .passwordCheck:
            "`dscl . -authonly` tests whether a password is your login password. Stealers use it to check a password they've just phished."
        case .quarantineRemoval:
            "Removing the quarantine flag stops Gatekeeper checking a downloaded program before it runs."
        case .shellFromRuntime:
            "A command fetched code from the internet and ran it, or decoded hidden code and ran it."
        }
    }
}

public enum StealerRules {
    /// Classifies one exec. `executable` is the new image; `args` includes argv[0].
    public static func classify(executable: String, args: [String]) -> Behaviour? {
        let name = (executable as NSString).lastPathComponent
        let rest = args.dropFirst().map { $0 }
        let lower = rest.map { $0.lowercased() }
        switch name {
        case "osascript":
            let script = lower.joined(separator: " ")
            if script.contains("display dialog") && script.contains("hidden answer") { return .passwordPrompt }
            if script.contains("with hidden answer") || (script.contains("password") && script.contains("default answer")) { return .passwordPrompt }
        case "security":
            guard let sub = lower.first(where: { !$0.hasPrefix("-") }) else { return nil }
            if sub == "dump-keychain" { return .keychainDump }
            if sub == "export" { return .keychainSecretRead }
            if sub == "find-generic-password" || sub == "find-internet-password" {
                if lower.contains("-w") || lower.contains("-g") || lower.contains(where: { $0.hasPrefix("-") && !$0.hasPrefix("--") && ($0.contains("w") || $0.contains("g")) && $0.count <= 4 }) {
                    return .keychainSecretRead
                }
            }
        case "dscl":
            if lower.contains("-authonly") { return .passwordCheck }
        case "xattr":
            let flags = lower.filter { $0.hasPrefix("-") }
            let removes = flags.contains { $0.contains("d") || $0.contains("c") }
            if removes && (lower.contains("com.apple.quarantine") || flags.contains { $0.contains("c") }) { return .quarantineRemoval }
        case "sh", "bash", "zsh", "dash":
            guard let i = lower.firstIndex(of: "-c"), i + 1 < lower.count else { return nil }
            let cmd = lower[i + 1]
            let fetches = cmd.contains("curl ") || cmd.contains("wget ")
            if fetches && (cmd.contains("| sh") || cmd.contains("|sh") || cmd.contains("| bash") || cmd.contains("|bash") || cmd.contains("| zsh")) {
                return .shellFromRuntime
            }
            if cmd.contains("base64") && (cmd.contains(" -d") || cmd.contains("--decode") || cmd.contains(" -D")) && cmd.contains("|") {
                return .shellFromRuntime
            }
        default:
            break
        }
        return nil
    }

    /// Script runtimes: code from packages runs inside these. A process that descends from one is in
    /// "untrusted lineage", where the rules are stricter (PLAN §5.5).
    public static func runtime(forExecutable path: String) -> String? {
        let name = (path as NSString).lastPathComponent
        if ["node", "bun", "deno"].contains(name) { return name }
        if name.hasPrefix("python") && name.dropFirst("python".count).allSatisfy({ $0.isNumber || $0 == "." }) { return "python" }
        if name == "ruby" { return "ruby" }
        return nil
    }

    /// Credential reads that are expected even from untrusted lineage: `ssh` reading keys (npm fetching a
    /// git dependency) and Git reading its own credentials. Keyed on Apple's signature, not the path.
    static func expectedInLineage(_ p: ProcessIdentity, category: AssetCategory, rules: [String]) -> Bool {
        guard p.platformBinary, let s = p.signingID else {
            // The package manager itself reading its own config (npm reads .npmrc for every install).
            return category == .packageTokens && rules.contains("npmrc") && StealerRules.runtime(forExecutable: p.executablePath) == "node"
        }
        switch category {
        case .sshKey: return s.hasPrefix("com.apple.openssh") || s == "com.apple.ssh-keychain"
        case .packageTokens: return s.hasPrefix("com.apple.git") || s == "com.apple.dt.git" || s.hasPrefix("com.apple.openssh")
        default: return false
        }
    }
}

/// Which processes descend from a script runtime. Bounded; unknown parents are looked up live when allowed.
struct Lineage {
    struct Node { var exe: String; var ppid: Int?; var runtime: String? }
    var nodes: [Int: Node] = [:]
    var max = 8192

    mutating func record(pid: Int, exe: String, ppid: Int?) {
        if nodes.count > max { nodes.removeAll(keepingCapacity: true) }
        let inherited = nodes[pid]?.runtime // exec replaces the image, not the ancestry
        nodes[pid] = Node(exe: exe, ppid: ppid ?? nodes[pid]?.ppid, runtime: StealerRules.runtime(forExecutable: exe) ?? inherited)
    }

    /// The runtime an ancestor (not the process itself) was running, e.g. "node" for an install script's `sh`.
    mutating func ancestorRuntime(of pid: Int, live: Bool) -> String? {
        var current = nodes[pid]?.ppid ?? (live ? Self.parent(of: pid) : nil)
        var seen: Set<Int> = [pid]
        for _ in 0..<32 {
            guard let p = current, p > 1, !seen.contains(p) else { return nil }
            seen.insert(p)
            if nodes[p] == nil, live, let exe = Self.path(of: p) { record(pid: p, exe: exe, ppid: Self.parent(of: p)) }
            guard let node = nodes[p] else { return nil }
            if let r = node.runtime { return r }
            current = node.ppid
        }
        return nil
    }

    static func path(of pid: Int) -> String? {
        var buf = [CChar](repeating: 0, count: 4 * Int(MAXPATHLEN))
        guard proc_pidpath(Int32(pid), &buf, UInt32(buf.count)) > 0 else { return nil }
        return String(decoding: buf.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
    }

    static func parent(of pid: Int) -> Int? {
        var info = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.size)
        guard proc_pidinfo(Int32(pid), PROC_PIDTBSDINFO, 0, &info, size) == size else { return nil }
        return Int(info.pbi_ppid)
    }
}
