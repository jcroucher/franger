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
    case hiddenScript = "hidden-script"             // osascript fed through a pipe, so its script can't be read
    case keychainHidden = "keychain-hidden"         // security -i or with no command: its commands come through a pipe
    case keychainOwnToken = "keychain-own-token"   // Claude Code's own token printed (the engine checks Claude Code
                                                    // launched it)
    case keychainGhToken = "keychain-gh-token"     // gh's own token printed (the engine checks gh launched it)
    case keychainLookup = "keychain-lookup"         // a recognised security command (find, add, list...): not reported,
                                                    // it lets this process open the keychain file without an alert

    public var title: String {
        switch self {
        case .passwordPrompt: "Fake password prompt"
        case .keychainDump: "Keychain dump"
        case .keychainSecretRead: "Keychain password requested from the command line"
        case .passwordCheck: "Login password checked from the command line"
        case .quarantineRemoval: "Quarantine removed from a download"
        case .shellFromRuntime: "Downloaded code run by a script"
        case .hiddenScript: "AppleScript run from a pipe"
        case .keychainHidden: "Keychain tool run without a visible command"
        case .keychainLookup: "Keychain lookup"
        case .keychainOwnToken: "Unverified request for Claude Code’s login token"
        case .keychainGhToken: "Unverified request for GitHub CLI’s login token"
        }
    }

    public var explanation: String {
        switch self {
        case .passwordPrompt:
            "A script showed a dialog asking for a password. Infostealers (Atomic, Poseidon, Banshee) do this to get your login password, which unlocks the Keychain."
        case .keychainDump:
            "`security dump-keychain` lists every Keychain item, and with your password, their values. Legitimate tools almost never do this."
        case .keychainSecretRead:
            "A command requested a Keychain password. Check whether you expected this request. Franger cannot tell whether it succeeded."
        case .passwordCheck:
            "`dscl . -authonly` tests whether a password is your login password. Stealers use it to check a password they've just phished."
        case .quarantineRemoval:
            "Removing the quarantine flag stops Gatekeeper checking a downloaded program before it runs."
        case .shellFromRuntime:
            "A command fetched code from the internet and ran it, or decoded hidden code and ran it."
        case .hiddenScript:
            "osascript ran a script passed through a pipe, so Franger couldn't see what it does. Stealers use this to hide their password prompt."
        case .keychainHidden:
            "`security` ran interactively or with no command, so its commands came through a pipe and Franger couldn't see them. Scripts that want to hide a keychain dump do this."
        case .keychainLookup:
            "A recognised `security` command (a lookup, add or listing)."
        case .keychainOwnToken, .keychainGhToken:
            "A command requested a login token from Keychain. Franger could not verify the request came from the tool that owns it. The command alone does not show whether it succeeded."
        }
    }
}

public enum StealerRules {
    /// Classifies one exec. `executable` is the new image, `signingID` its Apple signing ID when it's a platform binary
    /// (so a renamed copy of `security` is still `security`); `args` includes argv[0].
    public static func classify(executable: String, signingID: String? = nil, args: [String]) -> Behaviour? {
        var names: Set<String> = [(executable as NSString).lastPathComponent]
        if let s = signingID, s.hasPrefix("com.apple.") { names.insert(String(s.dropFirst("com.apple.".count))) }
        let rest = Array(args.dropFirst())
        let lower = rest.map { $0.lowercased() }

        if names.contains("osascript") {
            let script = lower.joined(separator: " ")
            if script.contains("hidden answer") || script.contains("hiddenanswer") { return .passwordPrompt } // AppleScript, JXA
            if script.contains("password") && script.contains("default answer") { return .passwordPrompt }
            // No -e and no script file: the script came through a pipe, so it can't be inspected.
            if lower.isEmpty || lower == ["-"] || (lower.allSatisfy { $0.hasPrefix("-") } && !lower.contains("-e")) { return .hiddenScript }
        }
        if names.contains("security") {
            // security [-hilqv] [-p prompt] command ...: global options parsed as getopt does (clusters letter by
            // letter; -p takes the rest of its cluster or the next argument; `--` ends them).
            var i = 0, interactive = false, understood = true
            options: while i < lower.count {
                let a = lower[i]
                if a == "--" { i += 1; break }
                guard a.hasPrefix("-"), a.count > 1 else { break }
                let letters = Array(a.dropFirst())
                var step = 1
                for (n, ch) in letters.enumerated() {
                    switch ch {
                    case "i": interactive = true
                    case "h", "l", "q", "v": break
                    case "p":
                        if n == letters.count - 1 { step = 2 } // the value is the next argument
                        i += step
                        continue options
                    default: understood = false
                    }
                }
                i += step
            }
            // -i (interactive) or no command at all: the commands come through a pipe, unseen.
            if interactive || i >= lower.count { return .keychainHidden }
            let command = lower[i], options = lower[(i + 1)...]
            if command == "dump-keychain" || command == "export" { return .keychainDump } // export writes items out
            // An option Franger doesn't know withholds the trusted results below (lookup, own token), nothing else.
            if command == "find-generic-password" || command == "find-internet-password" {
                let shows = options.contains { o in
                    guard o.hasPrefix("-"), !o.hasPrefix("--") else { return false }
                    return o == "-w" || o == "-g" || (o.count > 2 && o.dropFirst().allSatisfy { "agwsclrdtjkpu".contains($0) } && (o.contains("w") || o.contains("g")))
                }
                // A tool reading its own token by its own service name is a lookup, not a secret grab: Claude Code
                // ("Claude Code-credentials") and gh ("gh:github.com"). Any other printed password is reported
                // when an agent or script code does it.
                if shows, understood, command == "find-generic-password", let service = ownTokenService(Array(rest[(i + 1)...])),
                   let owner = ownTokenServices[service] { return owner }
                if shows { return .keychainSecretRead }
            }
            if understood, keychainLookups.contains(command) || command.hasPrefix("find-") { return .keychainLookup }
        }
        if names.contains("dscl"), lower.contains("-authonly") { return .passwordCheck }
        if names.contains("xattr") {
            let flags = lower.filter { $0.hasPrefix("-") }
            let clears = flags.contains { $0.contains("c") }
            let deletes = flags.contains { $0.contains("d") }
            if clears || (deletes && lower.contains("com.apple.quarantine")) { return .quarantineRemoval }
        }
        if !names.isDisjoint(with: ["sh", "bash", "zsh", "dash", "ksh", "fish"]) {
            // -c, or combined flags that include it (-lc, -ec, -xc); the command is the next argument.
            if let i = lower.firstIndex(where: { $0.hasPrefix("-") && !$0.hasPrefix("--") && $0.contains("c") }), i + 1 < lower.count {
                if pipesIntoShell(lower[i + 1]) { return .shellFromRuntime }
            }
        }
        return nil
    }

    static let shells: Set<String> = ["sh", "bash", "zsh", "dash", "ksh", "fish"]

    /// `security` commands that look up, add or list a single item or keychain: the opens they cause are API use.
    /// Anything else (and dump-keychain, export) gets no such trust.
    /// Exact service names (lowercased) of tools' own tokens.
    static let ownTokenServices: [String: Behaviour] = ["Claude Code-credentials": .keychainOwnToken, "gh:github.com": .keychainGhToken]

    /// The service named by a find-generic-password command, only when its arguments have exactly the shape the
    /// tools themselves use (Claude Code: `-a USER -w -s SERVICE`; gh: `-s SERVICE -wa USER`): separate options from
    /// {-a VALUE, -s VALUE, -w, -wa VALUE}, exactly one -s, in their original case. Anything else (repeats, other
    /// options, attached values, stray arguments) returns nil, so the read is reported: no parser to get wrong.
    static func ownTokenService(_ options: [String]) -> String? {
        var service: String?, k = 0, sawS = false
        while k < options.count {
            switch options[k] {
            case "-w": k += 1
            case "-a", "-wa":
                guard k + 1 < options.count else { return nil }
                k += 2
            case "-s":
                guard !sawS, k + 1 < options.count else { return nil }
                sawS = true
                service = options[k + 1]
                k += 2
            default: return nil
            }
        }
        return service
    }

    static let keychainLookups: Set<String> = [
        "add-generic-password", "add-internet-password", "add-certificates", "delete-generic-password", "delete-internet-password",
        "list-keychains", "default-keychain", "login-keychain", "show-keychain-info", "verify-cert", "cms", "smartcard",
    ]

    /// Whether a shell command pipes downloaded or base64-decoded data straight into a shell:
    /// `curl … | sh`, `wget … |/bin/bash`, `… | base64 -d | sudo zsh`, `sh -c "$(echo … | base64 -d)"`.
    /// A linear scan over the pipeline's segments, no backtracking regex: this runs inside the event callback,
    /// and a 1 MB argument must not be able to stall it (PLAN §5.5).
    static func pipesIntoShell(_ raw: String) -> Bool {
        // Work on Unicode scalars, as the shell works on bytes: Swift's Characters merge combining marks into the
        // character before them, so "(" plus a combining mark would no longer equal "(" even though the shell sees one.
        // Quotes and backslashes are dropped first, because the shell joins `c"u"rl` and `c\url` into `curl`.
        let c = Array(raw.unicodeScalars.filter { $0 != "\"" && $0 != "'" && $0 != "\\" })
        func isName(_ s: Unicode.Scalar) -> Bool {
            !s.isASCII || ("a"..."z").contains(s) || ("A"..."Z").contains(s) || ("0"..."9").contains(s) || s == "." || s == "_" || s == "/" || s == "-"
        }
        func base(_ w: String) -> Substring { w.split(separator: "/").last ?? Substring(w) }
        func isShell(_ w: String) -> Bool { shells.contains(String(base(w))) }
        let prefixes: Set<String> = ["sudo", "env", "exec", "command", "nohup"]

        // One pass. Segments are split at pipes and >( (both feed output into the next command). Every "(" opens a frame
        // that knows whether a shell will run what it produces: `bash <(…)`, `source <(…)`, or any frame inside one.
        struct Segment { var words: [String] = []; var hasSubstitution = false }
        // `runsShell`: the current simple command names a shell (or source / .) anywhere, so `bash < <(curl …)`,
        // `sh 0< <(…)` and `FOO=1 bash <(…)` all count. It resets at | ; & and newlines, and is kept across ( … ).
        struct Frame { var shell: Bool; var outerRunsShell: Bool; var base64 = false; var decodeFlag = false }
        var segments = [Segment()], stack: [Frame] = [], word = "", runsShell = false
        func fetches(_ w: String) -> Bool { base(w) == "curl" || base(w) == "wget" }
        func isDecodeFlag(_ w: String) -> Bool { w == "-d" || w == "-D" || w == "--decode" }
        func finishWord() -> Bool {
            guard !word.isEmpty else { return false }
            defer { word = "" }
            segments[segments.count - 1].words.append(word)
            if isShell(word) || word == "source" || word == "." { runsShell = true }
            guard var top = stack.last, top.shell else { return false }
            if fetches(word) { return true }
            if word == "base64" { top.base64 = true }
            if isDecodeFlag(word) { top.decodeFlag = true }
            stack[stack.count - 1] = top
            return top.base64 && top.decodeFlag
        }
        var i = 0
        while i < c.count {
            let ch = c[i]
            if isName(ch) { word.unicodeScalars.append(ch); i += 1; continue }
            if finishWord() { return true }
            let next: Unicode.Scalar? = i + 1 < c.count ? c[i + 1] : nil
            let enclosingShell = stack.last?.shell ?? false
            func open(shell: Bool) { stack.append(Frame(shell: shell, outerRunsShell: runsShell)); runsShell = false; i += 1 }
            switch ch {
            case "|":
                segments.append(Segment()); runsShell = false
            case "&" where (i > 0 && (c[i - 1] == ">" || c[i - 1] == "<")) || next == ">":
                break // 2>&1, <&0, &>file: redirections, not separators
            case ";", "&", "\n", "\r":
                runsShell = false
            case "<" where next == "(":
                open(shell: enclosingShell || runsShell)
            case ">" where next == "(":
                segments.append(Segment())
                open(shell: enclosingShell)
            case "$" where next == "(":
                segments[segments.count - 1].hasSubstitution = true
                open(shell: enclosingShell)
            case "(":
                stack.append(Frame(shell: enclosingShell, outerRunsShell: runsShell)); runsShell = false
            case ")":
                if let f = stack.popLast() { runsShell = f.outerRunsShell }
            default:
                break
            }
            i += 1
        }
        if finishWord() { return true }

        // Downloaded or decoded data piped straight into a shell.
        for n in 0..<max(segments.count - 1, 0) {
            let before = segments[n], after = segments[n + 1]
            let fetched = before.words.contains(where: fetches)
            let decoded = before.words.contains("base64") && before.words.contains(where: isDecodeFlag)
            let runner = after.words.first { !prefixes.contains($0) }
            if (fetched || decoded), let runner, isShell(runner) { return true }
            // sh -c "$(echo … | base64 -d)": the decode is inside a command substitution run by a shell.
            if after.words.contains("base64"), after.words.contains(where: isDecodeFlag),
               before.hasSubstitution, before.words.contains(where: isShell), before.words.contains("-c") { return true }
        }
        return false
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
    struct Node { var exe: String; var ppid: Int?; var runtime: String?; var cwd: String?; var tick: Int; var agent: String? = nil }
    var nodes: [Int: Node] = [:]
    var max = 8192
    var tick = 0

    /// `agent`: set on exec (a new program, so a new answer, nil included); otherwise the process keeps its own.
    mutating func record(pid: Int, exe: String, ppid: Int?, cwd: String? = nil, agent: String?? = .none) {
        tick += 1
        if nodes.count >= max { evict() }
        let old = nodes[pid] // exec replaces the image, not the ancestry
        // Daemonising re-parents a process to launchd (ppid 1). Keep the parent it had before, so a script can't
        // shed its lineage by double-forking.
        let parent = (ppid == 1 || ppid == nil) && old?.ppid != nil ? old?.ppid : ppid ?? old?.ppid
        nodes[pid] = Node(exe: exe, ppid: parent, runtime: StealerRules.runtime(forExecutable: exe) ?? old?.runtime,
                          cwd: cwd ?? old?.cwd, tick: tick,
                          // Not seen launching (it started before the monitor): recognise it from its program alone.
                          agent: agent ?? old?.agent ?? AgentRules.agent(executable: exe))
    }

    /// The AI agent this process is, or that ran it. nil when a script runtime sits between them (a package's install
    /// script the agent ran: the package's doing, reported as such). `runtimeAbove`: a runtime started the agent, as
    /// it may have started a program merely named like one, so the access is reported as that runtime's too.
    /// Runtimes are judged by the program each process runs now, not the one it was forked from.
    mutating func agent(of pid: Int, live: Bool) -> (name: String, pid: Int, runtimeAbove: Bool)? {
        var current: Int? = pid
        var seen: Set<Int> = []
        var found: (name: String, pid: Int, runtimeAbove: Bool)?
        for _ in 0..<32 {
            guard let p = current, p > 1, !seen.contains(p) else { break }
            seen.insert(p)
            if nodes[p] == nil, live, let exe = Self.path(of: p) { record(pid: p, exe: exe, ppid: Self.parent(of: p)) }
            guard let node = nodes[p] else { break }
            if found == nil, let a = node.agent { found = (a, p, false) }
            else if p != pid, node.agent == nil, StealerRules.runtime(forExecutable: node.exe) != nil {
                guard found != nil else { return nil }
                found?.runtimeAbove = true
                break
            }
            current = node.ppid
        }
        return found
    }

    /// Drops the least recently seen quarter, so a flood of short-lived processes can't wipe out a running script's
    /// ancestry all at once.
    mutating func evict() {
        let cutoff = nodes.values.map(\.tick).sorted()[nodes.count / 4]
        nodes = nodes.filter { $0.value.tick > cutoff }
    }

    /// The nearest runtime ancestor, the topmost one (one install run), and the package from the nearest
    /// working folder inside node_modules or site-packages, starting with the process itself.
    mutating func origin(of pid: Int, live: Bool) -> Origin? {
        guard let nearest = ancestorRuntime(of: pid, live: live) else { return nil }
        var root = pid, current: Int? = pid, seen: Set<Int> = []
        var found: (package: String, project: String)?
        for _ in 0..<32 {
            guard let p = current, p > 1, !seen.contains(p), let node = nodes[p] else { break }
            seen.insert(p)
            if found == nil, let cwd = node.cwd ?? (live ? Self.cwd(of: p) : nil) { found = Origin.package(fromFolder: cwd) }
            if node.runtime != nil { root = p } // keeps climbing: the topmost runtime wins
            current = node.ppid
        }
        return Origin(runtime: nearest, rootPid: root, package: found?.package, project: found?.project)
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

    static func cwd(of pid: Int) -> String? {
        var info = proc_vnodepathinfo()
        let size = Int32(MemoryLayout<proc_vnodepathinfo>.size)
        guard proc_pidinfo(Int32(pid), PROC_PIDVNODEPATHINFO, 0, &info, size) == size else { return nil }
        return withUnsafeBytes(of: info.pvi_cdir.vip_path) { raw in
            let s = String(decoding: raw.prefix { $0 != 0 }, as: UTF8.self)
            return s.isEmpty ? nil : s
        }
    }

    static func parent(of pid: Int) -> Int? {
        var info = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.size)
        guard proc_pidinfo(Int32(pid), PROC_PIDTBSDINFO, 0, &info, size) == size else { return nil }
        return Int(info.pbi_ppid)
    }
}
