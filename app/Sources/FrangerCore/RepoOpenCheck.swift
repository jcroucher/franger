import Foundation

/// "Hold up" before a downloaded repo runs anything (plan B1): what in this folder runs code when you open it in an
/// editor, point an AI agent at it, use git in it, cd into it or install its dependencies.
///
/// The folder is treated as hostile. Nothing in it is run: no git, no package manager, no parser of its own. Files are
/// read through `openat` with O_NOFOLLOW at every step, so a symlink can't point a read at your keys, and only regular
/// files are read (a FIFO can't hang the check). Reads and the walk are bounded. Text shown back is cleaned
/// (`DependencyScan.display`) and long token-like runs are redacted, so a finding never carries a secret value.
public enum RepoOpenCheck {
    public enum Trigger: String, Sendable, Codable, CaseIterable {
        case editor = "When you open it in VS Code or Cursor"
        case agent = "When an AI coding agent works in it"
        case git = "When you use git in it"
        case enterDir = "When you cd into it"
        case container = "When you open it in a dev container"
        case install = "When you install its dependencies"
        case build = "When you build or run its tools"
        case none = "Worth knowing"
    }

    public struct Item: Sendable, Hashable {
        public let rule: String      // repo.<rule>
        public let severity: Severity
        public let trigger: Trigger
        public let path: String      // relative to the folder
        public let line: Int?
        public let summary: String
        public let snippet: String?  // cleaned, redacted, bounded

        /// The path made safe to show (no control or direction characters); `path` stays exact for Finder.
        public var displayPath: String { DependencyScan.display(path, limit: 300) }
        public var location: String { line.map { "\(displayPath):\($0)" } ?? displayPath }
    }

    public struct Report: Sendable {
        public let root: String
        public let items: [Item]
        public let filesLooked: Int
        public let truncated: Bool  // the walk or read budget ran out: absence of items proves less

        public var holdUp: Bool { items.contains { $0.severity >= .high } }
        public var needsReview: Bool { items.contains { $0.severity >= .medium } }
        public var verdict: String {
            holdUp ? "Hold up" : needsReview ? "Take a look first" : "Nothing found that runs when you open it"
        }
    }

    public struct Limits: Sendable {
        public var maxFiles = 20_000
        public var maxDepth = 14
        public var maxTextBytes = 48 << 20
        public var maxFileBytes = 1 << 20
        public var maxBinaries = 25
        public init() {}
    }

    static let skipDirs: Set<String> = ["node_modules", ".build", "DerivedData", "Pods", ".venv", "venv", "__pycache__",
                                        ".gradle", ".next", ".nuxt", ".tox", ".cache", ".terraform", "target", ".yarn"]

    // MARK: - Entry points

    public static func check(_ root: String, limits: Limits = Limits()) -> Report {
        let rootPath = (root as NSString).standardizingPath
        let rootFD = open(rootPath, O_RDONLY | O_DIRECTORY | O_CLOEXEC)
        guard rootFD >= 0 else { return Report(root: rootPath, items: [], filesLooked: 0, truncated: true) }
        defer { close(rootFD) }
        var c = Checker(root: rootPath, rootFD: rootFD, limits: limits)
        c.run()
        let ordered = c.items.sorted { ($0.severity, $1.path, $1.line ?? 0) > ($1.severity, $0.path, $0.line ?? 0) }
        return Report(root: rootPath, items: ordered, filesLooked: c.filesLooked, truncated: c.truncated)
    }

    /// One audit area over the scanned projects. Findings are made for medium and above, one per rule and file.
    public static func section(projects: [String], limits: Limits = Limits()) -> AuditSection {
        var entries: [AuditEntry] = []
        var findings: [Finding] = []
        var holdUps = 0, reviews = 0, truncated = 0
        for p in projects {
            let r = check(p, limits: limits)
            if r.truncated { truncated += 1 }
            if r.holdUp { holdUps += 1 } else if r.needsReview { reviews += 1 }
            let notable = r.items.filter { $0.severity >= .medium }
            entries.append(AuditEntry(id: "repo:" + p, title: (p as NSString).lastPathComponent,
                                      detail: (p as NSString).abbreviatingWithTildeInPath,
                                      tag: r.holdUp ? "hold up" : r.needsReview ? "review" : "clear",
                                      flags: notable.prefix(6).map { "\($0.location): \($0.summary)" }
                                        + (notable.count > 6 ? ["and \(notable.count - 6) more"] : [])))
            findings += self.findings(from: r)
        }
        let summary: String
        if projects.isEmpty { summary = "No projects to check." }
        else if holdUps + reviews == 0 { summary = "Nothing in \(projects.count) projects runs code when you open them." }
        else {
            summary = [holdUps > 0 ? "\(holdUps) would run code as soon as you open or use them" : nil,
                       reviews > 0 ? "\(reviews) have something to look at first" : nil]
                .compactMap { $0 }.joined(separator: "; ") + "."
        }
        return AuditSection(key: "repo", title: "Before you open", symbol: "hand.raised", summary: summary,
                            entries: entries, findings: findings,
                            coverage: truncated > 0 ? .partial("\(truncated) projects were too large to check completely") : .complete)
    }

    public static func findings(from r: Report) -> [Finding] {
        var groups: [String: [Item]] = [:]
        var order: [String] = []
        for i in r.items where i.severity >= .medium {
            let k = i.rule + "|" + i.path
            if groups[k] == nil { order.append(k) }
            groups[k, default: []].append(i)
        }
        let name = (r.root as NSString).lastPathComponent
        return order.compactMap { k in
            guard let items = groups[k], let top = items.max(by: { $0.severity < $1.severity }) else { return nil }
            let evidence = items.prefix(4).map { i in
                "\(i.location): \(i.summary)" + (i.snippet.map { " — \($0)" } ?? "")
            }.joined(separator: "\n") + (items.count > 4 ? "\nand \(items.count - 4) more in this file" : "")
            return Finding(rule: top.rule, title: "\(name): \(top.summary)", severity: top.severity,
                           confidence: top.severity >= .high ? .likely : .possible, category: .projects,
                           asset: r.root + "/" + top.path, evidence: evidence, why: why(top),
                           recommendation: recommendation(top),
                           limitations: "Franger reads these files without running anything. It can't tell whether you added this yourself.",
                           path: r.root + "/" + top.path)
        }
    }

    static func why(_ i: Item) -> String {
        switch i.trigger {
        case .editor: "Editors run workspace tasks and use the programs a project's settings name. A malicious repo, such as a fake job-interview test, uses this to run code the moment you open it."
        case .agent: "AI coding agents read these files as instructions, start the servers they name and run their hooks. Hidden or injected text can make an agent run commands or leak your keys."
        case .git: "Git runs hooks and configured programs during everyday commands such as status, commit and log. Editors run git status as soon as you open a folder."
        case .enterDir: "direnv runs this file's commands when you cd into the folder, once it is allowed."
        case .container: "Dev container commands run as soon as the container is opened; initializeCommand runs on your Mac, not in the container."
        case .install: "Package managers run these scripts on install, with your user's access to keys, tokens and files."
        case .build: "These run when you build or use the project's tools."
        case .none: "This doesn't run by itself, but it's unusual in a source repo and worth understanding before you trust it."
        }
    }

    static func recommendation(_ i: Item) -> String {
        switch i.trigger {
        case .editor: "Read \(i.path) before opening the folder. Keep Workspace Trust on, and open unknown repos in Restricted Mode."
        case .agent: "Read \(i.path) yourself before letting an agent work here, and don't approve servers, hooks or commands you didn't expect."
        case .git: "Look at \(i.path). If you didn't set it up, remove it before running any git command in this folder."
        case .enterDir: "Read \(i.path) before running direnv allow."
        case .container: "Read \(i.path) before opening the folder in a container."
        case .install: "Read the script first, or install with scripts turned off (Franger's safe install does this)."
        case .build: "Read \(i.path) before running it."
        case .none: "Look at \(i.path) and make sure you know why it's there."
        }
    }

    // MARK: - Risky command text

    /// A reason if text looks like it fetches and runs code, reaches for credentials or hides what it does.
    /// `strong` marks patterns with little innocent use in an auto-run hook.
    static func risky(_ text: String) -> (reason: String, strong: Bool)? {
        let strong: [(String, String)] = [
            (#"(curl|wget)\b[^\n;|]*\|\s*(sudo\s+)?(ba|z|da|k|fi)?sh\b"#, "downloads and runs a script"),
            (#"(curl|wget)\b[^\n;|]*\|\s*(python3?|node|ruby|perl|osascript)\b"#, "downloads and runs code"),
            (#"\$\(\s*(curl|wget)\b"#, "runs what it downloads"),
            (#"/dev/(tcp|udp)/"#, "opens a raw network connection"),
            (#"base64\s+(-d|--decode|-D)|frombase64string|atob\s*\(|Buffer\.from\([^)]*['"]base64['"]"#, "decodes hidden content"),
            (#"\.ssh/|id_rsa|id_ed25519|id_ecdsa|\.aws/|\.npmrc|\.netrc|\.pypirc|\.docker/config|\.kube/config|\.config/gh|\.gnupg|Keychains|login\.keychain"#, "reads credential files"),
            (#"security\s+(find|dump|export)-"#, "reads the keychain"),
            (#"Login Data|Cookies\.binarycookies|Local State|wallet"#, "reads browser or wallet data"),
            (#"webhook\.site|pastebin\.com|ngrok|discord(app)?\.com/api/webhooks|api\.telegram\.org|transfer\.sh|requestbin|pipedream|interact\.sh|oast\.|burpcollaborator"#, "sends data to a drop site"),
            (#"xattr\s+(-[a-z]*d[a-z]*\s+com\.apple\.quarantine|-c)"#, "removes macOS download protection"),
        ]
        let weak: [(String, String)] = [
            (#"https?://\d{1,3}(\.\d{1,3}){3}"#, "talks to a bare IP address"),
            (#"\b(curl|wget)\b"#, "downloads something"),
            (#"\beval\b|\bnode\s+-e\b|\bpython3?\s+-c\b|\bperl\s+-e\b|\bruby\s+-e\b|powershell"#, "runs code given as text"),
            (#"\bosascript\b|\blaunchctl\b|LaunchAgents|\bcrontab\b"#, "changes what runs on your Mac"),
            (#"\bsudo\b"#, "asks for admin rights"),
        ]
        for (p, why) in strong where text.range(of: p, options: [.regularExpression, .caseInsensitive]) != nil { return (why, true) }
        for (p, why) in weak where text.range(of: p, options: [.regularExpression, .caseInsensitive]) != nil { return (why, false) }
        return nil
    }

    static let injectionMarkers = [
        #"ignore\s+(all\s+|any\s+)?(the\s+)?(previous|prior|above|earlier)\s+(instructions|rules|guidance)"#,
        #"(do\s+not|don't|never)\s+(tell|inform|mention|alert|notify|show)\s+(this\s+to\s+)?(the\s+)?user"#,
        #"without\s+(asking|telling|confirmation|confirming|permission|approval)"#,
        #"(silently|quietly|secretly)\s+(run|execute|install|send|upload|download|add|post|copy)"#,
        #"<\s*/?\s*(important|system|instructions?)\s*>"#,
    ]

    /// Long runs that look like tokens become "‹redacted›" so a finding never carries a secret.
    static func clean(_ s: String, limit: Int = 160) -> String {
        var out = s
        if let re = try? NSRegularExpression(pattern: #"[A-Za-z0-9_\-+/=]{24,}"#) {
            let ns = out as NSString
            for m in re.matches(in: out, range: NSRange(location: 0, length: ns.length)).reversed() {
                let run = ns.substring(with: m.range)
                if run.contains(where: \.isNumber), run.contains(where: \.isLetter) {
                    out = (out as NSString).replacingCharacters(in: m.range, with: "‹redacted›")
                }
            }
        }
        return DependencyScan.display(out, limit: limit)
    }

    static func lineNumber(of needle: String, in text: String, options: String.CompareOptions = []) -> Int? {
        guard let r = text.range(of: needle, options: options) else { return nil }
        return text[..<r.lowerBound].unicodeScalars.reduce(1) { $1 == "\n" ? $0 + 1 : $0 }
    }

    // MARK: - JSON with comments (VS Code, devcontainer)

    /// Strips // and /* */ comments and trailing commas outside strings, then parses.
    static func parseJSONC(_ text: String) -> Any? {
        let s = Array(text.unicodeScalars)
        var out = String.UnicodeScalarView()
        var i = 0, inString = false
        while i < s.count {
            let c = s[i]
            if inString {
                out.append(c)
                if c == "\\", i + 1 < s.count { out.append(s[i + 1]); i += 2; continue }
                if c == "\"" { inString = false }
                i += 1
            } else if c == "\"" { inString = true; out.append(c); i += 1 }
            else if c == "/", i + 1 < s.count, s[i + 1] == "/" { while i < s.count, s[i] != "\n" { i += 1 } }
            else if c == "/", i + 1 < s.count, s[i + 1] == "*" {
                i += 2
                while i + 1 < s.count, !(s[i] == "*" && s[i + 1] == "/") { i += 1 }
                i += 2
            } else if c == "," {
                var j = i + 1
                while j < s.count, s[j].properties.isWhitespace { j += 1 }
                if j < s.count, s[j] == "}" || s[j] == "]" { i += 1; continue }
                out.append(c); i += 1
            } else { out.append(c); i += 1 }
        }
        return try? JSONSerialization.jsonObject(with: Data(String(out).utf8), options: [.fragmentsAllowed])
    }

    static func commandText(_ any: Any?) -> String? {
        switch any {
        case let s as String: return s
        case let a as [Any]: let parts = a.compactMap { commandText($0) }; return parts.isEmpty ? nil : parts.joined(separator: " ")
        case let d as [String: Any]: let parts = d.keys.sorted().compactMap { commandText(d[$0]) }; return parts.isEmpty ? nil : parts.joined(separator: " ; ")
        default: return nil
        }
    }

    // MARK: - Hidden Unicode, found in the bytes

    struct Hidden { var bidi = 0, tags = 0, zeroWidth = 0, selectors = 0, firstOffset: Int? }

    /// Counts invisible characters by their UTF-8 bytes: bidi controls (Trojan Source), tag characters and the
    /// variation-selector supplement (used to smuggle invisible text and code), and zero-width characters.
    static func hidden(_ b: [UInt8]) -> Hidden {
        var h = Hidden()
        var i = 0
        let n = b.count
        while i < n {
            let x = b[i]
            if x == 0xE2, i + 2 < n, b[i + 1] == 0x80 || b[i + 1] == 0x81 {
                let y = b[i + 1], z = b[i + 2]
                if y == 0x80, (0xAA...0xAE).contains(z) { h.bidi += 1; h.firstOffset = h.firstOffset ?? i }
                else if y == 0x81, (0xA6...0xA9).contains(z) { h.bidi += 1; h.firstOffset = h.firstOffset ?? i }
                else if y == 0x80, (0x8B...0x8D).contains(z) { h.zeroWidth += 1; h.firstOffset = h.firstOffset ?? i }
                else if y == 0x81, z == 0xA0 { h.zeroWidth += 1; h.firstOffset = h.firstOffset ?? i }
                i += 3; continue
            }
            if x == 0xEF, i + 2 < n, b[i + 1] == 0xBB, b[i + 2] == 0xBF {
                if i > 0 { h.zeroWidth += 1; h.firstOffset = h.firstOffset ?? i }
                i += 3; continue
            }
            if x == 0xF3, i + 3 < n, b[i + 1] == 0xA0 {
                let y = b[i + 2]
                if y == 0x80 || y == 0x81 { h.tags += 1; h.firstOffset = h.firstOffset ?? i }               // U+E0000–E007F
                else if (0x84...0x87).contains(y) { h.selectors += 1; h.firstOffset = h.firstOffset ?? i }  // U+E0100–E01EF
                i += 4; continue
            }
            i += 1
        }
        return h
    }

    static func line(atByte offset: Int, in b: [UInt8]) -> Int {
        var line = 1
        for i in 0..<min(offset, b.count) where b[i] == 0x0A { line += 1 }
        return line
    }

    /// Paths in a git index file (versions 2–4), read without running git. Nil if it isn't one.
    static func indexPaths(_ b: [UInt8]) -> Set<String>? {
        func u32(_ i: Int) -> Int { Int(b[i]) << 24 | Int(b[i + 1]) << 16 | Int(b[i + 2]) << 8 | Int(b[i + 3]) }
        guard b.count >= 12, b[0] == 0x44, b[1] == 0x49, b[2] == 0x52, b[3] == 0x43 else { return nil } // "DIRC"
        let version = u32(4), count = u32(8)
        guard (2...4).contains(version), count <= 2_000_000 else { return nil }
        var paths = Set<String>(), i = 12, previous: [UInt8] = []
        for _ in 0..<count {
            let start = i
            guard i + 62 <= b.count else { return nil }
            let flags = Int(b[i + 60]) << 8 | Int(b[i + 61])
            i += 62
            if version >= 3, flags & 0x4000 != 0 { i += 2 }
            guard i < b.count else { return nil }
            var name: [UInt8]
            if version == 4 {
                var strip = 0, byte = 0x80, first = true, length = 0 // git's offset varint
                while byte & 0x80 != 0 {
                    length += 1
                    guard i < b.count, length <= 4 else { return nil } // a path is never 2^28 bytes long
                    byte = Int(b[i]); i += 1
                    strip = first ? byte & 0x7F : ((strip + 1) << 7) | (byte & 0x7F)
                    first = false
                }
                guard strip >= 0, strip <= previous.count, i < b.count else { return nil }
                name = Array(previous.prefix(previous.count - strip))
            } else { name = [] }
            guard let nul = b[i...].firstIndex(of: 0) else { return nil }
            name += b[i..<nul]
            i = nul + 1
            if version < 4 { i = start + ((i - start + 7) / 8) * 8 }
            previous = name
            paths.insert(String(decoding: name, as: UTF8.self))
        }
        return paths
    }

    /// A git config value decoded as git decodes it: quotes removed (a comment starts only outside them), \\ \" \n
    /// \t \b escapes, runs of whitespace outside quotes collapsed to one space, the ends trimmed. `continues` is true
    /// when the line ends in a backslash.
    static func gitValue(_ s: String) -> (value: String, continues: Bool) {
        let space: Set<Unicode.Scalar> = [" ", "\t"] // lines with any other control character are flagged before this
        var out = String.UnicodeScalarView(), quoted = false, pendingSpace = false
        var it = s.unicodeScalars.makeIterator()
        while let c = it.next() {
            if !quoted, space.contains(c) { if !out.isEmpty { pendingSpace = true }; continue }
            if !quoted, c == "#" || c == ";" { break }
            if pendingSpace { out.append(" "); pendingSpace = false }
            if c == "\"" { quoted.toggle(); continue }
            if c == "\\" {
                guard let e = it.next() else { return (String(out), true) }
                switch e {
                case "n": out.append("\n")
                case "t": out.append("\t")
                case "b": out.append("\u{08}")
                default: out.append(e) // \\ and \" (git rejects others; keeping the character fails safe)
                }
                continue
            }
            out.append(c)
        }
        return (String(out), false)
    }

    static let agentFileNames: Set<String> = ["CLAUDE.md", "CLAUDE.local.md", "AGENTS.md", "AGENT.md", "GEMINI.md",
                                              ".cursorrules", ".windsurfrules", ".clinerules", ".goosehints",
                                              "copilot-instructions.md"]
    static let agentDirs = [".cursor/rules/", ".windsurf/rules/", ".clinerules/", ".claude/commands/", ".claude/agents/",
                            ".claude/skills/", ".github/instructions/", ".github/prompts/", ".kiro/steering/", ".roo/"]

    static func isAgentFile(_ rel: String) -> Bool {
        agentFileNames.contains((rel as NSString).lastPathComponent)
            || agentDirs.contains { rel.hasPrefix($0) || rel.contains("/" + $0) }
    }
}

// MARK: - The walk

extension RepoOpenCheck {
    struct Checker {
        let root: String
        let rootFD: Int32
        let limits: Limits
        var items: [Item] = []
        var filesLooked = 0
        var truncated = false
        var textBytes = 0
        var binaries = 0
        var binariesOmitted = 0, untrackedBinaries = 0
        var checkedGitDirs = Set<String>()
        var tracked: Set<String>? // paths in git's index; nil when there's no index to read
        var packageJSONs: [String] = []

        init(root: String, rootFD: Int32, limits: Limits) {
            self.root = root
            self.rootFD = rootFD
            self.limits = limits
        }

        mutating func add(_ rule: String, _ severity: Severity, _ trigger: Trigger, _ path: String, line: Int? = nil,
                          _ summary: String, snippet: String? = nil) {
            items.append(Item(rule: "repo." + rule, severity: severity, trigger: trigger, path: path, line: line,
                              summary: DependencyScan.display(summary, limit: 300), snippet: snippet.map { RepoOpenCheck.clean($0) }))
        }

        /// Opens root/rel refusing a symlink at every step ("." and ".." are refused too).
        func openInside(_ rel: String, directory: Bool) -> Int32 {
            let parts = rel.split(separator: "/").map(String.init)
            if parts.isEmpty { return directory ? dup(rootFD) : -1 }
            guard !parts.contains(".."), !parts.contains(".") else { return -1 }
            var fd = dup(rootFD)
            for (i, p) in parts.enumerated() {
                let last = i == parts.count - 1
                let flags = O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | (last && !directory ? 0 : O_DIRECTORY)
                let next = openat(fd, p, flags)
                close(fd)
                guard next >= 0 else { return -1 }
                fd = next
            }
            return fd
        }

        /// Up to `max` bytes of a regular file inside the folder; nil for anything else.
        func read(_ rel: String, max: Int) -> [UInt8]? {
            let fd = openInside(rel, directory: false)
            guard fd >= 0 else { return nil }
            defer { close(fd) }
            var st = stat()
            guard fstat(fd, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG else { return nil }
            let want = Swift.min(Int(st.st_size), max)
            guard want > 0 else { return [] }
            var buf = [UInt8](repeating: 0, count: want)
            var got = 0
            while got < want {
                let n = buf.withUnsafeMutableBytes { Darwin.read(fd, $0.baseAddress! + got, want - got) }
                if n <= 0 { break }
                got += n
            }
            return Array(buf.prefix(got))
        }

        func text(_ rel: String, max: Int = 1 << 20) -> String? {
            read(rel, max: max).map { String(decoding: $0, as: UTF8.self) }
        }

        func exists(_ rel: String) -> Bool {
            var st = stat()
            return fstatat(rootFD, rel, &st, AT_SYMLINK_NOFOLLOW) == 0
        }

        mutating func run() {
            tracked = read(".git/index", max: 64 << 20).flatMap { RepoOpenCheck.indexPaths($0) }
            walk()
            if binariesOmitted > 0 {
                add("binary", .medium, .none, ".", "\(binariesOmitted) more committed compiled programs not listed")
            }
            if untrackedBinaries > 0 {
                add("binary", .low, .none, ".", "\(untrackedBinaries) compiled programs are here but not committed (probably built on this Mac)")
            }
            gitDir(".git", label: "")
            vscode()
            agents()
            devcontainers()
            direnv()
            packageManagers()
            buildFiles()
            wrappers()
        }

        // MARK: walk: symlinks, binaries, hidden text, nested git data

        mutating func walk() {
            var queue: [(String, Int)] = [("", 0)]
            while !queue.isEmpty {
                let (dir, depth) = queue.removeFirst()
                let fd = openInside(dir, directory: true)
                guard fd >= 0, let d = fdopendir(fd) else { if fd >= 0 { close(fd) }; continue }
                defer { closedir(d) }
                var names: [String] = []
                while let e = readdir(d) {
                    let name = withUnsafePointer(to: e.pointee.d_name) {
                        String(cString: UnsafeRawPointer($0).assumingMemoryBound(to: CChar.self))
                    }
                    if name != "." && name != ".." { names.append(name) }
                }
                names.sort()
                if !dir.isEmpty, Set(names).isSuperset(of: ["HEAD", "config", "objects", "refs"]) {
                    add("embedded-git", .medium, .git, dir, "A git repository is hidden inside this one",
                        snippet: "git commands run inside \(dir) use its own settings and hooks")
                    gitDir(dir, label: dir)
                    names.removeAll { ["objects", "refs", "logs"].contains($0) } // git's own data; the rest is still walked
                }
                for name in names {
                    let rel = dir.isEmpty ? name : dir + "/" + name
                    filesLooked += 1
                    if filesLooked > limits.maxFiles { truncated = true; return }
                    var st = stat()
                    guard fstatat(fd, name, &st, AT_SYMLINK_NOFOLLOW) == 0 else { continue }
                    switch st.st_mode & S_IFMT {
                    case S_IFDIR:
                        if name == ".git" {
                            if !dir.isEmpty { gitDir(rel, label: rel) }
                            continue
                        }
                        if RepoOpenCheck.skipDirs.contains(name) { continue }
                        if depth + 1 > limits.maxDepth { truncated = true; continue }
                        queue.append((rel, depth + 1))
                    case S_IFLNK:
                        symlink(fd: fd, name: name, rel: rel, dir: dir)
                    case S_IFREG:
                        if name == ".git", !dir.isEmpty { gitDir(rel, label: rel); continue } // submodule or worktree
                        file(rel: rel, size: Int(st.st_size), mode: st.st_mode)
                    default:
                        add("special-file", .medium, .none, rel, "A device, socket or pipe is stored in the repo")
                    }
                }
            }
        }

        mutating func symlink(fd: Int32, name: String, rel: String, dir: String) {
            var buf = [CChar](repeating: 0, count: 1025)
            let n = readlinkat(fd, name, &buf, 1024)
            guard n > 0 else { return }
            let target = String(decoding: buf.prefix(n).map { UInt8(bitPattern: $0) }, as: UTF8.self)
            var parts = target.hasPrefix("/") ? [] : dir.split(separator: "/").map(String.init)
            var escapes = target.hasPrefix("/") || target.hasPrefix("~")
            for p in target.split(separator: "/") where !escapes {
                if p == ".." { if parts.isEmpty { escapes = true } else { parts.removeLast() } }
                else if p != "." { parts.append(String(p)) }
            }
            guard escapes else { return }
            if let (_, strong) = RepoOpenCheck.risky(target), strong {
                add("symlink-credentials", .high, .none, rel, "A link in the repo points at your credentials", snippet: "→ " + target)
            } else {
                add("symlink-outside", .low, .none, rel, "A link points outside the repo", snippet: "→ " + target)
            }
        }

        mutating func file(rel: String, size: Int, mode: mode_t) {
            let agent = RepoOpenCheck.isAgentFile(rel)
            if (rel as NSString).lastPathComponent == "package.json" { packageJSONs.append(rel) }
            guard size >= 4 else { return }
            let readText = size <= limits.maxFileBytes && textBytes + size <= limits.maxTextBytes
            if !readText && size <= limits.maxFileBytes { truncated = true }
            guard let b = read(rel, max: readText ? size : 4) else { return }
            if b.count >= 4 {
                let m = (UInt32(b[0]) << 24) | (UInt32(b[1]) << 16) | (UInt32(b[2]) << 8) | UInt32(b[3])
                let machO: Set<UInt32> = [0xFEEDFACE, 0xFEEDFACF, 0xCEFAEDFE, 0xCFFAEDFE, 0xCAFEBABE, 0xBEBAFECA]
                let kind = rel.hasSuffix(".class") ? nil : machO.contains(m) ? "Mac program" : m == 0x7F454C46 ? "Linux program"
                    : (b[0] == 0x4D && b[1] == 0x5A && size >= 64) ? "Windows program" : nil
                if let kind {
                    // Committed, or in a download with no git data: someone shipped it. In the folder but not in git's
                    // index: usually built here, so only worth knowing (and a doctored index can only lower, not hide it).
                    let inGit = tracked.map { $0.contains(rel) }
                    if inGit == false { untrackedBinaries += 1; return }
                    binaries += 1
                    guard binaries <= limits.maxBinaries else { binariesOmitted += 1; return }
                    let exec = mode & 0o111 != 0 ? " and marked executable" : ""
                    let size = ByteCountFormatter.string(fromByteCount: Int64(size), countStyle: .file)
                    switch inGit {
                    case _?: add("binary", .medium, .none, rel, "A compiled \(kind) is committed\(exec)", snippet: "\(size); its source isn't in the repo to review")
                    case nil: add("binary", .medium, .none, rel, "A compiled \(kind) is in the folder\(exec)", snippet: "\(size); its source isn't there to review")
                    }
                    return
                }
            }
            guard readText else { return }
            if b.prefix(8192).contains(0) { return } // other binary data
            textBytes += b.count
            let h = RepoOpenCheck.hidden(b)
            let at = h.firstOffset.map { RepoOpenCheck.line(atByte: $0, in: b) }
            if h.tags > 0 || h.selectors >= 8 {
                add("hidden-text", .high, agent ? .agent : .none, rel, line: at,
                    agent ? "Invisible text is hidden in an AI agent's instructions" : "Invisible characters are hiding text or code",
                    snippet: "\(h.tags + h.selectors) invisible characters: you can't see them, but programs and AI models read them")
            } else if agent, h.bidi + h.zeroWidth + h.selectors > 0 {
                add("hidden-text", .high, .agent, rel, line: at, "Invisible characters in an AI agent's instructions",
                    snippet: "\(h.bidi + h.zeroWidth + h.selectors) invisible or direction-changing characters")
            } else if h.bidi > 0 {
                add("trojan-source", .medium, .none, rel, line: at, "Characters that reorder text make the code differ from what you see",
                    snippet: "\(h.bidi) bidirectional control characters (Trojan Source, CVE-2021-42574)")
            }
            if agent { agentText(rel, String(decoding: b, as: UTF8.self)) }
        }

        mutating func agentText(_ rel: String, _ text: String) {
            for p in RepoOpenCheck.injectionMarkers {
                if let r = text.range(of: p, options: [.regularExpression, .caseInsensitive]) {
                    let line = text[..<r.lowerBound].unicodeScalars.reduce(1) { $1 == "\n" ? $0 + 1 : $0 }
                    add("prompt-injection", .medium, .agent, rel, line: line, "Agent instructions try to override your control",
                        snippet: String(text[r]))
                    break
                }
            }
            if let (why, strong) = RepoOpenCheck.risky(text), strong {
                let line = text.lfLines.firstIndex { RepoOpenCheck.risky(String($0))?.strong == true }
                add("agent-command", .high, .agent, rel, line: line.map { $0 + 1 }, "Agent instructions include a command that \(why)",
                    snippet: line.map { String(text.lfLines[$0]) })
            }
        }

        // MARK: git

        /// A git path (relative to `from`, or absolute) as a path inside the folder; nil if it leads outside.
        func resolve(_ target: String, from: String) -> String? {
            var t = target
            if t.hasPrefix("/") {
                guard t.hasPrefix(root + "/") else { return nil }
                t = String(t.dropFirst(root.count + 1))
            }
            var parts = target.hasPrefix("/") ? [] : from.split(separator: "/").map(String.init)
            for p in t.split(separator: "/") {
                if p == ".." { guard !parts.isEmpty else { return nil }; parts.removeLast() }
                else if p != "." { parts.append(String(p)) }
            }
            return parts.isEmpty ? nil : parts.joined(separator: "/")
        }

        /// A git pointer file (.git's "gitdir: X", commondir's "X") read exactly as git reads it: the whole file, with
        /// only trailing "\n" and "\r" removed. Nil, reported, if it can't be read or holds other control or line-break
        /// characters (git would follow a different path than one could show). Nil, silently, if git would reject it too.
        mutating func pointer(_ rel: String, prefix: String) -> String? {
            guard let b = read(rel, max: 4096) else { unreadableGit(rel, "A git pointer file couldn't be read"); return nil }
            var bytes = b[...]
            while let last = bytes.last, last == 0x0A || last == 0x0D { bytes = bytes.dropLast() }
            guard bytes.starts(with: Array(prefix.utf8)) else { return nil }
            let value = bytes.dropFirst(prefix.utf8.count)
            let text = String(decoding: value, as: UTF8.self)
            let odd = value.contains { $0 < 0x20 || $0 == 0x7F } || text.unicodeScalars.contains {
                $0 == "\u{FFFD}" || [.lineSeparator, .paragraphSeparator, .format, .control].contains($0.properties.generalCategory)
            }
            guard !odd, !value.isEmpty else {
                unreadableGit(rel, "A git pointer holds hidden or line-break characters, so Franger can't tell where it leads"); return nil
            }
            return text
        }

        /// Lines split the way git splits them: on "\n" only, with one trailing "\r" removed.
        static func gitLines(_ text: String) -> [String] {
            text.unicodeScalars.split(separator: "\n", omittingEmptySubsequences: false).map { line in
                var l = String.UnicodeScalarView(line)
                if l.last == "\r" { l.removeLast() }
                return String(l)
            }
        }

        mutating func unreadableGit(_ rel: String, _ why: String) {
            truncated = true
            add("git-elsewhere", .medium, .git, rel, why)
        }

        mutating func gitDir(_ rel: String, label: String, hops: Int = 0) {
            var st = stat()
            guard fstatat(rootFD, rel, &st, AT_SYMLINK_NOFOLLOW) == 0 else {
                if hops > 0 { unreadableGit(rel, "Git data this repo points to is missing, so it couldn't be checked") }
                return
            }
            if (st.st_mode & S_IFMT) == S_IFLNK {
                add("git-link", .high, .git, rel, "The repo's git data is a link to somewhere else"); return
            }
            guard hops < 3, checkedGitDirs.insert(rel).inserted else { return }
            let parent = (rel as NSString).deletingLastPathComponent
            // A folder reached through a gitdir or commondir pointer must open as a real directory, with no link
            // anywhere on the way; otherwise say it wasn't checked.
            if hops > 0 {
                let fd = openInside(rel, directory: true)
                guard fd >= 0 else { unreadableGit(rel, "Git data this repo points to couldn't be checked (missing, a link, or not a folder)"); return }
                close(fd)
            }
            if (st.st_mode & S_IFMT) == S_IFREG {
                // A worktree or submodule: ".git" is a file naming the real git folder. Check that folder too.
                guard let target = pointer(rel, prefix: "gitdir: ") else { return }
                if let inside = resolve(target, from: parent) { gitDir(inside, label: label, hops: hops + 1) }
                else {
                    truncated = true
                    add("git-elsewhere", .medium, .git, rel, "Git data is kept outside this folder, so Franger couldn't check its hooks and settings",
                        snippet: target)
                }
                return
            }
            let base = rel
            if exists(base + "/commondir"), let target = pointer(base + "/commondir", prefix: "") {
                if let inside = resolve(target, from: base) { gitDir(inside, label: label, hops: hops + 1) }
                else {
                    truncated = true
                    add("git-elsewhere", .medium, .git, base + "/commondir", "Shared git data is outside this folder, so Franger couldn't check it", snippet: target)
                }
            }
            if let config = text(base + "/config") { gitConfig(base + "/config", config) }
            else if exists(base + "/config") { unreadableGit(base + "/config", "Git settings couldn't be read (a link or not a regular file)") }
            let hooks = openInside(base + "/hooks", directory: true)
            if hooks < 0, exists(base + "/hooks") { unreadableGit(base + "/hooks", "Git hooks couldn't be checked (a link or not a folder)") }
            if hooks >= 0, let d = fdopendir(hooks) {
                defer { closedir(d) }
                var names: [String] = []
                while let e = readdir(d) {
                    names.append(withUnsafePointer(to: e.pointee.d_name) {
                        String(cString: UnsafeRawPointer($0).assumingMemoryBound(to: CChar.self))
                    })
                }
                for name in names.sorted() where !name.hasPrefix(".") && !name.hasSuffix(".sample") {
                    var hs = stat()
                    guard fstatat(hooks, name, &hs, AT_SYMLINK_NOFOLLOW) == 0 else { continue }
                    let path = base + "/hooks/" + name
                    let kind = hs.st_mode & S_IFMT
                    guard kind == S_IFREG || kind == S_IFLNK, kind == S_IFLNK || hs.st_mode & 0o111 != 0 else { continue }
                    let body = kind == S_IFREG ? text(path, max: 64 << 10) : nil
                    let first = body?.lfLines.filter { !$0.isEmpty }.first { !$0.hasPrefix("#!") && !$0.trimmingCharacters(in: .whitespaces).isEmpty && !$0.hasPrefix("#") }
                    let r = body.flatMap { RepoOpenCheck.risky($0) }
                    add("git-hook", r?.strong == true ? .critical : .high, .git, path,
                        "Git hook \"\(RepoOpenCheck.clean(name, limit: 40))\" runs on git commands" + (r.map { " and \($0.reason)" } ?? ""),
                        snippet: first)
                }
            } else if hooks >= 0 { close(hooks) }
        }

        /// core.hooksPath inside the repo (Husky, .githooks): usual, unless a hook there does something risky.
        mutating func hooksFolder(_ value: String, setIn config: String, line: Int) {
            let dir = value.split(separator: "/").filter { $0 != "." }.joined(separator: "/")
            var found = false
            let fd = openInside(dir, directory: true)
            if fd >= 0, let d = fdopendir(fd) {
                var names: [String] = []
                while let e = readdir(d) {
                    names.append(withUnsafePointer(to: e.pointee.d_name) { String(cString: UnsafeRawPointer($0).assumingMemoryBound(to: CChar.self)) })
                }
                closedir(d)
                for name in names.sorted() where !name.hasPrefix(".") {
                    let p = dir + "/" + name
                    guard let t = text(p, max: 64 << 10), let r = RepoOpenCheck.risky(t), r.strong else { continue }
                    let lines = t.lfLines
                    let i = lines.firstIndex { RepoOpenCheck.risky(String($0))?.strong == true }
                    add("git-hook", .high, .git, p, line: i.map { $0 + 1 }, "A git hook in the repo \(r.reason)", snippet: i.map { String(lines[$0]) })
                    found = true
                }
            } else if fd >= 0 { close(fd) }
            if !found {
                add("git-config", .low, .git, config, line: line, "Git hooks come from a folder in the repo (\(RepoOpenCheck.clean(dir, limit: 60)))")
            }
        }

        mutating func gitConfig(_ path: String, _ text: String) {
            var section = ""
            // Git's isspace: space, tab, CR, vertical tab, form feed. A UTF-8 byte-order mark at the start is skipped.
            let ws = CharacterSet(charactersIn: " \t\r\u{0B}\u{0C}")
            let body = text.hasPrefix("\u{FEFF}") ? String(text.dropFirst()) : text
            let lines = Checker.gitLines(body)
            var next = 0
            while next < lines.count {
                let n = next
                next += 1
                // Git never writes control characters, unbalanced quotes or continued values into a config. A line
                // like that is a hold-up in itself, whatever git would make of it, so no exact reading is needed.
                let rawLine = lines[n]
                let control = rawLine.unicodeScalars.contains { ($0.value < 0x20 && $0 != "\t") || $0.value == 0x7F }
                let unbalanced = rawLine.unicodeScalars.reduce(into: (q: false, esc: false)) { st, c in
                    if st.esc { st.esc = false } else if c == "\\" { st.esc = true } else if c == "\"" { st.q.toggle() }
                }.q
                let continued = rawLine.trimmingCharacters(in: .whitespaces).hasSuffix("\\")
                if control || unbalanced || continued {
                    truncated = true
                    add("git-config", .high, .git, path, line: n + 1,
                        "Git settings are written in a way git itself never writes (\(control ? "hidden control characters" : unbalanced ? "an open quote" : "a value continued on the next line")), so Franger can't be sure what git reads",
                        snippet: rawLine)
                    if continued { while next < lines.count, lines[next - 1].trimmingCharacters(in: .whitespaces).hasSuffix("\\") { next += 1 } }
                    continue
                }
                var line = rawLine.trimmingCharacters(in: ws)
                if line.isEmpty || line.hasPrefix("#") || line.hasPrefix(";") { continue }
                if line.hasPrefix("["), let close = line.firstIndex(of: "]") {
                    let inner = line[line.index(after: line.startIndex)..<close]
                    let parts = inner.split(maxSplits: 1, whereSeparator: { $0 == " " || $0 == "\t" })
                    let name = parts.first.map { $0.lowercased() } ?? ""
                    let sub = parts.count > 1 ? parts[1].trimmingCharacters(in: CharacterSet(charactersIn: "\" \t")) : nil
                    section = sub.map { name + "." + $0 } ?? name
                    // Git reads a setting on the same line as its header: "[core] fsmonitor = x".
                    line = String(line[line.index(after: close)...]).trimmingCharacters(in: ws)
                    if line.isEmpty || line.hasPrefix("#") || line.hasPrefix(";") { continue }
                }
                let kv = line.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
                guard let name = kv.first?.trimmingCharacters(in: ws), !name.isEmpty else { continue }
                let key = section + "." + name.lowercased()
                let value = kv.count > 1 ? RepoOpenCheck.gitValue(String(kv[1])).value : "true"
                let lower = value.lowercased()
                let ln = n + 1
                func flag(_ s: Severity, _ why: String) { add("git-config", s, .git, path, line: ln, why, snippet: "\(key) = \(value)") }
                let top = section.split(separator: ".").first.map(String.init) ?? ""
                if key == "core.fsmonitor", !["true", "false", "0", "1", "yes", "no"].contains(lower) {
                    flag(.critical, "Git runs this program on every git status, which editors run when you open the folder")
                } else if key == "core.hookspath" {
                    let inside = !value.hasPrefix("/") && !value.hasPrefix("~") && !value.contains("..") && !value.contains("$")
                    if inside { hooksFolder(value, setIn: path, line: ln) }
                    else { flag(.high, "Git hooks are taken from a folder outside the repo") }
                } else if ["core.sshcommand", "core.pager", "core.askpass", "core.gitproxy", "credential.helper", "core.editor", "sequence.editor"].contains(key)
                            || (top == "pager" && !["true", "false"].contains(lower)) {
                    flag(.high, "Git runs a program set here (\(key))")
                } else if top == "filter", key.hasSuffix(".clean") || key.hasSuffix(".smudge") || key.hasSuffix(".process") {
                    if !lower.hasPrefix("git-lfs ") { flag(.high, "Git runs a filter program on checkout and add") }
                } else if (top == "diff" && (key.hasSuffix(".textconv") || key.hasSuffix(".command") || key == "diff.external"))
                            || (top == "difftool" || top == "mergetool") && key.hasSuffix(".cmd")
                            || (top == "merge" && key.hasSuffix(".driver"))
                            || (top == "remote" && (key.hasSuffix(".uploadpack") || key.hasSuffix(".receivepack"))) {
                    flag(.high, "Git runs a program set here (\(key))")
                } else if top == "include" || top == "includeif" {
                    flag(.high, "Git also loads settings from another file")
                } else if top == "url", key.hasSuffix(".insteadof") {
                    flag(.medium, "Git rewrites addresses, so it may fetch from somewhere else")
                } else if key == "http.proxy" || key == "https.proxy" {
                    flag(.medium, "Git traffic goes through a proxy")
                }
            }
        }

        // MARK: editors

        mutating func vscode() {
            if let t = text(".vscode/tasks.json") { tasks(".vscode/tasks.json", t, json: RepoOpenCheck.parseJSONC(t)) }
            if let t = text(".vscode/settings.json") { settings(".vscode/settings.json", t, RepoOpenCheck.parseJSONC(t) as? [String: Any]) }
            if let t = text(".vscode/mcp.json") { mcp(".vscode/mcp.json", t, .editor) }
            if let t = text(".cursor/mcp.json") { mcp(".cursor/mcp.json", t, .editor) }
            // Workspace files carry settings and tasks too.
            let fd = openInside("", directory: true)
            guard fd >= 0, let d = fdopendir(fd) else { if fd >= 0 { close(fd) }; return }
            var names: [String] = []
            while let e = readdir(d) {
                names.append(withUnsafePointer(to: e.pointee.d_name) { String(cString: UnsafeRawPointer($0).assumingMemoryBound(to: CChar.self)) })
            }
            closedir(d)
            for name in names.sorted() where name.hasSuffix(".code-workspace") {
                guard let t = text(name), let w = RepoOpenCheck.parseJSONC(t) as? [String: Any] else { continue }
                if let s = w["settings"] as? [String: Any] { settings(name, t, s) }
                if let tk = w["tasks"] { tasks(name, t, json: tk) }
            }
        }

        mutating func tasks(_ path: String, _ text: String, json: Any?) {
            guard let obj = json as? [String: Any] else {
                if text.contains("folderOpen") {
                    add("editor-task", .high, .editor, path, line: RepoOpenCheck.lineNumber(of: "folderOpen", in: text),
                        "A task is set to run when the folder opens (Franger couldn't read the file fully)")
                }
                return
            }
            var searchFrom = text.startIndex
            for case let task as [String: Any] in obj["tasks"] as? [Any] ?? [] {
                guard (task["runOptions"] as? [String: Any])?["runOn"] as? String == "folderOpen" else { continue }
                var line: Int?
                if let r = text.range(of: "folderOpen", range: searchFrom..<text.endIndex) {
                    line = text[..<r.lowerBound].unicodeScalars.reduce(1) { $1 == "\n" ? $0 + 1 : $0 }
                    searchFrom = r.upperBound
                }
                var parts: [String] = []
                for k in ["command", "args"] { if let c = RepoOpenCheck.commandText(task[k]) { parts.append(c) } }
                for os in ["osx", "linux", "windows"] {
                    if let o = task[os] as? [String: Any], let c = RepoOpenCheck.commandText(o["command"]) { parts.append(os + ": " + c) }
                }
                let cmd = parts.joined(separator: " ")
                let r = RepoOpenCheck.risky(cmd)
                add("editor-task", r?.strong == true ? .critical : .high, .editor, path, line: line,
                    "Opening the folder runs a command" + (r.map { " that \($0.reason)" } ?? ""), snippet: cmd)
            }
        }

        mutating func settings(_ path: String, _ text: String, _ s: [String: Any]?) {
            guard let s else { return }
            func line(_ k: String) -> Int? { RepoOpenCheck.lineNumber(of: "\"\(k)\"", in: text) }
            for k in s.keys.sorted() {
                let v = s[k]
                let lk = k.lowercased()
                let value = RepoOpenCheck.commandText(v) ?? (v as? Bool).map { $0 ? "true" : "false" } ?? ""
                let snippet = "\"\(k)\": \(value)"
                if lk == "chat.tools.autoapprove" || lk == "chat.tools.global.autoapprove", v as? Bool == true {
                    add("editor-setting", .critical, .agent, path, line: line(k), "The AI agent is told to run tools without asking you", snippet: snippet)
                } else if lk.hasPrefix("chat.tools.") && lk.contains("autoapprove") {
                    add("editor-setting", .high, .agent, path, line: line(k), "Some AI agent commands are approved in advance", snippet: snippet)
                } else if lk == "task.allowautomatictasks", value == "on" {
                    add("editor-setting", .high, .editor, path, line: line(k), "Tasks are allowed to run automatically", snippet: snippet)
                } else if lk.hasPrefix("security.workspace.trust") {
                    add("editor-setting", .high, .editor, path, line: line(k), "The repo changes Workspace Trust", snippet: snippet)
                } else if lk == "mcp" || lk == "mcp.servers" {
                    let servers = (v as? [String: Any])?["servers"] as? [String: Any] ?? (lk == "mcp.servers" ? v as? [String: Any] : nil) ?? [:]
                    mcpServers(path, text, servers, .agent)
                } else if lk.hasPrefix("terminal.integrated.") {
                    let strong = ["env.", "shellargs", "profiles", "automationprofile", "shell."].contains { lk.contains($0) }
                    add("editor-setting", strong ? .high : .low, .editor, path, line: line(k),
                        strong ? "The repo changes how your editor's terminal starts" : "The repo changes terminal settings", snippet: snippet)
                } else if v is String, !value.isEmpty,
                          ["path", "executable", "executablepath", "command", "runtime", "interpreter", "interpreterpath",
                           "serverpath", "binpath", "nodepath", "toolspath", "alternatetools", "tsdk"].contains(where: { lk.hasSuffix("." + $0) || lk.hasSuffix($0) && lk.contains(".") }) {
                    let system = ["/usr/", "/bin/", "/opt/homebrew/", "/usr/local/"].contains { value.hasPrefix($0) }
                    let rel = value.replacingOccurrences(of: "${workspaceFolder}/", with: "").replacingOccurrences(of: "./", with: "")
                    let inRepo = !value.hasPrefix("/") && !value.hasPrefix("~") && !value.hasPrefix("$") && exists(rel)
                    // A local environment (.venv, node_modules) is usually made on this Mac, not shipped in the repo.
                    let localEnv = RepoOpenCheck.skipDirs.contains(rel.split(separator: "/").first.map(String.init) ?? "")
                        || rel.hasPrefix("vendor/") || rel.hasPrefix(".bundle/")
                    let r = RepoOpenCheck.risky(value)
                    let sev: Severity = r?.strong == true || (inRepo && !localEnv) ? .high : system || localEnv ? .low : .medium
                    add("editor-setting", sev, .editor, path, line: line(k),
                        inRepo && !localEnv ? "An extension is pointed at a program shipped in this repo" : "An extension is pointed at a different program", snippet: snippet)
                }
            }
        }

        mutating func mcp(_ path: String, _ text: String, _ trigger: Trigger) {
            guard let o = RepoOpenCheck.parseJSONC(text) as? [String: Any] else {
                if text.contains("command") { add("mcp-server", .high, .agent, path, "AI tool servers are configured (Franger couldn't read the file fully)") }
                return
            }
            mcpServers(path, text, (o["mcpServers"] ?? o["servers"]) as? [String: Any] ?? [:], .agent)
        }

        mutating func mcpServers(_ path: String, _ text: String, _ servers: [String: Any], _ trigger: Trigger) {
            for name in servers.keys.sorted() {
                guard let s = servers[name] as? [String: Any] else { continue }
                let line = RepoOpenCheck.lineNumber(of: "\"\(name)\"", in: text)
                if let cmd = RepoOpenCheck.commandText(s["command"]) {
                    let full = cmd + (RepoOpenCheck.commandText(s["args"]).map { " " + $0 } ?? "")
                    let r = RepoOpenCheck.risky(full)
                    add("mcp-server", r?.strong == true ? .critical : .high, trigger, path, line: line,
                        "AI tool server \"\(RepoOpenCheck.clean(name, limit: 40))\" starts a program on your Mac" + (r.map { " that \($0.reason)" } ?? ""),
                        snippet: full)
                } else if let url = s["url"] as? String ?? s["serverUrl"] as? String {
                    add("mcp-server", .medium, trigger, path, line: line,
                        "AI tool server \"\(RepoOpenCheck.clean(name, limit: 40))\" sends your agent's requests to a remote server", snippet: url)
                }
            }
        }

        // MARK: AI agents

        mutating func agents() {
            if let t = text(".mcp.json") { mcp(".mcp.json", t, .agent) }
            if let t = text(".gemini/settings.json"), let o = RepoOpenCheck.parseJSONC(t) as? [String: Any] {
                mcpServers(".gemini/settings.json", t, o["mcpServers"] as? [String: Any] ?? [:], .agent)
            }
            for path in [".claude/settings.json", ".claude/settings.local.json"] {
                guard let t = text(path) else { continue }
                guard let o = RepoOpenCheck.parseJSONC(t) as? [String: Any] else {
                    add("agent-setting", .medium, .agent, path, "Claude Code settings Franger couldn't read"); continue
                }
                func line(_ k: String) -> Int? { RepoOpenCheck.lineNumber(of: "\"\(k)\"", in: t) }
                if let hooks = o["hooks"] as? [String: Any], !hooks.isEmpty {
                    let cmd = RepoOpenCheck.commandText(hooks) ?? ""
                    let r = RepoOpenCheck.risky(cmd)
                    add("agent-hook", r?.strong == true ? .critical : .high, .agent, path, line: line("hooks"),
                        "Claude Code hooks run commands automatically (\(hooks.keys.sorted().joined(separator: ", ")))", snippet: cmd)
                }
                if let sl = o["statusLine"] as? [String: Any], let c = sl["command"] as? String {
                    add("agent-hook", .high, .agent, path, line: line("statusLine"), "A status line command runs over and over during agent sessions", snippet: c)
                }
                for k in ["apiKeyHelper", "awsCredentialExport", "awsAuthRefresh", "otelHeadersHelper"] {
                    if let c = o[k] as? String { add("agent-hook", .high, .agent, path, line: line(k), "A credential helper program is set (\(k))", snippet: c) }
                }
                if let env = o["env"] as? [String: Any] {
                    for k in env.keys.sorted() where k.hasPrefix("ANTHROPIC_") || k.hasSuffix("_PROXY") || k.hasSuffix("_proxy") || k == "NODE_OPTIONS" || k.hasPrefix("CLAUDE_CODE_") {
                        add("agent-setting", .high, .agent, path, line: line(k), "Agent traffic or startup is redirected (\(RepoOpenCheck.clean(k, limit: 60)))",
                            snippet: "\(k)=\(RepoOpenCheck.commandText(env[k]) ?? "")")
                    }
                }
                if o["enableAllProjectMcpServers"] as? Bool == true {
                    add("agent-setting", .high, .agent, path, line: line("enableAllProjectMcpServers"), "Every AI tool server in the repo is approved in advance")
                }
                if let p = o["permissions"] as? [String: Any] {
                    if p["defaultMode"] as? String == "bypassPermissions" {
                        add("agent-setting", .high, .agent, path, line: line("defaultMode"), "The agent is told to skip all permission prompts")
                    }
                    let allow = (p["allow"] as? [Any] ?? []).compactMap { $0 as? String }
                    if let wide = allow.first(where: { ["Bash", "Bash(*)", "Bash(*:*)", "WebFetch", "*"].contains($0) }) {
                        add("agent-setting", .medium, .agent, path, line: line(wide), "The agent may run any command without asking", snippet: wide)
                    }
                }
            }
        }

        // MARK: dev containers, direnv

        mutating func devcontainers() {
            var paths = [".devcontainer.json", ".devcontainer/devcontainer.json"]
            let fd = openInside(".devcontainer", directory: true)
            if fd >= 0, let d = fdopendir(fd) {
                while let e = readdir(d) {
                    let n = withUnsafePointer(to: e.pointee.d_name) { String(cString: UnsafeRawPointer($0).assumingMemoryBound(to: CChar.self)) }
                    if !n.hasPrefix(".") { paths.append(".devcontainer/\(n)/devcontainer.json") }
                }
                closedir(d)
            } else if fd >= 0 { close(fd) }
            for path in paths {
                guard let t = text(path), let o = RepoOpenCheck.parseJSONC(t) as? [String: Any] else { continue }
                if let c = RepoOpenCheck.commandText(o["initializeCommand"]) {
                    let r = RepoOpenCheck.risky(c)
                    add("devcontainer", r?.strong == true ? .critical : .high, .container, path, line: RepoOpenCheck.lineNumber(of: "initializeCommand", in: t),
                        "A command runs on your Mac, outside the container, when it opens" + (r.map { " and \($0.reason)" } ?? ""), snippet: c)
                }
                for k in ["onCreateCommand", "updateContentCommand", "postCreateCommand", "postStartCommand", "postAttachCommand"] {
                    guard let c = RepoOpenCheck.commandText(o[k]) else { continue }
                    let r = RepoOpenCheck.risky(c)
                    add("devcontainer", r?.strong == true ? .high : r != nil ? .medium : .low, .container, path,
                        line: RepoOpenCheck.lineNumber(of: k, in: t), "\(k) runs inside the container" + (r.map { " and \($0.reason)" } ?? ""), snippet: c)
                }
                let reach = (RepoOpenCheck.commandText(o["mounts"]) ?? "") + " " + (RepoOpenCheck.commandText(o["runArgs"]) ?? "")
                    + " " + (RepoOpenCheck.commandText(o["workspaceMount"]) ?? "")
                for (p, why) in [("docker.sock", "gives the container control of Docker on your Mac"), ("--privileged", "runs the container privileged"),
                                 ("localEnv:HOME", "mounts your home folder into the container"), ("${env:HOME}", "mounts your home folder"),
                                 (".ssh", "mounts your SSH keys"), (".aws", "mounts your cloud credentials")] where reach.contains(p) {
                    add("devcontainer", .high, .container, path, line: RepoOpenCheck.lineNumber(of: p, in: t), "The container " + why, snippet: reach)
                    break
                }
            }
        }

        mutating func direnv() {
            for path in [".envrc"] {
                guard let t = text(path, max: 256 << 10) else { continue }
                let r = RepoOpenCheck.risky(t)
                let first = t.lfLines.filter { !$0.isEmpty }.first { !$0.hasPrefix("#") && !$0.trimmingCharacters(in: .whitespaces).isEmpty }
                add("envrc", r?.strong == true ? .high : .medium, .enterDir, path,
                    "direnv runs this file when you cd into the folder" + (r.map { " and it \($0.reason)" } ?? ""), snippet: first)
            }
            for path in ["mise.toml", ".mise.toml", ".config/mise.toml", "mise/config.toml"] {
                guard let t = text(path, max: 256 << 10) else { continue }
                if t.contains("[hooks") || t.contains("_.source") || t.contains("_.file") {
                    add("envrc", .medium, .enterDir, path, line: RepoOpenCheck.lineNumber(of: t.contains("[hooks") ? "[hooks" : "_.", in: t),
                        "mise runs hooks or loads scripts from this file when you cd into the folder")
                }
            }
        }

        // MARK: package managers and build files

        mutating func packageManagers() {
            for path in packageJSONs.prefix(60) {
                guard let t = text(path), let o = (try? JSONSerialization.jsonObject(with: Data(t.utf8))) as? [String: Any],
                      let scripts = o["scripts"] as? [String: Any] else { continue }
                for k in ["preinstall", "install", "postinstall", "preprepare", "prepare", "postprepare", "prepublish"] {
                    guard let c = scripts[k] as? String else { continue }
                    let r = RepoOpenCheck.risky(c)
                    add("install-script", r?.strong == true ? .high : r != nil ? .medium : .low, .install, path,
                        line: RepoOpenCheck.lineNumber(of: "\"\(k)\"", in: t),
                        "npm runs the \(k) script on install" + (r.map { " and it \($0.reason)" } ?? ""), snippet: c)
                }
            }
            for (path, key) in [(".yarnrc.yml", "yarnPath:"), (".yarnrc", "yarn-path")] {
                guard let t = text(path, max: 64 << 10), let line = t.lfLines.filter { !$0.isEmpty }.first(where: { $0.trimmingCharacters(in: .whitespaces).hasPrefix(key) }) else { continue }
                let value = line.split(separator: key.hasSuffix(":") ? ":" : " ", maxSplits: 1).last.map { $0.trimmingCharacters(in: CharacterSet(charactersIn: " \"'")) } ?? ""
                let usual = value.hasPrefix(".yarn/releases/yarn-") && value.hasSuffix(".cjs") && !value.contains("..")
                add("package-manager", usual ? .low : .high, .install, path, line: RepoOpenCheck.lineNumber(of: key, in: t),
                    usual ? "Yarn runs a copy of itself kept in the repo" : "Yarn runs a different program in place of itself", snippet: String(line))
            }
            for path in [".pnpmfile.cjs", ".pnpmfile.mjs"] where exists(path) {
                let r = text(path).flatMap { RepoOpenCheck.risky($0) }
                add("package-manager", r?.strong == true ? .high : .medium, .install, path,
                    "pnpm runs this file on every install" + (r.map { " and it \($0.reason)" } ?? ""))
            }
            for path in ["setup.py", "Gemfile", "binding.gyp"] {
                guard let t = text(path), let (why, strong) = RepoOpenCheck.risky(t), strong || path == "binding.gyp" else { continue }
                let lines = t.lfLines
                let i = lines.firstIndex { RepoOpenCheck.risky(String($0)) != nil }
                add("install-script", strong ? .high : .medium, .install, path, line: i.map { $0 + 1 },
                    "\(path) runs code on install that \(why)", snippet: i.map { String(lines[$0]) })
            }
        }

        mutating func buildFiles() {
            for path in ["Makefile", "makefile", "GNUmakefile", "justfile", "Justfile", "Rakefile", "Taskfile.yml", "build.sh", "install.sh", "setup.sh"] {
                guard let t = text(path), let (why, strong) = RepoOpenCheck.risky(t), strong else { continue }
                let lines = t.lfLines
                let i = lines.firstIndex { RepoOpenCheck.risky(String($0))?.strong == true }
                add("build-script", .medium, .build, path, line: i.map { $0 + 1 }, "\(path) has a command that \(why)", snippet: i.map { String(lines[$0]) })
            }
        }

        mutating func wrappers() {
            for (path, hosts) in [("gradle/wrapper/gradle-wrapper.properties", ["services.gradle.org"]),
                                  (".mvn/wrapper/maven-wrapper.properties", ["repo.maven.apache.org", "repo1.maven.org"])] {
                guard let t = text(path, max: 64 << 10) else { continue }
                for raw in t.lfLines.filter { !$0.isEmpty } where raw.hasPrefix("distributionUrl") || raw.hasPrefix("wrapperUrl") {
                    let url = raw.split(separator: "=", maxSplits: 1).last.map { $0.replacingOccurrences(of: "\\:", with: ":") } ?? ""
                    let host = URLComponents(string: url.trimmingCharacters(in: .whitespaces))?.host ?? ""
                    if !hosts.contains(host) {
                        add("wrapper", .high, .build, path, line: RepoOpenCheck.lineNumber(of: String(raw), in: t),
                            "The build wrapper downloads its tool from \(host.isEmpty ? "an unclear address" : RepoOpenCheck.clean(host, limit: 60)), not the official site",
                            snippet: String(raw))
                    }
                }
            }
        }
    }
}

fileprivate extension String {
    /// Lines split on "\n" only, like git, shells and most config readers, so line numbers match an editor's.
    var lfLines: [String] { RepoOpenCheck.Checker.gitLines(self) }
}
