import Foundation

/// What the user has chosen to check and to ignore. Kept as `settings.json` in Franger's data folder, so the app and
/// `frangerctl` follow the same choices. Never stores secret values.
public struct ScanSettings: Codable, Sendable, Equatable {
    /// Optional checks the user can turn off. Off means the check doesn't run (shell history isn't even read).
    public enum Check: String, CaseIterable, Codable, Sendable, Identifiable {
        case shellHistory, gitSettings, networkTrust, agentSettings, browserExtensions, githubActions, codePatterns

        public var id: String { rawValue }

        public var title: String {
            switch self {
            case .shellHistory: "Shell history"
            case .gitSettings: "Git settings"
            case .networkTrust: "Network and trust"
            case .agentSettings: "AI agent settings"
            case .browserExtensions: "Browser extensions"
            case .githubActions: "GitHub Actions workflows"
            case .codePatterns: "Risky code patterns"
            }
        }

        public var detail: String {
            switch self {
            case .shellHistory: "Looks for keys and tokens typed into commands in your shell history, and offers to remove them."
            case .gitSettings: "Your global git config: stored passwords, SSL checks turned off, URL rewrites, global hooks."
            case .networkTrust: "Proxies, DNS, extra trusted certificates, configuration profiles and production kube contexts."
            case .agentSettings: "MCP servers and no-prompts modes in Claude Code, Codex, Cursor, VS Code and other agents."
            case .browserExtensions: "Extensions installed in your browsers and the access they have."
            case .githubActions: "Workflow settings in your projects that let pull requests run code with secrets."
            case .codePatterns: "Code in your projects that runs shell commands, evals input or turns off TLS checks."
            }
        }

        /// The audit section this check fills, if any.
        public var sectionKey: String? {
            switch self {
            case .shellHistory: nil
            case .gitSettings: "gitconfig"
            case .networkTrust: "netadmin"
            case .agentSettings: "agents"
            case .browserExtensions: "browser"
            case .githubActions: "actions"
            case .codePatterns: "code"
            }
        }

        /// Finding rules this check produces.
        public var rulePrefixes: [String] {
            switch self {
            case .shellHistory: ["credentials.shell-history"]
            default: sectionKey.map { [$0 + "."] } ?? []
            }
        }
    }

    /// Checks turned off. Stored this way round so a check added later starts on.
    public var disabledChecks: Set<Check> = []
    /// File-name patterns ignored in every project, e.g. `.env.test` or `.env.*.test` (`*` and `?` wildcards).
    public var ignoredFileNames: [String] = []
    /// Single files ignored, as full paths.
    public var ignoredCodeMatches: [String: Set<CodeSecret>] = [:]
    public var ignoredFiles: [String] = []
    public var ignoredEnvPairs: Set<EnvPair> = []
    public var ignoredPublicKeys: Set<PublicKeyPattern> = []

    public init(disabledChecks: Set<Check> = [], ignoredFileNames: [String] = [], ignoredFiles: [String] = []) {
        self.disabledChecks = disabledChecks
        self.ignoredFileNames = ignoredFileNames
        self.ignoredFiles = ignoredFiles
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        // Unknown check names (from a newer version) are dropped rather than failing the whole file.
        let raw = try c.decodeIfPresent([String].self, forKey: .disabledChecks) ?? []
        disabledChecks = Set(raw.compactMap(Check.init(rawValue:)))
        ignoredFileNames = try c.decodeIfPresent([String].self, forKey: .ignoredFileNames) ?? []
        ignoredEnvPairs = try c.decodeIfPresent(Set<EnvPair>.self, forKey: .ignoredEnvPairs) ?? []
        let keys = try c.decodeIfPresent([String].self, forKey: .ignoredPublicKeys) ?? []
        ignoredPublicKeys = Set(keys.compactMap(PublicKeyPattern.init(rawValue:)))
        ignoredCodeMatches = try c.decodeIfPresent([String: Set<CodeSecret>].self, forKey: .ignoredCodeMatches) ?? [:]
        ignoredFiles = try c.decodeIfPresent([String].self, forKey: .ignoredFiles) ?? []
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(disabledChecks.map(\.rawValue).sorted(), forKey: .disabledChecks)
        try c.encode(ignoredFileNames, forKey: .ignoredFileNames)
        try c.encode(ignoredEnvPairs, forKey: .ignoredEnvPairs)
        try c.encode(ignoredCodeMatches, forKey: .ignoredCodeMatches)
        try c.encode(ignoredFiles, forKey: .ignoredFiles)
        try c.encode(ignoredPublicKeys.map(\.rawValue).sorted(), forKey: .ignoredPublicKeys)
    }

    enum CodingKeys: String, CodingKey { case disabledChecks, ignoredFileNames, ignoredFiles, ignoredPublicKeys, ignoredCodeMatches, ignoredEnvPairs }

    public func isOn(_ check: Check) -> Bool { !disabledChecks.contains(check) }

    /// What changed since `old`, in words, for the monitor's alert. File names and paths only.
    public func changes(from old: ScanSettings) -> [String] {
        func list(_ xs: [String]) -> String { xs.map { DependencyScan.display($0, limit: 120) }.joined(separator: ", ") }
        var out: [String] = []
        for path in Set(ignoredCodeMatches.keys).union(old.ignoredCodeMatches.keys).sorted()
            where ignoredCodeMatches[path] != old.ignoredCodeMatches[path] {
            out.append("Changed ignored code matches in " + list([CredentialInventory.tildePath(path)]))
        }
        if ignoredEnvPairs != old.ignoredEnvPairs { out.append("Changed global ignored environment pairs") }
        let addedNames = ignoredFileNames.filter { !old.ignoredFileNames.contains($0) }
        let removedNames = old.ignoredFileNames.filter { !ignoredFileNames.contains($0) }
        let addedFiles = ignoredFiles.filter { !old.ignoredFiles.contains($0) }
        let removedFiles = old.ignoredFiles.filter { !ignoredFiles.contains($0) }
        if !addedNames.isEmpty { out.append("Now ignored in every project: " + list(addedNames)) }
        if !removedNames.isEmpty { out.append("No longer ignored: " + list(removedNames)) }
        if !addedFiles.isEmpty { out.append("Now ignored: " + list(addedFiles.map { CredentialInventory.tildePath($0) })) }
        if !removedFiles.isEmpty { out.append("No longer ignored: " + list(removedFiles.map { CredentialInventory.tildePath($0) })) }
        for key in PublicKeyPattern.allCases where ignoredPublicKeys.contains(key) != old.ignoredPublicKeys.contains(key) {
            out.append((ignoredPublicKeys.contains(key) ? "Now ignoring " : "Now checking ") + key.title)
        }
        let off = disabledChecks.subtracting(old.disabledChecks).map(\.title).sorted()
        let on = old.disabledChecks.subtracting(disabledChecks).map(\.title).sorted()
        if !off.isEmpty { out.append("Checks turned off: " + off.joined(separator: ", ")) }
        if !on.isEmpty { out.append("Checks turned on: " + on.joined(separator: ", ")) }
        return out
    }

    // MARK: Storage

    public static func file(in directory: String) -> String { directory + "/settings.json" }

    /// The saved settings; defaults (everything on, nothing ignored) when there are none or they can't be read.
    public static func load(directory: String = HistoryStore.defaultDirectory) -> ScanSettings {
        guard let data = try? Data(contentsOf: URL(fileURLWithPath: file(in: directory))),
              let s = try? JSONDecoder().decode(ScanSettings.self, from: data) else { return ScanSettings() }
        return s
    }

    public func save(directory: String = HistoryStore.defaultDirectory) throws {
        let fm = FileManager.default
        try fm.createDirectory(atPath: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let enc = JSONEncoder()
        enc.outputFormatting = [.prettyPrinted, .sortedKeys]
        let path = Self.file(in: directory)
        try enc.encode(self).write(to: URL(fileURLWithPath: path), options: .atomic)
        try fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: path)
    }

    // MARK: Ignoring

    /// Why a file-name pattern can't be used, or nil when it can. Patterns are names, not paths, and must name
    /// something: a pattern of only wildcards would hide every file.
    public static func problem(withPattern p: String) -> String? {
        let t = p.trimmingCharacters(in: .whitespaces)
        if t.isEmpty { return "Enter a file name, such as .env.test." }
        if t.contains("/") { return "Use a file name only, not a path. To ignore one file, use Ignore This File on its finding." }
        if t.count > 200 { return "That's too long for a file name." }
        if t.allSatisfy({ "*?.".contains($0) }) { return "That would ignore every file. Name the files, such as .env.test or *.e2e.env." }
        return nil
    }

    public mutating func addPattern(_ p: String) {
        let t = p.trimmingCharacters(in: .whitespaces)
        guard Self.problem(withPattern: t) == nil, !ignoredFileNames.contains(t) else { return }
        ignoredFileNames.append(t)
    }

    public mutating func addFile(_ path: String) {
        let std = (path as NSString).standardizingPath
        guard !std.isEmpty, std.hasPrefix("/"), !ignoredFiles.contains(std) else { return }
        ignoredFiles.append(std)
    }

    /// Whether a file is ignored, by its full path or its name.
    public func ignores(path: String) -> Bool {
        let std = (path as NSString).standardizingPath
        if ignoredFiles.contains(std) { return true }
        let name = (std as NSString).lastPathComponent
        return ignoredFileNames.contains { fnmatch($0, name, 0) == 0 }
    }

    /// The pattern or entry that ignores a file, for display.
    public func reason(forIgnoring path: String) -> String? {
        let std = (path as NSString).standardizingPath
        if ignoredFiles.contains(std) { return "this file" }
        let name = (std as NSString).lastPathComponent
        return ignoredFileNames.first { fnmatch($0, name, 0) == 0 }.map { "matches \($0)" }
    }

    func turnedOff(rule: String) -> Bool {
        disabledChecks.contains { $0.rulePrefixes.contains { rule.hasPrefix($0) } }
    }

    /// Applies these settings to a scan: findings about ignored files or from checks that are off move to
    /// `ignoredFindings`, sections of checks that are off are dropped, and ignored env files and code matches are
    /// marked so project status leaves them out. Safe to run again with other settings (nothing is lost).
    public func apply(to r: inout ScanResult) {
        applyPublicKeyPatterns(to: &r)
        // Shown findings win over hidden copies with the same ID (a live refresh may have replaced them).
        let shownIDs = Set(r.findings.map(\.id))
        let all = r.findings + r.ignoredFindings.filter { !shownIDs.contains($0.id) }
        var visible: [String: [CodeSecret]] = [:]
        var hidden: [String: [CodeSecret]] = [:]
        let off = Set(disabledChecks.compactMap(\.sectionKey))
        let sections = r.auditSections + r.hiddenSections
        r.hiddenSections = sections.filter { off.contains($0.key) }
        r.auditSections = sections.filter { !off.contains($0.key) }
        r.turnedOffRulePrefixes = disabledChecks.flatMap(\.rulePrefixes)
        r.ignoredPaths = Set(all.filter(Self.canIgnoreFile(of:)).compactMap(\.path).filter(ignores(path:)))
        for i in r.projects.indices {
            let p = r.projects[i]
            r.projects[i] = Project(path: p.path, name: p.name, frameworks: p.frameworks, isGitRepo: p.isGitRepo,
                                    envFiles: p.envFiles.map { var f = $0; f.ignored = ignores(path: f.path); return f },
                                    codeScan: p.codeScan.map { scan in
                                        var s = scan
                                        let every = scan.secrets + scan.ignoredSecrets
                                        let excluded = ignoredCodeMatches[p.path] ?? []
                                        s.secrets = []
                                        s.ignoredSecrets = []
                                        for match in every {
                                            let path = p.path + "/" + match.relativePath
                                            if excluded.contains(match) || ignores(path: path) {
                                                s.ignoredSecrets.append(match)
                                                hidden[path, default: []].append(match)
                                            } else {
                                                s.secrets.append(match)
                                                visible[path, default: []].append(match)
                                            }
                                        }
                                        // Shown state comes from the scanner's own, kept aside the first time:
                                        // an incomplete scan stays incomplete whatever is ignored.
                                        let base = s.scannerState ?? s.state
                                        s.scannerState = base
                                        if case .incomplete = base { s.state = base }
                                        else if s.truncated {
                                            // The kept matches are all in ignored files, but the list was cut short:
                                            // others may be in files that aren't ignored, so this isn't clean.
                                            s.state = s.secrets.isEmpty ? .incomplete(Self.truncatedNote) : .found
                                        } else {
                                            s.state = s.secrets.isEmpty ? .clean : .found
                                        }
                                        return s
                                    })
        }
        // Findings aggregate matches per file. Keep the finding until its last match is hidden.
        r.findings = []
        r.ignoredFindings = []
        for var finding in all {
            var ignored = hides(finding)
            if (finding.rule == "secrets.code-secret" || finding.rule == "secrets.code-committed"),
               let path = finding.path, let matches = visible[path] ?? hidden[path] {
                ignored = ignored || visible[path] == nil
                finding.evidence = SecretScan.evidence(matches, committed: finding.rule == "secrets.code-committed")
            }
            if ignored { r.ignoredFindings.append(finding) }
            else { r.findings.append(finding) }
        }
        r.findings.sort { ($0.severity, $1.title) > ($1.severity, $0.title) }
    }

    static let truncatedNote = "More secret-like values than Franger lists; all listed matches are ignored, so others may not be"

    /// Rules a file ignore can hide: secrets and credential findings about the file's own contents. Never malicious
    /// packages, decoys, startup items or SSH changes, where "this file is fine" isn't the question.
    static let ignorablePrefixes = ["secrets.", "credentials.", "code."]
    /// Also never: findings saying a check couldn't run or was told to skip things. Ignoring a file mustn't make a
    /// scan look complete.
    static let neverIgnored = ["credentials.ssh", "credentials.unchecked", "secrets.gitleaks-suppression", "secrets.code-scan-incomplete",
                               "secrets.code-scan-unavailable", "secrets.history-scan-incomplete", "code.scan-incomplete"]

    public static func canIgnoreFile(rule: String) -> Bool {
        ignorablePrefixes.contains { rule.hasPrefix($0) } && !neverIgnored.contains { rule.hasPrefix($0) }
    }

    public static func canIgnoreFile(of f: Finding) -> Bool { f.path != nil && canIgnoreFile(rule: f.rule) }

    /// A pattern matching exactly this file name: wildcard characters in the name are matched literally.
    public static func literalPattern(_ name: String) -> String {
        var out = ""
        for (i, c) in name.enumerated() {
            switch c {
            // Spaces at either end, so trimming typed input can't change which file it names.
            case _ where c.isWhitespace && (i == 0 || i == name.count - 1): out += "[" + String(c) + "]"
            case "*", "?", "[": out += "[" + String(c) + "]"
            case "\\": out += "\\\\"
            default: out.append(c)
            }
        }
        return out
    }

    func hides(_ f: Finding) -> Bool {
        turnedOff(rule: f.rule) || (Self.canIgnoreFile(of: f) && f.path.map(ignores(path:)) == true)
    }
}
