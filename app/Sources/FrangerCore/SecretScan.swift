import Foundation

/// One secret-like match in a project's files. Location and rule only: never the value (PLAN §5.2).
public struct CodeSecret: Sendable, Hashable, Codable {
    public let relativePath: String
    public let rule: String
    public let line: Int
    public let keyName: String?  // e.g. API_KEY in `API_KEY = "…"`, when the match shows it
    public let decoded: Bool     // found after base64/hex/percent decoding
}

public struct CodeScan: Sendable, Hashable, Codable {
    public enum State: Sendable, Hashable, Codable {
        case clean, found
        case incomplete(String) // reason, written by Franger (never scanner output)
    }

    public var state: State
    public var secrets: [CodeSecret] = []
    /// Matches in files the user's settings ignore.
    public var ignoredSecrets: [CodeSecret] = []
    /// More matches than Franger keeps: files with matches past the cap aren't listed.
    public var truncated = false
    /// The scanner's own state, before any ignored files were taken out (set by ScanSettings.apply).
    public var scannerState: State?
    public var hasSuppressionFile = false
}

/// Secret detection in project files using Gitleaks as a subprocess (docs/m0/gitleaks.md §3).
///
/// Safety rules from the M0 review:
/// - pinned Franger config (`-c`), so a `.gitleaks.toml` in the project is never used;
/// - `--ignore-gitleaks-allow`, `--redact`, size and decode limits, no symlink following;
/// - clean environment, private empty cwd/HOME/TMPDIR, Franger's own deadline;
/// - working tree only: git history needs `git`, which must not run in a hostile repo outside a sandbox (the opt-in
///   history scan, `SecretHistoryScan`, runs it sandboxed);
/// - output is parsed strictly and discarded completely if any value is not redacted.
///
/// Known gap: the upstream build always applies a `.gitleaksignore` in the project root. Franger flags
/// that file so its results are not trusted silently; a patched build removes the gap later.
public enum SecretScan {
    static func evidence(_ items: [CodeSecret], committed: Bool) -> String {
        let rules = items.prefix(6).map { "\($0.rule) (line \($0.line))" }.joined(separator: ", ")
        var ev = "\(items.count) match(es): \(rules)" + (items.count > 6 ? ", +\(items.count - 6) more" : "")
        let keys = Array(Set(items.compactMap(\.keyName))).sorted()
        if !keys.isEmpty { ev += " · names: \(keys.prefix(6).joined(separator: ", "))" }
        if items.contains(where: \.decoded) { ev += " · some found after decoding (e.g. base64)" }
        if committed { ev += " · committed to git" }
        return ev
    }

    public struct Tool: Sendable, Codable {
        public let path: String
        public let version: String
    }

    static let candidates = ["/opt/homebrew/bin/gitleaks", "/usr/local/bin/gitleaks"]
    static let perProjectTimeout: TimeInterval = 120
    static let maxOutput = 8 << 20
    static let maxSecretsPerProject = 500
    static let parallelScans = 3

    /// Finds a usable Gitleaks: the copy bundled in the app (hash-checked) first, then Homebrew. Rejects writable-by-others binaries.
    public static func locate() -> Tool? {
        var paths: [String] = []
        if let bundled = Bundle.main.url(forAuxiliaryExecutable: "gitleaks")?.path { paths.append(bundled) }
        paths += candidates
        let fm = FileManager.default
        for p in paths {
            guard let real = realpath(p) else { continue }
            let fromHomebrew = real.contains("/Cellar/gitleaks/")
            let fromBundle = Bundle.main.bundlePath != "/" && real.hasPrefix(Bundle.main.bundlePath + "/")
            // A bundled copy is used only if it's byte-for-byte the one scripts/vendor.sh put there.
            if fromBundle, BundledComponents.component(at: real).map({ BundledComponents.check($0) }) != .verified { continue }
            guard fromHomebrew || fromBundle,
                  let attrs = try? fm.attributesOfItem(atPath: real),
                  attrs[.type] as? FileAttributeType == .typeRegular,
                  let mode = (attrs[.posixPermissions] as? NSNumber)?.intValue, mode & 0o022 == 0,
                  let owner = (attrs[.ownerAccountID] as? NSNumber)?.uint32Value, owner == 0 || owner == getuid()
            else { continue }
            let r = Subprocess.run(real, ["version"], timeout: 10, maxOutput: 256)
            let v = r.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
            // Output parsing is written against the v8 JSON report.
            guard r.status == 0, v.range(of: #"^8\.\d{1,3}\.\d{1,3}$"#, options: .regularExpression) != nil else { continue }
            return Tool(path: real, version: v)
        }
        return nil
    }

    /// Scans each project's working tree. Results are keyed by project path.
    /// `progress` is called with the number of projects finished, from the scanning threads.
    public static func scan(projects: [String], tool: Tool, progress: @Sendable (Int) -> Void = { _ in }) -> [String: CodeScan] {
        guard !projects.isEmpty else { return [:] }
        guard let ws = Workspace() else {
            return Dictionary(uniqueKeysWithValues: projects.map { ($0, CodeScan(state: .incomplete("Franger could not prepare a private scan folder"))) })
        }
        defer { ws.remove() }
        let lock = NSLock()
        nonisolated(unsafe) var results: [String: CodeScan] = [:]
        let lanes = min(parallelScans, projects.count)
        DispatchQueue.concurrentPerform(iterations: lanes) { lane in
            for i in stride(from: lane, to: projects.count, by: lanes) {
                let r = scanOne(projects[i], tool: tool, ws: ws)
                lock.lock(); results[projects[i]] = r; let done = results.count; lock.unlock()
                progress(done)
            }
        }
        return results
    }

    static func scanOne(_ project: String, tool: Tool, ws: Workspace) -> CodeScan {
        // Gitleaks scans nothing (and reports clean) if the root is a symlink, so pass the real path.
        guard let root = realpath(project) else { return CodeScan(state: .incomplete("The project folder could not be resolved")) }
        return run(target: root, root: root, tool: tool, ws: ws)
    }

    /// Scans `target` (the project folder, or one file in it) and reports paths relative to `root`.
    static func run(target: String, root: String, tool: Tool, ws: Workspace) -> CodeScan {
        let suppression = FileManager.default.fileExists(atPath: root + "/.gitleaksignore")
        let args = ["dir", "--config", ws.config, "--gitleaks-ignore-path", ws.ignoreDir, "--ignore-gitleaks-allow",
                    "--redact", "--no-banner", "--no-color", "--log-level", "error",
                    "--report-format", "json", "--report-path", "-", "--exit-code", "2",
                    "--max-target-megabytes", "10", "--max-decode-depth", "3", "--max-archive-depth", "0", target]
        let env = ["PATH": "/usr/bin:/bin", "HOME": ws.home, "TMPDIR": ws.tmp, "LANG": "C", "LC_ALL": "C"]
        let r = Subprocess.run(tool.path, args, timeout: perProjectTimeout, maxOutput: maxOutput,
                               environment: env, currentDirectory: ws.cwd)
        var scan = interpret(r, root: root)
        scan.hasSuppressionFile = suppression
        if suppression && (scan.state == .clean || scan.state == .found) {
            scan.state = .incomplete("The project has a .gitleaksignore file, which can hide findings")
        }
        return scan
    }

    /// Turns a Gitleaks run into a CodeScan. Fails closed: anything unexpected is "incomplete", not "clean".
    static func interpret(_ r: CommandResult, root: String) -> CodeScan {
        if r.timedOut { return CodeScan(state: .incomplete("The scan took longer than \(Int(perProjectTimeout)) seconds and was stopped")) }
        if r.truncated { return CodeScan(state: .incomplete("The scanner produced more output than Franger accepts")) }
        guard r.status == 0 || r.status == 2 else {
            return CodeScan(state: .incomplete("The scanner stopped with an error (exit status \(r.status))"))
        }
        switch parse(r.stdout, root: root) {
        case .failure(let reason): return CodeScan(state: .incomplete(reason.message))
        case .success(let secrets):
            if r.status == 0 && !secrets.isEmpty { return CodeScan(state: .incomplete("The scanner's exit status did not match its report")) }
            if r.status == 2 && secrets.isEmpty { return CodeScan(state: .incomplete("The scanner's exit status did not match its report")) }
            let kept = secrets.filter { !coveredByEnvScan($0.relativePath) }
            let sorted = kept.sorted { ($0.relativePath, $0.line, $0.rule) < ($1.relativePath, $1.line, $1.rule) }
            return CodeScan(state: sorted.isEmpty ? .clean : .found, secrets: Array(sorted.prefix(maxSecretsPerProject)),
                            truncated: sorted.count > maxSecretsPerProject)
        }
    }

    struct ParseError: Error { let message: String }

    private struct RawFinding: Decodable {
        let RuleID: String
        let File: String
        let StartLine: Int
        let Secret: String
        let Match: String
        let Tags: [String]?
        let SymlinkFile: String?
    }

    static func parse(_ text: String, root: String) -> Result<[CodeSecret], ParseError> {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let raw = try? JSONDecoder().decode([RawFinding].self, from: Data(trimmed.utf8)) else {
            return .failure(ParseError(message: "The scanner's report could not be read"))
        }
        // Fail closed: one unredacted value and the whole report is thrown away, unseen and unstored.
        guard raw.allSatisfy({ $0.Secret == "REDACTED" }) else {
            return .failure(ParseError(message: "The scanner returned an unredacted value, so its report was discarded"))
        }
        var out: [CodeSecret] = []
        for f in raw {
            guard f.File.hasPrefix(root + "/"), f.SymlinkFile?.isEmpty ?? true else {
                return .failure(ParseError(message: "The scanner reported a file outside the project, so its report was discarded"))
            }
            let rel = String(f.File.dropFirst(root.count + 1))
            out.append(CodeSecret(relativePath: rel, rule: safeRuleID(f.RuleID), line: max(f.StartLine, 0),
                                  keyName: keyName(fromRedactedMatch: f.Match),
                                  decoded: f.Tags?.contains { $0.hasPrefix("decoded:") } ?? false))
        }
        return .success(out)
    }

    static func safeRuleID(_ id: String) -> String {
        id.range(of: #"^[a-z0-9][a-z0-9\-]{0,63}$"#, options: .regularExpression) != nil ? id : "unknown-rule"
    }

    /// `API_KEY = "REDACTED"` → `API_KEY`. Anything else around the secret (URL user, host…) is dropped.
    static func keyName(fromRedactedMatch match: String) -> String? {
        guard let r = match.range(of: "REDACTED") else { return nil }
        let before = String(match[..<r.lowerBound])
        let pattern = #"^\s*["']?([A-Za-z_][A-Za-z0-9_.\-]{0,63})["']?\s*(=|:=|:|=>)\s*["'`]?$"#
        guard let m = before.range(of: pattern, options: .regularExpression) else { return nil }
        let s = String(before[m])
        return s.range(of: #"[A-Za-z_][A-Za-z0-9_.\-]{0,63}"#, options: .regularExpression).map { String(s[$0]) }
    }

    /// Env files and .env.keys are already reported, by name, by the env scan; avoid double reports.
    static func coveredByEnvScan(_ relativePath: String) -> Bool {
        let name = (relativePath as NSString).lastPathComponent
        guard let kind = EnvParser.kind(forFileName: name) else { return false }
        return kind == .environment || kind == .dotenvxKeys
    }

    static func realpath(_ path: String) -> String? {
        guard let p = Darwin.realpath(path, nil) else { return nil }
        defer { free(p) }
        return String(cString: p)
    }

    /// Private, empty folders for one scan run: config, ignore dir, HOME, TMPDIR and cwd (mode 0700).
    final class Workspace: Sendable {
        let base, config, ignoreDir, home, tmp, cwd: String

        init?() {
            let fm = FileManager.default
            base = fm.temporaryDirectory.appendingPathComponent("franger-scan-\(UUID().uuidString)").path
            config = base + "/franger-gitleaks.toml"
            ignoreDir = base + "/ignore"
            home = base + "/home"
            tmp = base + "/tmp"
            cwd = base + "/cwd"
            do {
                try fm.createDirectory(atPath: base, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
                for d in [ignoreDir, home, tmp, cwd] {
                    try fm.createDirectory(atPath: d, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
                }
                guard fm.createFile(atPath: config, contents: Data(gitleaksConfig.utf8), attributes: [.posixPermissions: 0o600])
                else { return nil }
            } catch { return nil }
        }

        func remove() { try? FileManager.default.removeItem(atPath: base) }
    }

    /// Franger's Gitleaks config: the default rules plus passwords embedded in connection URLs,
    /// which the default set misses. Placeholders such as ${DB_PASS} or "changeme" are allowed.
    static let gitleaksConfig = #"""
    title = "Franger"

    [extend]
    useDefault = true

    [[rules]]
    id = "franger-url-password"
    description = "Password embedded in a connection URL"
    regex = '''(?i)\b[a-z][a-z0-9+.\-]{1,20}://[^:/\s@'"`]{1,64}:([^@/\s'"`]{3,128})@[a-z0-9.\-\[\]]+'''
    secretGroup = 1
    keywords = ["://"]

    [[rules.allowlists]]
    regexTarget = "secret"
    regexes = ['''^\$\{?[A-Za-z_][A-Za-z0-9_]*\}?$''', '''(?i)^(password|passwd|pass|pw|changeme|secret|example|x+|\*+|<[^>]*>|\{\{.*\}\}|%[a-z_]*%?)$''']
    """#

    // MARK: - Findings

    public static func findings(from projects: [Project], toolAvailable: Bool) -> [Finding] {
        guard toolAvailable else {
            guard !projects.isEmpty else { return [] }
            return [Finding(rule: "secrets.code-scan-unavailable", title: "Secret scanning of code is off",
                severity: .info, confidence: .confirmed, category: .secrets, asset: "Gitleaks",
                evidence: "Gitleaks was not found, so only env files were checked",
                why: "Secrets are often pasted into config files, scripts and source code, not just .env files.",
                recommendation: "Install Gitleaks with `brew install gitleaks`, then scan again. A later Franger release will bundle its own reviewed build.")]
        }
        var out: [Finding] = []
        for p in projects {
            guard let scan = p.codeScan else { continue }
            let tracked: (String) -> Bool? = { rel in p.isGitRepo ? GitFacts.isTracked(relativePath: rel, repoRoot: p.path) : nil }
            for (rel, items) in Dictionary(grouping: scan.secrets, by: \.relativePath).sorted(by: { $0.key < $1.key }) {
                let committed = tracked(rel) == true
                let ev = evidence(items, committed: committed)
                out.append(Finding(rule: committed ? "secrets.code-committed" : "secrets.code-secret",
                    title: committed ? "Secret-like value in a committed file" : "Secret-like value in a project file",
                    severity: committed ? .high : .medium, confidence: .likely, category: .secrets,
                    asset: "\(p.name)/\(rel)", evidence: ev,
                    why: committed ? "Committed secrets stay in git history and reach every clone, fork and CI system."
                        : "Malware and malicious dependencies search project folders for keys. Files outside .env are also easy to commit by accident.",
                    recommendation: committed ? "Move the value to an env file or secret store, rotate it, and remove it from the repository's history."
                        : "Move the value to an env file (encrypted in Franger M2) or a secret store, and make sure this file is not committed.",
                    limitations: "Pattern match by Gitleaks; some matches are test or example values. Values are never shown or checked. Only current files are scanned here; `frangerctl scan-history` checks git history.",
                    path: p.path + "/" + rel))
            }
            if scan.hasSuppressionFile {
                out.append(Finding(rule: "secrets.gitleaks-suppression", title: "Project has a .gitleaksignore file",
                    severity: .medium, confidence: .confirmed, category: .secrets, asset: "\(p.name)/.gitleaksignore",
                    evidence: "Gitleaks applies this file automatically, so this project's results may be missing findings",
                    why: "A .gitleaksignore hides listed findings from scanners. A careless or malicious repository can use it to hide real secrets.",
                    recommendation: "Check each entry in .gitleaksignore is a genuine false positive. A later Franger release will ignore this file.",
                    path: p.path + "/.gitleaksignore"))
            } else if scan.truncated {
                out.append(Finding(rule: "secrets.code-scan-incomplete", title: "Secret scan of this project is incomplete",
                    severity: .low, confidence: .confirmed, category: .secrets, asset: p.name,
                    evidence: "More than \(maxSecretsPerProject) secret-like values: only the first \(maxSecretsPerProject) are listed",
                    why: "Values past the limit aren't shown, so files with them don't appear here.",
                    recommendation: "Deal with the files listed (or ignore test fixtures), then scan again to see the rest.",
                    path: p.path))
            } else if case .incomplete(let reason) = scan.state {
                out.append(Finding(rule: "secrets.code-scan-incomplete", title: "Secret scan of this project is incomplete",
                    severity: .low, confidence: .confirmed, category: .secrets, asset: p.name, evidence: reason,
                    why: "An incomplete scan can miss secrets, so this project should not be treated as clean.",
                    recommendation: "Scan again. If it keeps failing, very large generated files are the usual cause.",
                    path: p.path))
            }
        }
        return out
    }
}
