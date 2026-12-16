import Foundation

/// Code-pattern checks (plan B2) with Opengrep and Franger's own rules (`CodeRules.swift`): injection, unsafe
/// deserialisation, turned-off TLS checks, CSRF off, weak ciphers and debug mode, in Ruby/Rails, Python,
/// JavaScript/TypeScript, PHP and Go.
///
/// Like the other scanners:
/// - only the app's bundled, hash-checked Opengrep (or FRANGER_OPENGREP for a development build);
/// - `sandbox-exec`: no network, writes only to a private folder, no reads of credential folders, starts nothing;
/// - the project can't change the result: Franger's rules only (never the project's or a registry's),
///   `--disable-nosem` (in-code "nosemgrep" comments are ignored), the project's .semgrepignore is ignored, and git
///   isn't used to list files;
/// - output parsed strictly: unknown rule IDs or paths outside the project discard the report; snippets are cleaned
///   and token-like runs redacted.
public enum CodePatternScan {
    public struct Tool: Sendable, Codable {
        public let path: String
        public let version: String
    }

    public struct Match: Sendable, Hashable {
        public let rule: String          // Franger rule id, e.g. rails-sql-interpolation
        public let severity: Severity
        public let relativePath: String
        public let line: Int
        public let snippet: String?
    }

    public struct Scan: Sendable, Hashable {
        public enum State: Sendable, Hashable { case done, partial(String), failed(String) }
        public var state: State
        public var matches: [Match] = []
    }

    static let timeout: TimeInterval = 180
    static let maxOutput = 32 << 20
    static let maxMatches = 500
    /// Folders that hold other people's code or build output, not the project's own.
    static let excluded = ["node_modules", "vendor", ".build", "build", "dist", "out", "target", "Pods", "DerivedData", ".venv",
                           "venv", "__pycache__", ".tox", ".next", ".nuxt", "coverage", "tmp", "log", ".git", "public/assets",
                           "public/packs", "spec", "test", "tests", "Tests", "__tests__", "testdata", "fixtures", "Fixtures"]

    // MARK: Locating Opengrep

    public static func locate() -> Tool? {
        var candidates: [(String, Bool)] = []
        if let bundled = Bundle.main.url(forAuxiliaryExecutable: "opengrep")?.path { candidates.append((bundled, true)) }
        if let dev = ProcessInfo.processInfo.environment["FRANGER_OPENGREP"], !dev.isEmpty { candidates.append((dev, false)) }
        for (p, bundled) in candidates {
            guard let real = SecretScan.realpath(p) else { continue }
            if bundled {
                guard Bundle.main.bundlePath != "/", real.hasPrefix(Bundle.main.bundlePath + "/"),
                      BundledComponents.component(at: real).map({ BundledComponents.check($0) }) == .verified else { continue }
            }
            guard let attrs = try? FileManager.default.attributesOfItem(atPath: real),
                  attrs[.type] as? FileAttributeType == .typeRegular,
                  let mode = (attrs[.posixPermissions] as? NSNumber)?.intValue, mode & 0o022 == 0,
                  let owner = (attrs[.ownerAccountID] as? NSNumber)?.uint32Value, owner == 0 || owner == getuid() else { continue }
            let r = Subprocess.run(real, ["--version"], timeout: 30, maxOutput: 256)
            let v = r.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
            // Parsing is written against Opengrep 1.x–2.x JSON.
            guard r.status == 0, v.range(of: #"^[12]\.\d{1,3}\.\d{1,3}$"#, options: .regularExpression) != nil else { continue }
            return Tool(path: real, version: v)
        }
        return nil
    }

    // MARK: Scanning

    public static func scan(project: String, tool: Tool, home: String = NSHomeDirectory()) -> Scan {
        guard let root = SecretScan.realpath(project) else { return Scan(state: .failed("The project folder could not be resolved")) }
        guard let ws = SecretScan.Workspace() else { return Scan(state: .failed("Franger could not prepare a private scan folder")) }
        defer { ws.remove() }
        let rulesPath = ws.base + "/franger-rules.yml"
        guard FileManager.default.createFile(atPath: rulesPath, contents: Data(rules.utf8), attributes: [.posixPermissions: 0o600]) else {
            return Scan(state: .failed("Franger could not write its rules"))
        }
        var args = ["-p", profile(tool: tool.path, workspace: ws.base, home: home), tool.path,
                    "scan", "--config", rulesPath, "--json", "--quiet", "--disable-nosem", "--x-ignore-semgrepignore-files",
                    "--no-git-ignore", "--no-autofix", "--no-rewrite-rule-ids", "--exclude-minified-files",
                    "--timeout", "10", "--timeout-threshold", "3", "--max-target-bytes", "1000000", "-j", "4",
                    "--max-memory", "4000"]
        // --project-root anchors the excludes inside the project: without it they also match the folders above it,
        // and a project kept in ~/tmp or ~/build would be skipped entirely.
        args += ["--project-root", root]
        for e in excluded { args += ["--exclude", e] }
        args.append(root)
        let env = ["PATH": "/usr/bin:/bin", "HOME": ws.home, "XDG_CONFIG_HOME": ws.home, "XDG_CACHE_HOME": ws.tmp,
                   "TMPDIR": ws.tmp, "LANG": "C", "LC_ALL": "C", "SEMGREP_SEND_METRICS": "off", "SEMGREP_ENABLE_VERSION_CHECK": "0"]
        let r = Subprocess.run("/usr/bin/sandbox-exec", args, timeout: timeout, maxOutput: maxOutput, environment: env,
                               currentDirectory: ws.cwd)
        return interpret(r, root: root)
    }

    static let unreadable = SecretHistoryScan.unreadable

    static func profile(tool: String, workspace: String, home: String) -> String {
        func subpaths(_ ps: [String]) -> String { ps.flatMap(SafeInstall.spellings).map { "(subpath \(SafeInstall.lit($0)))" }.joined(separator: " ") }
        func literals(_ ps: [String]) -> String { ps.flatMap(SafeInstall.spellings).map { "(literal \(SafeInstall.lit($0)))" }.joined(separator: " ") }
        return """
        (version 1)
        (allow default)
        (deny network*)
        (deny file-write*)
        (allow file-write* \(subpaths([workspace])) (literal "/dev/null"))
        (deny file-read-data \(subpaths(unreadable.map { home + "/" + $0 })))
        (deny process-exec)
        (allow process-exec \(literals([tool])))
        (deny mach-lookup (global-name "com.apple.coreservices.launchservicesd") (global-name "com.apple.pasteboard.1"))
        (deny appleevent-send)
        """
    }

    /// Every rule id in `rules`.
    static let ruleIDs: Set<String> = {
        var ids: Set<String> = []
        for line in rules.split(separator: "\n") {
            let t = line.trimmingCharacters(in: .whitespaces)
            if t.hasPrefix("- id: ") { ids.insert(String(t.dropFirst(6))) }
        }
        return ids
    }()

    private struct Report: Decodable {
        struct Pos: Decodable { let line: Int }
        struct Extra: Decodable { let severity: String?; let lines: String? }
        struct Result: Decodable { let check_id: String; let path: String; let start: Pos; let extra: Extra }
        struct Problem: Decodable { let level: String?; let type: String? }
        let results: [Result]
        let errors: [Problem]?
    }

    /// Fails closed: a run Franger can't fully account for is never reported as clean.
    static func interpret(_ r: CommandResult, root: String) -> Scan {
        if r.timedOut { return Scan(state: .failed("The code check took longer than \(Int(timeout / 60)) minutes and was stopped")) }
        if r.truncated { return Scan(state: .failed("The code check produced more output than Franger accepts")) }
        // 0: ran (with or without matches); 2+: Opengrep's own errors.
        guard r.status == 0 || r.status == 1 else { return Scan(state: .failed("The code check stopped with an error (exit status \(r.status))")) }
        guard let report = try? JSONDecoder().decode(Report.self, from: Data(r.stdout.utf8)) else {
            return Scan(state: .failed("The code check's report could not be read"))
        }
        var matches: [Match] = []
        for x in report.results {
            guard ruleIDs.contains(x.check_id) else { return Scan(state: .failed("The code check reported a rule Franger doesn't ship, so its report was discarded")) }
            guard x.path.hasPrefix(root + "/") else { return Scan(state: .failed("The code check reported a file outside the project, so its report was discarded")) }
            let rel = String(x.path.dropFirst(root.count + 1))
            let sev: Severity = switch x.extra.severity?.uppercased() { case "ERROR": .high; case "WARNING": .medium; default: .low }
            matches.append(Match(rule: x.check_id, severity: sev, relativePath: DependencyScan.display(rel, limit: 300),
                                 line: max(0, x.start.line),
                                 snippet: x.extra.lines.map { RepoOpenCheck.clean($0.split(separator: "\n").first.map(String.init) ?? "") }))
        }
        matches.sort { ($0.relativePath, $0.line, $0.rule) < ($1.relativePath, $1.line, $1.rule) }
        let errors = (report.errors ?? []).filter { ($0.level ?? "error").lowercased() != "warn" && ($0.level ?? "").lowercased() != "warning" }
        var scan = Scan(state: .done, matches: Array(matches.prefix(maxMatches)))
        if !errors.isEmpty {
            scan.state = .partial("\(errors.count) file(s) couldn't be fully checked (too slow or not parsable)")
        } else if matches.count > maxMatches {
            scan.state = .partial("Only the first \(maxMatches) matches are kept")
        }
        return scan
    }

    // MARK: Results

    static let titles: [String: String] = [
        "command-injection": "Command built from untrusted text", "code-injection": "Code chosen at run time",
        "sql-injection": "SQL built from strings", "deserialization": "Unsafe deserialisation", "xss": "Request data marked safe HTML",
        "open-redirect": "Redirect to a request-chosen address", "mass-assignment": "Any attribute can be set from a request",
        "csrf": "CSRF protection turned off", "tls": "TLS certificate checks turned off", "crypto": "Weak cipher",
        "authentication": "Unsigned tokens accepted", "cors": "Any website can make logged-in requests",
        "misconfiguration": "Debug mode on",
    ]

    /// The rule's own message and category, read from Franger's rules (never from scanner output).
    public static let ruleInfo: [String: (message: String, category: String)] = {
        var out: [String: (String, String)] = [:]
        var id: String?, message = "", category = ""
        func flush() { if let id { out[id] = (message, category) } }
        for line in rules.split(separator: "\n") {
            let t = line.trimmingCharacters(in: .whitespaces)
            if t.hasPrefix("- id: ") { flush(); id = String(t.dropFirst(6)); message = ""; category = "" }
            else if t.hasPrefix("message: ") { message = String(t.dropFirst(9)) }
            else if t.hasPrefix("metadata: {category: ") { category = String(t.dropFirst(21).prefix { $0 != "," }) }
        }
        flush()
        return out
    }()

    public static func findings(project: String, scan: Scan) -> [Finding] {
        let name = (project as NSString).lastPathComponent
        var out: [Finding] = []
        let notable = scan.matches.filter { $0.severity >= .medium }
        for (_, items) in Dictionary(grouping: notable, by: { $0.rule + "|" + $0.relativePath }).sorted(by: { $0.key < $1.key }) {
            guard let top = items.first else { continue }
            let info = ruleInfo[top.rule] ?? ("", "")
            let ev = items.prefix(4).map { "line \($0.line)" + ($0.snippet.map { ": \($0)" } ?? "") }.joined(separator: " · ")
                + (items.count > 4 ? " · +\(items.count - 4) more" : "")
            out.append(Finding(rule: "code." + top.rule, title: titles[info.category] ?? "Risky code pattern", severity: top.severity,
                               confidence: .possible, category: .projects, asset: "\(name)/\(top.relativePath)", evidence: ev,
                               why: info.message,
                               recommendation: "Check whether the value can come from a user, a request or another outside source. If it can, use the safer form the message names.",
                               limitations: "Pattern match by Opengrep with Franger's rules: it doesn't follow data between functions, so some matches only handle trusted values, and other risky code isn't covered. Tests, vendored and build folders are skipped.",
                               path: project + "/" + top.relativePath))
        }
        if case .failed(let why) = scan.state {
            out.append(Finding(rule: "code.scan-incomplete", title: "Code check didn't finish", severity: .low, confidence: .confirmed,
                               category: .projects, asset: name, evidence: why,
                               why: "An unfinished check proves nothing about the code.", recommendation: "Scan again.", path: project))
        }
        return out
    }

    public static func section(projects: [String], tool: Tool?, progress: (Int) -> Void = { _ in }) -> AuditSection {
        guard let tool else {
            return AuditSection(key: "code", title: "Code patterns", symbol: "chevron.left.forwardslash.chevron.right",
                                summary: "Not checked: this build of Franger doesn't include Opengrep.", entries: [], findings: [],
                                coverage: .unavailable("Opengrep isn't bundled in this build"))
        }
        var entries: [AuditEntry] = [], findings: [Finding] = [], gaps = 0
        for (i, p) in projects.enumerated() {
            progress(i)
            let s = scan(project: p, tool: tool)
            let notable = s.matches.filter { $0.severity >= .medium }
            var flags = notable.prefix(5).map { "\($0.relativePath):\($0.line): \(ruleInfo[$0.rule]?.category ?? $0.rule)" }
            if notable.count > 5 { flags.append("and \(notable.count - 5) more") }
            switch s.state {
            case .done: break
            case .partial(let why): flags.append(why); gaps += 1
            case .failed(let why): flags.append(why); gaps += 1
            }
            entries.append(AuditEntry(id: "code:" + p, title: (p as NSString).lastPathComponent, detail: HomeDisplay.tilde(p),
                                      tag: notable.contains { $0.severity >= .high } ? "fix" : notable.isEmpty ? "ok" : "review", flags: flags))
            findings += self.findings(project: p, scan: s)
        }
        let flagged = entries.filter { $0.tag != "ok" }.count
        let summary = projects.isEmpty ? "No projects to check."
            : flagged == 0 ? "Nothing risky matched in \(projects.count) projects (Opengrep \(tool.version), Franger's \(ruleIDs.count) rules)."
            : "\(flagged) of \(projects.count) projects have code to look at."
        return AuditSection(key: "code", title: "Code patterns", symbol: "chevron.left.forwardslash.chevron.right", summary: summary,
                            entries: entries, findings: findings,
                            coverage: gaps > 0 ? .partial("\(gaps) projects weren't fully checked") : .complete)
    }
}
