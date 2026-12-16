import Foundation

/// One secret-like match in a project's git history. Location, rule and commit only: never the value.
public struct HistorySecret: Sendable, Hashable {
    public let relativePath: String
    public let rule: String
    public let line: Int
    public let commit: String   // full hex id
    public let date: String?    // as git recorded it, ISO 8601
    public let keyName: String?
    public let decoded: Bool
    public var shortCommit: String { String(commit.prefix(8)) }
}

public struct GitHistoryScan: Sendable, Hashable {
    public enum State: Sendable, Hashable, Codable { case clean, found, incomplete(String) }
    public var state: State
    public var secrets: [HistorySecret] = []
    public var hasSuppressionFile = false
}

/// Secrets in git history (plan B2), with Gitleaks' `git` mode. Gitleaks reads history by running `git log -p`, and
/// git runs programs a repository's own config names (a textconv driver ran in testing on 2026-12-15), so this
/// never runs git the ordinary way. Every layer below stops that on its own:
/// - `sandbox-exec`: no network, writes only to a private folder, no reads of the usual credential folders, and
///   nothing may be started except Gitleaks and git's own binaries;
/// - git's system and global config are off, and command-line config (highest precedence) turns off fsmonitor,
///   the pager, hooks and network protocols; replace refs and lazy fetches are off;
/// - `git log --no-textconv --no-ext-diff`, so attribute-selected programs aren't used;
/// - any message from git or Gitleaks on stderr makes the result incomplete (Gitleaks exits 0 when git fails).
/// Opt-in: it isn't part of the regular scan, because history can be large.
public enum SecretHistoryScan {
    static let timeout: TimeInterval = 300
    static let maxOutput = 16 << 20
    static let maxSecrets = 500

    /// Apple's git (Xcode or the Command Line Tools), found once outside the sandbox. Not the `/usr/bin/git` shim:
    /// it writes a cache file outside the sandbox's private folder.
    public static func locateGit() -> String? {
        let r = Subprocess.run("/usr/bin/xcrun", ["--find", "git"], timeout: 10, maxOutput: 4096)
        let path = r.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
        guard r.status == 0, path.hasSuffix("/usr/bin/git"),
              path.hasPrefix("/Library/Developer/CommandLineTools/") || path.range(of: #"^/Applications/Xcode[^/]*\.app/Contents/Developer/"#, options: .regularExpression) != nil,
              let attrs = try? FileManager.default.attributesOfItem(atPath: path),
              let owner = (attrs[.ownerAccountID] as? NSNumber)?.uint32Value, owner == 0,
              let mode = (attrs[.posixPermissions] as? NSNumber)?.intValue, mode & 0o022 == 0
        else { return nil }
        return path
    }

    public static func scan(project: String, tool: SecretScan.Tool, git: String, home: String = NSHomeDirectory()) -> GitHistoryScan {
        guard let root = SecretScan.realpath(project) else { return GitHistoryScan(state: .incomplete("The project folder could not be resolved")) }
        var isDir: ObjCBool = false
        guard FileManager.default.fileExists(atPath: root + "/.git", isDirectory: &isDir) else {
            return GitHistoryScan(state: .incomplete("This folder isn't a git repository"))
        }
        guard let ws = SecretScan.Workspace() else { return GitHistoryScan(state: .incomplete("Franger could not prepare a private scan folder")) }
        defer { ws.remove() }
        let gitBin = (git as NSString).deletingLastPathComponent
        let args = ["-p", profile(tool: tool.path, git: git, workspace: ws.base, home: home), tool.path,
                    "git", "--config", ws.config, "--gitleaks-ignore-path", ws.ignoreDir, "--ignore-gitleaks-allow",
                    "--redact", "--no-banner", "--no-color", "--log-level", "error",
                    "--report-format", "json", "--report-path", "-", "--exit-code", "2",
                    "--max-target-megabytes", "10", "--max-decode-depth", "3", "--max-archive-depth", "0",
                    "--log-opts=--all --full-history --no-textconv --no-ext-diff", root]
        let r = Subprocess.run("/usr/bin/sandbox-exec", args, timeout: timeout, maxOutput: maxOutput,
                               environment: environment(workspace: ws, gitBin: gitBin), currentDirectory: ws.cwd)
        var scan = interpret(r)
        scan.hasSuppressionFile = FileManager.default.fileExists(atPath: root + "/.gitleaksignore")
        if scan.hasSuppressionFile && (scan.state == .clean || scan.state == .found) {
            scan.state = .incomplete("The project has a .gitleaksignore file, which can hide findings")
        }
        return scan
    }

    static let configOverrides: [(String, String)] = [
        ("core.fsmonitor", "false"), ("core.pager", "cat"), ("core.hooksPath", "/dev/null"),
        ("protocol.allow", "never"), ("diff.external", ""), ("core.untrackedCache", "false"),
    ]

    static func environment(workspace ws: SecretScan.Workspace, gitBin: String) -> [String: String] {
        var env = ["PATH": gitBin + ":/usr/bin:/bin", "HOME": ws.home, "XDG_CONFIG_HOME": ws.home, "TMPDIR": ws.tmp,
                   "LANG": "C", "LC_ALL": "C",
                   "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_ATTR_NOSYSTEM": "1",
                   "GIT_TERMINAL_PROMPT": "0", "GIT_OPTIONAL_LOCKS": "0", "GIT_NO_REPLACE_OBJECTS": "1", "GIT_NO_LAZY_FETCH": "1",
                   "GIT_CONFIG_COUNT": String(configOverrides.count)]
        for (i, (k, v)) in configOverrides.enumerated() {
            env["GIT_CONFIG_KEY_\(i)"] = k
            env["GIT_CONFIG_VALUE_\(i)"] = v
        }
        return env
    }

    /// Credential folders a git process has no reason to read, denied even though the repository may live in home.
    static let unreadable = [".ssh", ".aws", ".config/gcloud", ".azure", ".kube", ".docker", ".gnupg", "Library/Keychains",
                             ".netrc", ".git-credentials", ".npmrc", ".gem/credentials", ".config/gh"]

    static func profile(tool: String, git: String, workspace: String, home: String) -> String {
        func subpaths(_ ps: [String]) -> String { ps.flatMap(SafeInstall.spellings).map { "(subpath \(SafeInstall.lit($0)))" }.joined(separator: " ") }
        func literals(_ ps: [String]) -> String { ps.flatMap(SafeInstall.spellings).map { "(literal \(SafeInstall.lit($0)))" }.joined(separator: " ") }
        let developerUsr = ((git as NSString).deletingLastPathComponent as NSString).deletingLastPathComponent // …/usr
        return """
        (version 1)
        (allow default)
        (deny network*)
        (deny file-write*)
        (allow file-write* \(subpaths([workspace])) (literal "/dev/null"))
        (deny file-read-data \(subpaths(unreadable.map { home + "/" + $0 })))
        (deny process-exec)
        (allow process-exec \(literals([tool, git])) \(subpaths([developerUsr + "/libexec/git-core"])))
        (deny mach-lookup (global-name "com.apple.coreservices.launchservicesd") (global-name "com.apple.pasteboard.1"))
        (deny appleevent-send)
        """
    }

    /// Fails closed, like the working-tree scan.
    static func interpret(_ r: CommandResult) -> GitHistoryScan {
        if r.timedOut { return GitHistoryScan(state: .incomplete("The history scan took longer than \(Int(timeout / 60)) minutes and was stopped")) }
        if r.truncated { return GitHistoryScan(state: .incomplete("The scanner produced more output than Franger accepts")) }
        guard r.status == 0 || r.status == 2 else {
            return GitHistoryScan(state: .incomplete("The scanner stopped with an error (exit status \(r.status))"))
        }
        // Gitleaks reports git's own failures (including programs the sandbox refused) on stderr and still exits 0.
        guard r.stderr.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            return GitHistoryScan(state: .incomplete("git or the scanner reported a problem, so the history wasn't fully read"))
        }
        switch parse(r.stdout) {
        case .failure(let e): return GitHistoryScan(state: .incomplete(e.message))
        case .success(let secrets):
            if (r.status == 2) != !secrets.isEmpty { return GitHistoryScan(state: .incomplete("The scanner's exit status did not match its report")) }
            let sorted = secrets.sorted { ($0.relativePath, $0.commit, $0.line) < ($1.relativePath, $1.commit, $1.line) }
            return GitHistoryScan(state: sorted.isEmpty ? .clean : .found, secrets: Array(sorted.prefix(maxSecrets)))
        }
    }

    private struct Raw: Decodable {
        let RuleID: String
        let File: String
        let StartLine: Int
        let Secret: String
        let Match: String
        let Commit: String
        let Date: String?
        let Tags: [String]?
    }

    static func parse(_ text: String) -> Result<[HistorySecret], SecretScan.ParseError> {
        guard let raw = try? JSONDecoder().decode([Raw].self, from: Data(text.trimmingCharacters(in: .whitespacesAndNewlines).utf8)) else {
            return .failure(.init(message: "The scanner's report could not be read"))
        }
        guard raw.allSatisfy({ $0.Secret == "REDACTED" }) else {
            return .failure(.init(message: "The scanner returned an unredacted value, so its report was discarded"))
        }
        var out: [HistorySecret] = []
        for f in raw {
            let parts = f.File.split(separator: "/", omittingEmptySubsequences: false)
            guard !f.File.isEmpty, !f.File.hasPrefix("/"), !parts.contains(where: { $0.isEmpty || $0 == ".." || $0 == "." }),
                  f.Commit.range(of: #"^[0-9a-f]{40}([0-9a-f]{24})?$"#, options: .regularExpression) != nil else {
                return .failure(.init(message: "The scanner reported a path or commit Franger didn't expect, so its report was discarded"))
            }
            let date = f.Date.flatMap { $0.range(of: #"^\d{4}-\d\d-\d\dT[0-9:]{8}Z$"#, options: .regularExpression) != nil ? $0 : nil }
            out.append(HistorySecret(relativePath: DependencyScan.display(f.File, limit: 300), rule: SecretScan.safeRuleID(f.RuleID),
                                     line: max(f.StartLine, 0), commit: f.Commit, date: date,
                                     keyName: SecretScan.keyName(fromRedactedMatch: f.Match),
                                     decoded: f.Tags?.contains { $0.hasPrefix("decoded:") } ?? false))
        }
        return .success(out)
    }

    static let maxRecheckFiles = 200

    /// Which of the history's matches are still in the current files ("path\0rule"), by scanning just those files
    /// (a whole-folder scan can time out on a large build folder and would then hide nothing). Files that are gone,
    /// or aren't plain files inside the project, count as history only. Nil if the re-check couldn't run.
    public static func stillInFiles(_ scan: GitHistoryScan, project: String, tool: SecretScan.Tool) -> Set<String>? {
        guard let root = SecretScan.realpath(project), let ws = SecretScan.Workspace() else { return nil }
        defer { ws.remove() }
        let files = Array(Set(scan.secrets.map(\.relativePath))).sorted()
        guard files.count <= maxRecheckFiles else { return nil }
        var out: Set<String> = []
        for rel in files {
            let path = root + "/" + rel
            var st = stat()
            guard lstat(path, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG, SecretScan.realpath(path) == path else { continue }
            let r = SecretScan.run(target: path, root: root, tool: tool, ws: ws)
            switch r.state {
            case .clean: break
            case .found: for x in r.secrets { out.insert(x.relativePath + "\u{0}" + x.rule) }
            case .incomplete: return nil
            }
        }
        return out
    }

    /// Findings for history-only secrets. A file and rule still matching in the current files is reported by the
    /// working-tree scan (as committed), so it isn't repeated here. `stillPresent` nil: the re-check couldn't run, so
    /// every match is reported as "in history" without claiming it's gone from the files.
    public static func findings(project: String, name: String, scan: GitHistoryScan, stillPresent: Set<String>?) -> [Finding] {
        if case .incomplete(let reason) = scan.state {
            return [Finding(rule: "secrets.history-scan-incomplete", title: "Git history scan is incomplete", severity: .low,
                            confidence: .confirmed, category: .secrets, asset: name, evidence: reason,
                            why: "Part of the history wasn't read, so this project's history shouldn't be treated as clean.",
                            recommendation: "Scan again. If git reported a problem, the repository's settings or a damaged object may be the cause.",
                            path: project)]
        }
        let present = stillPresent ?? []
        let past = scan.secrets.filter { !present.contains($0.relativePath + "\u{0}" + $0.rule) }
        let known = stillPresent != nil
        return Dictionary(grouping: past, by: \.relativePath).sorted { $0.key < $1.key }.map { rel, items in
            let commits = Array(Set(items.map(\.shortCommit))).sorted()
            var ev = "\(items.count) match(es) in \(commits.count) commit(s): "
                + items.prefix(4).map { "\($0.rule) (commit \($0.shortCommit)\($0.date.map { ", " + $0.prefix(10) } ?? ""))" }.joined(separator: ", ")
                + (items.count > 4 ? ", +\(items.count - 4) more" : "")
            let keys = Array(Set(items.compactMap(\.keyName))).sorted()
            if !keys.isEmpty { ev += " · names: \(keys.prefix(6).joined(separator: ", "))" }
            return Finding(rule: "secrets.history", title: "Secret-like value in git history", severity: .high, confidence: .likely,
                           category: .secrets, asset: "\(name)/\(rel)", evidence: ev,
                           why: (known ? "A scan of the current file doesn't find it, but every" : "Every") + " clone of the repository still has it in history. Anyone who can read the repository can read the value.",
                           recommendation: "Treat the value as exposed: revoke or rotate it first. Rewriting history (git filter-repo, then a force push) only helps after that, and doesn't reach clones and forks made before.",
                           limitations: "Pattern match by Gitleaks over every commit reachable from a branch or tag; some matches are test values. Values are never shown or checked. Gitleaks matches a commit's changed lines and a whole file slightly differently, so a value still in the file is occasionally reported here too.",
                           path: project + "/" + rel)
        }
    }
}
