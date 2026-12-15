import Darwin
import Foundation

/// GitHub Actions workflow checks (plan B2), built in rather than a bundled scanner. They cover the patterns behind
/// most real Actions compromises:
/// - "pwn requests": `pull_request_target` or `workflow_run` workflows that check out and run pull request code
///   with the repository's secrets and a write token;
/// - script injection: attacker-written text (issue titles, PR bodies, branch names, commit messages) placed
///   straight into a `run:` script or `github-script` with `${{ }}`;
/// - actions not pinned to a commit, so a moved tag runs new code with your secrets (tj-actions, March 2025);
/// - broad token permissions, `secrets: inherit`, self-hosted runners on pull requests, unsafe workflow commands.
///
/// Workflows are read the hostile-folder way (`openat` with O_NOFOLLOW, regular files only, bounded) and parsed with
/// a small line reader that understands keys, list items and block scalars. YAML Franger doesn't follow (flow
/// mappings, anchors) is skipped rather than guessed at, so this is a review aid, not a proof of safety.
public enum ActionsCheck {
    public struct Item: Sendable, Hashable {
        public let rule: String        // "actions.<x>"
        public let severity: Severity
        public let file: String        // relative to the project, e.g. .github/workflows/ci.yml
        public let line: Int
        public let summary: String
        public let snippet: String?
        public var location: String { "\(file):\(line)" }
    }

    public struct Report: Sendable {
        public let root: String
        public var items: [Item] = []
        public var workflows = 0
        public var skipped: [String] = []  // files Franger couldn't read (too large, not plain files)
    }

    static let maxFiles = 200
    static let maxInjectionsPerFile = 20
    static let maxBytes = 1 << 20

    /// Triggers whose events outsiders can cause and that run with secrets and a write token by default.
    static let privilegedTriggers: Set<String> = ["pull_request_target", "workflow_run", "issue_comment", "issues",
                                                  "discussion", "discussion_comment", "pull_request_review_comment",
                                                  "pull_request_review"]
    static let pullRequestTriggers: Set<String> = ["pull_request", "pull_request_target"]

    /// `${{ }}` contexts an outsider writes: titles, bodies, branch names, commit messages and authors.
    static let attackerText = try! NSRegularExpression(pattern:
        #"github\.head_ref|github\.event\.(?:issue\.(?:title|body)|pull_request\.(?:title|body|head\.(?:ref|label|repo\.default_branch))|comment\.body|review\.body|review_comment\.body|pages(?:\.\*|\[[^\]]*\])?\.page_name|commits(?:\.\*|\[[^\]]*\])?\.(?:message|author\.(?:email|name))|head_commit\.(?:message|author\.(?:email|name))|workflow_run\.(?:head_branch|display_title|head_commit\.(?:message|author\.(?:email|name)))|discussion\.(?:title|body)|discussion_comment\.body)|toJSON\(\s*github\.event\s*\)"#)
    static let expression = try! NSRegularExpression(pattern: #"\$\{\{(.*?)\}\}"#)
    /// A `ref:` or checkout command that names the pull request's own code.
    static let pullRequestHead = try! NSRegularExpression(pattern:
        #"github\.event\.pull_request\.head\.(?:sha|ref)|github\.head_ref|github\.event\.workflow_run\.head_(?:sha|branch)|refs/pull/|merge_commit_sha"#)

    public static func check(_ project: String) -> Report {
        var report = Report(root: project)
        let dirFD = openDirectory(project, [".github", "workflows"])
        guard dirFD >= 0 else { return report }
        guard let dir = fdopendir(dirFD) else { close(dirFD); return report }
        defer { closedir(dir) }
        var names: [String] = []
        while let e = readdir(dir) {
            let name = withUnsafeBytes(of: e.pointee.d_name) { String(decoding: $0.prefix { $0 != 0 }, as: UTF8.self) }
            if name.hasSuffix(".yml") || name.hasSuffix(".yaml") { names.append(name) }
        }
        for name in names.sorted().prefix(maxFiles) {
            let rel = ".github/workflows/" + DependencyScan.display(name, limit: 200) // shown, never used to open
            guard let text = readFile(dirfd(dir), name) else { report.skipped.append(rel); continue }
            report.workflows += 1
            report.items += checkWorkflow(text, file: rel)
        }
        if names.count > maxFiles { report.skipped.append("\(names.count - maxFiles) more workflow files") }
        return report
    }

    // MARK: Workflow rules

    static func checkWorkflow(_ text: String, file: String) -> [Item] {
        let doc = Doc(text)
        var items: [Item] = []
        func add(_ rule: String, _ s: Severity, _ line: Int, _ summary: String, _ snippet: String? = nil) {
            // Summaries quote repository text (expressions, action names): cleaned like every other repo-derived string.
            items.append(Item(rule: "actions." + rule, severity: s, file: file, line: line, summary: DependencyScan.display(summary, limit: 400),
                              snippet: snippet.map { RepoOpenCheck.clean($0) }))
        }
        let triggers = doc.triggers()
        let privileged = triggers.intersection(privilegedTriggers)

        // Pull request code checked out (or fetched) in a privileged workflow.
        if !privileged.isEmpty && !triggers.isDisjoint(with: ["pull_request_target", "workflow_run"]) {
            for l in doc.lines where (l.key == "ref" || l.key == "repository") && matches(pullRequestHead, l.value) {
                add("pwn-request", .critical, l.n, "Checks out the pull request's own code in a \(privileged.sorted().joined(separator: "/")) workflow, which runs with your secrets and a write token. Anyone who opens a pull request can run code there.", l.raw)
            }
            for (n, script) in doc.scripts() where script.range(of: #"gh\s+pr\s+checkout|git\s+(?:fetch|checkout)[^\n]*(?:pull/|head_ref|head\.ref|head\.sha)"#, options: .regularExpression) != nil {
                add("pwn-request", .critical, n, "Fetches the pull request's code in a \(privileged.sorted().joined(separator: "/")) workflow, which runs with your secrets and a write token.", firstLine(of: script, matching: #"gh\s+pr|git\s+(?:fetch|checkout)"#))
            }
        }

        // Attacker-written text pasted into a script.
        var injections = 0
        scripts: for (n, script) in doc.scripts() {
            let ns = script as NSString
            // Line starts (UTF-16 offsets), computed once; each match's line is a binary search, not a rescan.
            var starts = [0]
            var from = 0
            while true {
                let r = ns.range(of: "\n", range: NSRange(location: from, length: ns.length - from))
                if r.location == NSNotFound { break }
                from = r.location + 1
                starts.append(from)
            }
            for m in expression.matches(in: script, range: NSRange(location: 0, length: ns.length)) {
                let e = ns.substring(with: m.range(at: 1))
                guard matches(attackerText, e) else { continue }
                injections += 1
                if injections > maxInjectionsPerFile { break scripts }
                var lo = 0, hi = starts.count - 1
                while lo < hi { let mid = (lo + hi + 1) / 2; if starts[mid] <= m.range.location { lo = mid } else { hi = mid - 1 } }
                let end = lo + 1 < starts.count ? starts[lo + 1] - 1 : ns.length
                let lineText = ns.substring(with: NSRange(location: starts[lo], length: max(0, end - starts[lo])))
                let at = n + lo
                add("script-injection", privileged.isEmpty ? .medium : .high, at,
                    "Puts text an outsider writes (\(e.trimmingCharacters(in: .whitespaces))) straight into a script. A title or branch name like `\"; curl …|sh #` then runs as code" + (privileged.isEmpty ? "." : " with your secrets."),
                    lineText.trimmingCharacters(in: .whitespaces))
            }
        }

        // Actions not pinned to a commit.
        var unpinned: [(Int, String, Bool)] = []
        for l in doc.lines where l.key == "uses" {
            let v = unquote(l.value)
            if v.isEmpty || v.hasPrefix("./") { continue }
            if v.hasPrefix("docker://") {
                if !v.contains("@sha256:") { unpinned.append((l.n, v, false)) }
                continue
            }
            let parts = v.split(separator: "@", maxSplits: 1).map(String.init)
            let ref = parts.count == 2 ? parts[1] : ""
            if ref.range(of: #"^[0-9a-f]{40}$"#, options: .regularExpression) != nil { continue }
            let owner = parts[0].split(separator: "/").first.map(String.init)?.lowercased() ?? ""
            let firstParty = owner == "actions" || owner == "github"
            unpinned.append((l.n, v, !firstParty || ["main", "master", ""].contains(ref)))
        }
        if let first = unpinned.first {
            let thirdParty = unpinned.filter(\.2)
            let names = Array(NSOrderedSet(array: unpinned.map(\.1)).array as! [String])
            add("unpinned", thirdParty.isEmpty ? .low : .medium, (thirdParty.first ?? first).0,
                "\(unpinned.count) action\(unpinned.count == 1 ? "" : "s") used by tag or branch, not by commit: " + names.prefix(5).joined(separator: ", ")
                    + (names.count > 5 ? ", +\(names.count - 5) more" : "")
                    + ". Whoever controls the tag can change what runs, with your secrets.")
        }

        // Token permissions.
        if let p = doc.top("permissions") {
            if unquote(p.value) == "write-all" {
                add("permissions", .medium, p.n, "Gives every job a token that can write to everything in the repository.", p.raw)
            }
        } else if !doc.lines.contains(where: { $0.key == "permissions" }) {
            add("permissions", privileged.isEmpty ? .low : .medium, 1,
                "Doesn't limit the job token. Depending on the repository's settings it may be able to push code and edit releases. Add `permissions: contents: read` and widen per job.")
        }
        for l in doc.lines where l.key == "permissions" && l.indent > 0 && unquote(l.value) == "write-all" {
            add("permissions", .medium, l.n, "A job's token can write to everything in the repository.", l.raw)
        }

        // Secrets handed on wholesale, unsafe commands, self-hosted runners on pull requests.
        for l in doc.lines {
            if l.key == "secrets" && unquote(l.value) == "inherit" {
                add("secrets-inherit", .low, l.n, "Passes every secret to the called workflow instead of just the ones it needs.", l.raw)
            }
            if l.key == "ACTIONS_ALLOW_UNSECURE_COMMANDS" && ["true", "1", "yes"].contains(unquote(l.value).lowercased()) {
                add("unsafe-commands", .high, l.n, "Turns back on the old set-env/add-path commands, which let any printed text change the job's environment.", l.raw)
            }
            if l.key == "runs-on" && l.value.contains("self-hosted") && !triggers.isDisjoint(with: pullRequestTriggers) {
                add("self-hosted", .medium, l.n, "Runs pull request jobs on a self-hosted runner: code from a pull request runs on your machine, and can stay there.", l.raw)
            }
        }
        return items
    }

    // MARK: Reading workflow YAML

    struct Line {
        let n: Int
        let indent: Int     // column of the key (after any "- ")
        let key: String?
        let value: String   // inline value, comment removed
        let raw: String
    }

    /// Keys, list items and block scalars; the text of `run:` and `script:` blocks is kept for the injection rules.
    struct Doc {
        var lines: [Line] = []
        var blocks: [Int: (Int, String)] = [:] // line index of the key → (first line, text)

        init(_ text: String) {
            // Split on the "\n" scalar: Swift treats "\r\n" as one Character, so a Character split misses CRLF files.
            var all = text.unicodeScalars.split(separator: "\n", omittingEmptySubsequences: false).map { s -> String in
                var s = String(String.UnicodeScalarView(s))
                if s.hasSuffix("\r") { s.removeLast() }
                return s
            }
            if all.first?.hasPrefix("\u{FEFF}") == true { all[0].removeFirst() }
            var i = 0
            while i < all.count {
                let rawLine = all[i]
                let indent = rawLine.prefix { $0 == " " }.count
                var body = String(rawLine.dropFirst(indent))
                var col = indent
                while body.hasPrefix("- ") || body == "-" {
                    body = String(body.dropFirst(2)).drop { $0 == " " }.description
                    col = rawLine.count - body.count
                }
                let stripped = Doc.stripComment(body)
                guard !stripped.isEmpty, let (key, value) = Doc.keyValue(stripped) else {
                    if !stripped.isEmpty { lines.append(Line(n: i + 1, indent: col, key: nil, value: stripped, raw: rawLine)) }
                    i += 1
                    continue
                }
                let idx = lines.count
                lines.append(Line(n: i + 1, indent: col, key: key, value: value, raw: rawLine))
                if value.hasPrefix("|") || value.hasPrefix(">") {
                    var j = i + 1, text: [String] = []
                    while j < all.count {
                        let l = all[j]
                        let ind = l.prefix { $0 == " " }.count
                        if !l.trimmingCharacters(in: .whitespaces).isEmpty && ind <= col { break }
                        text.append(l)
                        j += 1
                    }
                    blocks[idx] = (i + 2, text.joined(separator: "\n"))
                    i = j
                    continue
                }
                i += 1
            }
        }

        static func stripComment(_ s: String) -> String {
            var single = false, double = false, prev: Character = " "
            var out = ""
            for c in s {
                if c == "'" && !double { single.toggle() }
                if c == "\"" && !single && prev != "\\" { double.toggle() }
                if c == "#" && !single && !double && (prev == " " || prev == "\t" || out.isEmpty) { break }
                out.append(c); prev = c
            }
            return out.trimmingCharacters(in: .whitespaces)
        }

        static func keyValue(_ s: String) -> (String, String)? {
            guard let m = s.range(of: #"^(["']?)([A-Za-z0-9_.\-]+)\1[ \t]*:(?=[ \t]|$)"#, options: .regularExpression) else { return nil }
            let keyPart = s[m].dropLast().trimmingCharacters(in: .whitespaces)
            let key = keyPart.trimmingCharacters(in: CharacterSet(charactersIn: "\"'"))
            return (key, String(s[m.upperBound...]).trimmingCharacters(in: .whitespaces))
        }

        func top(_ key: String) -> Line? { lines.first { $0.indent == 0 && $0.key == key } }

        /// Event names under `on:` (scalar, flow list, or mapping). YAML 1.1 reads a bare `on` as true.
        func triggers() -> Set<String> {
            guard let idx = lines.firstIndex(where: { $0.indent == 0 && ($0.key == "on" || $0.key == "true") }) else { return [] }
            let on = lines[idx]
            let v = unquote(on.value)
            if !v.isEmpty {
                let inner = v.hasPrefix("[") ? String(v.dropFirst().prefix { $0 != "]" }) : v
                return Set(inner.split(separator: ",").map { unquote(String($0)) }.filter { !$0.isEmpty })
            }
            var out: Set<String> = []
            var childIndent: Int?
            for l in lines[(idx + 1)...] {
                if l.indent == 0 { break }
                if childIndent == nil { childIndent = l.indent }
                if l.indent == childIndent {
                    if let k = l.key { out.insert(k) } else { out.insert(unquote(l.value)) }
                }
            }
            return out
        }

        /// `run:` and `script:` contents with the line they start on.
        func scripts() -> [(Int, String)] {
            lines.indices.compactMap { i in
                let l = lines[i]
                guard l.key == "run" || l.key == "script" else { return nil }
                if let b = blocks[i] { return b }
                return l.value.isEmpty ? nil : (l.n, l.value)
            }
        }
    }

    static func unquote(_ s: String) -> String {
        var t = s.trimmingCharacters(in: .whitespaces)
        if t.count >= 2, let f = t.first, f == t.last, f == "\"" || f == "'" { t = String(t.dropFirst().dropLast()) }
        return t
    }

    static func matches(_ re: NSRegularExpression, _ s: String) -> Bool {
        re.firstMatch(in: s, range: NSRange(s.startIndex..., in: s)) != nil
    }

    static func allMatches(_ re: NSRegularExpression, _ s: String) -> [String] {
        re.matches(in: s, range: NSRange(s.startIndex..., in: s)).compactMap { m in Range(m.range(at: 1), in: s).map { String(s[$0]) } }
    }

    static func firstLine(of s: String, matching pattern: String) -> String? {
        s.split(separator: "\n").first { $0.range(of: pattern, options: .regularExpression) != nil }.map { $0.trimmingCharacters(in: .whitespaces) }
    }

    // MARK: Safe reading

    static func openDirectory(_ root: String, _ parts: [String]) -> Int32 {
        var fd = open(root, O_RDONLY | O_DIRECTORY | O_CLOEXEC)
        for p in parts where fd >= 0 {
            let next = openat(fd, p, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
            close(fd)
            fd = next
        }
        return fd
    }

    static func readFile(_ dirFD: Int32, _ name: String) -> String? {
        let fd = openat(dirFD, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else { return nil }
        defer { close(fd) }
        var st = stat()
        guard fstat(fd, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG, st.st_size <= maxBytes else { return nil }
        var buf = [UInt8](repeating: 0, count: Int(st.st_size))
        var got = 0
        while got < buf.count {
            let n = buf.withUnsafeMutableBytes { read(fd, $0.baseAddress! + got, $0.count - got) }
            if n <= 0 { break }
            got += n
        }
        return got == buf.count ? String(decoding: buf, as: UTF8.self) : nil
    }

    // MARK: Results

    static let why: [String: String] = [
        "actions.pwn-request": "pull_request_target and workflow_run run with the repository's secrets and a write token even for pull requests from forks. Checking out the pull request's code there lets anyone run their code with those.",
        "actions.script-injection": "`${{ }}` is pasted into the script before it runs, so text from an issue, pull request or branch name becomes part of the command.",
        "actions.unpinned": "Tags and branches can be moved to new code. In March 2025 the tj-actions/changed-files tags were moved to code that printed secrets in thousands of repositories' logs.",
        "actions.permissions": "A token that can write lets a compromised step push code, change releases or approve its own changes.",
        "actions.secrets-inherit": "Every secret reaches the called workflow and everything it runs.",
        "actions.unsafe-commands": "With these commands on, any output a step prints can set environment variables and PATH for later steps.",
        "actions.self-hosted": "Pull requests can run anything on a self-hosted runner, and a runner that isn't wiped between jobs keeps what they leave.",
    ]
    static let fix: [String: String] = [
        "actions.pwn-request": "Use the plain pull_request trigger for building and testing pull request code. If you need the privileged trigger (to comment or label), don't check out or run the pull request's code in it.",
        "actions.script-injection": "Pass the value through an environment variable (`env: TITLE: ${{ github.event.issue.title }}`) and use \"$TITLE\" in the script.",
        "actions.unpinned": "Pin each action to a full commit SHA, with the version in a comment (`uses: owner/action@<sha> # v4.2.1`). Dependabot or Renovate keep pins up to date.",
        "actions.permissions": "Set `permissions: contents: read` at the top of the workflow and grant more only to the jobs that need it.",
        "actions.secrets-inherit": "Pass only the secrets the called workflow needs under `secrets:`.",
        "actions.unsafe-commands": "Remove ACTIONS_ALLOW_UNSECURE_COMMANDS and use $GITHUB_ENV and $GITHUB_PATH.",
        "actions.self-hosted": "Run pull request jobs on GitHub-hosted runners, or on ephemeral self-hosted runners for trusted branches only.",
    ]

    public static func findings(from r: Report) -> [Finding] {
        let name = (r.root as NSString).lastPathComponent
        var out: [Finding] = []
        for (_, items) in Dictionary(grouping: r.items.filter { $0.severity >= .medium }, by: { $0.rule + "|" + $0.file }).sorted(by: { $0.key < $1.key }) {
            guard let top = items.max(by: { $0.severity < $1.severity }) else { continue }
            let ev = items.prefix(4).map { "line \($0.line): \($0.summary)" + ($0.snippet.map { " — \($0)" } ?? "") }.joined(separator: " · ")
                + (items.count > 4 ? " · +\(items.count - 4) more" : "")
            out.append(Finding(rule: top.rule, title: "GitHub Actions: " + title(top.rule), severity: top.severity, confidence: .likely,
                               category: .projects, asset: "\(name)/\(top.file)", evidence: ev,
                               why: why[top.rule] ?? "", recommendation: fix[top.rule] ?? "",
                               limitations: "Read by Franger's own rules, not GitHub: unusual YAML (anchors, flow mappings) is skipped, and a finding may already be mitigated by repository settings.",
                               path: r.root + "/" + top.file))
        }
        return out
    }

    static func title(_ rule: String) -> String {
        switch rule {
        case "actions.pwn-request": "pull request code runs with secrets"
        case "actions.script-injection": "outsider text runs as script"
        case "actions.unpinned": "actions not pinned to a commit"
        case "actions.permissions": "broad token permissions"
        case "actions.secrets-inherit": "all secrets passed on"
        case "actions.unsafe-commands": "unsafe workflow commands turned on"
        case "actions.self-hosted": "pull requests on a self-hosted runner"
        default: rule
        }
    }

    public static func section(projects: [String]) -> AuditSection {
        var entries: [AuditEntry] = [], findings: [Finding] = [], skipped = 0
        for p in projects {
            let r = check(p)
            guard r.workflows > 0 || !r.skipped.isEmpty else { continue }
            skipped += r.skipped.count
            let notable = r.items.filter { $0.severity >= .medium }.sorted { $0.severity > $1.severity }
            let worst = notable.first?.severity
            entries.append(AuditEntry(id: "actions:" + p, title: (p as NSString).lastPathComponent,
                                      detail: "\(r.workflows) workflow\(r.workflows == 1 ? "" : "s")",
                                      tag: worst.map { $0 >= .high ? "fix" : "review" } ?? "ok",
                                      flags: notable.prefix(5).map { "\($0.location): \($0.summary)" }
                                        + (notable.count > 5 ? ["and \(notable.count - 5) more"] : [])))
            findings += self.findings(from: r)
        }
        let flagged = entries.filter { $0.tag != "ok" }.count
        let summary = entries.isEmpty ? "No projects with GitHub Actions workflows."
            : flagged == 0 ? "Nothing risky found in \(entries.count) projects' workflows."
            : "\(flagged) of \(entries.count) projects have workflows to look at."
        return AuditSection(key: "actions", title: "GitHub Actions", symbol: "gearshape.2", summary: summary, entries: entries,
                            findings: findings, coverage: skipped > 0 ? .partial("\(skipped) workflow files couldn't be read") : .complete)
    }
}
