import Foundation

/// The user's global git settings (~/.gitconfig and ~/.config/git/config, with the files they include): settings
/// that store logins in plain text, send code somewhere else, turn off checks, or run a program in every repository.
/// Reads files only; never runs git. Values are shown with any login in them removed.
public enum GitConfigAudit {
    public struct Setting: Sendable, Hashable {
        public let section: String     // lowercased, e.g. "credential", "url"
        public let subsection: String? // as written, e.g. a URL
        public let key: String         // lowercased
        public let value: String
        public let file: String
    }

    static let maxFiles = 20
    static let maxBytes = 1 << 20

    /// Settings from the global files, in the order git reads them, following `include.path` and `includeIf.*.path`
    /// (to at most `maxFiles` files). Conditional includes are followed whatever their condition: a setting that
    /// applies only to some repositories still matters.
    public static func settings(home: String = CredentialInventory.defaultHome) -> (settings: [Setting], files: [String]) {
        var out: [Setting] = [], read: [String] = []
        var queue = [home + "/.gitconfig", home + "/.config/git/config"]
        var seen = Set<String>()
        while !queue.isEmpty, read.count < maxFiles {
            let path = queue.removeFirst()
            let real = (path as NSString).resolvingSymlinksInPath
            guard seen.insert(real).inserted else { continue }
            guard let data = CredentialInventory.readFollowingLinks(path, limit: maxBytes).data else { continue }
            read.append(path)
            let parsed = parse(String(decoding: data, as: UTF8.self), file: path)
            out += parsed
            for s in parsed where s.key == "path" && (s.section == "include" || s.section == "includeif") {
                queue.append(resolve(s.value, from: path, home: home))
            }
        }
        return (out, read)
    }

    static func resolve(_ include: String, from file: String, home: String) -> String {
        if include.hasPrefix("~/") { return home + include.dropFirst(1) }
        if include.hasPrefix("/") { return include }
        return (file as NSString).deletingLastPathComponent + "/" + include
    }

    /// git's config format: `[section]`, `[section "subsection"]`, `key = value`, `#`/`;` comments, quotes and
    /// backslash escapes. A key with no `=` is a boolean true.
    static func parse(_ text: String, file: String) -> [Setting] {
        var out: [Setting] = []
        var section = "", subsection: String?
        for raw in text.split(whereSeparator: \.isNewline) {
            var line = raw.trimmingCharacters(in: .whitespaces)
            if line.isEmpty || line.hasPrefix("#") || line.hasPrefix(";") { continue }
            if line.hasPrefix("[") {
                guard let close = line.lastIndex(of: "]") else { continue }
                let header = line[line.index(after: line.startIndex)..<close]
                if let q = header.firstIndex(of: "\"") {
                    section = header[..<q].trimmingCharacters(in: .whitespaces).lowercased()
                    subsection = String(header[header.index(after: q)...]).trimmingCharacters(in: CharacterSet(charactersIn: "\""))
                } else if let dot = header.firstIndex(of: ".") { // old style [section.sub]
                    section = header[..<dot].lowercased()
                    subsection = String(header[header.index(after: dot)...])
                } else {
                    section = header.trimmingCharacters(in: .whitespaces).lowercased()
                    subsection = nil
                }
                line = String(line[line.index(after: close)...]).trimmingCharacters(in: .whitespaces)
                if line.isEmpty { continue }
            }
            guard !section.isEmpty else { continue }
            let key: String, value: String
            if let eq = line.firstIndex(of: "=") {
                key = line[..<eq].trimmingCharacters(in: .whitespaces).lowercased()
                value = unquote(String(line[line.index(after: eq)...]))
            } else {
                key = line.lowercased(); value = "true"
            }
            out.append(Setting(section: section, subsection: subsection, key: key, value: value, file: file))
        }
        return out
    }

    static func unquote(_ raw: String) -> String {
        var out = "", quoted = false, escape = false
        for c in raw {
            if escape { out.append(c == "n" ? "\n" : c == "t" ? "\t" : c); escape = false; continue }
            if c == "\\" { escape = true; continue }
            if c == "\"" { quoted.toggle(); continue }
            if !quoted && (c == "#" || c == ";") { break }
            out.append(c)
        }
        return out.trimmingCharacters(in: .whitespaces)
    }

    static func isTrue(_ v: String) -> Bool { ["true", "yes", "on", "1"].contains(v.lowercased()) }
    static func isFalse(_ v: String) -> Bool { ["false", "no", "off", "0", ""].contains(v.lowercased()) }

    /// A URL or remote with any login removed: `https://user:token@host/x` → `https://host/x`.
    /// Removes everything up to the last "@" before the first "/" after the scheme. Fails closed: a password
    /// containing "@", "#" or "?" is removed whole, at the cost of over-trimming an odd query string.
    ///
    /// When an "@" comes after a "?" or "#" in that part, the address is ambiguous (the real host comes before the
    /// "?", but a reader would take the text after the "@" for it): it's shown as "[unclear address]" instead, so
    /// neither a password nor a misleading host is shown.
    static func withoutLogin(_ s: String) -> String {
        guard let r = s.range(of: "://") else { return s }
        let rest = s[r.upperBound...]
        let slash = rest.firstIndex(of: "/") ?? s.endIndex
        guard let at = rest[..<slash].lastIndex(of: "@") else { return s }
        let authorityEnd = rest[..<slash].firstIndex { $0 == "?" || $0 == "#" } ?? slash
        if at > authorityEnd { return String(s[..<r.upperBound]) + "[unclear address]" + s[slash...] }
        return String(s[..<r.upperBound]) + s[s.index(after: at)...]
    }

    /// The host a URL or scp-style remote (`git@host:path`) points at.
    static func host(_ s: String) -> String? {
        if let u = URLComponents(string: s), let h = u.host, !h.isEmpty { return h.lowercased() }
        guard !s.contains("://"), let colon = s.firstIndex(of: ":") else { return nil }
        let left = s[..<colon]
        return String(left.split(separator: "@").last ?? left).lowercased()
    }

    public static func run(home: String = CredentialInventory.defaultHome) -> AuditSection {
        let (all, files) = settings(home: home)
        var entries: [AuditEntry] = [], findings: [Finding] = []
        func show(_ s: String) -> String { DependencyScan.display(withoutLogin(s), limit: 120) }
        func where_(_ s: Setting) -> String { CredentialInventory.tildePath(s.file, home: home) }
        // Entry IDs are saved in history: build them from redacted values only.
        func add(_ id: String, _ title: String, _ detail: String, tag: String, flags: [String] = []) {
            entries.append(AuditEntry(id: "gitconfig." + withoutLogin(id), title: title, detail: detail, tag: tag, flags: flags))
        }
        func finding(_ rule: String, _ title: String, _ severity: Severity, asset: String, evidence: String, why: String, fix: String, file: String) {
            findings.append(Finding(rule: "gitconfig." + rule, title: title, severity: severity, confidence: .confirmed,
                                    category: rule.contains("credential") || rule.contains("secret") ? .credentials : .system, asset: asset, evidence: evidence, why: why, recommendation: fix, path: file))
        }
        for s in all {
            let scope = s.subsection.map { " for " + show($0) } ?? ""
            switch (s.section, s.key) {
            case ("credential", "helper"):
                let v = s.value.trimmingCharacters(in: .whitespaces)
                if v.isEmpty { continue } // resets the list
                if v.hasPrefix("!") {
                    let secret = v.range(of: #"(?i)password\s*=\s*[^\s$'"]"#, options: .regularExpression) != nil
                    add("helper." + withoutLogin(s.subsection ?? ""), "Credential helper" + scope, "a shell command (not shown)", tag: "Credentials",
                        flags: secret ? ["the command contains a password"] : [])
                    if secret {
                        finding("helper-inline-secret", "Git credential helper contains a password", .high, asset: "credential.helper" + scope,
                                evidence: "In \(where_(s)): a shell-command helper that prints a password.",
                                why: "The password sits in plain text in your git config, which many tools and dotfile repos copy around.",
                                fix: "Remove the command, use `git config --global credential.helper osxkeychain`, and rotate the password.", file: s.file)
                    }
                    continue
                }
                let name = v.split(separator: " ").first.map(String.init) ?? v
                add("helper." + withoutLogin(s.subsection ?? ""), "Credential helper" + scope, name, tag: "Credentials",
                    flags: name == "store" ? ["saves logins in plain text"] : [])
                if name == "store" {
                    finding("credential-store", "Git saves logins in plain text", .high, asset: "credential.helper" + scope,
                            evidence: "credential.helper = store in \(where_(s)). Every login git asks for is written to ~/.git-credentials (or the --file given).",
                            why: "Any program running as you can read that file: it's one of the first places credential stealers look.",
                            fix: "Run `git config --global credential.helper osxkeychain`, delete ~/.git-credentials, and revoke the tokens it held.", file: s.file)
                }
            case ("http", "sslverify") where isFalse(s.value):
                add("sslverify." + withoutLogin(s.subsection ?? ""), "TLS certificate checks" + scope, "off", tag: "Network", flags: ["sslVerify = false"])
                finding("ssl-off", "Git doesn't check TLS certificates" + scope, .high, asset: "http.sslVerify" + scope,
                        evidence: "http.sslVerify = false in \(where_(s)).",
                        why: "Anyone on the network path can pose as the server: read what you push, and change what you clone or pull.",
                        fix: "Remove the setting. For a server with a private certificate authority, set `http.sslCAInfo` to its certificate instead.", file: s.file)
            case ("url", "insteadof"), ("url", "pushinsteadof"):
                guard let base = s.subsection else { continue }
                let from = s.value
                let moves = host(base) != nil && host(from) != nil && host(base) != host(from)
                add("url." + withoutLogin(base) + "." + withoutLogin(from), "Rewrites " + show(from), "to " + show(base) + (s.key == "pushinsteadof" ? " (pushes only)" : ""),
                    tag: "Remotes", flags: moves ? ["sends it to a different host"] : [])
                if moves {
                    let exact = withoutLogin(base) == base
                    finding("url-rewrite", "Git sends one host's repositories to another", .medium, asset: show(from) + " → " + show(base),
                            evidence: "url.\"\(show(base))\".\(s.key == "pushinsteadof" ? "pushInsteadOf" : "insteadOf") = \(show(from)) in \(where_(s)).",
                            why: "Every clone, pull" + (s.key == "pushinsteadof" ? " " : " and ") + "push for that address goes to the other host instead. Malware adds this to intercept code and logins.",
                            fix: exact ? "If you didn't set this up (for a mirror or proxy), remove it: `git config --global --unset url.\"\(show(base))\".\(s.key)`."
                                       : "If you didn't set this up, remove its `[url …]` section from \(where_(s)) in a text editor. The address holds a login (not shown here): change that password too.", file: s.file)
                }
            case ("core", "hookspath"):
                add("hookspath", "Hooks for every repository", show(s.value), tag: "Runs code", flags: ["runs in every repository"])
                finding("global-hooks", "Git runs the same hooks in every repository", .medium, asset: "core.hooksPath",
                        evidence: "core.hooksPath = \(show(s.value)) in \(where_(s)).",
                        why: "Scripts in that folder run on commits, checkouts and pulls in every repository. A program that can write there gets code run each time you use git.",
                        fix: "Check you set this up (some tools do, for secret scanning), and that only you can write to the folder. Otherwise remove it: `git config --global --unset core.hooksPath`.", file: s.file)
            case ("core", "fsmonitor") where !isTrue(s.value) && !isFalse(s.value):
                add("fsmonitor", "File-watcher program", show(s.value), tag: "Runs code", flags: ["runs in every repository"])
                finding("fsmonitor", "Git runs a program on every status check", .medium, asset: "core.fsmonitor",
                        evidence: "core.fsmonitor = \(show(s.value)) in \(where_(s)).",
                        why: "git runs this program for `git status` and most other commands, in every repository. Attackers use it as a quiet way to keep running.",
                        fix: "If you didn't set it, remove it: `git config --global --unset core.fsmonitor`. `core.fsmonitor = true` uses git's own built-in watcher.", file: s.file)
            case ("safe", "directory") where s.value == "*":
                add("safe", "Repositories owned by others", "all trusted (safe.directory = *)", tag: "Checks", flags: ["ownership check off"])
                finding("safe-any", "Git trusts repositories owned by anyone", .medium, asset: "safe.directory",
                        evidence: "safe.directory = * in \(where_(s)).",
                        why: "git normally refuses a repository owned by another user, because its config can run programs. With `*`, a repository someone else controls (a shared folder, a mounted disk) can run code as you.",
                        fix: "Remove it and list only the folders you need: `git config --global --add safe.directory /path/to/repo`.", file: s.file)
            case ("protocol", "allow") where s.subsection != nil && s.value.lowercased() == "always":
                let proto = s.subsection!.lowercased()
                guard ["ext", "file", "fd"].contains(proto) else { continue }
                add("protocol.\(proto)", "Protocol \(proto)", "always allowed", tag: "Checks", flags: ["allows \(proto)::"])
                finding("protocol", "Git allows the \(proto) protocol everywhere", proto == "ext" ? .high : .medium, asset: "protocol.\(proto).allow",
                        evidence: "protocol.\(proto).allow = always in \(where_(s)).",
                        why: proto == "ext" ? "The ext protocol runs a command: a submodule URL can then run any program when you clone."
                                            : "A submodule can then read other repositories on this Mac when you clone, which git blocks by default.",
                        fix: "Remove it: `git config --global --unset protocol.\(proto).allow`.", file: s.file)
            case ("commit", "gpgsign"):
                add("gpgsign", "Signs commits", isTrue(s.value) ? "yes" : "no", tag: "Signing")
            default:
                continue
            }
        }
        let flagged = Set(findings.map(\.rule)).count
        let summary = files.isEmpty ? "No global git settings found."
            : "Read " + CredentialInventory.plural(files.count, "file") + "; " + (findings.isEmpty ? "nothing risky found." : CredentialInventory.plural(flagged, "risky setting") + ".")
        return AuditSection(key: "gitconfig", title: "Git settings", symbol: "arrow.triangle.branch", summary: summary,
                            entries: entries, findings: findings,
                            coverage: .partial("Global settings only. A repository's own .git/config is checked when you open it with Check a Folder Before Opening."))
    }
}
