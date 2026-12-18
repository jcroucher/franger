import Foundation

/// Incident mode (PLAN §5.6): what the monitor recorded about one attack, turned into an ordered action list.
/// Built only from incidents (paths, categories, behaviours, origin), so it holds no secret values.
public struct ResponsePlan: Sendable {
    public struct Link: Sendable, Hashable {
        public let title: String
        public let url: String
    }

    public struct Step: Sendable, Identifiable, Hashable {
        public let id: String
        public let title: String
        public var detail: String
        public var items: [String]    // paths, hosts and packages, with hidden characters shown escaped
        public var commands: [String] // for the user to run; Franger runs none of them
        public let links: [Link]
    }

    public let headline: String
    public let summary: String
    public let start: Date
    public let end: Date
    public let origin: Origin?
    public let incidents: [Incident]
    public let steps: [Step]
    public let limits: String
}

public enum IncidentResponse {
    /// Incidents from the same attack: the same install run (origin's top runtime process) within six hours,
    /// or, without an origin, the same program within an hour.
    public static func related(to incident: Incident, in all: [Incident]) -> [Incident] {
        let group = all.filter { other in
            if let o = incident.origin, let p = other.origin {
                return o.rootPid == p.rootPid && abs(other.firstSeen.timeIntervalSince(incident.firstSeen)) < 6 * 3600
            }
            return other.accessorKey == incident.accessorKey && abs(other.firstSeen.timeIntervalSince(incident.firstSeen)) < 3600
        }
        let withSelf = group.contains { $0.id == incident.id && $0.firstSeen == incident.firstSeen && $0.title == incident.title }
            ? group : group + [incident]
        return withSelf.sorted { $0.firstSeen < $1.firstSeen }
    }

    /// Package names come from a folder name on disk, so an attacker chooses them. Only names npm or PyPI would accept
    /// are put into suggested commands; anything else could inject shell syntax when pasted.
    public static func isSafePackageName(_ name: String, python: Bool) -> Bool {
        guard !name.isEmpty, name.count <= 214 else { return false }
        if python { return name.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || "._-".contains($0)) } && name.first != "-" }
        let parts = name.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count == 1 || (parts.count == 2 && parts[0].hasPrefix("@") && parts[0].count > 1) else { return false }
        return parts.allSatisfy { part in
            let p = part.hasPrefix("@") ? part.dropFirst() : part[...]
            return !p.isEmpty && p.first != "." && p.first != "-"
                && p.allSatisfy { $0.isASCII && ($0.isLowercase || $0.isNumber || "-._~".contains($0)) }
        }
    }

    public static func plan(for incident: Incident, all: [Incident], home: String = PathDisplay.displayHome, now: Date = Date()) -> ResponsePlan {
        let group = related(to: incident, in: all)
        let origin = group.compactMap(\.origin).first { $0.package != nil } ?? group.compactMap(\.origin).first
        let behaviours = Set(group.compactMap(\.behaviour))
        let categories = Set(group.flatMap(\.categories))
        // A multi-category incident lists paths of several kinds. Each path's kind comes from a single-kind alert about
        // it when there is one (the monitor's own rules decided it), else from the default rules; unknown paths are left
        // out of multi-kind alerts rather than filed under the wrong step.
        let rules = RuleSet.defaults(home: home, frangerData: nil)
        var known: [String: AssetCategory] = [:]
        for i in group where i.categories.count == 1 { for p in i.paths { known[p] = i.categories[0] } }
        func kind(of p: String) -> AssetCategory? { known[p] ?? rules.match(p).first?.category }
        func paths(_ c: AssetCategory) -> [String] {
            var out: [String] = []
            for i in group where i.categories.contains(c) {
                for p in i.paths where !out.contains(p) && (i.categories.count == 1 || kind(of: p) == c) { out.append(p) }
            }
            return out
        }
        func familiar(_ p: [String]) -> [String] { p.map { PathDisplay.familiar($0, home: home) } }
        var steps: [ResponsePlan.Step] = []

        // 1. Contain.
        let pids = Array(Set(group.map(\.process.pid) + (origin.map { [$0.rootPid] } ?? []))).sorted()
        let lastSeen = group.map(\.lastSeen).max() ?? incident.lastSeen
        if origin != nil || !behaviours.isEmpty {
            // Process IDs are reused, so `kill` is only offered while the alert is fresh, and only after checking `ps`.
            let fresh = now.timeIntervalSince(lastSeen) < 3600
            let list = pids.map(String.init)
            steps.append(.init(id: "contain", title: "Stop what's running",
                               detail: "The code may still be running. Check these processes and stop any that are still there. If you think data is still being sent, disconnect from the network until you've finished this list. "
                                   + (fresh ? "Process IDs get reused, so check with `ps` that each one is still the same program before stopping it."
                                      : "This was over an hour ago, so these process IDs may now belong to other programs: check with `ps` and stop only what you recognise from the alerts."),
                               items: pids.map { "pid \($0)" },
                               commands: ["ps -o pid,ppid,etime,comm -p " + list.joined(separator: ",")] + (fresh ? ["kill " + list.joined(separator: " ")] : []),
                               links: []))
        }

        // 2. Persistence.
        let persistence = group.filter { $0.kind == .newPersistence || ($0.categories == [.startupItem]) }.flatMap(\.paths)
        if !persistence.isEmpty {
            let unique = Array(NSOrderedSet(array: persistence)) as? [String] ?? persistence
            var commands: [String] = []
            for p in unique where p.contains("/LaunchAgents/") || p.contains("/LaunchDaemons/") {
                let quoted = "'" + p.replacingOccurrences(of: "'", with: "'\\''") + "'"
                commands.append((p.hasPrefix("/Library/") ? "sudo launchctl bootout system " : "launchctl bootout gui/$(id -u) ") + quoted)
                commands.append("mv \(quoted) ~/.Trash/")
            }
            steps.append(.init(id: "persistence", title: "Remove what it set up to run again",
                               detail: "These startup items were added or changed. Launch agents are unloaded and moved to the Bin; for shell profiles and authorized_keys, open the file and remove what you didn't add.",
                               items: familiar(unique), commands: commands, links: []))
        }

        // 3. Login password and Keychain.
        let prompted = !behaviours.isDisjoint(with: [.passwordPrompt, .passwordCheck, .hiddenScript])
        if prompted || behaviours.contains(.keychainDump) {
            steps.append(.init(id: "password", title: "Change your Mac login password",
                               detail: prompted
                                   ? "A password prompt appeared, or a password was checked, while this ran. If you typed your password into it, assume the attacker has it. Your login password also unlocks your login Keychain."
                                   : "The Keychain was dumped. Its contents are protected by your login password, so change it in case it was captured too.",
                               items: [], commands: [], links: [.init(title: "Users & Groups settings", url: "x-apple.systempreferences:com.apple.Users-Groups-Settings.extension")]))
        }
        if categories.contains(.keychainFile) || behaviours.contains(.keychainDump) || behaviours.contains(.keychainSecretRead) {
            steps.append(.init(id: "keychain", title: "Check which Keychain items may be affected",
                               detail: "Opening the Keychain database or requesting a password does not establish that any password was returned. Check the requesting process and what you asked it to do. Stop unexpected activity and change credentials that may have been exposed. If you suspect a successful dump, prioritise email, your Apple Account and banking.",
                               items: familiar(paths(.keychainFile)), commands: [], links: []))
        }

        if behaviours.contains(.keychainOwnToken) || behaviours.contains(.keychainGhToken) {
            steps.append(.init(id: "tokens", title: "Review the token request and revoke any exposed token",
                               detail: "Franger could not verify who requested the login token or whether the request succeeded. Signing out on this Mac doesn't cancel a copied token. For gh, first revoke \"GitHub CLI\" under Authorized OAuth Apps on GitHub (or delete the token under Tokens), then run `gh auth login` for a new one. For Claude Code, sign out (`/logout`) and back in, and revoke old sessions in your Anthropic account settings.",
                               items: [], commands: ["gh auth login"],
                               links: [.init(title: "GitHub: authorised apps", url: "https://github.com/settings/applications"),
                                       .init(title: "GitHub: tokens", url: "https://github.com/settings/tokens")]))
        }

        // 4. Browser sessions.
        if categories.contains(.browserSecrets) {
            let saved = paths(.browserSecrets).contains { $0.hasSuffix("/Login Data") || $0.hasSuffix("/logins.json") || $0.hasSuffix("/key4.db") }
            steps.append(.init(id: "browser", title: "Sign out of your browser sessions",
                               detail: "A browser's cookies" + (saved ? " and saved passwords were" : " were") + " read. Stolen session cookies let someone into your accounts without your password or two-factor code, so sign out of every session for the accounts that matter" + (saved ? ", then change the saved passwords" : "") + ".",
                               items: familiar(paths(.browserSecrets)), commands: [],
                               links: [.init(title: "Google: your devices", url: "https://myaccount.google.com/device-activity"),
                                       .init(title: "GitHub: sessions", url: "https://github.com/settings/sessions"),
                                       .init(title: "Microsoft: devices", url: "https://account.microsoft.com/devices"),
                                       .init(title: "Apple Account: devices", url: "https://account.apple.com/account/manage/section/devices")]))
        }
        if categories.contains(.passwordManager) {
            steps.append(.init(id: "vault", title: "Change your password manager's master password",
                               detail: "Its vault file was read. The vault is encrypted with your master password, so it's safe unless that's also known (for example, if you typed it into a prompt). Change it, and check two-factor authentication is on.",
                               items: familiar(paths(.passwordManager)), commands: [], links: []))
        }

        // 5. Tokens and keys.
        var tokenItems: [String] = [], tokenLinks: [ResponsePlan.Link] = [], tokenCommands: [String] = []
        func link(_ t: String, _ u: String) { if !tokenLinks.contains(where: { $0.url == u }) { tokenLinks.append(.init(title: t, url: u)) } }
        for p in paths(.packageTokens) + paths(.cloudCredentials) + paths(.containerConfig) {
            tokenItems.append(PathDisplay.familiar(p, home: home))
            switch true {
            case p.hasSuffix("/.npmrc") || p.hasSuffix("/.yarnrc.yml"): link("npm access tokens", "https://www.npmjs.com/settings/~/tokens")
            case p.hasSuffix("/.config/gh/hosts.yml") || p.hasSuffix("/.git-credentials"):
                link("GitHub personal access tokens", "https://github.com/settings/tokens")
                link("GitHub authorised apps", "https://github.com/settings/applications")
            case p.hasSuffix("/.gem/credentials"): link("RubyGems API keys", "https://rubygems.org/profile/api_keys")
            case p.contains("/.aws/"):
                link("AWS IAM security credentials", "https://console.aws.amazon.com/iam/home#/security_credentials")
                tokenCommands.append("aws iam list-access-keys")
            case p.contains("/.config/gcloud/"): tokenCommands.append("gcloud auth revoke --all")
            case p.contains("/.azure/"): tokenCommands.append("az logout")
            case p.hasSuffix("/.docker/config.json"): tokenCommands.append("docker logout")
            default: break
            }
        }
        if !tokenItems.isEmpty {
            steps.append(.init(id: "tokens", title: "Revoke and replace tokens",
                               detail: "These files hold tokens that work from anywhere. Revoke each one where it was issued, then create a new one, ideally short-lived or stored in the Keychain (see the Credentials page).",
                               items: tokenItems, commands: tokenCommands, links: tokenLinks))
        }
        let envFiles = paths(.envKeys) + paths(.dotenv)
        if !envFiles.isEmpty {
            steps.append(.init(id: "env", title: "Rotate the secrets in these env files",
                               detail: "They're plain text, so every value in them should be treated as copied: database passwords, API keys, signing secrets.",
                               items: familiar(envFiles), commands: [], links: []))
        }
        if categories.contains(.protectedEnv) || categories.contains(.frangerData) {
            steps.append(.init(id: "franger", title: "Check Franger-protected files",
                               detail: "Franger-protected env files are encrypted, and their keys are wrapped to Touch ID or your YubiKey, so copying them doesn't reveal values. Rotate them only if you approved a Franger request you didn't expect around this time.",
                               items: familiar(paths(.protectedEnv) + paths(.frangerData)), commands: [], links: []))
        }
        let keys = paths(.sshKey)
        if !keys.isEmpty {
            steps.append(.init(id: "ssh", title: "Replace these SSH keys",
                               detail: "A copied private key works until it's removed everywhere it's trusted. Create a new key (a security-key one can't be copied), add it to your Git hosts and servers, then remove the old public key from each. Franger's key replacement guide does this step by step: open the key in Credentials → SSH and choose Replace This Key.",
                               items: familiar(keys), commands: ["ssh-keygen -t ed25519-sk"],
                               links: [.init(title: "GitHub SSH keys", url: "https://github.com/settings/keys"),
                                       .init(title: "GitLab SSH keys", url: "https://gitlab.com/-/user_settings/ssh_keys")]))
        }

        // 6. The package.
        if let o = origin {
            if let pkg = o.package {
                let python = o.runtime == "python"
                let safe = isSafePackageName(pkg, python: python)
                let project = o.project.map { PathDisplay.familiar($0, home: home) }
                steps.append(.init(id: "package", title: safe ? "Remove \(pkg)" : "Remove the package that ran this",
                                   detail: "The code ran from " + (safe ? pkg : "a package folder") + (project.map { " in \($0)" } ?? "") + ". Find which dependency brought it in, remove it, and check your other projects for it. Reinstall with install scripts turned off until you're sure the lockfile is clean."
                                       + (safe ? "" : " Its folder name isn't a valid package name, which is suspicious in itself, so Franger doesn't put it in a command."),
                                   items: [pkg] + (project.map { [$0] } ?? []),
                                   commands: !safe ? [] : python
                                       ? ["pip show \(pkg)", "pip uninstall \(pkg)"]
                                       : ["npm ls \(pkg)", "npm uninstall \(pkg)",
                                          "find ~ -maxdepth 8 -path '*/node_modules/\(pkg)/package.json' 2>/dev/null",
                                          "npm ci --ignore-scripts"],
                                   links: python ? [.init(title: "Report malware to PyPI", url: "https://pypi.org/security/")]
                                       : [.init(title: "Report malware to npm", url: "https://www.npmjs.com/support")]))
            } else {
                steps.append(.init(id: "package", title: "Find the package that ran this",
                                   detail: "It came from code running in \(o.runtime), but Franger didn't see which folder it ran in. If you were installing packages, look at what was added or updated in that project's lockfile.",
                                   items: [], commands: o.runtime == "node" ? ["npm ls --all"] : [], links: []))
            }
        }
        if behaviours.contains(.quarantineRemoval) {
            steps.append(.init(id: "quarantine", title: "Check downloaded programs",
                               detail: "Something removed the quarantine flag from a download, so Gatekeeper won't check it. Delete programs in Applications and Downloads that you didn't install yourself.",
                               items: [], commands: [], links: []))
        }
        steps.append(.init(id: "record", title: "Keep the record",
                           detail: "Export this list and its timeline before you clean up. It holds paths and program names only, never secret values, so it's safe to share with your security team.",
                           items: [], commands: ["frangerctl monitor respond \(incident.id) --export incident.md"], links: []))

        let start = group.map(\.firstSeen).min() ?? incident.firstSeen
        let end = lastSeen
        let who = origin.map { o in o.package.map { "\($0) (via \(o.runtime))" } ?? "code running in \(o.runtime)" }
            ?? (incident.process.signingID ?? incident.process.displayName)
        let high = group.filter { $0.severity == .high }.count
        // Names come from the attacker. Control and invisible characters (escape sequences, newlines, bidi overrides)
        // are shown escaped, and a command that would contain one is left out rather than put on the clipboard.
        let cleanSteps = steps.map { s -> ResponsePlan.Step in
            var s = s
            let unsafe = s.commands.filter { $0 != visible($0) }
            s.items = s.items.map(visible)
            s.commands = s.commands.filter { $0 == visible($0) }
            if !unsafe.isEmpty {
                s.detail += " A name here contains hidden or control characters (shown as \\u{…}), so no command is given for it: deal with it in Finder, and treat the hidden characters as a sign of an attack."
            }
            return s
        }
        return ResponsePlan(
            headline: "Respond to \(visible(who))",
            summary: "\(group.count) alert\(group.count == 1 ? "" : "s")" + (high > 0 ? ", \(high) high" : "")
                + (end.timeIntervalSince(start) < 60 ? " on \(start.formatted(date: .abbreviated, time: .shortened))."
                    : " between \(start.formatted(date: .abbreviated, time: .shortened)) and \(end.formatted(date: .omitted, time: .shortened)).") ,
            start: start, end: end, origin: origin, incidents: group, steps: cleanSteps,
            limits: "Built from what the monitor saw. It can't see memory, network traffic, Keychain requests made without launching a tool, or anything before monitoring started, so treat this as the minimum.")
    }

    /// Shows control, format and separator characters as \u{…}, so a file or program name can't move the cursor,
    /// rewrite the terminal, reverse text or start a new line where it's printed.
    public static func visible(_ s: String) -> String {
        var out = ""
        for u in s.unicodeScalars {
            switch u.properties.generalCategory {
            case .control, .format, .lineSeparator, .paragraphSeparator, .surrogate, .privateUse, .unassigned:
                out += "\\u{\(String(u.value, radix: 16))}"
            default:
                out.unicodeScalars.append(u)
            }
        }
        return out
    }

    /// Redacted export: paths, programs and times only.
    public static func markdown(_ p: ResponsePlan, home: String = PathDisplay.displayHome) -> String {
        // Values go in code spans fenced with more backticks than they contain, padded, so none can close the span.
        func code(_ s: String) -> String {
            let v = visible(s)
            var longest = 0, run = 0
            for ch in v { run = ch == "`" ? run + 1 : 0; longest = max(longest, run) }
            let fence = String(repeating: "`", count: longest + 1)
            return fence + " " + v + " " + fence
        }
        var md = "# \(p.headline)\n\n\(p.summary)\n\n"
        if let o = p.origin {
            md += "Origin: \(code(o.package ?? "unknown package")) via \(o.runtime)" + (o.project.map { ", project \(code(PathDisplay.familiar($0, home: home)))" } ?? "") + "\n\n"
        }
        md += "## What to do\n\n"
        for (n, s) in p.steps.enumerated() {
            md += "\(n + 1). [ ] **\(s.title)**. \(s.detail)\n"
            for i in s.items { md += "   - \(code(i))\n" }
            for c in s.commands { md += "   - Run: \(code(c))\n" }
            for l in s.links { md += "   - \(l.title): \(l.url)\n" }
        }
        md += "\n## Timeline\n\n| Time | Severity | Alert | Program | Paths |\n|---|---|---|---|---|\n"
        let f = ISO8601DateFormatter()
        // File and program names are chosen by whoever made them: keep them from breaking the table.
        func cell(_ s: String) -> String {
            visible(s).replacingOccurrences(of: "|", with: "/").replacingOccurrences(of: "<", with: "&lt;").replacingOccurrences(of: "`", with: "'")
        }
        for i in p.incidents {
            let paths = i.paths.prefix(4).map { cell(PathDisplay.familiar($0, home: home)) }.joined(separator: "<br>")
            md += "| \(f.string(from: i.firstSeen)) | \(i.severity.label) | \(cell(i.title)) | \(cell(i.process.displayName)) (pid \(i.process.pid)) | \(paths) |\n"
        }
        md += "\n_\(p.limits)_\n"
        return md
    }
}
