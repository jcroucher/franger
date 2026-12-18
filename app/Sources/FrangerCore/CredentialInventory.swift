import Foundation

/// One place in the home folder where credentials live (PLAN §5.2, credential inventory).
/// Holds counts, names and hosts only, never a credential value (PLAN §4).
public struct CredentialItem: Identifiable, Sendable, Hashable, Codable {
    public enum Kind: String, Sendable, Codable {
        case tokenFile = "Token file", shellHistory = "Shell history", shellConfig = "Shell startup file", sshKey = "SSH key"
    }

    public enum State: String, Sendable, Codable {
        case plaintext = "Plaintext"            // a usable credential is stored unencrypted
        case temporary = "Temporary"            // plaintext, but short-lived (session tokens)
        case helper = "Credential helper"       // the file defers to the Keychain, a helper or env variables
        case passphrase = "Passphrase"          // SSH key encrypted with a passphrase
        case hardware = "Hardware key"          // FIDO2 security-key SSH key: useless without the device
        case clean = "Nothing found"            // file present, no credential in it
        case unknown = "Couldn't check"         // unreadable or unrecognised: never reported as safe

        public var isExposed: Bool { self == .plaintext || self == .temporary }
    }

    public var id: String { path }
    public let path: String
    public let displayPath: String // with ~ for the home folder
    public let tool: String
    public let kind: Kind
    public let state: State
    public let detail: String      // redacted description: counts, profile names, hosts
    public let permissions: Int
    public let severity: Severity  // used only when the state is exposed
    public let fix: String

    public var isReadableByOthers: Bool { permissions & 0o044 != 0 }
}

/// Read-only scan of well-known credential locations in a home folder. Contents are parsed in memory
/// and only counts, names and hosts are kept. Never follows symlinks out of the home folder.
public enum CredentialInventory {
    static let maxTokenFileBytes = 1 << 20
    static let maxHistoryBytes = 32 << 20

    /// The home folder to inventory. FRANGER_INVENTORY_HOME points it at a synthetic folder for tests and
    /// screenshots, so they never read or show the real one.
    public static var defaultHome: String {
        ProcessInfo.processInfo.environment["FRANGER_INVENTORY_HOME"].flatMap { $0.isEmpty ? nil : $0 }
            ?? FileManager.default.homeDirectoryForCurrentUser.path
    }

    /// `includeHistory`: false leaves shell history files unread (the user turned that check off).
    public static func scan(home: String = defaultHome, includeHistory: Bool = true, only target: String? = nil) -> [CredentialItem] {
        var items: [CredentialItem] = []
        for rule in fileRules {
            for rel in rule.paths {
                let path = home + "/" + rel
                guard target == nil || target == path, let item = check(rule, path: path, home: home) else { continue }
                items.append(item)
            }
        }
        func selected(_ name: String) -> Bool { target == nil || target == home + "/" + name }
        if includeHistory { items += historyFiles.filter(selected).compactMap { checkHistory(home + "/" + $0, home: home) } }
        items += StartupAudit.shellFiles.filter(selected).compactMap { checkHistory(home + "/" + $0, home: home, kind: .shellConfig) }
        if target?.hasPrefix(home + "/.ssh/") ?? true { items += sshKeys(home: home, only: target) }
        return items
    }

    // MARK: Token files

    enum Detector: Sendable {
        /// `key = value` / `key: value` lines; a key matches when it ends with one of `keys` (case-insensitive).
        /// Values that only reference an environment variable don't count.
        case keyValue(keys: [String], helperKeys: [String] = [])
        /// JSON: string leaves under any of `keys` count. `helperKeys` present means a helper is configured.
        case json(keys: [String], helperKeys: [String] = [])
        /// Any non-empty file is a credential store (e.g. gcloud's SQLite token cache).
        case present
        case gitCredentials, netrc, aws
    }

    struct FileRule: Sendable {
        let tool: String
        let paths: [String]
        let detector: Detector
        let severity: Severity
        let fix: String
    }

    static let keychainFix = "Move it to the macOS Keychain or a credential helper, then delete it from this file and rotate it."

    static let fileRules: [FileRule] = [
        FileRule(tool: "npm", paths: [".npmrc"], detector: .keyValue(keys: ["_authtoken", "_auth", "_password"]), severity: .high,
                 fix: "A stolen npm token can publish malware under your name. Use `npm login --auth-type=web` with 2FA for publishing, keep tokens granular and read-only, or set `//registry.npmjs.org/:_authToken=${NPM_TOKEN}` and load NPM_TOKEN from Franger (`frangerctl run`). Then revoke the old token on npmjs.com."),
        FileRule(tool: "Yarn", paths: [".yarnrc.yml"], detector: .keyValue(keys: ["npmauthtoken", "npmauthident"]), severity: .high,
                 fix: "Use `npmAuthToken: \"${NPM_TOKEN}\"` and load the variable from Franger, then revoke the old token."),
        FileRule(tool: "AWS", paths: [".aws/credentials"], detector: .aws, severity: .high,
                 fix: "Switch to short-lived credentials: `aws configure sso`, or `credential_process` with a Keychain-backed helper. Then deactivate the long-lived access keys in IAM."),
        FileRule(tool: "GitHub CLI", paths: [".config/gh/hosts.yml"], detector: .keyValue(keys: ["oauth_token"]), severity: .high,
                 fix: "Run `gh auth logout` then `gh auth login` (recent versions store the token in the Keychain), and revoke the old token in GitHub › Settings › Applications."),
        FileRule(tool: "Git", paths: [".git-credentials", ".config/git/credentials"], detector: .gitCredentials, severity: .high,
                 fix: "Run `git config --global credential.helper osxkeychain`, delete this file, and revoke the saved tokens."),
        FileRule(tool: "netrc", paths: [".netrc"], detector: .netrc, severity: .high,
                 fix: "Move each login to the Keychain (most tools support it, e.g. Heroku's `heroku login` with the Keychain), remove the entries and rotate the passwords."),
        FileRule(tool: "Kubernetes", paths: [".kube/config"], detector: .keyValue(keys: ["token", "client-key-data", "password", "refresh-token", "access-token", "id-token"], helperKeys: ["exec"]), severity: .medium,
                 fix: "Use an `exec` credential plugin (e.g. `aws eks get-token`, `gke-gcloud-auth-plugin`, kubelogin) instead of embedded tokens and keys."),
        FileRule(tool: "Docker", paths: [".docker/config.json"], detector: .json(keys: ["auth", "identitytoken", "registrytoken"], helperKeys: ["credsStore", "credHelpers"]), severity: .medium,
                 fix: "Set `\"credsStore\": \"osxkeychain\"` (Docker Desktop's default), then `docker logout` and `docker login` for each registry."),
        FileRule(tool: "Google Cloud", paths: [".config/gcloud/application_default_credentials.json"], detector: .json(keys: ["refresh_token", "private_key"]), severity: .high,
                 fix: "Revoke with `gcloud auth application-default revoke`; prefer service-account impersonation over downloaded keys."),
        FileRule(tool: "Google Cloud", paths: [".config/gcloud/credentials.db", ".config/gcloud/access_tokens.db"], detector: .present, severity: .high,
                 fix: "gcloud keeps refresh tokens unencrypted here. Use `gcloud auth revoke` for accounts you no longer need, and protect this folder."),
        FileRule(tool: "Azure", paths: [".azure/msal_token_cache.json", ".azure/accessTokens.json"], detector: .present, severity: .high,
                 fix: "The Azure CLI keeps tokens unencrypted here. Run `az logout` when you don't need access, and protect this folder."),
        FileRule(tool: "PyPI", paths: [".pypirc"], detector: .keyValue(keys: ["password"]), severity: .high,
                 fix: "Use trusted publishing or keyring (`pip install keyring`), remove the password and revoke the token on pypi.org."),
        FileRule(tool: "RubyGems", paths: [".gem/credentials", ".local/share/gem/credentials"], detector: .keyValue(keys: ["api_key"]), severity: .high,
                 fix: "Revoke the key on rubygems.org, create a scoped one with MFA required, and load it from Franger when publishing."),
        FileRule(tool: "Cargo", paths: [".cargo/credentials.toml", ".cargo/credentials"], detector: .keyValue(keys: ["token"]), severity: .high,
                 fix: "Set `credential-provider = [\"cargo:macos-keychain\"]` in ~/.cargo/config.toml, run `cargo login` again and revoke the old token."),
        FileRule(tool: "Composer", paths: [".composer/auth.json", ".config/composer/auth.json"], detector: .json(keys: ["github-oauth", "gitlab-token", "gitlab-oauth", "bearer", "password"]), severity: .medium,
                 fix: "Load tokens through the COMPOSER_AUTH variable from Franger instead of a global auth.json, and rotate them."),
        FileRule(tool: "Terraform", paths: [".terraform.d/credentials.tfrc.json"], detector: .json(keys: ["token"]), severity: .high,
                 fix: "Use a credentials helper or the TF_TOKEN_* variable loaded from Franger, and rotate the token."),
        FileRule(tool: "Stripe CLI", paths: [".config/stripe/config.toml"], detector: .keyValue(keys: ["live_mode_api_key", "test_mode_api_key"]), severity: .high,
                 fix: "Run `stripe logout` when you're done, and roll the keys in the Stripe dashboard."),
        FileRule(tool: "GitLab CLI", paths: [".config/glab-cli/config.yml"], detector: .keyValue(keys: ["token"]), severity: .high,
                 fix: "Re-authenticate with `glab auth login --use-keyring` and revoke the old token."),
        FileRule(tool: "hub", paths: [".config/hub"], detector: .keyValue(keys: ["oauth_token"]), severity: .high,
                 fix: "Switch to the GitHub CLI with Keychain storage and revoke this token."),
        FileRule(tool: "GitHub Copilot", paths: [".config/github-copilot/hosts.json", ".config/github-copilot/apps.json"], detector: .json(keys: ["oauth_token"]), severity: .medium,
                 fix: "Sign out of Copilot in each editor and revoke the authorisation in GitHub › Settings › Applications."),
        FileRule(tool: "Fly.io", paths: [".fly/config.yml"], detector: .keyValue(keys: ["access_token"]), severity: .high,
                 fix: "Run `fly auth logout` when you're done, and revoke tokens in the Fly.io dashboard."),
        FileRule(tool: "Supabase", paths: [".supabase/access-token"], detector: .present, severity: .high,
                 fix: "Run `supabase logout`, and revoke the token in the Supabase dashboard."),
        FileRule(tool: "Vercel", paths: ["Library/Application Support/com.vercel.cli/auth.json"], detector: .json(keys: ["token"]), severity: .high,
                 fix: "Run `vercel logout` when you're done, and revoke the token in Vercel › Account › Tokens."),
        FileRule(tool: "DigitalOcean", paths: ["Library/Application Support/doctl/config.yaml"], detector: .keyValue(keys: ["access-token"]), severity: .high,
                 fix: "Run `doctl auth remove`, and revoke the token in the DigitalOcean control panel."),
        FileRule(tool: "Cloudflare Wrangler", paths: ["Library/Preferences/.wrangler/config/default.toml"], detector: .keyValue(keys: ["oauth_token", "refresh_token", "api_token"]), severity: .high,
                 fix: "Run `wrangler logout` when you're done."),
        FileRule(tool: "OpenAI Codex", paths: [".codex/auth.json"], detector: .json(keys: ["OPENAI_API_KEY", "access_token", "refresh_token"]), severity: .medium,
                 fix: "Sign out with `codex logout` when you're done, and rotate any API key stored here."),
        FileRule(tool: "Claude Code", paths: [".claude/.credentials.json"], detector: .json(keys: ["accessToken", "refreshToken"]), severity: .medium,
                 fix: "Claude Code normally keeps its login in the Keychain. Run `/logout` then log in again, and delete this file."),
    ]

    static func check(_ rule: FileRule, path: String, home: String) -> CredentialItem? {
        guard let info = lstatInfo(path) else { return nil } // absent
        func item(_ state: CredentialItem.State, _ detail: String) -> CredentialItem {
            CredentialItem(path: path, displayPath: tilde(path, home: home), tool: rule.tool, kind: .tokenFile, state: state,
                           detail: detail, permissions: info.mode, severity: rule.severity, fix: rule.fix)
        }
        if info.isSymlink { return item(.unknown, "Is a symbolic link; Franger doesn't follow links during the inventory.") }
        guard info.isRegular else { return item(.unknown, "Not a regular file.") }
        if case .present = rule.detector {
            return info.size > 0 ? item(.plaintext, "Stores tokens unencrypted (\(info.size) bytes).") : item(.clean, "Empty file.")
        }
        guard info.size <= maxTokenFileBytes, let data = FileManager.default.contents(atPath: path) else {
            return item(.unknown, info.size > maxTokenFileBytes ? "Larger than expected; not read." : "Couldn't read the file.")
        }
        let text = String(decoding: data, as: UTF8.self)
        let verdict: Verdict
        switch rule.detector {
        case let .keyValue(keys, helperKeys): verdict = keyValue(text, keys: keys, helperKeys: helperKeys)
        case let .json(keys, helperKeys): verdict = json(data, keys: keys, helperKeys: helperKeys)
        case .gitCredentials: verdict = gitCredentials(text, gitconfig: home + "/.gitconfig")
        case .netrc: verdict = netrc(text)
        case .aws: verdict = aws(text)
        case .present: verdict = .clean("") // handled above
        }
        switch verdict {
        case let .exposed(detail): return item(.plaintext, detail)
        case let .temporary(detail): return item(.temporary, detail)
        case let .helper(detail): return item(.helper, detail)
        case let .clean(detail): return item(.clean, detail.isEmpty ? "No stored credential found." : detail)
        case let .unknown(detail): return item(.unknown, detail)
        }
    }

    enum Verdict: Equatable {
        case exposed(String), temporary(String), helper(String), clean(String), unknown(String)
    }

    static func isReference(_ value: String) -> Bool {
        value.hasPrefix("$") || value.hasPrefix("env(") || value.hasPrefix("%(")
    }

    static func unquote(_ s: String) -> String {
        var v = s.trimmingCharacters(in: .whitespaces)
        if v.count >= 2, let f = v.first, f == v.last, f == "\"" || f == "'" { v = String(v.dropFirst().dropLast()) }
        return v
    }

    /// INI/TOML/YAML-ish `key = value` or `key: value` lines.
    static func keyValue(_ text: String, keys: [String], helperKeys: [String] = []) -> Verdict {
        var found = 0, references = 0, helper = false
        for raw in text.split(whereSeparator: \.isNewline) {
            var line = raw.trimmingCharacters(in: .whitespaces)
            if line.hasPrefix("#") || line.hasPrefix(";") { continue }
            if line.hasPrefix("- ") { line = String(line.dropFirst(2)) } // YAML list item
            guard let sep = line.firstIndex(where: { $0 == "=" || $0 == ":" }) else { continue }
            // npmrc keys contain ':' (`//registry/:_authToken=`), so split those on '='.
            let split = line.hasPrefix("//") ? (line.firstIndex(of: "=") ?? sep) : sep
            let key = unquote(String(line[..<split])).lowercased()
            let value = unquote(String(line[line.index(after: split)...]))
            if helperKeys.contains(where: { key == $0 || key.hasSuffix(" " + $0) }) { helper = true }
            guard keys.contains(where: { key.hasSuffix($0) }), !value.isEmpty, value != "null", value != "~" else { continue }
            if isReference(value) { references += 1 } else { found += 1 }
        }
        if found > 0 { return .exposed(plural(found, "credential") + " stored in plain text.") }
        if references > 0 { return .helper("Credentials come from environment variables (\(references)).") }
        if helper { return .helper("Uses a credential helper.") }
        return .clean("")
    }

    static func json(_ data: Data, keys: [String], helperKeys: [String] = []) -> Verdict {
        guard let root = try? JSONSerialization.jsonObject(with: data) else { return .unknown("Not valid JSON.") }
        var found = 0, helper = false
        func leaves(_ v: Any) -> Int {
            switch v {
            case let s as String: return s.isEmpty || isReference(s) ? 0 : 1
            case let d as [String: Any]: return d.values.reduce(0) { $0 + leaves($1) }
            case let a as [Any]: return a.reduce(0) { $0 + leaves($1) }
            default: return 0
            }
        }
        func walk(_ v: Any) {
            if let d = v as? [String: Any] {
                for (k, child) in d {
                    if helperKeys.contains(k) { helper = true }
                    if keys.contains(k) { found += leaves(child) } else { walk(child) }
                }
            } else if let a = v as? [Any] {
                a.forEach(walk)
            }
        }
        walk(root)
        if found > 0 { return .exposed(plural(found, "credential") + " stored in plain text" + (helper ? ", although a credential helper is also configured." : ".")) }
        return helper ? .helper("Uses a credential helper.") : .clean("")
    }

    static func gitCredentials(_ text: String, gitconfig: String) -> Verdict {
        var hosts: [String] = [], count = 0
        for line in text.split(whereSeparator: \.isNewline) {
            let l = line.trimmingCharacters(in: .whitespaces)
            guard l.contains("://"), l.contains("@") else { continue }
            count += 1
            if let host = URLComponents(string: l)?.host, !hosts.contains(host) { hosts.append(host) }
        }
        guard count > 0 else { return .clean("") }
        var detail = plural(count, "saved login") + (hosts.isEmpty ? "" : " (" + hosts.prefix(5).joined(separator: ", ") + ")") + " in plain text."
        if let config = try? String(contentsOfFile: gitconfig, encoding: .utf8),
           config.split(whereSeparator: \.isNewline).contains(where: {
               let t = $0.filter { !$0.isWhitespace }.lowercased()
               return t == "helper=store" || t.hasPrefix("helper=store")
           }) {
            detail += " Git is set to keep saving logins here (credential.helper=store)."
        }
        return .exposed(detail)
    }

    static func netrc(_ text: String) -> Verdict {
        let tokens = text.split(whereSeparator: { $0.isWhitespace })
        var machines: [String] = [], passwords = 0
        for (i, t) in tokens.enumerated() {
            if t == "machine", i + 1 < tokens.count { machines.append(String(tokens[i + 1])) }
            if t == "password", i + 1 < tokens.count { passwords += 1 }
        }
        guard passwords > 0 else { return .clean("") }
        return .exposed(plural(passwords, "password") + " in plain text"
                        + (machines.isEmpty ? "." : " (" + machines.prefix(5).joined(separator: ", ") + ")."))
    }

    static func aws(_ text: String) -> Verdict {
        var profile = "", secrets: [String: Bool] = [:], order: [String] = [], process = false
        for raw in text.split(whereSeparator: \.isNewline) {
            let l = raw.trimmingCharacters(in: .whitespaces)
            if l.hasPrefix("#") || l.hasPrefix(";") { continue }
            if l.hasPrefix("[") && l.hasSuffix("]") { profile = String(l.dropFirst().dropLast()); continue }
            guard let eq = l.firstIndex(of: "=") else { continue }
            let key = l[..<eq].trimmingCharacters(in: .whitespaces).lowercased()
            let value = l[l.index(after: eq)...].trimmingCharacters(in: .whitespaces)
            if key == "credential_process" { process = true }
            guard !value.isEmpty else { continue }
            if key == "aws_secret_access_key" {
                if secrets[profile] == nil { order.append(profile) }
                secrets[profile] = secrets[profile] ?? false
            }
            if key == "aws_session_token" { secrets[profile] = true; if !order.contains(profile) { order.append(profile) } }
        }
        let longLived = order.filter { secrets[$0] == false }
        let temporary = order.filter { secrets[$0] == true }
        if !longLived.isEmpty {
            return .exposed("Long-lived access keys for " + plural(longLived.count, "profile") + ": " + longLived.prefix(6).joined(separator: ", ") + ".")
        }
        if !temporary.isEmpty {
            return .temporary("Temporary session credentials for " + temporary.prefix(6).joined(separator: ", ") + ". They expire, but are usable until then.")
        }
        return process ? .helper("Uses credential_process.") : .clean("")
    }

    // MARK: Shell history

    public static let historyFiles = [".zsh_history", ".bash_history", ".local/share/fish/fish_history", ".sh_history",
                               ".python_history", ".node_repl_history", ".psql_history", ".mysql_history", ".irb_history",
                               ".sqlite_history", ".rediscli_history"]

    struct TokenPattern: @unchecked Sendable {
        let name: String
        let regex: NSRegularExpression
        let specific: Bool // a recognised token format, not just a likely-looking assignment
    }

    static let tokenPatterns: [TokenPattern] = {
        let list: [(String, String, Bool)] = [
            ("GitHub token", #"\b(gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,})"#, true),
            ("npm token", #"\bnpm_[A-Za-z0-9]{36}\b"#, true),
            ("AWS access key", #"\b(AKIA|ASIA)[0-9A-Z]{16}\b"#, true),
            ("Anthropic key", #"\bsk-ant-[A-Za-z0-9_-]{20,}"#, true),
            ("OpenAI key", #"\bsk-(?!ant-)(proj-)?[A-Za-z0-9_-]{20,}"#, true),
            ("Stripe live key", #"\b[rs]k_live_[A-Za-z0-9]{20,}"#, true),
            ("Slack token", #"\bxox[abposr]-[A-Za-z0-9-]{10,}"#, true),
            ("GitLab token", #"\bglpat-[A-Za-z0-9_-]{20,}"#, true),
            ("Google API key", #"\bAIza[0-9A-Za-z_-]{35}"#, true),
            ("Private key", #"-----BEGIN [A-Z ]*PRIVATE KEY-----"#, true),
            ("Bearer token", #"(?i)authorization:\s*bearer\s+[A-Za-z0-9._~+/=-]{20,}"#, false),
            ("Password or token argument", #"(?i)(--(password|passwd|token|api-key|secret)[= ]|\b[A-Z0-9_]*(TOKEN|SECRET|PASSWORD|PASSWD|API_KEY)=)['"]?(?![$<{])[^\s'"]{8,}"#, false),
            ("Password in a URL", #"(?i)\b[a-z][a-z0-9+.-]*://[^\s/:@]+:(?![$<{])[^\s/@]{6,}@"#, false),
        ]
        return list.map { TokenPattern(name: $0.0, regex: try! NSRegularExpression(pattern: $0.1), specific: $0.2) }
    }()

    /// Counts token-like strings per pattern and the line numbers they're on. Never returns the matches.
    /// `wholeLines`: check every part of a long line, in overlapping 16 KB windows (for removing secrets, where
    /// missing one matters); otherwise only a line's first 16 KB is checked (for the inventory, which must stay quick).
    public static func tokenHits(in text: String, wholeLines: Bool = false) -> (counts: [String: Int], lines: [Int], specific: Bool) {
        var counts: [String: Int] = [:], lines: [Int] = [], specific = false
        var number = 0
        for line in text.split(separator: "\n", omittingEmptySubsequences: false) {
            number += 1
            guard line.utf8.count >= 10 else { continue }
            let max = StartupAudit.maxLineBytes
            if wholeLines, line.utf8.count > max {
                // Windows overlap by 4 KB, longer than any token the patterns need to see whole.
                let bytes = Array(line.utf8)
                var start = 0, hit = false
                while start < bytes.count {
                    let window = String(decoding: bytes[start..<Swift.min(start + max, bytes.count)], as: UTF8.self)
                    let r = tokenHits(in: window)
                    if !r.lines.isEmpty { hit = true; specific = specific || r.specific; for (k, n) in r.counts { counts[k, default: 0] += n } }
                    if start + max >= bytes.count { break }
                    start += max - 4096
                }
                if hit { lines.append(number) }
                continue
            }
            // At most 16 KB of a line: bounded regex work however long a history entry is.
            let s = line.utf8.count > max ? String(decoding: line.utf8.prefix(max), as: UTF8.self) : String(line)
            let range = NSRange(s.startIndex..., in: s)
            var hit = false
            for p in tokenPatterns {
                let n = p.regex.numberOfMatches(in: s, range: range)
                guard n > 0 else { continue }
                counts[p.name, default: 0] += n
                hit = true
                if p.specific { specific = true }
            }
            if hit { lines.append(number) }
        }
        return (counts, lines, specific)
    }

    static func checkHistory(_ path: String, home: String, kind: CredentialItem.Kind = .shellHistory) -> CredentialItem? {
        guard let info = lstatInfo(path) else { return nil }
        let fix = kind == .shellConfig
            ? "Remove the value from the file and rotate it. Load it only when needed instead: with `frangerctl run`, or from the Keychain (`export NAME=$(security find-generic-password -s NAME -w)`), which asks before releasing it to a new program."
            : "Delete those lines from the file, then rotate each credential: anything that could read the file may already have it. To keep commands out of history, start them with a space (zsh: `setopt HIST_IGNORE_SPACE`; bash: `HISTCONTROL=ignorespace`), or load secrets with `frangerctl run`."
        func item(_ state: CredentialItem.State, _ detail: String, _ severity: Severity = .high) -> CredentialItem {
            CredentialItem(path: path, displayPath: tilde(path, home: home), tool: kind == .shellConfig ? "Shell startup" : "Shell history",
                           kind: kind, state: state, detail: detail, permissions: info.mode, severity: severity, fix: fix)
        }
        // Shell startup files are often symlinks into a dotfiles repo: follow them. History files aren't.
        if info.isSymlink && kind == .shellHistory { return item(.unknown, "Is a symbolic link; not followed.") }
        let read = readFollowingLinks(path, limit: maxHistoryBytes)
        guard let data = read.data else { return item(.unknown, "Couldn't be read: \(read.problem ?? "unknown reason").") }
        let hits = tokenHits(in: String(decoding: data, as: UTF8.self))
        guard !hits.lines.isEmpty else { return item(.clean, "No tokens or passwords recognised.") }
        let kinds = hits.counts.sorted { $0.value > $1.value }.map { "\($0.key) ×\($0.value)" }.joined(separator: ", ")
        let lines = hits.lines.prefix(8).map(String.init).joined(separator: ", ") + (hits.lines.count > 8 ? ", …" : "")
        return item(.plaintext, "\(kinds), on " + plural(hits.lines.count, "line") + ": \(lines).", hits.specific ? .high : .medium)
    }

    // MARK: SSH keys

    public enum SSHKeyProtection: Equatable, Sendable {
        case passphrase, none, hardware, unknown
    }

    /// Reads only the key's header: the cipher name (OpenSSH format) or the PEM encryption marker.
    public static func sshKeyProtection(_ text: String) -> (SSHKeyProtection, type: String)? {
        guard let begin = text.range(of: "-----BEGIN "), let end = text.range(of: "PRIVATE KEY-----", range: begin.upperBound..<text.endIndex)
        else { return nil }
        let label = text[begin.upperBound..<end.lowerBound].trimmingCharacters(in: .whitespaces)
        switch label {
        case "OPENSSH":
            let body = text[end.upperBound...].components(separatedBy: "-----END")[0]
                .components(separatedBy: .whitespacesAndNewlines).joined()
            guard let data = Data(base64Encoded: body) else { return (.unknown, "OpenSSH") }
            return parseOpenSSH(data) ?? (.unknown, "OpenSSH")
        case "ENCRYPTED": return (.passphrase, "PKCS#8")
        case "": return (.none, "PKCS#8")
        default:
            let type = label.replacingOccurrences(of: "EC", with: "ECDSA")
            return (text.contains("Proc-Type: 4,ENCRYPTED") ? .passphrase : .none, type)
        }
    }

    /// openssh-key-v1: magic, string ciphername, string kdfname, string kdfoptions, uint32 count, string publickey.
    static func parseOpenSSH(_ data: Data) -> (SSHKeyProtection, type: String)? {
        let bytes = [UInt8](data)
        let magic = Array("openssh-key-v1".utf8) + [0]
        guard bytes.count > magic.count, Array(bytes[0..<magic.count]) == magic else { return nil }
        var i = magic.count
        func u32() -> Int? {
            guard i + 4 <= bytes.count else { return nil }
            defer { i += 4 }
            return Int(bytes[i]) << 24 | Int(bytes[i + 1]) << 16 | Int(bytes[i + 2]) << 8 | Int(bytes[i + 3])
        }
        func string() -> [UInt8]? {
            guard let n = u32(), n >= 0, i + n <= bytes.count else { return nil }
            defer { i += n }
            return Array(bytes[i..<i + n])
        }
        guard let cipher = string(), string() != nil, string() != nil, u32() != nil, let pub = string() else { return nil }
        var type = "OpenSSH"
        if pub.count >= 4 {
            let n = Int(pub[0]) << 24 | Int(pub[1]) << 16 | Int(pub[2]) << 8 | Int(pub[3])
            if n > 0, 4 + n <= pub.count { type = String(decoding: pub[4..<4 + n], as: UTF8.self) }
        }
        if type.hasPrefix("sk-") { return (.hardware, type) }
        return (String(decoding: cipher, as: UTF8.self) == "none" ? .none : .passphrase, type)
    }

    static func sshKeys(home: String, only target: String? = nil, decoys: @autoclosure () -> Set<String> = Canaries.hiddenKeyPaths()) -> [CredentialItem] {
        let dir = home + "/.ssh"
        guard let names = try? FileManager.default.contentsOfDirectory(atPath: dir) else { return [] }
        let fix = "Add a passphrase with `ssh-keygen -p -f <key>` and store it in the Keychain with `ssh-add --apple-use-keychain <key>`. Better: a key that can't be copied at all, in the Secure Enclave (Secretive) or on a security key (`ssh-keygen -t ed25519-sk`). If the key may have been exposed, replace it everywhere it's authorised."
        var items: [CredentialItem] = []
        let decoys = decoys()
        for name in names.sorted() where !name.hasSuffix(".pub") && !["known_hosts", "known_hosts.old", "config", "authorized_keys"].contains(name) {
            let path = dir + "/" + name
            if let target, target != path { continue }
            if decoys.contains(path) { continue } // Franger's own decoy, listed under "Decoy credentials"
            guard let info = lstatInfo(path), info.isRegular, !info.isSymlink, info.size > 0, info.size < 64 << 10,
                  let data = FileManager.default.contents(atPath: path) else { continue }
            let text = String(decoding: data, as: UTF8.self)
            guard let header = sshKeyProtection(text) else { continue }
            let (protection, type) = header
            let state: CredentialItem.State, detail: String
            switch protection {
            case .passphrase: state = .passphrase; detail = "\(type) key, protected by a passphrase."
            case .hardware: state = .hardware; detail = "\(type) key: needs the physical security key to use."
            case .none: state = .plaintext; detail = "\(type) key with no passphrase: anything that copies the file can use it."
            case .unknown: state = .unknown; detail = "\(type) key; couldn't read its header."
            }
            items.append(CredentialItem(path: path, displayPath: tilde(path, home: home), tool: "SSH", kind: .sshKey, state: state,
                                        detail: detail + (info.mode & 0o077 != 0 ? " Readable by other users (mode \(String(info.mode, radix: 8)))." : ""),
                                        permissions: info.mode, severity: .high, fix: fix))
        }
        return items
    }

    // MARK: Findings

    public static func findings(from items: [CredentialItem]) -> [Finding] {
        items.compactMap { item in
            let limits = "Checks well-known locations only. Franger doesn't test whether a credential still works, and can't see copies made earlier."
            if item.state == .unknown {
                return Finding(rule: "credentials.unchecked", title: "Couldn't check a credential file", severity: .info,
                               confidence: .possible, category: .credentials, asset: item.displayPath,
                               evidence: "\(item.tool): \(item.detail)", why: "Franger couldn't confirm whether this file holds credentials.",
                               recommendation: "Check the file yourself.", limitations: limits, path: item.path)
            }
            guard item.state.isExposed else { return nil }
            let rule: String, title: String, why: String
            switch item.kind {
            case .tokenFile:
                rule = "credentials.plaintext-token"
                title = "\(item.tool) credential stored in plain text"
                why = "Any program running as you, including a malicious package install script, can read this file and use the credential from anywhere. This is the first thing infostealers collect."
            case .shellHistory:
                rule = "credentials.shell-history"
                title = "Secrets in shell history"
                why = "Shell history is plain text that infostealers routinely upload. Tokens typed on the command line stay there indefinitely."
            case .shellConfig:
                rule = "credentials.shell-config"
                title = "Secrets in a shell startup file"
                why = "Every program you start from a terminal inherits these variables, including package install scripts, and the file itself is plain text that stealers collect."
            case .sshKey:
                rule = "credentials.ssh-no-passphrase"
                title = "SSH key without a passphrase"
                why = "Without a passphrase, a copied key works straight away on every server and Git host that trusts it."
            }
            let severity = item.state == .temporary ? min(item.severity, .medium) : item.severity
            return Finding(rule: rule, title: title, severity: severity, confidence: .likely, category: .credentials,
                           asset: item.displayPath, evidence: item.detail, why: why, recommendation: item.fix,
                           limitations: limits, path: item.path)
        }
    }

    // MARK: Helpers

    struct FileInfo { let mode: Int; let size: Int; let isRegular: Bool; let isSymlink: Bool }

    static func lstatInfo(_ path: String) -> FileInfo? {
        var st = stat()
        guard lstat(path, &st) == 0 else { return nil }
        let type = st.st_mode & S_IFMT
        return FileInfo(mode: Int(st.st_mode & 0o7777), size: Int(st.st_size), isRegular: type == S_IFREG, isSymlink: type == S_IFLNK)
    }

    /// Reads a regular file, following symlinks, up to `limit` bytes. Refuses FIFOs and devices, which could block.
    static func readFollowingLinks(_ path: String, limit: Int) -> (data: Data?, truncated: Bool, problem: String?) {
        var st = stat()
        guard stat(path, &st) == 0 else { return (nil, false, "it's a broken link or can't be accessed") }
        guard st.st_mode & S_IFMT == S_IFREG else { return (nil, false, "it isn't a regular file") }
        guard let handle = FileHandle(forReadingAtPath: path) else { return (nil, false, "permission denied") }
        defer { try? handle.close() }
        guard let data = try? handle.read(upToCount: limit) else { return (nil, false, "reading failed") }
        return (data, Int(st.st_size) > limit, nil)
    }

    /// A path with ~ for the home folder, for display.
    public static func tildePath(_ path: String, home: String = defaultHome) -> String { tilde(path, home: home) }

    static func tilde(_ path: String, home: String) -> String {
        path.hasPrefix(home + "/") ? "~" + path.dropFirst(home.count) : path
    }

    static func plural(_ n: Int, _ word: String) -> String { "\(n) \(word)\(n == 1 ? "" : "s")" }
}
