import Foundation

/// Safe installs (PLAN §5.3): runs a package install with install scripts unable to read credentials or other
/// projects, write outside the project and caches, launch password prompts, or reach anything but a local proxy
/// that admits only the package registries.
public enum SafeInstall {
    public enum Manager: String, Sendable, CaseIterable {
        case npm, pnpm, yarn, bun, pip, uv, bundler

        public static func from(command: [String]) -> Manager? {
            // `npx`, `pip3`, `python -m pip`, `bundle`.
            for word in command.prefix(4) {
                switch (word as NSString).lastPathComponent {
                case "npm", "npx": return .npm
                case "pnpm", "pnpx": return .pnpm
                case "yarn": return .yarn
                case "bun", "bunx": return .bun
                case "pip", "pip3", "pipenv", "poetry": return .pip
                case "uv": return .uv
                case "bundle", "bundler", "gem": return .bundler
                default: continue
                }
            }
            return nil
        }

        var isNode: Bool { [.npm, .pnpm, .yarn, .bun].contains(self) }
        var isPython: Bool { self == .pip || self == .uv }

        /// The registries a plain install needs.
        var defaultHosts: [String] {
            switch self {
            case .npm, .pnpm, .bun: ["registry.npmjs.org"]
            case .yarn: ["registry.yarnpkg.com", "registry.npmjs.org", "repo.yarnpkg.com"]
            case .pip, .uv: ["pypi.org", "files.pythonhosted.org"]
            case .bundler: ["rubygems.org", "index.rubygems.org"]
            }
        }
    }

    /// A settings file's text: regular files only (following links), at most 1 MB.
    static func text(_ path: String, limit: Int) -> String? {
        CredentialInventory.readFollowingLinks(path, limit: limit).data.flatMap { String(data: $0, encoding: .utf8) }
    }

    // MARK: what the install may touch

    /// Under home, read-only: toolchains and version managers the install needs to run.
    static let toolchainReads = [
        ".nvm", ".volta", ".asdf", ".local/share/mise", ".config/mise", ".local/state/mise", ".fnm", ".bun", ".deno",
        ".pyenv", ".rbenv", ".rvm", ".local/bin", ".local/lib", ".local/share/uv", ".cargo/bin", ".rustup",
        ".tool-versions", ".node-version", ".nvmrc", ".python-version", ".ruby-version",
    ]
    /// Under home, readable and writable: download caches and native-build headers.
    static let cacheDirs = [
        ".npm", ".cache", "Library/Caches", "Library/pnpm", ".local/share/pnpm", ".pnpm-store", ".yarn/berry",
        ".node-gyp", ".bun/install/cache", ".gem/specs", ".bundle/cache",
    ]
    /// Per-user package-manager settings. They can hold a registry token; see `userConfig`.
    static func userConfigFiles(_ m: Manager) -> [String] {
        switch m {
        case .npm, .pnpm: [".npmrc"]
        case .yarn: [".yarnrc.yml", ".yarnrc", ".npmrc"]
        case .bun: [".bunfig.toml", ".npmrc"]
        case .pip, .uv: [".config/pip/pip.conf", "Library/Application Support/pip/pip.conf", ".pip/pip.conf", ".config/uv/uv.toml"]
        case .bundler: [".bundle/config", ".gemrc"]
        }
    }
    /// Run from inside the sandbox, these are how stealers prompt for or check passwords and reach the Keychain.
    static let blockedTools = ["/usr/bin/osascript", "/usr/bin/security", "/bin/launchctl", "/usr/bin/dscl", "/usr/sbin/screencapture",
                               "/usr/bin/sqlite3", "/usr/bin/ssh", "/usr/bin/scp", "/usr/bin/sftp", "/usr/bin/nc", "/usr/bin/xattr"]

    public struct Options: Sendable {
        public var home: String
        public var project: String
        public var manager: Manager
        public var proxyPort: UInt16
        public var allowUserConfig = false // read ~/.npmrc etc. even when it holds a token
        public var extraWrites: [String] = []
        public init(home: String, project: String, manager: Manager, proxyPort: UInt16) {
            self.home = home; self.project = project; self.manager = manager; self.proxyPort = proxyPort
        }
    }

    public struct UserConfig: Sendable, Equatable {
        public let path: String
        public let hasToken: Bool
    }

    /// The manager's per-user settings files, and whether each holds a credential.
    public static func userConfig(_ o: Options) -> [UserConfig] {
        userConfigFiles(o.manager).compactMap { rel in
            let path = (o.home as NSString).appendingPathComponent(rel)
            guard let text = text(path, limit: 1 << 20) else { return nil }
            return UserConfig(path: path, hasToken: containsCredential(text))
        }
    }

    static func containsCredential(_ text: String) -> Bool {
        let markers = ["_authtoken", "_auth", "_password", "npmauthtoken", "npmauthident", "token", "password", "bundle_", "username"]
        return text.split(whereSeparator: \.isNewline).contains { line in
            let l = line.lowercased().trimmingCharacters(in: .whitespaces)
            guard !l.hasPrefix("#"), !l.hasPrefix(";") else { return false }
            // pip index URLs carry credentials as https://user:pass@host
            if l.contains("://"), let at = l.firstIndex(of: "@"), l[..<at].contains(":"), l[l.index(after: l.range(of: "://")!.upperBound)...].contains("@") { return true }
            return markers.contains { l.contains($0) }
        }
    }

    /// Escapes a path for an SBPL string literal.
    static func lit(_ s: String) -> String {
        "\"" + s.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"") + "\""
    }

    /// Paths can reach the sandbox both as /tmp/x and /private/tmp/x, and through symlinks: list each spelling.
    static func spellings(_ p: String) -> [String] {
        var out = [p]
        let resolved = (p as NSString).resolvingSymlinksInPath
        if resolved != p { out.append(resolved) }
        for (short, long) in [("/tmp", "/private/tmp"), ("/var", "/private/var"), ("/etc", "/private/etc")] {
            for q in out where q == short || q.hasPrefix(short + "/") { out.append(long + q.dropFirst(short.count)) }
        }
        return Array(NSOrderedSet(array: out)) as? [String] ?? out
    }

    public static func profile(_ o: Options) -> String {
        let home = o.home, project = o.project
        func under(_ rel: String) -> String { (home as NSString).appendingPathComponent(rel) }
        func subpaths(_ paths: [String]) -> String { paths.flatMap(spellings).map { "(subpath \(lit($0)))" }.joined(separator: " ") }
        func literals(_ paths: [String]) -> String { paths.flatMap(spellings).map { "(literal \(lit($0)))" }.joined(separator: " ") }
        let configs = userConfig(o).filter { o.allowUserConfig || !$0.hasToken }.map(\.path)
        let readable = [project] + toolchainReads.map(under) + cacheDirs.map(under) + configs
        let writable = [project] + cacheDirs.map(under) + o.extraWrites
        // Rules are applied in order, later ones winning: broad denials first, then the exceptions. Home is denied
        // again after the temporary folders are allowed, in case it lives under one of them.
        return """
        (version 1)
        (allow default)
        ; Home, other volumes and Franger's own data: nothing readable except what an install needs.
        (deny file-read-data \(subpaths([home, "/Volumes", "/Users/Shared"])))
        (allow file-read-data \(subpaths(readable)))
        ; Writes: only the project, caches and temporary folders.
        (deny file-write*)
        (allow file-write* \(subpaths(["/private/tmp", "/private/var/folders", "/dev/fd"])) (literal "/dev/null") (literal "/dev/zero") (literal "/dev/dtracehelper") (regex #"^/dev/tty"))
        (deny file-write* \(subpaths([home, "/Volumes", "/Users/Shared"])))
        (allow file-write* \(subpaths(writable)))
        ; No password prompts, Keychain tools, persistence or raw network tools.
        (deny process-exec \(literals(blockedTools)))
        ; The Keychain services (a native module could ask them directly).
        (deny mach-lookup (global-name "com.apple.SecurityServer") (global-name "com.apple.securityd.xpc") (global-name "com.apple.secd"))
        ; Network: only Franger's registry proxy. No DNS, so nothing leaks through lookups.
        (deny network-outbound)
        (allow network-outbound (remote ip "localhost:\(o.proxyPort)"))
        (deny network-bind)
        """
    }

    /// Environment that sends every package manager through the proxy.
    public static func environment(base: [String: String], proxyPort: UInt16) -> [String: String] {
        var env = base
        let url = "http://127.0.0.1:\(proxyPort)"
        for k in ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy",
                  "npm_config_proxy", "npm_config_https_proxy", "YARN_HTTP_PROXY", "YARN_HTTPS_PROXY", "PIP_PROXY",
                  "BUNDLE_HTTP_PROXY"] { env[k] = url }
        for k in ["NO_PROXY", "no_proxy", "npm_config_noproxy"] { env.removeValue(forKey: k) }
        env["FRANGER_SAFE_INSTALL"] = "1"
        return env
    }

    // MARK: registries

    /// The registry hosts the proxy admits: the manager's defaults plus those configured for this project and user.
    public static func registryHosts(_ o: Options) -> [String] {
        var hosts = o.manager.defaultHosts
        func add(url: Substring) {
            let s = url.trimmingCharacters(in: CharacterSet(charactersIn: " \t\"'"))
            if let h = URL(string: s)?.host, !h.isEmpty { hosts.append(h.lowercased()) }
        }
        var files = userConfig(o).filter { o.allowUserConfig || !$0.hasToken }.map(\.path)
        files += [".npmrc", ".yarnrc.yml", ".yarnrc", "bunfig.toml", "pip.conf", "uv.toml", "pyproject.toml", "Gemfile", ".bundle/config"]
            .map { (o.project as NSString).appendingPathComponent($0) }
        for f in files {
            guard let text = text(f, limit: 1 << 20) else { continue }
            for line in text.split(whereSeparator: { $0.isNewline }) {
                let l = line.trimmingCharacters(in: .whitespaces)
                guard !l.hasPrefix("#"), !l.hasPrefix(";") else { continue }
                let lower = l.lowercased()
                if lower.hasPrefix("registry") || lower.contains(":registry") || lower.hasPrefix("npmregistryserver")
                    || lower.hasPrefix("index-url") || lower.hasPrefix("extra-index-url") || lower.hasPrefix("url")
                    || lower.hasPrefix("source ") || lower.hasPrefix("bundle_mirror") {
                    if let r = l.range(of: "http") { add(url: l[r.lowerBound...].prefix { !" \t\"',".contains($0) }) }
                }
            }
        }
        return Array(NSOrderedSet(array: hosts)) as? [String] ?? hosts
    }

    /// CONNECT targets the proxy may open: an allowed host (or its subdomain, for CDNs like *.yarnpkg.com is not
    /// assumed) on 443, or 80 when the registry is configured over http.
    public static func allows(host: String, port: Int, hosts: [String]) -> Bool {
        let h = host.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: "[]."))
        guard port == 443 || port == 80, !h.isEmpty else { return false }
        return hosts.contains(h)
    }

    // MARK: package-manager settings

    /// Settings that make installs safer for one project (PLAN §5.3): whether dependency install scripts run, and
    /// whether newly published versions are held back for a while (a release-age cooldown).
    /// `env` is the shell environment when known (the CLI passes its own); package managers read settings like
    /// npm_config_ignore_scripts from it. The app doesn't see the shell's environment, so it passes none.
    public static func settingsFindings(project: String, home: String, env: [String: String] = [:]) -> [Finding] {
        func envSetting(_ keys: String...) -> String? {
            for k in keys { if let v = env.first(where: { $0.key.lowercased() == k.lowercased() })?.value, !v.isEmpty { return v } }
            return nil
        }
        func read(_ rel: String, in dir: String) -> String? { text((dir as NSString).appendingPathComponent(rel), limit: 1 << 20) }
        func has(_ rel: String) -> Bool { FileManager.default.fileExists(atPath: (project as NSString).appendingPathComponent(rel)) }
        func setting(_ text: String?, _ key: String) -> String? {
            guard let text else { return nil }
            for line in text.split(whereSeparator: \.isNewline) {
                let l = line.trimmingCharacters(in: .whitespaces)
                guard !l.hasPrefix("#"), !l.hasPrefix(";") else { continue }
                for sep in ["=", ":"] {
                    let parts = l.split(separator: Character(sep), maxSplits: 1).map { $0.trimmingCharacters(in: .whitespaces) }
                    if parts.count == 2, parts[0].lowercased() == key.lowercased() {
                        return parts[1].trimmingCharacters(in: CharacterSet(charactersIn: "\"'"))
                    }
                }
            }
            return nil
        }
        let name = (project as NSString).lastPathComponent
        let npmrc = [read(".npmrc", in: project), read(".npmrc", in: home)]
        var out: [Finding] = []

        let manager: Manager? = has("pnpm-lock.yaml") ? .pnpm : has("yarn.lock") ? .yarn : (has("bun.lockb") || has("bun.lock")) ? .bun
            : has("package-lock.json") || has("package.json") ? .npm : nil
        guard let manager else { return [] }

        let scriptsOff: Bool
        let cooldown: String?
        switch manager {
        case .npm:
            scriptsOff = npmrc.contains { setting($0, "ignore-scripts") == "true" } || envSetting("npm_config_ignore_scripts") == "true"
            cooldown = npmrc.compactMap { setting($0, "min-release-age") ?? setting($0, "before") }.first
                ?? envSetting("npm_config_min_release_age", "npm_config_before")
        case .pnpm:
            // pnpm 10 runs no dependency build scripts unless they're listed in onlyBuiltDependencies.
            let ws = read("pnpm-workspace.yaml", in: project)
            scriptsOff = npmrc.contains { setting($0, "ignore-scripts") == "true" } || setting(ws, "onlyBuiltDependencies") != nil
                || read("package.json", in: project)?.contains("\"onlyBuiltDependencies\"") == true
                || envSetting("npm_config_ignore_scripts", "pnpm_config_ignore_scripts") == "true"
            cooldown = setting(ws, "minimumReleaseAge") ?? npmrc.compactMap { setting($0, "minimum-release-age") }.first
                ?? envSetting("pnpm_config_minimum_release_age", "npm_config_minimum_release_age")
        case .yarn:
            let y = [read(".yarnrc.yml", in: project), read(".yarnrc.yml", in: home)]
            scriptsOff = y.contains { setting($0, "enableScripts") == "false" } || npmrc.contains { setting($0, "ignore-scripts") == "true" }
                || envSetting("YARN_ENABLE_SCRIPTS") == "false" || envSetting("npm_config_ignore_scripts") == "true"
            cooldown = y.compactMap { setting($0, "npmMinimalAgeGate") }.first ?? envSetting("YARN_NPM_MINIMAL_AGE_GATE")
        case .bun:
            // Bun runs lifecycle scripts only for packages in trustedDependencies.
            scriptsOff = true
            let b = [read("bunfig.toml", in: project), read(".bunfig.toml", in: home)]
            cooldown = b.compactMap { setting($0, "minimumReleaseAge") }.first
        default:
            return []
        }

        if !scriptsOff {
            let how: String = switch manager {
            case .npm: "Add `ignore-scripts=true` to the project's .npmrc (or ~/.npmrc), and run the scripts you trust by hand. Or install with `frangerctl install -- npm install`."
            case .pnpm: "Upgrade to pnpm 10 or later, which runs only the build scripts listed in onlyBuiltDependencies."
            default: "Set `enableScripts: false` in .yarnrc.yml, and allow the packages that need a build step one by one."
            }
            out.append(Finding(rule: "install.scripts-enabled", title: "\(name): dependency install scripts run automatically",
                               severity: .low, confidence: .likely, category: .dependencies, asset: project,
                               evidence: "\(manager.rawValue) project with no setting that stops install scripts",
                               why: "A compromised dependency's install script runs as you the moment you install, before any of your code. Most npm infostealers arrive this way.",
                               recommendation: how,
                               limitations: env.isEmpty ? "Checks the project's and your own config files. Settings made in your shell's environment (npm_config_…) aren't visible here; `frangerctl install --check` sees them."
                                   : "Checks config files and this shell's environment, not command-line flags.",
                               path: project))
        }
        if cooldown == nil {
            let how: String = switch manager {
            case .pnpm: "Set `minimumReleaseAge: 1440` (minutes) in pnpm-workspace.yaml."
            case .yarn: "Set `npmMinimalAgeGate: \"3d\"` in .yarnrc.yml (Yarn 4)."
            case .bun: "Set `minimumReleaseAge = 259200` (seconds) under [install] in bunfig.toml."
            default: "Set `min-release-age` in .npmrc if your npm supports it (recent npm 11), or use pnpm or Yarn 4; otherwise pin exact versions and review lockfile updates."
            }
            out.append(Finding(rule: "install.no-cooldown", title: "\(name): new package versions install immediately",
                               severity: .info, confidence: .likely, category: .dependencies, asset: project,
                               evidence: "No release-age cooldown set for \(manager.rawValue)",
                               why: "Malicious versions are usually found and removed within a day or two. A cooldown keeps you on versions that have been public longer than that.",
                               recommendation: how, path: project))
        }
        return out
    }
}
