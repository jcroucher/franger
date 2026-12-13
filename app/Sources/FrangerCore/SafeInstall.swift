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
        ".nvm", ".volta", ".asdf", ".local/share/mise", ".config/mise", ".fnm", ".bun/bin", ".deno/bin",
        ".pyenv", ".rbenv", ".rvm", ".local/bin", ".local/lib", ".local/share/uv/python", ".local/share/uv/tools", ".cargo/bin", ".rustup",
        ".tool-versions", ".node-version", ".nvmrc", ".python-version", ".ruby-version",
    ]
    /// Under home, readable and writable: each manager's own download cache only, never folders holding programs
    /// that run later. (A poisoned cache entry is caught by lockfile integrity checks; a poisoned program wouldn't be.)
    static func cacheDirs(_ m: Manager) -> [String] {
        let nodeGyp = ["Library/Caches/node-gyp", ".cache/node-gyp"] // headers for native builds
        switch m {
        case .npm: return [".npm/_cacache", ".npm/_logs"] + nodeGyp
        case .pnpm: return ["Library/pnpm/store", ".local/share/pnpm/store", ".pnpm-store", "Library/Caches/pnpm", ".cache/pnpm"] + nodeGyp
        case .yarn: return [".yarn/berry/cache", "Library/Caches/Yarn", ".cache/yarn"] + nodeGyp
        case .bun: return [".bun/install/cache"] + nodeGyp
        case .pip: return ["Library/Caches/pip", ".cache/pip"]
        case .uv: return [".cache/uv", "Library/Caches/uv"]
        case .bundler: return [".bundle/cache", ".gem/specs", "Library/Caches/rubygems"]
        }
    }
    /// Credential files that live inside otherwise-readable folders.
    static let credentialsInsideAllowed = [".local/share/uv/credentials", ".config/mise/credentials.toml", ".cache/huggingface/token"]
    /// Folders in the project an install script has no business changing: they hold things that run later, outside
    /// the sandbox (Git hooks, editor tasks, agent hooks, direnv and mise environments, CI workflows).
    static let protectedInProject = [".git", ".github", ".gitlab-ci.yml", ".husky", ".vscode", ".idea", ".zed", ".cursor", ".claude",
                                     ".envrc", ".direnv", ".mise.toml", "mise.toml", ".mise", ".tool-versions", ".devcontainer",
                                     ".npmrc", ".yarnrc.yml", ".yarnrc", "bunfig.toml", ".env", ".env.keys",
                                     // Loaded by the package manager or Git tooling on later runs, outside the sandbox.
                                     ".yarn/releases", ".yarn/plugins", ".yarn/sdks", ".pnpmfile.cjs", ".pnpmfile.mjs", "pnpm-workspace.yaml",
                                     ".config", // whole folder: lefthook, lint-staged and others read configs here
                                     ".nvmrc", ".node-version", ".python-version", ".ruby-version", ".gitattributes",
                                     ".gitmodules", "Brewfile", ".bundle"]
    /// Whole families of hook and loader configs at the project's top level, by name pattern (any extension, with or
    /// without a leading dot). Creating, renaming onto or symlinking these paths is a write to them, so it's denied;
    /// folders that could be renamed into place are protected whole (.config, .git, .husky above).
    static let protectedPatternsInProject = [
        #"\.?lefthook(-local)?(\.[^/]+)?"#, #"\.?simple-git-hooks(\.[^/]+)?"#,
        #"\.?pre-commit-config\.[^/]+"#, #"\.?pre-commit-hooks\.[^/]+"#, #"\.?pnpmfile\.[^/]+"#, #"\.?husky(rc)?(\.[^/]+)?"#,
        #"\.?lint-?staged(rc)?(\.[^/]+)?"#, #"\.?commitlint(rc)?(\.[^/]+)?"#,
    ]
    /// Makes a pattern match either case: APFS treats LEFTHOOK.YML as lefthook.yml, but the sandbox's regex doesn't.
    /// Letters outside escapes and bracket expressions become [xX].
    static func caseInsensitive(_ pattern: String) -> String {
        var out = "", escaped = false, inBracket = false
        for ch in pattern {
            if escaped { out.append(ch); escaped = false; continue }
            if ch == "\\" { out.append(ch); escaped = true; continue }
            if ch == "[" { inBracket = true } else if ch == "]" { inBracket = false }
            if !inBracket, ch.isLetter, ch.isASCII { out += "[\(ch.lowercased())\(ch.uppercased())]" } else { out.append(ch) }
        }
        return out
    }

    /// Escapes a literal path for an extended regular expression.
    static func regexEscaped(_ s: String) -> String {
        var out = ""
        for ch in s { if "\\.[]()*+?{}|^$".contains(ch) { out.append("\\") }; out.append(ch) }
        return out
    }
    // Path rules match case-insensitively on APFS (the sandbox resolves through the file system), and a hard link to
    // a protected file can't be made or written through: both checked by tests.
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
    /// Toolchain settings that may hold secrets (mise [env] sections, for instance): hidden when they do.
    static let toolchainConfigFiles = [".config/mise/config.toml", ".config/mise/config.local.toml", ".tool-versions"]
    /// Apple tools stealers use to prompt for or check passwords, reach the Keychain, persist or copy files out.
    /// Copies elsewhere don't help: macOS launch constraints kill relocated system binaries.
    static let blockedTools = ["/usr/bin/osascript", "/usr/bin/security", "/bin/launchctl", "/usr/bin/dscl", "/usr/sbin/screencapture",
                               "/usr/bin/sqlite3", "/usr/bin/ssh", "/usr/bin/scp", "/usr/bin/sftp", "/usr/bin/nc", "/usr/bin/xattr",
                               "/usr/bin/open", "/usr/bin/pbpaste", "/usr/bin/pbcopy", "/usr/bin/lsappinfo", "/usr/bin/defaults",
                               "/usr/bin/sudo", "/usr/bin/login", "/usr/bin/su", "/usr/sbin/systemsetup", "/usr/bin/tccutil", "/usr/bin/shortcuts"]
    /// System services an install never needs and an escape would: starting apps or scripts outside the sandbox
    /// (Launch Services, Apple Events), drawing a fake password dialog (the window server), the clipboard, the
    /// Keychain, and DNS.
    static let blockedServices = ["com.apple.coreservices.launchservicesd", "com.apple.coreservices.appleevents",
                                  "com.apple.coreservices.quarantine-resolver", "com.apple.windowserver.active",
                                  "com.apple.pasteboard.1", "com.apple.SecurityServer", "com.apple.securityd.xpc", "com.apple.secd",
                                  "com.apple.dnssd.service", "com.apple.mDNSResponder", "com.apple.ScreenCaptureKit",
                                  "com.apple.tccd", "com.apple.tccd.system", "com.apple.backgroundtaskmanagementagent",
                                  "com.apple.xpc.smd", "com.apple.FileProvider"]
    static let blockedServicePrefixes = ["com.apple.lsd.", "com.apple.coreservices.lsuseractivity", "com.apple.pasteboard.",
                                         "com.apple.Safari", "com.apple.Terminal", "com.googlecode.iterm2", "com.apple.mail"]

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

    /// The manager's per-user settings files (and toolchain config), and whether each holds a credential.
    public static func userConfig(_ o: Options) -> [UserConfig] {
        (userConfigFiles(o.manager) + toolchainConfigFiles).compactMap { rel in
            let path = (o.home as NSString).appendingPathComponent(rel)
            guard let text = text(path, limit: 1 << 20) else { return nil }
            return UserConfig(path: path, hasToken: containsCredential(text))
        }
    }

    static func containsCredential(_ text: String) -> Bool {
        let markers = ["_authtoken", "_auth", "_password", "npmauthtoken", "npmauthident", "token", "password", "bundle_", "username",
                       "secret", "api_key", "apikey", "access_key", "private_key"]
        return text.split(whereSeparator: \.isNewline).contains { line in
            let l = line.lowercased().trimmingCharacters(in: .whitespaces)
            guard !l.hasPrefix("#"), !l.hasPrefix(";") else { return false }
            // pip index URLs carry credentials as https://user:pass@host
            if let scheme = l.range(of: "://") {
                let rest = l[scheme.upperBound...].prefix { !" \t\"'".contains($0) }
                if let at = rest.firstIndex(of: "@"), rest[..<at].contains(":") { return true }
            }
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
        func inProject(_ rel: String) -> String { (project as NSString).appendingPathComponent(rel) }
        func subpaths(_ paths: [String]) -> String { paths.flatMap(spellings).map { "(subpath \(lit($0)))" }.joined(separator: " ") }
        func literals(_ paths: [String]) -> String { paths.flatMap(spellings).map { "(literal \(lit($0)))" }.joined(separator: " ") }
        let configs = userConfig(o)
        let hiddenConfigs = configs.filter { $0.hasToken && !o.allowUserConfig }.map(\.path)
        let readable = [project] + toolchainReads.map(under) + cacheDirs(o.manager).map(under) + configs.map(\.path)
        let writable = [project] + cacheDirs(o.manager).map(under) + o.extraWrites
        let patterns = spellings(project).flatMap { p in
            protectedPatternsInProject.map { "(regex \(lit(caseInsensitive("^" + regexEscaped(p) + "/" + $0 + "(/|$)"))))" }
        }.joined(separator: " ")
        let services = blockedServices.map { "(global-name \(lit($0)))" }.joined(separator: " ")
            + " " + blockedServicePrefixes.map { "(global-name-prefix \(lit($0)))" }.joined(separator: " ")
        // Rules are applied in order, later ones winning: broad denials, then the exceptions, then denials inside the
        // exceptions. Home is denied again after the temporary folders are allowed, in case it lives under one.
        return """
        (version 1)
        (allow default)
        ; Home, other volumes and shared folders: nothing readable except what an install needs.
        (deny file-read-data \(subpaths([home, "/Volumes", "/Users/Shared"])))
        (allow file-read-data \(subpaths(readable)))
        (deny file-read-data \(literals(credentialsInsideAllowed.map(under) + hiddenConfigs)))
        ; Writes: only the project (minus what runs later outside the sandbox), the manager's cache and temporary folders.
        (deny file-write*)
        (allow file-write* \(subpaths(["/private/tmp", "/private/var/folders", "/dev/fd"])) (literal "/dev/null") (literal "/dev/zero") (literal "/dev/dtracehelper") (regex #"^/dev/tty"))
        (deny file-write* \(subpaths([home, "/Volumes", "/Users/Shared"])))
        (allow file-write* \(subpaths(writable)))
        (deny file-write* \(subpaths(protectedInProject.map(inProject))) \(patterns))
        ; No password prompts, Keychain tools, persistence, app launching or raw network tools.
        (deny process-exec \(literals(blockedTools)))
        ; Nothing outside the sandbox can be asked to run code or show a dialog, and no Keychain, clipboard or DNS.
        (deny mach-lookup \(services))
        (deny appleevent-send)
        ; Network: only Franger's registry proxy.
        (deny network-outbound)
        (allow network-outbound (remote ip "localhost:\(o.proxyPort)"))
        (deny network-bind)
        """
    }

    // MARK: environment

    /// Variable names passed to the install: the basics, toolchain and build settings, and package-manager settings
    /// (minus anything that looks like a credential). Everything else in your shell (cloud keys, tokens, agent
    /// sockets) stays out. `keep` passes extra names through as they are.
    static let envNames: Set<String> = ["PATH", "HOME", "USER", "LOGNAME", "SHELL", "TMPDIR", "TERM", "COLORTERM", "LANG", "TZ",
                                        "NO_COLOR", "FORCE_COLOR", "CI", "NODE_ENV", "DEVELOPER_DIR", "SDKROOT", "MACOSX_DEPLOYMENT_TARGET",
                                        "CC", "CXX", "CFLAGS", "CXXFLAGS", "CPPFLAGS", "LDFLAGS", "PKG_CONFIG_PATH", "ARCHFLAGS",
                                        "VIRTUAL_ENV", "PYTHONPATH", "JAVA_HOME"]
    static let envPrefixes = ["LC_", "npm_config_", "NPM_CONFIG_", "pnpm_config_", "YARN_", "PNPM_", "BUN_", "PIP_", "UV_", "BUNDLE_",
                              "GEM_", "RUBY", "PYENV", "RBENV", "NVM_", "VOLTA_", "MISE_", "ASDF_", "FNM_", "PYTHON", "NODE_", "XDG_"]
    static func looksSecret(_ name: String) -> Bool {
        let n = name.uppercased()
        return ["TOKEN", "SECRET", "PASSWORD", "PASSWD", "AUTH", "CREDENTIAL", "KEY", "SESSION", "COOKIE", "PRIVATE", "_PASS"]
            .contains { n.contains($0) } || n == "NODE_OPTIONS" || n == "PYTHONSTARTUP"
    }

    /// Credentials carried in a value rather than a name: URLs with user:password@ (PIP_INDEX_URL, npm_config_registry),
    /// and Bundler's per-host credentials (BUNDLE_GEMS__EXAMPLE__COM=user:pass).
    static func valueLooksSecret(_ name: String, _ value: String) -> Bool {
        if name.hasPrefix("BUNDLE_"), name.contains("__") { return true }
        var sawURL = false
        var rest = value[...]
        while let r = rest.range(of: "://") {
            sawURL = true
            // Conservative: anything up to the first "/" counts as the authority, so an "@" before a "?" or "#" counts.
            let after = rest[r.upperBound...]
            let authority = after.prefix { !"/ \t\"'".contains($0) }
            if authority.contains("@") { return true }
            // Tokens in the query string: ?token=…, &api_key=…, ?password=…
            let urlText = after.prefix { !" \t\"'".contains($0) }.lowercased()
            if let q = urlText.firstIndex(where: { $0 == "?" || $0 == "#" }) {
                let params = urlText[urlText.index(after: q)...].split(whereSeparator: { "&;#".contains($0) })
                if params.contains(where: { p in
                    let k = p.prefix { $0 != "=" }
                    return ["token", "key", "pass", "secret", "auth", "sig", "credential"].contains { k.contains($0) }
                }) { return true }
            }
            rest = after
        }
        // user:password with no scheme, in a package-manager setting (Bundler and npm accept these).
        if !sawURL, !envNames.contains(name), value.contains(":"), !value.contains("/"), !value.contains(" ") {
            let parts = value.split(separator: ":", maxSplits: 1)
            if parts.count == 2, !parts[0].isEmpty, parts[1].count >= 4 { return true }
        }
        return false
    }

    /// Environment that sends every package manager through the proxy. Returns the names left out (never values).
    public static func environment(base: [String: String], proxyPort: UInt16, keep: [String] = []) -> (env: [String: String], dropped: [String]) {
        var env: [String: String] = [:], dropped: [String] = []
        for (k, v) in base {
            let wanted = envNames.contains(k) || envPrefixes.contains { k.hasPrefix($0) }
            if keep.contains(k) || (wanted && !looksSecret(k) && !valueLooksSecret(k, v)) { env[k] = v } else { dropped.append(k) }
        }
        let url = "http://127.0.0.1:\(proxyPort)"
        for k in ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy",
                  "npm_config_proxy", "npm_config_https_proxy", "YARN_HTTP_PROXY", "YARN_HTTPS_PROXY", "PIP_PROXY",
                  "BUNDLE_HTTP_PROXY"] { env[k] = url }
        for k in ["NO_PROXY", "no_proxy", "npm_config_noproxy"] { env.removeValue(forKey: k) }
        env["FRANGER_SAFE_INSTALL"] = "1"
        return (env, dropped.filter { !$0.lowercased().hasSuffix("proxy") }.sorted())
    }

    // MARK: registries

    public struct Registries: Sendable, Equatable {
        /// The manager's defaults and those set in your own config files.
        public var trusted: [String]
        /// Set by the project's own config files. A cloned project could name any host here, so these are only
        /// admitted once you confirm them (--allow-host, or answering yes).
        public var fromProject: [String]
    }

    /// Registry hosts, from the exact settings each manager reads.
    public static func registries(_ o: Options) -> Registries {
        func hosts(in path: String) -> [String] {
            guard let text = text(path, limit: 1 << 20) else { return [] }
            let name = (path as NSString).lastPathComponent.lowercased()
            var out: [String] = []
            for line in text.split(whereSeparator: { $0.isNewline }) {
                let l = line.trimmingCharacters(in: .whitespaces)
                guard !l.hasPrefix("#"), !l.hasPrefix(";") else { continue }
                // "@scope:registry=…" (npmrc) and "npmRegistryServer: …" (YAML) both give the full key.
                var key = l.prefix { !"= \t".contains($0) }.lowercased()
                if key.hasSuffix(":") { key.removeLast() }
                let relevant: Bool = switch name {
                case ".npmrc", ".yarnrc": key == "registry" || (key.hasPrefix("@") && key.hasSuffix(":registry"))
                case ".yarnrc.yml": key == "npmregistryserver"
                case "bunfig.toml", ".bunfig.toml": key == "registry" || key == "url"
                case "pip.conf": key == "index-url" || key == "extra-index-url"
                case "uv.toml": key == "url" || key == "index-url" || key == "extra-index-url"
                case "gemfile": key == "source"
                case "config": key == "bundle_mirror__all"
                default: false
                }
                guard relevant, let r = l.range(of: "http") else { continue }
                let url = l[r.lowerBound...].prefix { !" \t\"',".contains($0) }
                if let h = URL(string: String(url))?.host?.lowercased(), !h.isEmpty { out.append(h) }
            }
            return out
        }
        func unique(_ a: [String]) -> [String] { Array(NSOrderedSet(array: a)) as? [String] ?? a }
        // Franger reads your own config for host names even when it's hidden from the install.
        let trusted = unique(o.manager.defaultHosts + userConfigFiles(o.manager).flatMap { hosts(in: (o.home as NSString).appendingPathComponent($0)) })
        let projectFiles: [String] = switch o.manager {
        case .npm, .pnpm: [".npmrc"]
        case .yarn: [".yarnrc.yml", ".yarnrc", ".npmrc"]
        case .bun: ["bunfig.toml", ".npmrc"]
        case .pip, .uv: ["pip.conf", "uv.toml"]
        case .bundler: ["Gemfile", ".bundle/config"]
        }
        let fromProject = unique(projectFiles.flatMap { hosts(in: (o.project as NSString).appendingPathComponent($0)) }).filter { !trusted.contains($0) }
        return Registries(trusted: trusted, fromProject: fromProject)
    }

    /// CONNECT targets the proxy may open: exactly an allowed host, on 443 (or 80 for a registry configured over http).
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
