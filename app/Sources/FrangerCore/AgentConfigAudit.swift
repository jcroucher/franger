import Foundation

/// AI coding agents' settings in the home folder (PLAN track C, agent watch): the MCP servers each one starts and
/// the permission modes that let it act without asking. Reads config files only; never starts a server.
///
/// Shows server names, the program and the package it runs, never arguments, environment values or headers
/// (they're where keys end up); a stored key is counted, not shown.
public enum AgentConfigAudit {
    public struct Server: Sendable, Equatable {
        public let agent: String
        public let name: String
        public let scope: String          // "global", or the project it's configured for
        public let command: String?       // program file name only
        public let package: String?       // what npx / uvx / bunx / pipx fetch, as written (or a placeholder)
        public let pinned: Bool           // judged on the package as written, not as shown
        public let url: String?           // a remote server, without login or query
        public let plainSecrets: Int      // env values and headers holding a literal key
        public let file: String
    }

    public struct Permission: Sendable, Equatable {
        public let agent: String, setting: String, value: String, file: String, severity: Severity, why: String
    }

    static let maxBytes = 32 << 20

    /// Each file and the agent it belongs to. JSON files hold servers under "mcpServers" (or "servers", VS Code).
    static let jsonFiles: [(String, String)] = [
        (".claude.json", "Claude Code"), (".mcp.json", "Claude Code"),
        ("Library/Application Support/Claude/claude_desktop_config.json", "Claude desktop app"),
        (".cursor/mcp.json", "Cursor"), (".codeium/windsurf/mcp_config.json", "Windsurf"),
        ("Library/Application Support/Code/User/mcp.json", "VS Code"), ("Library/Application Support/Code/User/settings.json", "VS Code"),
        (".gemini/settings.json", "Gemini CLI"),
    ]
    static let claudeSettings = [".claude/settings.json", ".claude/settings.local.json"]
    static let codexConfig = ".codex/config.toml"

    enum Read { case missing, unreadable(String), data(Data) }

    /// A missing file is no settings; one that exists but can't be read in full is a gap, never "nothing found".
    static func read(_ path: String) -> Read {
        var st = stat()
        guard lstat(path, &st) == 0 else { return errno == ENOENT || errno == ENOTDIR ? .missing : .unreadable("can't be accessed") }
        let r = CredentialInventory.readFollowingLinks(path, limit: maxBytes)
        if let problem = r.problem { return .unreadable(problem) }
        guard let data = r.data, !r.truncated else { return .unreadable("too large to read") }
        return .data(data)
    }

    enum JSONRead { case success([String: Any]), failure(String) }

    static func readJSON(_ path: String) -> JSONRead? {
        switch read(path) {
        case .missing: return nil
        case .unreadable(let why): return .failure(why)
        case .data(let data):
            if let o = try? JSONSerialization.jsonObject(with: data) as? [String: Any] { return .success(o) }
            // VS Code and others allow comments and trailing commas (JSONC).
            if let o = try? JSONSerialization.jsonObject(with: Data(stripJSONC(String(decoding: data, as: UTF8.self)).utf8)) as? [String: Any] {
                return .success(o)
            }
            return .failure("isn't valid JSON")
        }
    }

    /// Removes // and /* */ comments and trailing commas outside strings.
    static func stripJSONC(_ text: String) -> String {
        var out: [Character] = [], chars = Array(text.replacingOccurrences(of: "\r\n", with: "\n").replacingOccurrences(of: "\r", with: "\n")), i = 0, inString = false
        while i < chars.count {
            let c = chars[i]
            if inString {
                out.append(c)
                if c == "\\", i + 1 < chars.count { out.append(chars[i + 1]); i += 2; continue }
                if c == "\"" { inString = false }
                i += 1; continue
            }
            if c == "\"" { inString = true; out.append(c); i += 1; continue }
            if c == "/", i + 1 < chars.count, chars[i + 1] == "/" {
                while i < chars.count, chars[i] != "\n" { i += 1 }
                continue
            }
            if c == "/", i + 1 < chars.count, chars[i + 1] == "*" {
                i += 2
                while i + 1 < chars.count, !(chars[i] == "*" && chars[i + 1] == "/") { i += 1 }
                i += 2; continue
            }
            if c == "}" || c == "]", let last = out.lastIndex(where: { !$0.isWhitespace }), out[last] == "," { out.remove(at: last) }
            out.append(c); i += 1
        }
        return String(out)
    }

    // MARK: Servers

    /// Package runners that download what they run: an unpinned package gets whatever was published last.
    static let runners: Set<String> = ["npx", "bunx", "pnpx", "uvx", "pipx", "dlx"]
    /// Runner options that take a value (the next argument), and ones that name the package itself.
    static let valueOptions: Set<String> = ["-c", "--call", "--registry", "--cache", "--userconfig", "--prefix", "-w", "--workspace",
                                            "--python", "--index", "--index-url", "--default-index", "--extra-index-url", "--find-links",
                                            "--env-file", "--with", "--with-editable", "--with-requirements", "--python-preference",
                                            "--pip-args", "--constraint", "--override", "--cwd", "--shell"]
    static let packageOptions: Set<String> = ["--package", "-p", "--from", "--spec"]
    /// Options known to take no value.
    static let flagOptions: Set<String> = ["-y", "--yes", "-q", "--quiet", "--silent", "--no-install", "--ignore-existing", "--offline",
                                           "--prefer-offline", "--isolated", "--no-cache", "--refresh", "-n", "--bun", "--force", "--verbose",
                                           "-v", "--no", "--shell-auto-fallback", "--no-progress"]

    /// The package a runner fetches. After an option it doesn't know, the next word may be that option's value, so it is
    /// still taken (and judged unpinned unless it is a clean exact version) but shown only if it reads as a package name.
    static func package(command: String, args: [String]) -> String? { packageRef(command: command, args: args)?.name }

    /// What a runner fetches: the package it runs (`name`) and every package it installs (`all`, which --with adds to).
    /// `unpinnable`: it also installs from a requirements file or a local folder, which no version pin covers.
    struct PackageRef { var name: String; var all: [String]; var afterUnknownOption: Bool; var unpinnable: Bool }

    static func packageRef(command: String, args: [String]) -> PackageRef? {
        guard runners.contains(command) else { return nil }
        var i = 0, unknown = false, named: [String] = [], extra: [String] = [], unpinnable = false, positional: String?
        func take(_ option: String, _ value: String) {
            if packageOptions.contains(option) { named.append(value) }
            else if option == "--with" { extra += value.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty } }
            else if option == "--with-requirements" || option == "--with-editable" { unpinnable = true }
        }
        while i < args.count {
            let a = args[i]
            if let eq = a.firstIndex(of: "="), a.hasPrefix("-") {
                take(String(a[..<eq]), String(a[a.index(after: eq)...]))
                i += 1; continue
            }
            if packageOptions.contains(a) || valueOptions.contains(a) {
                if i + 1 < args.count { take(a, args[i + 1]) }
                i += 2; continue
            }
            if a.hasPrefix("-") {
                if !flagOptions.contains(a) { unknown = true }
                i += 1; continue
            }
            if a == "run" || a == "dlx" || a == "exec" { i += 1; continue }
            positional = a
            break // the rest are the server's own arguments
        }
        // With a package option, the positional word is the command it provides; without one, it is the package.
        let main = named.first ?? positional
        guard let name = main else { return nil }
        let all = (named.isEmpty ? [name] : named) + extra
        return PackageRef(name: name, all: all, afterUnknownOption: unknown, unpinnable: unpinnable)
    }


    static var npmExact: Regex<AnyRegexOutput> { try! Regex(#"^(@[a-z0-9][a-z0-9._~-]*/)?[a-z0-9][a-z0-9._~-]*@\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$"#) }
    static var pyExact: Regex<AnyRegexOutput> { try! Regex(#"^[A-Za-z0-9][A-Za-z0-9._-]*(\[[A-Za-z0-9_,.-]+\])?==\d+(\.\d+)*((a|b|rc|\.post|\.dev)\d+)?$"#) }
    static var packageName: Regex<AnyRegexOutput> { try! Regex(#"^(@[a-z0-9][a-z0-9._~-]*/)?[A-Za-z0-9][A-Za-z0-9._~-]*(\[[A-Za-z0-9_,.-]+\])?((@|==|>=|~=)[A-Za-z0-9.^~*+_-]+)?$"#) }

    /// Whether a package reference names one exact version (`pkg@1.2.3`, `@s/pkg@1.2.3-beta.1`, `pkg==1.2.3`). Ranges, tags,
    /// wildcards and anything else count as unpinned.
    static func isPinned(_ p: String) -> Bool { p.wholeMatch(of: npmExact) != nil || p.wholeMatch(of: pyExact) != nil }

    static func literalSecrets(_ values: [String: Any]?, namesMatter: Bool) -> Int {
        (values ?? [:]).filter { key, value in
            guard let v = value as? String, !EnvParser.isPlaceholder(v), !v.hasPrefix("$"), !v.contains("${") else { return false }
            let named = !namesMatter || EnvParser.looksLikeSecretName(key) || key.lowercased() == "authorization"
            return named && (v.count >= 12 || !CredentialInventory.tokenHits(in: v).lines.isEmpty)
        }.count
    }

    static func urlHoldsKey(_ u: String) -> Bool {
        let l = u.lowercased()
        return !CredentialInventory.tokenHits(in: u).lines.isEmpty || l.contains("key=") || l.contains("token=") || l.contains("secret=")
            || GitConfigAudit.withoutLogin(u) != u
    }

    /// A command may hold its arguments in one string ("npx -y pkg --token x"): the program is the first word.
    static func split(command: String, args: [String]) -> (program: String, args: [String]) {
        let words = command.split(whereSeparator: \.isWhitespace).map(String.init)
        guard let first = words.first else { return ("", args) }
        return ((first as NSString).lastPathComponent, Array(words.dropFirst()) + args)
    }

    static func server(agent: String, name: String, scope: String, file: String, command: String?, args: [String],
                       env: [String: Any]?, headers: [String: Any]?, url: String?) -> Server {
        let (program, allArgs) = command.map { split(command: $0, args: args) } ?? ("", args)
        let secrets = literalSecrets(env, namesMatter: true) + literalSecrets(headers, namesMatter: false) + (url.map { urlHoldsKey($0) ? 1 : 0 } ?? 0)
        // A word after an option this doesn't know may be that option's value (a key, say), so it's never shown.
        let ref = packageRef(command: program, args: allArgs)
        return Server(agent: agent, name: name, scope: scope, command: program.isEmpty ? nil : shownProgram(program),
                      package: ref.map { $0.afterUnknownOption ? "[package not shown]" : shownPackage($0.name) },
                      pinned: ref.map { !$0.unpinnable && $0.all.allSatisfy(isPinned) } ?? true, url: url.map(remote), plainSecrets: secrets, file: file)
    }

    static func serverList(in dict: [String: Any], agent: String, scope: String, file: String) -> [Server] {
        let raw = (dict["mcpServers"] as? [String: Any]) ?? (dict["servers"] as? [String: Any]) ?? (dict["mcp"] as? [String: Any])?["servers"] as? [String: Any] ?? [:]
        return raw.keys.sorted().compactMap { name in
            guard let s = raw[name] as? [String: Any] else { return nil }
            return server(agent: agent, name: name, scope: scope, file: file, command: s["command"] as? String,
                          args: (s["args"] as? [Any])?.compactMap { $0 as? String } ?? [], env: s["env"] as? [String: Any],
                          headers: s["headers"] as? [String: Any], url: (s["url"] as? String) ?? (s["serverUrl"] as? String) ?? (s["httpUrl"] as? String))
        }
    }

    /// A remote server as scheme and host only: the path or query of a server address often carries a key.
    static func remote(_ url: String) -> String {
        guard let c = URLComponents(string: url), let scheme = c.scheme, let host = c.host, !host.isEmpty else { return "[remote server]" }
        return scheme + "://" + host + (c.port.map { ":\($0)" } ?? "")
    }

    /// A package reference, only if it reads as a package name (never an address, a path or a token).
    static func shownPackage(_ p: String) -> String {
        p.count <= 214 && p.wholeMatch(of: packageName) != nil && CredentialInventory.tokenHits(in: p).lines.isEmpty ? p : "[package not shown]"
    }

    static func shownProgram(_ p: String) -> String {
        p.count <= 64 && p.allSatisfy({ $0.isLetter || $0.isNumber || "._-+".contains($0) }) && CredentialInventory.tokenHits(in: p).lines.isEmpty
            ? p : "[program not shown]"
    }

    // MARK: Codex (TOML)

    enum TOMLValue { case string(String), array([String]), table([String: String]), other }

    /// Splits `a."b.c".d` into its key parts.
    static func keyPath(_ s: String) -> [String]? {
        var parts: [String] = [], cur = "", quote: Character?, i = s.startIndex
        while i < s.endIndex {
            let c = s[i]
            if let q = quote {
                if c == q { quote = nil } else if c == "\\", q == "\"", s.index(after: i) < s.endIndex { i = s.index(after: i); cur.append(s[i]) } else { cur.append(c) }
            } else if c == "\"" || c == "'" { quote = c }
            else if c == "." { parts.append(cur.trimmingCharacters(in: .whitespaces)); cur = "" }
            else { cur.append(c) }
            i = s.index(after: i)
        }
        guard quote == nil else { return nil }
        parts.append(cur.trimmingCharacters(in: .whitespaces))
        return parts.contains(where: \.isEmpty) ? nil : parts
    }

    /// Reads one TOML value: a string, an array of strings, or an inline table of strings (other values are skipped).
    /// nil when it can't be read: multi-line strings, unknown escapes, nesting past 16 levels, or no progress.
    static func tomlValue(_ text: Substring, depth: Int = 0) -> (TOMLValue, rest: Substring)? {
        guard depth < 16 else { return nil }
        let t = text.drop(while: { $0 == " " || $0 == "\t" || (depth > 0 && $0.isWhitespace) })
        guard let c = t.first else { return nil }
        if c == "\"" || c == "'" {
            if t.hasPrefix(String(repeating: String(c), count: 3)) { return nil } // multi-line strings aren't read
            var out = "", i = t.index(after: t.startIndex)
            while i < t.endIndex {
                let ch = t[i]
                if ch == c { return (.string(out), t[t.index(after: i)...]) }
                if ch.isNewline { return nil }
                if ch == "\\", c == "\"" {
                    i = t.index(after: i)
                    guard i < t.endIndex else { return nil }
                    switch t[i] {
                    case "n": out.append("\n")
                    case "t": out.append("\t")
                    case "r": out.append("\r")
                    case "b": out.append("\u{8}")
                    case "f": out.append("\u{c}")
                    case "\"", "\\": out.append(t[i])
                    case "u", "U":
                        let n = t[i] == "u" ? 4 : 8
                        guard let end = t.index(i, offsetBy: n + 1, limitedBy: t.endIndex),
                              let code = UInt32(t[t.index(after: i)..<end], radix: 16), let scalar = Unicode.Scalar(code) else { return nil }
                        out.unicodeScalars.append(scalar)
                        i = t.index(before: end)
                    default: return nil
                    }
                } else { out.append(ch) }
                i = t.index(after: i)
            }
            return nil
        }
        if c == "[" || c == "{" {
            var rest = t.dropFirst(), items: [String] = [], table: [String: String] = [:]
            let close: Character = c == "[" ? "]" : "}"
            while true {
                rest = rest.drop(while: { $0.isWhitespace || $0 == "," })
                while rest.first == "#" { rest = rest.drop(while: { !$0.isNewline }).drop(while: { $0.isWhitespace || $0 == "," }) }
                guard let f = rest.first else { return nil }
                if f == close { return (c == "[" ? .array(items) : .table(table), rest.dropFirst()) }
                let before = rest.startIndex
                if c == "{" {
                    guard let eq = rest.firstIndex(of: "="), let key = keyPath(String(rest[..<eq]))?.joined(separator: "."),
                          let (v, r) = tomlValue(rest[rest.index(after: eq)...], depth: depth + 1) else { return nil }
                    if case .string(let sv) = v { table[key] = sv }
                    rest = r
                } else {
                    guard let (v, r) = tomlValue(rest, depth: depth + 1) else { return nil }
                    if case .string(let sv) = v { items.append(sv) }
                    rest = r
                }
                guard rest.startIndex > before else { return nil }
            }
        }
        let end = t.firstIndex(where: { $0.isNewline || $0 == "#" || $0 == "," || $0 == "]" || $0 == "}" }) ?? t.endIndex
        guard end > t.startIndex else { return nil }
        return (.other, t[end...])
    }

    /// Codex keeps servers in TOML: `[mcp_servers.NAME]` tables (command, args, url, env, http_headers) and top-level
    /// `approval_policy` and `sandbox_mode`. `unreadable` lists settings it couldn't read, which are reported as gaps.
    static func codex(_ raw: String, file: String) -> (servers: [Server], approval: String?, sandbox: String?, unreadable: [String]) {
        // "\r\n" is one Character in Swift: compare against plain "\n" only after normalising.
        let text = raw.replacingOccurrences(of: "\r\n", with: "\n").replacingOccurrences(of: "\r", with: "\n")
        struct Pending { var command: String?; var args: [String] = []; var env: [String: String] = [:]; var headers: [String: String] = [:]; var url: String? }
        var servers: [String: Pending] = [:], order: [String] = []
        var approval: String?, sandbox: String?, unreadable: [String] = []
        var table: [String] = []
        func pending(_ name: String) -> Pending { servers[name] ?? Pending() }
        func set(_ path: [String], _ v: TOMLValue) {
            // path is the full key: [mcp_servers, NAME, key...] or a top-level key.
            if path == ["approval_policy"] {
                if case .string(let s) = v, ["untrusted", "on-failure", "on-request", "never"].contains(s) { approval = s } else { unreadable.append("approval_policy") }
            }
            if path == ["sandbox_mode"] {
                if case .string(let s) = v, ["read-only", "workspace-write", "danger-full-access"].contains(s) { sandbox = s } else { unreadable.append("sandbox_mode") }
            }
            guard path.first == "mcp_servers" else { return }
            // A whole server (or all of them) as one inline table isn't read: say so rather than miss it.
            guard path.count >= 3 else { unreadable.append(path.joined(separator: ".")); return }
            let name = path[1]
            if servers[name] == nil { order.append(name) }
            var p = pending(name)
            switch (Array(path.dropFirst(2)), v) {
            case (["command"], .string(let s)): p.command = s
            case (["url"], .string(let s)): p.url = s
            case (["args"], .array(let a)): p.args = a
            case (["env"], .table(let t)): p.env.merge(t) { $1 }
            case (["http_headers"], .table(let t)): p.headers.merge(t) { $1 }
            case (let k, .string(let s)) where k.count == 2 && k[0] == "env": p.env[k[1]] = s
            case (let k, .string(let s)) where k.count == 2 && k[0] == "http_headers": p.headers[k[1]] = s
            default: break
            }
            servers[name] = p
        }
        var rest = Substring(text)
        while !rest.isEmpty {
            rest = rest.drop(while: \.isWhitespace)
            guard let c = rest.first else { break }
            if c == "#" { rest = rest.drop(while: { $0 != "\n" }); continue }
            let lineEnd = rest.firstIndex(of: "\n") ?? rest.endIndex
            if c == "[" {
                let line = rest[..<lineEnd]
                let isArray = line.hasPrefix("[[")
                let inner = line.dropFirst(isArray ? 2 : 1)
                // The header ends at the first ] outside quotes.
                var q: Character?, close: Substring.Index?
                for i in inner.indices { let ch = inner[i]; if let qq = q { if ch == qq { q = nil } } else if ch == "\"" || ch == "'" { q = ch } else if ch == "]" { close = i; break } }
                if let close, let path = keyPath(String(inner[..<close])) {
                    table = isArray ? ["(array)"] : path
                    if path.count == 2, path[0] == "mcp_servers", servers[path[1]] == nil { servers[path[1]] = Pending(); order.append(path[1]) }
                } else { table = ["(unreadable)"]; unreadable.append("a table header") }
                rest = rest[lineEnd...]
                continue
            }
            guard let eq = rest[..<lineEnd].firstIndex(of: "="), let key = keyPath(String(rest[..<eq])) else {
                rest = rest[lineEnd...]; continue
            }
            guard let (v, after) = tomlValue(rest[rest.index(after: eq)...]) else {
                let full = table + key
                if full.first == "mcp_servers" || full == ["approval_policy"] || full == ["sandbox_mode"] { unreadable.append(full.joined(separator: ".")) }
                rest = rest[lineEnd...]; continue
            }
            set(table + key, v)
            rest = after.drop(while: { $0 != "\n" })
        }
        let list = order.map { name -> Server in
            let p = servers[name] ?? Pending()
            return server(agent: "Codex CLI", name: name, scope: "global", file: file, command: p.command, args: p.args, env: p.env,
                          headers: p.headers, url: p.url)
        }
        return (list, approval, sandbox, unreadable)
    }

    // MARK: Gathering

    public struct Inventory {
        public var servers: [Server] = [], permissions: [Permission] = [], files: [String] = []
        /// Files that exist but couldn't be read in full, with the agent and why: their absence of findings proves nothing.
        public var unreadable: [(file: String, agent: String, why: String)] = []
    }

    public static func inventory(home: String = CredentialInventory.defaultHome) -> Inventory {
        var inv = Inventory()
        for (rel, agent) in jsonFiles {
            let path = home + "/" + rel
            guard let result = readJSON(path) else { continue }
            guard case .success(let root) = result else {
                if case .failure(let why) = result { inv.unreadable.append((path, agent, why)) }
                continue
            }
            inv.files.append(path)
            inv.servers += serverList(in: root, agent: agent, scope: "global", file: path)
            // Claude Code keeps per-project servers in ~/.claude.json under projects.<folder>.
            for (folder, value) in (root["projects"] as? [String: Any] ?? [:]).sorted(by: { $0.key < $1.key }) {
                if let p = value as? [String: Any] {
                    inv.servers += serverList(in: p, agent: agent, scope: (folder as NSString).lastPathComponent, file: path)
                }
            }
            if agent == "Gemini CLI", let tools = root["tools"] as? [String: Any], tools["autoAccept"] as? Bool == true {
                inv.permissions.append(Permission(agent: agent, setting: "tools.autoAccept", value: "true", file: path, severity: .medium,
                                                  why: "Gemini CLI runs the tools it considers safe without asking."))
            }
        }
        for rel in claudeSettings {
            let path = home + "/" + rel
            guard let result = readJSON(path) else { continue }
            guard case .success(let root) = result else {
                if case .failure(let why) = result { inv.unreadable.append((path, "Claude Code", why)) }
                continue
            }
            inv.files.append(path)
            let perms = root["permissions"] as? [String: Any] ?? [:]
            if let mode = perms["defaultMode"] as? String, mode == "bypassPermissions" {
                inv.permissions.append(Permission(agent: "Claude Code", setting: "permissions.defaultMode", value: mode, file: path, severity: .high,
                                                  why: "Claude Code runs every command and edits every file without asking, in every project."))
            }
            let allow = (perms["allow"] as? [Any])?.compactMap { $0 as? String } ?? []
            if let broad = allow.first(where: { $0 == "Bash" || $0 == "Bash(*)" || $0 == "Bash(*:*)" }) {
                inv.permissions.append(Permission(agent: "Claude Code", setting: "permissions.allow", value: broad, file: path, severity: .medium,
                                                  why: "Claude Code may run any shell command without asking, including ones that read or send your credentials."))
            }
            if root["skipDangerousModePermissionPrompt"] as? Bool == true {
                inv.permissions.append(Permission(agent: "Claude Code", setting: "skipDangerousModePermissionPrompt", value: "true", file: path, severity: .low,
                                                  why: "Claude Code starts in its no-prompts mode without warning you first."))
            }
        }
        let codexPath = home + "/" + codexConfig
        switch read(codexPath) {
        case .missing: break
        case .unreadable(let why): inv.unreadable.append((codexPath, "Codex CLI", why))
        case .data(let data):
            inv.files.append(codexPath)
            let c = codex(String(decoding: data, as: UTF8.self), file: codexPath)
            inv.servers += c.servers
            if !c.unreadable.isEmpty {
                inv.unreadable.append((codexPath, "Codex CLI", "couldn't read " + Array(Set(c.unreadable)).sorted().prefix(3).map { DependencyScan.display($0, limit: 60) }.joined(separator: ", ")))
            }
            if c.approval == "never" {
                let full = c.sandbox == "danger-full-access"
                inv.permissions.append(Permission(agent: "Codex CLI", setting: "approval_policy", value: "never" + (full ? ", sandbox_mode = danger-full-access" : ""),
                                                  file: codexPath, severity: full ? .high : .medium,
                                                  why: full ? "Codex runs every command without asking and without its sandbox: it can read and send anything you can."
                                                            : "Codex runs commands without asking (still inside its sandbox)."))
            }
        }
        return inv
    }

    // MARK: Section

    public static func run(home: String = CredentialInventory.defaultHome) -> AuditSection {
        let inv = inventory(home: home)
        let (servers, permissions, files) = (inv.servers, inv.permissions, inv.files)
        var entries: [AuditEntry] = [], findings: [Finding] = []
        func show(_ s: String) -> String { DependencyScan.display(s, limit: 100) }
        func shortPath(_ p: String) -> String { CredentialInventory.tildePath(p, home: home) }
        for s in servers {
            var flags: [String] = []
            if s.plainSecrets > 0 { flags.append("\(s.plainSecrets) key\(s.plainSecrets == 1 ? "" : "s") in plain text") }
            if s.package != nil, !s.pinned { flags.append("fetches the latest version each start") }
            if let u = s.url, u.lowercased().hasPrefix("http://"), !(u.contains("://localhost") || u.contains("://127.0.0.1")) { flags.append("unencrypted connection") }
            let what = s.url.map(show) ?? [s.command, s.package].compactMap { $0 }.map(show).joined(separator: " ")
            let id = "agents.\(s.agent).\(s.scope).\(s.name)"
            entries.append(AuditEntry(id: id, title: show(s.name), detail: s.agent + (s.scope == "global" ? "" : " · " + show(s.scope)) + " · " + what,
                                      tag: "MCP server", flags: flags, state: flags.isEmpty ? "present" : flags.joined(separator: "; ") + " · " + what))
            let asset = "\(show(s.name)) (\(s.agent)\(s.scope == "global" ? "" : ", " + show(s.scope)))"
            if s.plainSecrets > 0 {
                findings.append(Finding(rule: "agents.mcp-plain-key", title: "API key stored in plain text in an MCP config", severity: .high,
                                        confidence: .likely, category: .credentials, asset: asset,
                                        evidence: "\(s.plainSecrets) value\(s.plainSecrets == 1 ? "" : "s") in its env, headers or address look like a key (not shown). In \(shortPath(s.file)).",
                                        why: "Agent config files are plain text that stealers know to collect, and they're often copied into dotfile repos. Anything the agent runs can read them too.",
                                        recommendation: "Load the key from the environment instead (`\"env\": { \"API_KEY\": \"${API_KEY}\" }` where the agent supports it), or from Franger with `frangerctl run`. Then rotate the key.",
                                        path: s.file))
            }
            if let p = s.package, !s.pinned {
                findings.append(Finding(rule: "agents.mcp-unpinned", title: "MCP server runs the latest published code", severity: .medium,
                                        confidence: .confirmed, category: .dependencies, asset: asset,
                                        evidence: "Started with \(show(s.command ?? "")) \(show(p)), with no exact version.",
                                        why: "Each time the agent starts it, the runner downloads whatever was published last. If the package is taken over, the new code runs with the agent's access to your files and keys.",
                                        recommendation: "Pin an exact version, e.g. `pkg@1.2.3` (npx) or `pkg==1.2.3` (uvx), and update it on purpose.",
                                        path: s.file))
            }
        }
        for p in permissions {
            entries.append(AuditEntry(id: "agents.permission.\(p.agent).\(p.setting)", title: p.agent + ": " + p.setting, detail: p.value,
                                      tag: "Permissions", flags: ["acts without asking"], state: p.value))
            findings.append(Finding(rule: "agents.no-prompts", title: "\(p.agent) acts without asking", severity: p.severity, confidence: .confirmed,
                                    category: .system, asset: "\(p.agent) \(p.setting)", evidence: "\(p.setting) = \(p.value) in \(shortPath(p.file)).",
                                    why: p.why + " A prompt injection in a repository, web page or MCP tool result can then act straight away.",
                                    recommendation: "Allow specific commands instead, and use the no-prompts mode only in a container or VM with no credentials in it.",
                                    path: p.file))
        }
        for u in inv.unreadable {
            entries.append(AuditEntry(id: "agents.unreadable.\(u.agent)", title: u.agent + " settings", detail: shortPath(u.file) + ": " + u.why,
                                      tag: "Couldn't check", flags: ["couldn't read"], state: "unreadable"))
        }
        let summary = files.isEmpty && inv.unreadable.isEmpty ? "No AI agent settings found."
            : CredentialInventory.plural(servers.count, "MCP server") + " across " + Set(servers.map(\.agent)).sorted().joined(separator: ", ").ifEmpty("no agents")
                + (permissions.isEmpty ? "" : "; " + CredentialInventory.plural(permissions.count, "no-prompts setting"))
        return AuditSection(key: "agents", title: "AI agent settings", symbol: "sparkles", summary: summary, entries: entries, findings: findings,
                            coverage: .partial(inv.unreadable.isEmpty
                                ? "Settings in your home folder only. A project's own .mcp.json and agent instruction files are checked with Check a Folder Before Opening."
                                : "Couldn't read " + inv.unreadable.map { shortPath($0.file) }.joined(separator: ", ") + "."),
                            // Findings from a file that couldn't be read aren't resolved, only unchecked.
                            uncheckedRules: inv.unreadable.isEmpty ? [] : ["agents.mcp-plain-key", "agents.mcp-unpinned", "agents.no-prompts"],
                            uncheckedEntryPrefixes: inv.unreadable.flatMap { ["agents.\($0.agent).", "agents.permission.\($0.agent)."] })
    }
}

extension String {
    func ifEmpty(_ other: String) -> String { isEmpty ? other : self }
}
