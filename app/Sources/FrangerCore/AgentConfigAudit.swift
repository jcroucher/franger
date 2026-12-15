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
        public let package: String?       // what npx / uvx / bunx / pipx fetch, as written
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

    static func readJSON(_ path: String) -> [String: Any]? {
        guard let data = CredentialInventory.readFollowingLinks(path, limit: maxBytes).data else { return nil }
        return try? JSONSerialization.jsonObject(with: data) as? [String: Any]
    }

    // MARK: Servers

    /// Package runners that download what they run: an unpinned package gets whatever was published last.
    static let runners: Set<String> = ["npx", "bunx", "pnpx", "uvx", "pipx", "dlx"]

    /// The package a runner fetches: the first argument that isn't an option.
    static func package(command: String, args: [String]) -> String? {
        guard runners.contains(command) else { return nil }
        var skipNext = false
        for a in args {
            if skipNext { skipNext = false; continue }
            if ["--package", "-p", "--from", "--with"].contains(a) { skipNext = true; continue }
            if a.hasPrefix("-") || a == "run" || a == "dlx" { continue }
            return a
        }
        return nil
    }

    /// Whether a package reference names an exact version (`pkg@1.2.3`, `pkg==1.2.3`).
    static func isPinned(_ p: String) -> Bool {
        if let r = p.range(of: "==") { return p[r.upperBound...].first?.isNumber == true }
        let atVersion = p.hasPrefix("@") ? p.dropFirst().split(separator: "@", maxSplits: 1).dropFirst().first
                                           : p.split(separator: "@", maxSplits: 1).dropFirst().first
        guard let v = atVersion else { return false }
        return v.first?.isNumber == true && !v.contains("^") && !v.contains("~") && !v.contains("*") && v != "latest"
    }

    static func literalSecrets(_ values: [String: Any]?, namesMatter: Bool) -> Int {
        (values ?? [:]).filter { key, value in
            guard let v = value as? String, !EnvParser.isPlaceholder(v), !v.hasPrefix("$"), !v.contains("${") else { return false }
            let named = !namesMatter || EnvParser.looksLikeSecretName(key) || key.lowercased() == "authorization"
            return named && (v.count >= 12 || !CredentialInventory.tokenHits(in: v).lines.isEmpty)
        }.count
    }

    static func serverList(in dict: [String: Any], agent: String, scope: String, file: String) -> [Server] {
        let raw = (dict["mcpServers"] as? [String: Any]) ?? (dict["servers"] as? [String: Any]) ?? (dict["mcp"] as? [String: Any])?["servers"] as? [String: Any] ?? [:]
        return raw.keys.sorted().compactMap { name in
            guard let s = raw[name] as? [String: Any] else { return nil }
            let cmd = (s["command"] as? String).map { ($0 as NSString).lastPathComponent }
            let args = (s["args"] as? [Any])?.compactMap { $0 as? String } ?? []
            let url = (s["url"] as? String) ?? (s["serverUrl"] as? String) ?? (s["httpUrl"] as? String)
            let secrets = literalSecrets(s["env"] as? [String: Any], namesMatter: true)
                + literalSecrets(s["headers"] as? [String: Any], namesMatter: false)
                + (url.map { u in u.contains("?") && !CredentialInventory.tokenHits(in: u).lines.isEmpty || u.lowercased().contains("key=") || u.lowercased().contains("token=") ? 1 : 0 } ?? 0)
            return Server(agent: agent, name: name, scope: scope, command: cmd, package: cmd.flatMap { package(command: $0, args: args) }.map(shownPackage),
                          url: url.map(remote), plainSecrets: secrets, file: file)
        }
    }

    /// A remote server as scheme and host only: the path or query of a server address often carries a key.
    static func remote(_ url: String) -> String {
        guard let c = URLComponents(string: url), let scheme = c.scheme, let host = c.host, !host.isEmpty else { return "[remote server]" }
        return scheme + "://" + host + (c.port.map { ":\($0)" } ?? "")
    }

    /// A package reference, unless it looks like it holds a key (a URL with a login, or a token).
    static func shownPackage(_ p: String) -> String {
        p.contains("://") || !CredentialInventory.tokenHits(in: p).lines.isEmpty ? "[package address not shown]" : p
    }

    /// Codex keeps servers in TOML: `[mcp_servers.NAME]` tables with `command`, `args` and an `env` table.
    static func codex(_ text: String, file: String) -> (servers: [Server], approval: String?, sandbox: String?) {
        var out: [Server] = [], approval: String?, sandbox: String?
        var current: String?, command: String?, args: [String] = [], env: [String: Any] = [:], inEnv = false
        func flush() {
            if let name = current {
                let cmd = command.map { ($0 as NSString).lastPathComponent }
                out.append(Server(agent: "Codex CLI", name: name, scope: "global", command: cmd, package: cmd.flatMap { package(command: $0, args: args) }.map(shownPackage),
                                  url: nil, plainSecrets: literalSecrets(env, namesMatter: true), file: file))
            }
            current = nil; command = nil; args = []; env = [:]; inEnv = false
        }
        func value(_ s: String) -> String { s.trimmingCharacters(in: .whitespaces).trimmingCharacters(in: CharacterSet(charactersIn: "\"'")) }
        for raw in text.split(whereSeparator: \.isNewline) {
            let t = raw.trimmingCharacters(in: .whitespaces)
            if t.hasPrefix("#") || t.isEmpty { continue }
            if t.hasPrefix("[") {
                let header = t.trimmingCharacters(in: CharacterSet(charactersIn: "[] "))
                if header.hasPrefix("mcp_servers.") {
                    let rest = String(header.dropFirst("mcp_servers.".count))
                    if rest.hasSuffix(".env"), current == String(rest.dropLast(4)) { inEnv = true; continue }
                    flush(); current = rest.trimmingCharacters(in: CharacterSet(charactersIn: "\""))
                } else { flush() }
                continue
            }
            guard let eq = t.firstIndex(of: "=") else { continue }
            let key = t[..<eq].trimmingCharacters(in: .whitespaces), v = String(t[t.index(after: eq)...])
            if current == nil {
                if key == "approval_policy" { approval = value(v) }
                if key == "sandbox_mode" { sandbox = value(v) }
                continue
            }
            if inEnv { env[key] = value(v); continue }
            switch key {
            case "command": command = value(v)
            case "args": args = v.trimmingCharacters(in: CharacterSet(charactersIn: " []")).split(separator: ",").map { value(String($0)) }
            case "env":
                // Inline table: env = { KEY = "value" }
                for pair in v.trimmingCharacters(in: CharacterSet(charactersIn: " {}")).split(separator: ",") {
                    let kv = pair.split(separator: "=", maxSplits: 1)
                    if kv.count == 2 { env[value(String(kv[0]))] = value(String(kv[1])) }
                }
            default: break
            }
        }
        flush()
        return (out, approval, sandbox)
    }

    // MARK: Gathering

    public static func inventory(home: String = CredentialInventory.defaultHome) -> (servers: [Server], permissions: [Permission], files: [String]) {
        var servers: [Server] = [], permissions: [Permission] = [], files: [String] = []
        for (rel, agent) in jsonFiles {
            let path = home + "/" + rel
            guard let root = readJSON(path) else { continue }
            files.append(path)
            servers += serverList(in: root, agent: agent, scope: "global", file: path)
            // Claude Code keeps per-project servers in ~/.claude.json under projects.<folder>.
            for (folder, value) in (root["projects"] as? [String: Any] ?? [:]).sorted(by: { $0.key < $1.key }) {
                if let p = value as? [String: Any] {
                    servers += serverList(in: p, agent: agent, scope: (folder as NSString).lastPathComponent, file: path)
                }
            }
            if agent == "Gemini CLI", let tools = root["tools"] as? [String: Any], tools["autoAccept"] as? Bool == true {
                permissions.append(Permission(agent: agent, setting: "tools.autoAccept", value: "true", file: path, severity: .medium,
                                              why: "Gemini CLI runs the tools it considers safe without asking."))
            }
        }
        for rel in claudeSettings {
            let path = home + "/" + rel
            guard let root = readJSON(path) else { continue }
            files.append(path)
            let perms = root["permissions"] as? [String: Any] ?? [:]
            if let mode = perms["defaultMode"] as? String, mode == "bypassPermissions" {
                permissions.append(Permission(agent: "Claude Code", setting: "permissions.defaultMode", value: mode, file: path, severity: .high,
                                              why: "Claude Code runs every command and edits every file without asking, in every project."))
            }
            let allow = (perms["allow"] as? [Any])?.compactMap { $0 as? String } ?? []
            if let broad = allow.first(where: { $0 == "Bash" || $0 == "Bash(*)" || $0 == "Bash(*:*)" }) {
                permissions.append(Permission(agent: "Claude Code", setting: "permissions.allow", value: broad, file: path, severity: .medium,
                                              why: "Claude Code may run any shell command without asking, including ones that read or send your credentials."))
            }
            if root["skipDangerousModePermissionPrompt"] as? Bool == true {
                permissions.append(Permission(agent: "Claude Code", setting: "skipDangerousModePermissionPrompt", value: "true", file: path, severity: .low,
                                              why: "Claude Code starts in its no-prompts mode without warning you first."))
            }
        }
        let codexPath = home + "/" + codexConfig
        if let data = CredentialInventory.readFollowingLinks(codexPath, limit: maxBytes).data {
            files.append(codexPath)
            let c = codex(String(decoding: data, as: UTF8.self), file: codexPath)
            servers += c.servers
            if c.approval == "never" {
                let full = c.sandbox == "danger-full-access"
                permissions.append(Permission(agent: "Codex CLI", setting: "approval_policy", value: "never" + (full ? ", sandbox_mode = danger-full-access" : ""),
                                              file: codexPath, severity: full ? .high : .medium,
                                              why: full ? "Codex runs every command without asking and without its sandbox: it can read and send anything you can."
                                                        : "Codex runs commands without asking (still inside its sandbox)."))
            }
        }
        return (servers, permissions, files)
    }

    // MARK: Section

    public static func run(home: String = CredentialInventory.defaultHome) -> AuditSection {
        let (servers, permissions, files) = inventory(home: home)
        var entries: [AuditEntry] = [], findings: [Finding] = []
        func show(_ s: String) -> String { DependencyScan.display(s, limit: 100) }
        func shortPath(_ p: String) -> String { CredentialInventory.tildePath(p, home: home) }
        for s in servers {
            var flags: [String] = []
            if s.plainSecrets > 0 { flags.append("\(s.plainSecrets) key\(s.plainSecrets == 1 ? "" : "s") in plain text") }
            if let p = s.package, !isPinned(p) { flags.append("fetches the latest version each start") }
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
            if let p = s.package, !isPinned(p) {
                findings.append(Finding(rule: "agents.mcp-unpinned", title: "MCP server runs the latest published code", severity: .medium,
                                        confidence: .confirmed, category: .dependencies, asset: asset,
                                        evidence: "Started with \(show(s.command ?? "")) \(show(p)), with no exact version.",
                                        why: "Each time the agent starts it, the runner downloads whatever was published last. If the package is taken over, the new code runs with the agent's access to your files and keys.",
                                        recommendation: "Pin an exact version, e.g. `\(show(p.split(separator: "@").first.map(String.init) ?? p))@1.2.3` (npx) or `pkg==1.2.3` (uvx), and update it on purpose.",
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
        let summary = files.isEmpty ? "No AI agent settings found."
            : CredentialInventory.plural(servers.count, "MCP server") + " across " + Set(servers.map(\.agent)).sorted().joined(separator: ", ").ifEmpty("no agents")
                + (permissions.isEmpty ? "" : "; " + CredentialInventory.plural(permissions.count, "no-prompts setting"))
        return AuditSection(key: "agents", title: "AI agent settings", symbol: "sparkles", summary: summary, entries: entries, findings: findings,
                            coverage: .partial("Settings in your home folder only. A project's own .mcp.json and agent instruction files are checked with Check a Folder Before Opening."))
    }
}

extension String {
    func ifEmpty(_ other: String) -> String { isEmpty ? other : self }
}
