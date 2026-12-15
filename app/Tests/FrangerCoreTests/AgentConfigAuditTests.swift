import Foundation
import Testing
@testable import FrangerCore

/// AI agent settings, read from a synthetic home folder only. The keys below are made up.
@Suite struct AgentConfigAuditTests {
    func home() throws -> String {
        let d = FileManager.default.temporaryDirectory.appendingPathComponent("frac-\(UUID().uuidString.prefix(8))").path
        for sub in ["/.claude", "/.cursor", "/.codex"] {
            try FileManager.default.createDirectory(atPath: d + sub, withIntermediateDirectories: true)
        }
        return d
    }
    func write(_ text: String, _ path: String) throws { try text.write(toFile: path, atomically: true, encoding: .utf8) }

    @Test func packagesAndPins() {
        #expect(AgentConfigAudit.package(command: "npx", args: ["-y", "@modelcontextprotocol/server-github"]) == "@modelcontextprotocol/server-github")
        #expect(AgentConfigAudit.package(command: "uvx", args: ["--from", "x", "mcp-server-git"]) == "x")
        #expect(AgentConfigAudit.package(command: "node", args: ["server.js"]) == nil)
        #expect(AgentConfigAudit.isPinned("@scope/pkg@1.2.3") && AgentConfigAudit.isPinned("pkg@0.4.0") && AgentConfigAudit.isPinned("pkg==1.0"))
        #expect(!AgentConfigAudit.isPinned("@scope/pkg") && !AgentConfigAudit.isPinned("pkg@latest") && !AgentConfigAudit.isPinned("pkg@^1.2.0"))
        #expect(AgentConfigAudit.remote("https://user:pw@mcp.example.com:8443/sse/abc123?key=zzz") == "https://mcp.example.com:8443")
    }

    @Test func flagsRiskySettingsWithoutShowingKeys() throws {
        let h = try home()
        try write("""
        {"mcpServers": {
          "github": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-github"],
                     "env": {"GITHUB_PERSONAL_ACCESS_TOKEN": "fakeTokenValue0123456789abcdef"}},
          "pinned": {"command": "npx", "args": ["-y", "safe-server@1.0.0"], "env": {"API_KEY": "${API_KEY}"}},
          "remote": {"type": "http", "url": "https://mcp.example.com/u/secretpathpart", "headers": {"Authorization": "Bearer fakeBearerValue123456"}}
        },
         "projects": {"/Users/x/Projects/shop": {"mcpServers": {"db": {"command": "/usr/local/bin/db-mcp"}}}}}
        """, h + "/.claude.json")
        try write(#"{"permissions": {"defaultMode": "bypassPermissions", "allow": ["Bash"]}}"#, h + "/.claude/settings.json")
        try write("""
        approval_policy = "never"
        sandbox_mode = "danger-full-access"
        [mcp_servers.docs]
        command = "npx"
        args = ["-y", "docs-mcp"]
        [mcp_servers.docs.env]
        DOCS_API_KEY = "fakeDocsKeyValue98765"
        """, h + "/.codex/config.toml")
        let s = AgentConfigAudit.run(home: h)
        let rules = s.findings.map(\.rule)
        #expect(rules.filter { $0 == "agents.mcp-plain-key" }.count == 3)   // github, remote, codex docs
        #expect(rules.filter { $0 == "agents.mcp-unpinned" }.count == 2)    // github, docs
        #expect(s.findings.filter { $0.rule == "agents.no-prompts" }.map(\.severity).sorted() == [.medium, .high, .high].sorted())
        #expect(s.entries.contains { $0.id == "agents.Claude Code.shop.db" })
        #expect(!s.entries.contains { $0.id.contains("pinned") && !$0.flags.isEmpty })
        let all = (s.findings.map { $0.asset + $0.evidence + $0.recommendation } + s.entries.map { $0.title + $0.detail + ($0.state ?? "") }
                   + [s.summary]).joined()
        for secret in ["fakeTokenValue", "fakeBearerValue", "fakeDocsKey", "secretpathpart"] { #expect(!all.contains(secret)) }
    }

    @Test func strictPinsAndHiddenArguments() throws {
        for p in ["pkg@1.2", "pkg@1.2.3 || 2", "pkg@>=1.2.3", "pkg==1.*", "pkg==1.0,<2", "pkg@1.2.3x", "pkg"] { #expect(!AgentConfigAudit.isPinned(p), "\(p)") }
        for p in ["pkg@1.2.3", "@s/p@1.2.3-beta.1", "p==1.2.3", "p[cli]==2.0"] { #expect(AgentConfigAudit.isPinned(p), "\(p)") }
        let h = try home()
        try write("""
        {"mcpServers": {
          "oneString": {"command": "npx -y pkg-in-string@1.0.0 --token fakeOneStringValue123"},
          "unknownOpt": {"command": "npx", "args": ["--fake-option", "fakeOptionValue123", "real-pkg"]}
        }}
        """, h + "/.cursor/mcp.json")
        let s = AgentConfigAudit.run(home: h)
        let one = s.entries.first { $0.id.hasSuffix(".oneString") }
        #expect(one?.detail.contains("npx pkg-in-string@1.0.0") == true && one?.flags.isEmpty == true)
        let unknown = s.entries.first { $0.id.hasSuffix(".unknownOpt") }
        #expect(unknown?.detail.contains("[package not shown]") == true && unknown?.flags.contains("fetches the latest version each start") == true)
        let all = (s.findings.map { $0.asset + $0.evidence } + s.entries.map { $0.detail + ($0.state ?? "") }).joined()
        #expect(!all.contains("fakeOneString") && !all.contains("fakeOptionValue"))
    }

    @Test func readsTOMLAndJSONCCarefully() throws {
        let h = try home()
        try write("""
        approval_policy = "never" # trailing comment
        sandbox_mode = 'danger-full-access'
        [mcp_servers."docs.v2"]  # header comment
        command = "uvx"
        args = [
          "--from", # the package
          "docs-mcp==1.4.0",
          "docs-mcp",
        ]
        env = { DOCS_API_KEY = "fakeTomlKeyValue12345", HOME_DIR = "x" }
        [mcp_servers.remote]
        url = "https://mcp.example.com/fakepathtoken/x"
        [mcp_servers.remote.http_headers]
        Authorization = "Bearer fakeHeaderValue12345"
        """, h + "/.codex/config.toml")
        try FileManager.default.createDirectory(atPath: h + "/Library/Application Support/Code/User", withIntermediateDirectories: true)
        try write("""
        {
          // VS Code allows comments
          "servers": { "gh": { "command": "npx", "args": ["-y", "@x/gh-mcp@2.0.0",], }, /* block */ },
        }
        """, h + "/Library/Application Support/Code/User/mcp.json")
        let s = AgentConfigAudit.run(home: h)
        #expect(s.findings.contains { $0.rule == "agents.no-prompts" && $0.severity == .high })
        let docs = s.entries.first { $0.id == "agents.Codex CLI.global.docs.v2" }
        #expect(docs?.detail.contains("uvx docs-mcp==1.4.0") == true && docs?.flags == ["1 key in plain text"])
        #expect(s.entries.first { $0.id == "agents.Codex CLI.global.remote" }?.flags == ["1 key in plain text"])
        #expect(s.entries.contains { $0.id == "agents.VS Code.global.gh" && $0.flags.isEmpty })
        #expect(s.uncheckedRules.isEmpty)
        let all = (s.findings.map { $0.asset + $0.evidence } + s.entries.map { $0.detail + ($0.state ?? "") }).joined()
        for secret in ["fakeTomlKey", "fakepathtoken", "fakeHeaderValue"] { #expect(!all.contains(secret)) }
    }

    @Test func unreadableSettingsAreGapsNotClean() throws {
        let h = try home()
        try write("{ not json", h + "/.claude/settings.json")
        try write("approval_policy = [unterminated\n", h + "/.codex/config.toml")
        let s = AgentConfigAudit.run(home: h)
        #expect(s.summary != "No AI agent settings found.")
        #expect(s.entries.filter { $0.tag == "Couldn't check" }.count == 2)
        #expect(s.uncheckedRules.contains("agents.no-prompts"))
        #expect(s.uncheckedEntryPrefixes.contains("agents.permission.Codex CLI."))
    }

    @Test func parserEdgeCases() throws {
        // CRLF endings still read; a comment doesn't swallow the next line.
        let crlf = AgentConfigAudit.codex("approval_policy = \"never\" # c\r\nsandbox_mode = \"danger-full-access\"\r\n[mcp_servers.a]\r\ncommand = \"npx\"\r\n", file: "f")
        #expect(crlf.approval == "never" && crlf.sandbox == "danger-full-access" && crlf.servers.count == 1 && crlf.unreadable.isEmpty)
        // Unsupported or unknown forms are reported, never read as safe.
        #expect(!AgentConfigAudit.codex("approval_policy = \"\"\"never\"\"\"\n", file: "f").unreadable.isEmpty)
        #expect(!AgentConfigAudit.codex("approval_policy = \"nev\\qer\"\n", file: "f").unreadable.isEmpty)
        #expect(!AgentConfigAudit.codex("approval_policy = \"sometimes\"\n", file: "f").unreadable.isEmpty)
        #expect(!AgentConfigAudit.codex("[mcp_servers]\ndocs = { command = \"npx\" }\n", file: "f").unreadable.isEmpty)
        #expect(AgentConfigAudit.codex("approval_policy = \"\\u006Eever\"\n", file: "f").approval == "never")
        // Deep nesting and junk end without hanging.
        _ = AgentConfigAudit.codex("x = " + String(repeating: "[", count: 5000) + "\n[mcp_servers.a]\nargs = [ , , = ]\n", file: "f")
        // Every package fetched must be pinned.
        func pinned(_ args: [String]) -> Bool {
            AgentConfigAudit.server(agent: "a", name: "n", scope: "global", file: "f", command: "uvx", args: args, env: nil, headers: nil, url: nil).pinned
        }
        #expect(pinned(["mcp-x==1.0.0"]))
        #expect(!pinned(["--with", "helper", "mcp-x==1.0.0"]))
        #expect(!pinned(["--with=ok==1.0,helper", "mcp-x==1.0.0"]))
        #expect(!pinned(["--with-requirements", "r.txt", "mcp-x==1.0.0"]))
        #expect(!pinned(["--from", "a==1.0", "--from", "b", "tool"]))
    }

    @Test func nothingInstalled() throws {
        let s = AgentConfigAudit.run(home: try home())
        #expect(s.entries.isEmpty && s.findings.isEmpty && s.summary == "No AI agent settings found.")
    }
}
