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
        #expect(AgentConfigAudit.package(command: "uvx", args: ["--from", "x", "mcp-server-git"]) == "mcp-server-git")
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

    @Test func nothingInstalled() throws {
        let s = AgentConfigAudit.run(home: try home())
        #expect(s.entries.isEmpty && s.findings.isEmpty && s.summary == "No AI agent settings found.")
    }
}
