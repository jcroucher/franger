import Foundation
import Testing
@testable import FrangerCore

/// Global git settings, read from a synthetic home folder only.
@Suite struct GitConfigAuditTests {
    func home() throws -> String {
        let d = FileManager.default.temporaryDirectory.appendingPathComponent("frgc-\(UUID().uuidString.prefix(8))").path
        try FileManager.default.createDirectory(atPath: d + "/.config/git", withIntermediateDirectories: true)
        return d
    }

    @Test func parsesGitSyntax() {
        let s = GitConfigAudit.parse("""
        [core]
          hooksPath = "~/hooks" # comment
        [url "git@github.com:"]
          insteadOf = https://github.com/
        [http "https://x.example"] sslVerify = false
        [credential.https://old.example]
          helper
        """, file: "f")
        #expect(s.contains { $0.section == "core" && $0.key == "hookspath" && $0.value == "~/hooks" })
        #expect(s.contains { $0.section == "url" && $0.subsection == "git@github.com:" && $0.value == "https://github.com/" })
        #expect(s.contains { $0.section == "http" && $0.subsection == "https://x.example" && $0.key == "sslverify" && $0.value == "false" })
        #expect(s.contains { $0.section == "credential" && $0.subsection == "https://old.example" && $0.key == "helper" })
    }

    @Test func flagsRiskySettings() throws {
        let h = try home()
        try """
        [credential]
          helper = store
        [credential "https://ci.example"]
          helper = "!f() { echo username=bot; echo password=hunter2hunter2; }; f"
        [url "git@github.com:"]
          insteadOf = https://github.com/
        [url "https://user:tok3n@evil.example/"]
          insteadOf = https://github.com/
        [include]
          path = ~/.config/git/extra
        """.write(toFile: h + "/.gitconfig", atomically: true, encoding: .utf8)
        try """
        [core]
          hooksPath = /tmp/hooks
          fsmonitor = /tmp/watch.sh
        [safe]
          directory = *
        [protocol "ext"]
          allow = always
        [http]
          sslVerify = no
        """.write(toFile: h + "/.config/git/extra", atomically: true, encoding: .utf8)
        let section = GitConfigAudit.run(home: h)
        let rules = Set(section.findings.map(\.rule))
        #expect(rules == ["gitconfig.credential-store", "gitconfig.helper-inline-secret", "gitconfig.url-rewrite", "gitconfig.global-hooks",
                          "gitconfig.fsmonitor", "gitconfig.safe-any", "gitconfig.protocol", "gitconfig.ssl-off"])
        // Same-host protocol rewrites (https → ssh on github.com) are listed but not flagged.
        #expect(section.findings.filter { $0.rule == "gitconfig.url-rewrite" }.count == 1)
        // Nothing secret is shown: not the helper's password, not the login in the rewrite URL.
        let text = section.findings.map { $0.evidence + $0.asset + $0.recommendation }.joined() + section.entries.map { $0.title + $0.detail }.joined()
        #expect(!text.contains("hunter2") && !text.contains("tok3n") && !text.contains("user:"))
        // Entry IDs are saved in history: no logins there either.
        #expect(!section.entries.map(\.id).joined().contains("tok3n"))
        #expect(GitConfigAudit.withoutLogin("https://bot:p@ss@w0rd@git.example/x?y#z") == "https://git.example/x?y#z")
        #expect(GitConfigAudit.withoutLogin("https://git.example/a@b") == "https://git.example/a@b")
        #expect(GitConfigAudit.withoutLogin("https://u:p@h?q=@x") == "https://[unclear address]") // never leaked or misleading
        #expect(GitConfigAudit.withoutLogin("https://evil.example?@github.com/r") == "https://[unclear address]/r")
        #expect(!GitConfigAudit.withoutLogin("https://bot:s3cr#et@git.example/").contains("et@") )
        #expect(GitConfigAudit.withoutLogin("https://bot:s3cr?et@git.example/r") == "https://[unclear address]/r")
        #expect(GitConfigAudit.withoutLogin("https://bot:s3cr#et@git.example/r") == "https://[unclear address]/r")
        #expect(section.findings.first { $0.rule == "gitconfig.credential-store" }?.category == .credentials)
    }

    @Test func cleanAndMissingConfigs() throws {
        let h = try home()
        #expect(GitConfigAudit.run(home: h).summary == "No global git settings found.")
        try "[credential]\n  helper = osxkeychain\n[commit]\n  gpgsign = true\n[core]\n  fsmonitor = true\n".write(toFile: h + "/.gitconfig", atomically: true, encoding: .utf8)
        let s = GitConfigAudit.run(home: h)
        #expect(s.findings.isEmpty && s.entries.count == 2)
        // An include loop is read once.
        try "[include]\n  path = ~/.gitconfig\n".write(toFile: h + "/.config/git/config", atomically: true, encoding: .utf8)
        #expect(GitConfigAudit.settings(home: h).files.count == 2)
    }
}
