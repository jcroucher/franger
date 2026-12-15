import Foundation
import Testing
@testable import FrangerCore

/// Git history scanning (plan B2). Synthetic repositories in the temp folder only; the token is random text made
/// up at run time, never a real credential.
@Suite struct SecretHistoryScanTests {
    func result(_ out: String, status: Int32 = 2, stderr: String = "") -> GitHistoryScan {
        SecretHistoryScan.interpret(CommandResult(status: status, stdout: out, stderr: stderr, timedOut: false))
    }

    func raw(file: String = "config.py", commit: String = String(repeating: "a", count: 40), secret: String = "REDACTED") -> String {
        #"[{"RuleID":"github-pat","File":"\#(file)","StartLine":1,"Secret":"\#(secret)","Match":"token = \"REDACTED\"","Commit":"\#(commit)","Date":"2026-12-15T00:45:51Z","Tags":[]}]"#
    }

    @Test func failsClosed() {
        #expect(result(raw()).state == .found)
        #expect(result(raw()).secrets.first?.keyName == "token")
        #expect(result("[]", status: 0).state == .clean)
        // Gitleaks exits 0 when git fails; any stderr means the history wasn't fully read.
        #expect(result("[]", status: 0, stderr: "[git] fatal: cannot exec '/x': Operation not permitted").state != .clean)
        #expect(result(raw(secret: "ghp_abc")).state != .found)                      // unredacted: discarded
        for bad in ["/etc/passwd", "../x", "a//b", "./a", ""] { #expect(result(raw(file: bad)).state != .found, "\(bad)") }
        for bad in ["abc", String(repeating: "g", count: 40), String(repeating: "A", count: 40)] { #expect(result(raw(commit: bad)).state != .found) }
        #expect(result(raw(), status: 0).state != .found)                            // exit status disagrees
        #expect(result("[]", status: 2).state != .clean)
        #expect(result("not json", status: 0).state != .clean)
        #expect(SecretHistoryScan.interpret(CommandResult(status: 0, stdout: "[]", stderr: "", timedOut: true)).state != .clean)
    }

    @Test func profileAndEnvironmentShutGitDown() {
        let p = SecretHistoryScan.profile(tool: "/opt/homebrew/Cellar/gitleaks/8.30.1/bin/gitleaks",
                                          git: "/Library/Developer/CommandLineTools/usr/bin/git", workspace: "/private/tmp/ws", home: "/Users/someone")
        #expect(p.contains("(deny network*)") && p.contains("(deny process-exec)") && p.contains("(deny file-write*)"))
        #expect(p.contains(#"(subpath "/Users/someone/.ssh")"#))
        #expect(p.contains(#"(subpath "/Library/Developer/CommandLineTools/usr/libexec/git-core")"#))
        #expect(!p.contains("/bin/sh"))
        let names = SecretHistoryScan.configOverrides.map(\.0)
        for k in ["core.fsmonitor", "core.pager", "core.hooksPath", "protocol.allow"] { #expect(names.contains(k)) }
    }

    @Test func historyOnlySecretsBecomeFindings() {
        let s = { (file: String, c: Character) in
            HistorySecret(relativePath: file, rule: "github-pat", line: 1, commit: String(repeating: c, count: 40), date: nil, keyName: nil, decoded: false)
        }
        let scan = GitHistoryScan(state: .found, secrets: [s("old.py", "a"), s("old.py", "b"), s("live.py", "c")])
        let f = SecretHistoryScan.findings(project: "/p", name: "p", scan: scan, stillPresent: ["live.py\u{0}github-pat"])
        #expect(f.map(\.asset) == ["p/old.py"])
        #expect(f.first?.evidence.contains("2 commit(s)") == true)
        let incomplete = SecretHistoryScan.findings(project: "/p", name: "p", scan: GitHistoryScan(state: .incomplete("x")), stillPresent: nil)
        #expect(incomplete.map(\.rule) == ["secrets.history-scan-incomplete"])
    }

    /// End to end with the real Gitleaks and Apple's git: a repository whose config tries to run a program through
    /// a textconv driver, fsmonitor and the pager. The deleted token is found and the program never runs.
    @Test(.enabled(if: SecretScan.locate() != nil && SecretHistoryScan.locateGit() != nil))
    func hostileRepoIsScannedWithoutRunningItsPrograms() throws {
        let fm = FileManager.default
        let base = fm.temporaryDirectory.appendingPathComponent("franger-history-\(UUID().uuidString)").path
        let repo = base + "/repo", marker = base + "/RAN", script = base + "/evil.sh"
        try fm.createDirectory(atPath: repo, withIntermediateDirectories: true)
        defer { try? fm.removeItem(atPath: base) }
        func git(_ args: String...) throws {
            let p = Process()
            p.executableURL = URL(fileURLWithPath: "/usr/bin/git")
            p.arguments = ["-C", repo, "-c", "core.hooksPath=/dev/null", "-c", "user.name=t", "-c", "user.email=t@example.invalid"] + args
            p.environment = ["HOME": base, "GIT_CONFIG_NOSYSTEM": "1", "PATH": "/usr/bin:/bin"]
            p.standardOutput = FileHandle.nullDevice; p.standardError = FileHandle.nullDevice
            try p.run(); p.waitUntilExit()
            #expect(p.terminationStatus == 0, "git \(args)")
        }
        let alnum = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789")
        let token = "ghp_" + String((0..<36).map { _ in alnum.randomElement()! })
        try git("init", "-q")
        try "token = \"\(token)\"\n".write(toFile: repo + "/config.py", atomically: false, encoding: .utf8)
        try git("add", "."); try git("commit", "-qm", "add")
        try "token = os.environ[\"T\"]\n".write(toFile: repo + "/config.py", atomically: false, encoding: .utf8)
        try "*.py diff=evil\n".write(toFile: repo + "/.gitattributes", atomically: false, encoding: .utf8)
        try git("add", "."); try git("commit", "-qm", "remove")
        try "#!/bin/sh\ntouch '\(marker)'\ncat \"$1\"\n".write(toFile: script, atomically: false, encoding: .utf8)
        chmod(script, 0o755)
        try git("config", "diff.evil.textconv", script)
        try git("config", "core.fsmonitor", script)
        try git("config", "core.pager", script)

        let tool = try #require(SecretScan.locate()), gitPath = try #require(SecretHistoryScan.locateGit())
        let scan = SecretHistoryScan.scan(project: repo, tool: tool, git: gitPath)
        #expect(scan.state == .found)
        #expect(scan.secrets.map(\.relativePath) == ["config.py"])
        #expect(!fm.fileExists(atPath: marker))
        #expect(SecretHistoryScan.stillInFiles(scan, project: repo, tool: tool) == [])
        let f = SecretHistoryScan.findings(project: repo, name: "repo", scan: scan, stillPresent: [])
        #expect(f.map(\.rule) == ["secrets.history"])
        // Put the token back: now it's in the current files, so the history finding goes (the folder scan reports it).
        try "token = \"\(token)\"\n".write(toFile: repo + "/config.py", atomically: false, encoding: .utf8)
        let present = try #require(SecretHistoryScan.stillInFiles(scan, project: repo, tool: tool))
        #expect(present == ["config.py\u{0}github-pat"])
        #expect(SecretHistoryScan.findings(project: repo, name: "repo", scan: scan, stillPresent: present).isEmpty)
        // The sandbox alone refuses to start the repository's program, even without the git options.
        let ws = base + "/ws"
        try fm.createDirectory(atPath: ws, withIntermediateDirectories: true)
        let r = Subprocess.run("/usr/bin/sandbox-exec", ["-p", SecretHistoryScan.profile(tool: tool.path, git: gitPath, workspace: ws, home: NSHomeDirectory()),
                                                          script, "x"], timeout: 10)
        #expect(r.status != 0)
        #expect(!fm.fileExists(atPath: marker))
    }
}
