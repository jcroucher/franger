@testable import FrangerCore
import Foundation
import Testing

/// Checks the user turned off and files they ignore. Synthetic folders and findings only.
struct ScanSettingsTests {
    let root = "/fixture/root"
    func temp(_ tag: String) -> String {
        FileManager.default.temporaryDirectory.appendingPathComponent("franger-settings-\(tag)-\(UUID().uuidString.prefix(8))").path
    }
    func finding(_ rule: String, _ asset: String, path: String?, category: FindingCategory = .secrets) -> Finding {
        Finding(rule: rule, title: "T \(rule)", severity: .medium, confidence: .likely, category: category,
                asset: asset, evidence: "e", why: "w", recommendation: "r", path: path)
    }
    func env(_ rel: String) -> EnvFile {
        EnvFile(path: "\(root)/app/\(rel)", relativePath: rel, kind: .environment, variableNames: ["A"], encryptedCount: 0,
                plaintextCount: 1, likelySecretNames: [], hasCommandSubstitution: false, permissions: 0o600,
                trackedInGit: true, ignoredByGitignore: false, modified: nil)
    }

    @Test func patternsAndMatching() {
        #expect(ScanSettings.problem(withPattern: ".env.test") == nil)
        #expect(ScanSettings.problem(withPattern: "*.e2e.env") == nil)
        for bad in ["", "  ", "*", ".*", "*.*", "a/.env.test"] { #expect(ScanSettings.problem(withPattern: bad) != nil, "\(bad)") }
        var s = ScanSettings()
        s.addPattern(" .env.test ")
        s.addPattern("*.e2e.env")
        s.addPattern("*")            // refused
        s.addFile("\(root)/app/../app/config/.env.ci")
        #expect(s.ignoredFileNames == [".env.test", "*.e2e.env"])
        #expect(s.ignoredFiles == ["\(root)/app/config/.env.ci"])
        #expect(s.ignores(path: "\(root)/app/.env.test") && s.ignores(path: "\(root)/other/web/.env.test"))
        #expect(s.ignores(path: "\(root)/app/staging.e2e.env") && s.ignores(path: "\(root)/app/config/.env.ci"))
        #expect(!s.ignores(path: "\(root)/app/.env") && !s.ignores(path: "\(root)/app/.env.test.local")
                && !s.ignores(path: "\(root)/other/config/.env.ci"))
    }

    @Test func applyHidesAndRestores() {
        var r = ScanResult()
        let committed = finding("secrets.env-committed", "app/.env.test", path: "\(root)/app/.env.test")
        let real = finding("secrets.env-plaintext", "app/.env", path: "\(root)/app/.env")
        let git = finding("gitconfig.ssl-off", "http.sslVerify", path: nil, category: .system)
        r.findings = [committed, real, git]
        r.auditSections = [AuditSection(key: "gitconfig", title: "Git", symbol: "s", summary: "", entries: [], findings: [git], coverage: .complete)]
        var p = Project(path: "\(root)/app", name: "app", frameworks: [], isGitRepo: true, envFiles: [env(".env.test")])
        p.codeScan = CodeScan(state: .found, secrets: [CodeSecret(relativePath: ".env.test", rule: "generic", line: 1, keyName: nil, decoded: false)])
        r.projects = [p]
        #expect(!r.projects[0].plaintextEnvFiles.isEmpty)

        var s = ScanSettings(ignoredFileNames: [".env.test"])
        s.disabledChecks = [.gitSettings]
        s.apply(to: &r)
        #expect(r.findings.map(\.id) == [real.id])
        #expect(Set(r.ignoredFindings.map(\.id)) == [committed.id, git.id])
        #expect(r.auditSections.isEmpty && r.hiddenSections.map(\.key) == ["gitconfig"])
        #expect(r.projects[0].envFiles[0].ignored && r.projects[0].plaintextEnvFiles.isEmpty)
        #expect(r.projects[0].codeScan?.secrets.isEmpty == true && r.projects[0].codeScan?.state == .clean)
        #expect(r.ignoredPaths == ["\(root)/app/.env.test"] && r.turnedOffSectionKinds == ["gitconfig"])

        // Applying again (no settings) brings everything back, with no duplicates.
        ScanSettings().apply(to: &r)
        #expect(Set(r.findings.map(\.id)) == [committed.id, real.id, git.id] && r.findings.count == 3 && r.ignoredFindings.isEmpty)
        #expect(r.auditSections.map(\.key) == ["gitconfig"] && r.hiddenSections.isEmpty)
        #expect(!r.projects[0].envFiles[0].ignored && r.projects[0].codeScan?.state == .found && r.projects[0].codeScan?.secrets.count == 1)
    }

    @Test func fileIgnoresAreNarrowAndLiteral() {
        let s = ScanSettings(ignoredFileNames: [ScanSettings.literalPattern("x[1]*.env")], ignoredFiles: ["\(root)/app/package-lock.json"])
        #expect(s.ignores(path: "\(root)/a/x[1]*.env") && !s.ignores(path: "\(root)/a/x1abc.env"))
        let slash = ScanSettings(ignoredFileNames: [ScanSettings.literalPattern("a\\*b")])
        #expect(slash.ignores(path: "\(root)/a\\*b") && !slash.ignores(path: "\(root)/a\\xb"))
        // A file ignore never hides a malicious package, a decoy or a startup item about that file.
        let lock = "\(root)/app/package-lock.json"
        var r = ScanResult()
        r.findings = [finding("deps.malicious", "app/evil", path: lock, category: .dependencies),
                      finding("canaries.touched", "decoy", path: lock), finding("secrets.code-secret", "app/package-lock.json", path: lock)]
        s.apply(to: &r)
        #expect(r.findings.map(\.rule).sorted() == ["canaries.touched", "deps.malicious"])
        #expect(!ScanSettings.canIgnoreFile(of: finding("credentials.ssh-no-passphrase", "k", path: "/k")))
    }

    @Test func scanStateFindingsAndEdgesStay() {
        #expect(!ScanSettings.canIgnoreFile(rule: "secrets.gitleaks-suppression") && !ScanSettings.canIgnoreFile(rule: "credentials.unchecked"))
        #expect(ScanSettings.canIgnoreFile(rule: "secrets.env-committed"))
        var s = ScanSettings()
        s.addPattern(ScanSettings.literalPattern(" .env.test "))
        #expect(s.ignores(path: "\(root)/a/ .env.test ") && !s.ignores(path: "\(root)/a/.env.test"))
        // An incomplete scan stays incomplete when its only match is ignored.
        var r = ScanResult()
        var p = Project(path: "\(root)/app", name: "app", frameworks: [], isGitRepo: false, envFiles: [])
        p.codeScan = CodeScan(state: .incomplete("timed out"), secrets: [CodeSecret(relativePath: ".env.test", rule: "g", line: 1, keyName: nil, decoded: false)])
        r.projects = [p]
        ScanSettings(ignoredFileNames: [".env.test"]).apply(to: &r)
        #expect(r.projects[0].codeScan?.state == .incomplete("timed out"))
        ScanSettings().apply(to: &r)
        #expect(r.projects[0].codeScan?.state == .incomplete("timed out"))
    }

    @Test func truncatedSecretListIsNotClean() {
        var r = ScanResult()
        var p = Project(path: "\(root)/app", name: "app", frameworks: [], isGitRepo: false, envFiles: [])
        p.codeScan = CodeScan(state: .found, secrets: [CodeSecret(relativePath: ".env.test", rule: "g", line: 1, keyName: nil, decoded: false)], truncated: true)
        r.projects = [p]
        ScanSettings(ignoredFileNames: [".env.test"]).apply(to: &r)
        #expect(r.projects[0].codeScan?.state == .incomplete(ScanSettings.truncatedNote))
        #expect(SecretScan.findings(from: r.projects, toolAvailable: true).contains { $0.rule == "secrets.code-scan-incomplete" })
        #expect(!r.covers(rule: "secrets.code-secret", category: "Secrets", path: "\(root)/app/x.js"))
        ScanSettings().apply(to: &r)
        #expect(r.projects[0].codeScan?.state == .found)
    }

    @Test func describesChanges() {
        let old = ScanSettings(ignoredFileNames: [".env.test"], ignoredFiles: ["/x/.env.ci"])
        var new = old
        new.addPattern("*.e2e.env")
        new.ignoredFiles = []
        new.disabledChecks = [.shellHistory]
        #expect(new.changes(from: old) == ["Now ignored in every project: *.e2e.env", "No longer ignored: /x/.env.ci",
                                           "Checks turned off: Shell history"])
        #expect(old.changes(from: old).isEmpty)
    }

    @Test func savesAndLoads() throws {
        let dir = temp("store")
        #expect(ScanSettings.load(directory: dir) == ScanSettings())   // none yet: defaults
        let s = ScanSettings(disabledChecks: [.shellHistory, .codePatterns], ignoredFileNames: [".env.test"], ignoredFiles: ["/x/.env.ci"])
        try s.save(directory: dir)
        #expect(ScanSettings.load(directory: dir) == s)
        let mode = try FileManager.default.attributesOfItem(atPath: ScanSettings.file(in: dir))[.posixPermissions] as? Int
        #expect(mode == 0o600)
        // A check name from a newer version is skipped, not fatal.
        try #"{"disabledChecks":["shellHistory","somethingNew"],"ignoredFileNames":[".env.test"]}"#
            .write(toFile: ScanSettings.file(in: dir), atomically: true, encoding: .utf8)
        let loaded = ScanSettings.load(directory: dir)
        #expect(loaded.disabledChecks == [.shellHistory] && loaded.ignoredFileNames == [".env.test"] && loaded.ignoredFiles.isEmpty)
    }

    @Test func shellHistoryOffIsNotRead() throws {
        let home = temp("home")
        try FileManager.default.createDirectory(atPath: home, withIntermediateDirectories: true)
        try "echo hello\n".write(toFile: home + "/.zsh_history", atomically: true, encoding: .utf8)
        #expect(CredentialInventory.scan(home: home).contains { $0.path.hasSuffix("/.zsh_history") })
        #expect(!CredentialInventory.scan(home: home, includeHistory: false).contains { $0.path.hasSuffix("/.zsh_history") })
    }

    @Test func historyClosesIgnoredWithoutResolving() throws {
        let store = try HistoryStore(directory: temp("history"))
        let test = finding("secrets.env-committed", "app/.env.test", path: "\(root)/app/.env.test")
        let git = finding("gitconfig.ssl-off", "http.sslVerify", path: nil, category: .system)
        var p = Project(path: "\(root)/app", name: "app", frameworks: [], isGitRepo: true, envFiles: [])
        p.codeScan = CodeScan(state: .clean)
        func scan(_ settings: ScanSettings, at t: TimeInterval) -> ScanResult {
            var r = ScanResult()
            r.startedAt = Date(timeIntervalSince1970: t); r.finishedAt = r.startedAt
            r.roots = [root]; r.projects = [p]; r.findings = [test, git]
            settings.apply(to: &r)
            return r
        }
        _ = try store.record(scan(ScanSettings(), at: 1_800_000_000))
        let ignoring = ScanSettings(disabledChecks: [.gitSettings], ignoredFileNames: [".env.test"])
        let second = try store.record(scan(ignoring, at: 1_800_000_060))
        #expect(second.resolvedFindings == 0)
        #expect(try store.openFindings().isEmpty)               // out of the weekly report
        #expect(try store.recentScans()[0].events.isEmpty)       // and no "resolved" claimed
        // Stop ignoring: they come back.
        _ = try store.record(scan(ScanSettings(), at: 1_800_000_120))
        #expect(try store.openFindings().count == 2)
        try store.close(findingIDs: [test.id])
        #expect(try store.openFindings().map(\.id) == [git.id])
    }
}
