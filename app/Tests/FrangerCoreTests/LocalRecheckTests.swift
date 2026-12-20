import Foundation
import Testing
@testable import FrangerCore

struct LocalRecheckTests {
    @Test func recheckingOneCredentialLeavesTheOthersAlone() throws {
        let home = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString).path
        try FileManager.default.createDirectory(atPath: home, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(atPath: home) }
        let npm = home + "/.npmrc", git = home + "/.git-credentials"
        try "//registry.npmjs.org/:_authToken=test-only-placeholder".write(toFile: npm, atomically: true, encoding: .utf8)
        try "https://user:fake@example.invalid".write(toFile: git, atomically: true, encoding: .utf8)
        var result = ScanResult()
        result.credentials = CredentialInventory.scan(home: home, only: npm) + CredentialInventory.scan(home: home, only: git)
        result.findings = CredentialInventory.findings(from: result.credentials)
        #expect(result.findings.count == 2)
        try FileManager.default.removeItem(atPath: git)
        try FileManager.default.removeItem(atPath: npm)
        LocalRecheck.credentials(path: npm, includeHistory: true, home: home).apply(to: &result)
        #expect(result.credentials.map(\.path) == [git])
        #expect(result.findings.map(\.path) == [git])
    }

    @Test func recheckingAProjectKeepsSiblingResultsAndScanDate() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: dir) }
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let root = dir.resolvingSymlinksInPath().path
        let first = root + "/app", second = root + "/app-two"
        var result = ScanResult()
        result.finishedAt = Date()
        let date = result.finishedAt
        for path in [first, second] {
            try FileManager.default.createDirectory(atPath: path, withIntermediateDirectories: true)
            try "API_KEY=fixtureonly123456789".write(toFile: path + "/.env", atomically: true, encoding: .utf8)
            result.projects.append(ProjectDiscovery.inspect(path))
            try FileManager.default.removeItem(atPath: path + "/.env")
        }
        result.findings = ProjectDiscovery.findings(from: result.projects)
        #expect(result.findings.contains { $0.path == first + "/.env" })
        let sibling = result.findings.filter { $0.path == second + "/.env" }
        #expect(result.projectRoot(containing: second + "/.env") == second)
        #expect(result.projectRoot(containing: first + "-other/.env") == nil)
        try LocalRecheck.project(root: first, area: nil, previous: result).apply(to: &result)
        #expect(result.projects[0].envFiles.isEmpty)
        #expect(result.projects[1].envFiles.count == 1)
        #expect(!result.findings.contains { $0.path == first + "/.env" })
        #expect(result.findings.filter { $0.path == second + "/.env" } == sibling)
        #expect(result.finishedAt == date)

        let old = AuditSection(key: "actions", title: "Actions", symbol: "test", summary: "",
            entries: [first, second].map { AuditEntry(id: "actions:" + $0, title: $0, detail: "", tag: "") },
            findings: [], coverage: .complete)
        result.auditSections = [old]
        try LocalRecheck.project(root: first, area: "actions", previous: result).apply(to: &result)
        #expect(result.auditSections[0].entries.map(\.title) == [second])
    }
}

extension LocalRecheckTests {
    @Test func envActionsRefreshOnlyAffectedRows() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let root = dir.resolvingSymlinksInPath().path
        let paths = [".env", ".env.local", ".env.dev", ".env.test"].map { root + "/" + $0 }
        for path in paths { try "API_KEY=fixtureonly123456789".write(toFile: path, atomically: true, encoding: .utf8) }
        var result = ScanResult()
        result.projects = [ProjectDiscovery.inspect(root)]
        result.findings = ProjectDiscovery.findings(from: result.projects)
        var settings = ScanSettings()
        settings.addFile(paths[2])
        settings.apply(to: &result)
        let trash = { (path: String) in try FileManager.default.moveItem(atPath: path, toPath: path + ".discarded") }
        let outcomes = [paths[0]: EnvFileActions.clean(path: paths[0], trash: trash),
                        paths[1]: EnvFileActions.trash(path: paths[1], trash: trash),
                        paths[3]: .refused("unchanged")]
        EnvFileRefresh(outcomes: outcomes, previous: result).apply(to: &result)
        settings.apply(to: &result)
        #expect(Set(result.findings.compactMap(\.path)) == [paths[3]])
        #expect(Set(result.ignoredFindings.compactMap(\.path)) == [paths[2]])
        #expect(result.projects[0].envFiles.count == 3)
        #expect(result.projects[0].envFiles.first { $0.path == paths[0] }?.plaintextCount == 0)
    }
}

extension LocalRecheckTests {
    @Test func externalDeletionClearsCachedAndIgnoredResults() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let root = dir.resolvingSymlinksInPath().path
        let env = root + "/.env", other = root + "/.env.local", source = root + "/example.php"
        for path in [env, other, source] {
            try "KEY=fixture12345".write(toFile: path, atomically: true, encoding: .utf8)
        }
        var scan = ScanResult()
        scan.roots = [root]
        var project = ProjectDiscovery.inspect(root)
        let match = CodeSecret(relativePath: "example.php", rule: "generic", line: 1, keyName: nil, decoded: false)
        project.codeScan = CodeScan(state: .found, secrets: [match])
        scan.projects = [project]
        scan.findings = ProjectDiscovery.findings(from: scan.projects) + SecretScan.findings(from: scan.projects, toolAvailable: true)
        ScanSettings(ignoredFiles: [source]).apply(to: &scan)
        #expect(!scan.ignoredFindings.isEmpty)
        #expect(DeletedSecretFiles(scan: scan).isEmpty)
        try FileManager.default.removeItem(atPath: env)
        try FileManager.default.removeItem(atPath: source)
        let changes = DeletedSecretFiles(scan: scan)
        changes.apply(to: &scan)
        ScanSettings().apply(to: &scan)
        #expect(scan.ignoredFindings.isEmpty)
        #expect(Set(scan.findings.compactMap(\.path)) == [other])
        #expect(scan.projects[0].envFiles.map(\.path) == [other])
        #expect(scan.projects[0].codeScan?.state == .clean)
        try FileManager.default.removeItem(at: dir)
        #expect(DeletedSecretFiles(scan: scan).isEmpty)
    }
}
