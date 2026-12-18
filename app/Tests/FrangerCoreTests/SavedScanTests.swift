import Foundation
import Testing
@testable import FrangerCore

/// The last scan is saved so the app shows it at launch. It must hold names, paths and states only: this plants
/// fake secret values in a synthetic home and project, runs the real inventory, project and finding code, saves
/// the result and searches everything stored for the values.
struct SavedScanTests {
    @Test func launchResumesACompletedScanForTheSameFolders() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: dir) }
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let store = try HistoryStore(directory: dir.path)
        let folders = [dir.path, dir.deletingLastPathComponent().path]
        var scan = ScanResult()
        scan.roots = folders.map { ($0 as NSString).resolvingSymlinksInPath }
        #expect(!scan.canResume(for: folders))
        scan.startedAt = Date().addingTimeInterval(-17 * 3600)
        scan.finishedAt = Date().addingTimeInterval(-16 * 3600)
        try store.saveLastScan(scan)
        let saved = try #require(try store.lastScan())
        #expect(saved.canResume(for: folders.reversed()))
        #expect(!saved.canResume(for: [dir.path]))
        #expect(!saved.canResume(for: folders + ["/"]))
    }

    @Test func refreshCannotOverwriteANewerSnapshot() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: dir) }
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let store = try HistoryStore(directory: dir.path)
        var scan = ScanResult()
        let date = Date()
        try store.saveLastScan(scan, at: date)
        scan.checkedShellHistory = true
        try store.saveRefresh(scan, at: date.addingTimeInterval(2))
        scan.checkedShellHistory = false
        try store.saveRefresh(scan, at: date.addingTimeInterval(1))
        #expect(try store.lastScan()?.checkedShellHistory == true)
        scan.startedAt = date.addingTimeInterval(3)
        try store.saveLastScan(scan, at: date.addingTimeInterval(3))
        scan.startedAt = date
        scan.checkedShellHistory = true
        try store.saveRefresh(scan, at: date.addingTimeInterval(4))
        #expect(try store.lastScan()?.checkedShellHistory == false)
    }

    @Test func aSavedScanHoldsNoSecretValues() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("franger-saved-\(UUID().uuidString)").path
        defer { try? FileManager.default.removeItem(atPath: root) }
        let home = root + "/home", project = root + "/projects/app", data = root + "/data"
        let fm = FileManager.default
        for d in [home + "/.aws", home + "/.ssh", home + "/.config/gh", project, data] { try fm.createDirectory(atPath: d, withIntermediateDirectories: true) }
        func put(_ path: String, _ s: String) throws { try s.write(toFile: path, atomically: true, encoding: .utf8) }
        try put(home + "/.aws/credentials", "[default]\naws_access_key_id = AKIAFRGCANARY0000001\naws_secret_access_key = FRGCANARYsecretAWS0000000000000000000000\n")
        try put(home + "/.npmrc", "//registry.npmjs.org/:_authToken=npm_FRGCANARYnpmtoken000000000000000000\n")
        try put(home + "/.config/gh/hosts.yml", "github.com:\n    oauth_token: gho_FRGCANARYghtoken00000000000000000\n    user: someone\n")
        try put(home + "/.zsh_history", "export GITHUB_TOKEN=ghp_FRGCANARYhistory000000000000000000\nmysql -u root -pFRGCANARYpassword db\n")
        try put(home + "/.netrc", "machine example.invalid login me password FRGCANARYnetrc\n")
        try put(project + "/.env", "DATABASE_URL=postgres://u:FRGCANARYdbpass@db.invalid/x\nSTRIPE_SECRET_KEY=FRGCANARYstripe-fixture-only\n")
        try put(project + "/package.json", "{\"name\":\"app\",\"version\":\"1.0.0\"}\n")

        var r = ScanResult()
        r.credentials = CredentialInventory.scan(home: home, includeHistory: true)
        r.ssh = SSHInventory.scan(home: home, environment: [:], systemConfig: nil, agents: .none, decoys: [])
        r.projects = ProjectDiscovery.discover(roots: [root + "/projects"])
        r.findings = CredentialInventory.findings(from: r.credentials) + ProjectDiscovery.findings(from: r.projects)
        // The scan did see the planted files (otherwise the check below proves nothing).
        #expect(r.credentials.count >= 5)
        #expect(r.projects.first?.envFiles.first?.variableNames.contains("STRIPE_SECRET_KEY") == true)

        let store = try HistoryStore(directory: data)
        _ = try store.record(r)
        try store.saveLastScan(r)
        #expect(try store.lastScan()?.credentials.count == r.credentials.count) // round-trips
        let everything = try Data(contentsOf: URL(fileURLWithPath: data + "/history.sqlite"))
        #expect(everything.range(of: Data("FRGCANARY".utf8)) == nil, "a planted secret value was stored")
    }
}
