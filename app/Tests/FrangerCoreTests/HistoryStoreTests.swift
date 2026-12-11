@testable import FrangerCore
import Foundation
import Testing

struct HistoryStoreTests {
    let dir: String
    let root = "/fixture/root"

    init() {
        dir = FileManager.default.temporaryDirectory.appendingPathComponent("franger-history-test-\(UUID().uuidString)").path
    }

    func finding(_ rule: String, _ asset: String, category: FindingCategory = .secrets, path: String?) -> Finding {
        Finding(rule: rule, title: "T \(rule)", severity: .medium, confidence: .likely, category: category,
                asset: asset, evidence: "e", why: "w", recommendation: "r", path: path)
    }

    func project(_ name: String, scan: CodeScan.State? = .clean) -> Project {
        var p = Project(path: "\(root)/\(name)", name: name, frameworks: [], isGitRepo: false, envFiles: [])
        p.codeScan = scan.map { CodeScan(state: $0) }
        return p
    }

    func result(findings: [Finding], projects: [Project], launch: [LaunchItem] = [], audit: [AuditCheck] = [],
                at: Date = Date()) -> ScanResult {
        var r = ScanResult()
        r.startedAt = at
        r.finishedAt = at
        r.roots = [root]
        r.findings = findings
        r.projects = projects
        r.launchItems = launch
        r.auditChecks = audit
        return r
    }

    func check(_ key: String, _ status: CheckStatus) -> AuditCheck {
        AuditCheck(key: key, title: key, status: status, evidence: "", why: "", recommendation: "", severityIfFailing: .medium)
    }

    func launchItem(_ program: String) -> LaunchItem {
        LaunchItem(plistPath: "/Users/x/Library/LaunchAgents/com.example.thing.plist", scope: .userAgent,
                   label: "com.example.thing", program: program, programExists: true, runAtLoad: true, keepAlive: false, modified: nil)
    }

    @Test func baselineThenNewResolvedReopened() throws {
        let store = try HistoryStore(directory: dir)
        let env = finding("secrets.env-plaintext", "a/.env", path: "\(root)/a/.env")
        let t0 = Date(timeIntervalSince1970: 1_800_000_000)
        let first = try store.record(result(findings: [env], projects: [project("a")], at: t0))
        #expect(first.isBaseline)
        #expect(try store.recentScans()[0].events.isEmpty) // baseline: no flood of "new"

        let code = finding("secrets.code-secret", "a/x.js", path: "\(root)/a/x.js")
        let second = try store.record(result(findings: [env, code], projects: [project("a")], at: t0 + 60))
        #expect(!second.isBaseline)
        #expect(second.newFindings == 1)
        #expect(second.firstSeen[env.id] == t0) // first observation kept across scans

        let third = try store.record(result(findings: [code], projects: [project("a")], at: t0 + 120))
        #expect(third.resolvedFindings == 1)

        let fourth = try store.record(result(findings: [env, code], projects: [project("a")], at: t0 + 180))
        #expect(fourth.newFindings == 1)
        let kinds = try store.recentScans().map { $0.events.map(\.kind) }
        #expect(kinds == [[.reopened], [.resolved], [.new], []])
    }

    @Test func uncheckedThingsAreNotResolved() throws {
        let store = try HistoryStore(directory: dir)
        let code = finding("secrets.code-secret", "a/x.js", path: "\(root)/a/x.js")
        let elsewhere = finding("secrets.env-plaintext", "b/.env", path: "/other/root/b/.env")
        let fw = finding("audit.firewall", "Application firewall", category: .system, path: nil)
        _ = try store.record(result(findings: [code, elsewhere, fw], projects: [project("a")], audit: [check("firewall", .fail)]))

        // Code scan incomplete, other root no longer scanned, firewall state unreadable: none of these prove a fix.
        for state: CodeScan.State? in [.incomplete("timed out"), nil] {
            let r = try store.record(result(findings: [], projects: [project("a", scan: state)], audit: [check("firewall", .unknown)]))
            #expect(r.resolvedFindings == 0)
        }
        let done = try store.record(result(findings: [], projects: [project("a")], audit: [check("firewall", .pass)]))
        #expect(done.resolvedFindings == 2) // code finding and firewall; the other root's finding stays open
    }

    @Test func snapshotChanges() throws {
        let store = try HistoryStore(directory: dir)
        _ = try store.record(result(findings: [], projects: [project("a")], audit: [check("firewall", .pass)]))
        _ = try store.record(result(findings: [], projects: [project("a")], launch: [launchItem("/usr/local/bin/thing")],
                                    audit: [check("firewall", .fail)]))
        _ = try store.record(result(findings: [], projects: [project("a")], launch: [launchItem("/tmp/evil")],
                                    audit: [check("firewall", .unknown)]))
        _ = try store.record(result(findings: [], projects: [], audit: [check("firewall", .fail)]))
        let scans = try store.recentScans()
        let summary = scans.map { $0.events.map { "\($0.kind.rawValue) \($0.subjectKind)" }.sorted() }
        #expect(summary == [
            ["removed launch-item", "removed project"],        // unknown firewall in scan 3 was not a change
            ["changed launch-item"],
            ["added launch-item", "changed audit"],
            [],
        ])
        #expect(scans[2].events.first { $0.subjectKind == "audit" }?.detail == "Pass → Fail")
    }

    @Test func filesAreOwnerOnly() throws {
        _ = try HistoryStore(directory: dir)
        let fm = FileManager.default
        let dirMode = try fm.attributesOfItem(atPath: dir)[.posixPermissions] as? Int
        let fileMode = try fm.attributesOfItem(atPath: dir + "/history.sqlite")[.posixPermissions] as? Int
        #expect(dirMode == 0o700)
        #expect(fileMode == 0o600)
    }

    @Test func activityIsRecordedNewestFirst() throws {
        let store = try HistoryStore(directory: dir)
        try store.recordActivity(kind: .protect, project: "/p", detail: ".env: 3 value(s) encrypted")
        try store.recordActivity(kind: .run, project: "/p", detail: "node · 4 variable(s)")
        #expect(try store.recentActivity().map(\.kind) == [.run, .protect])
    }
}
