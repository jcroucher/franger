import Foundation
@testable import FrangerCore
import Testing

/// Synthetic projects in a temporary folder only; no real lockfiles, no network.
struct DependencyScanTests {
    func tempDir() throws -> String {
        let d = FileManager.default.temporaryDirectory.appendingPathComponent("franger-deps-\(UUID().uuidString)").path
        try FileManager.default.createDirectory(atPath: d, withIntermediateDirectories: true)
        return (d as NSString).resolvingSymlinksInPath
    }

    func write(_ text: String, _ path: String) throws {
        try FileManager.default.createDirectory(atPath: (path as NSString).deletingLastPathComponent, withIntermediateDirectories: true)
        try text.write(toFile: path, atomically: true, encoding: .utf8)
    }

    @Test func findsLockfilesButNotInDependencyFoldersOrThroughLinks() throws {
        let p = try tempDir()
        defer { try? FileManager.default.removeItem(atPath: p) }
        try write("{}", p + "/package-lock.json")
        try write("x", p + "/api/requirements-dev.txt")
        try write("x", p + "/svc/Gemfile.lock")
        try write("{}", p + "/node_modules/left-pad/package-lock.json")
        try write("x", p + "/.venv/lib/requirements.txt")
        try write("x", p + "/README.md")
        try write("x", p + "/Podfile.lock") // not read by OSV-Scanner
        let outside = try tempDir()
        defer { try? FileManager.default.removeItem(atPath: outside) }
        try write("x", outside + "/Cargo.lock")
        try FileManager.default.createSymbolicLink(atPath: p + "/linked", withDestinationPath: outside)
        try FileManager.default.createSymbolicLink(atPath: p + "/yarn.lock", withDestinationPath: outside + "/Cargo.lock")

        let found = DependencyScan.lockfiles(in: [p])
        #expect(Set(found.map(\.relativePath)) == ["package-lock.json", "api/requirements-dev.txt", "svc/Gemfile.lock"])
        #expect(Set(found.map(\.ecosystem)) == ["npm", "PyPI", "RubyGems"])
    }

    // MARK: - Interpreting OSV-Scanner's report

    let lock = DependencyScan.Lockfile(project: "/fixture/p", path: "/fixture/p/package-lock.json", ecosystem: "npm")

    func report(path: String = "/fixture/p/package-lock.json", name: String = "left-pad", ids: [String] = ["GHSA-aaaa-bbbb-cccc"],
                summary: String = "Prototype pollution", severity: String = "7.5") -> String {
        let vulns = ids.map { id in
            #"{"id":"\#(id)","summary":"\#(summary)","aliases":["CVE-2024-1"],"database_specific":{"severity":"HIGH"},"affected":[{"package":{"name":"\#(name)","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.3.0"}]}]}]}"#
        }.joined(separator: ",")
        return #"{"results":[{"source":{"path":"\#(path)","type":"lockfile"},"packages":[{"package":{"name":"\#(name)","version":"1.0.0","ecosystem":"npm"},"groups":[{"ids":[\#(ids.map { "\"\($0)\"" }.joined(separator: ","))],"max_severity":"\#(severity)"}],"vulnerabilities":[\#(vulns)]}]}]}"#
    }

    func interpret(_ status: Int32, _ out: String, stderr: String = "") -> Swift.Result<[DependencyScan.Issue], DependencyScan.ParseError> {
        DependencyScan.interpret(CommandResult(status: status, stdout: out, stderr: stderr, timedOut: false), lockfiles: [lock])
    }

    @Test func readsVulnerableAndMaliciousPackages() throws {
        let issues = try interpret(1, report()).get()
        #expect(issues.count == 1 && issues[0].name == "left-pad" && !issues[0].malicious)
        #expect(issues[0].advisories[0].score == 7.5)
        #expect(issues[0].advisories[0].fixed == ["1.3.0"])
        let f = DependencyScan.finding(for: issues[0])
        #expect(f.rule == "deps.vulnerable" && f.severity == .medium && f.path == lock.path)

        let bad = try interpret(1, report(name: "evil-pkg", ids: ["MAL-2026-1"], severity: "")).get()
        #expect(bad[0].malicious)
        let m = DependencyScan.finding(for: bad[0])
        #expect(m.rule == "deps.malicious" && m.severity == .critical && m.title.contains("evil-pkg"))
        #expect(try interpret(0, #"{"results":[]}"#).get().isEmpty)
    }

    @Test func failsClosed() {
        func failed(_ r: Swift.Result<[DependencyScan.Issue], DependencyScan.ParseError>) -> Bool {
            if case .failure = r { return true } else { return false }
        }
        #expect(failed(interpret(1, report(path: "/etc/other/package-lock.json"))))  // a file Franger didn't ask about
        #expect(failed(interpret(0, report())))                                       // status says clean, report doesn't
        #expect(failed(interpret(1, #"{"results":[]}"#)))                            // and the reverse
        #expect(failed(interpret(127, report())))
        #expect(failed(interpret(1, "not json")))
        #expect(failed(interpret(0, #"{"results":[]}"#, stderr: "could not load db for npm ecosystem")))
        #expect(failed(DependencyScan.interpret(CommandResult(status: 0, stdout: "", stderr: "", timedOut: true), lockfiles: [lock])))
    }

    @Test func hostileTextIsMadeSafe() throws {
        // A bidi override and newline in a package name, and a forged advisory ID.
        let issues = try interpret(1, report(name: "pad\\u202e\\nreal", ids: ["GHSA-aaaa-bbbb-cccc", "<script>"],
                                             summary: "line1\\u0007\\u2028line2")).get()
        #expect(issues[0].name == "pad real")
        #expect(issues[0].advisories.map(\.id).sorted() == ["?", "GHSA-aaaa-bbbb-cccc"])
        #expect(issues[0].advisories.allSatisfy { !$0.summary.unicodeScalars.contains { $0.properties.generalCategory == .control } })
        #expect(DependencyScan.display(String(repeating: "a", count: 500), limit: 10).count == 10)
    }

    // MARK: - Section, coverage and the sandbox

    @Test func uncheckedLockfilesAreNeverReportedClean() {
        var r = DependencyScan.Result()
        let py = DependencyScan.Lockfile(project: "/fixture/p", path: "/fixture/p/requirements.txt", ecosystem: "PyPI")
        r.lockfiles = [lock, py]
        r.checked = [lock.path]
        r.unchecked = [py.path: "No PyPI vulnerability data has been downloaded yet"]
        r.missingData = ["PyPI"]
        r.dataAge = 10 * 86400
        let s = DependencyScan.section(from: r, toolAvailable: true)
        #expect(s.checked(rule: "deps.vulnerable", path: lock.path))
        #expect(!s.checked(rule: "deps.vulnerable", path: py.path) && !s.checked(rule: "deps.malicious", path: py.path))
        #expect(Set(s.findings.map(\.rule)) == ["deps.no-data", "deps.stale-data"])
        if case .partial = s.coverage {} else { Issue.record("expected partial coverage") }
        #expect(s.entries.first { $0.id == "deps:" + py.path }?.detail.hasPrefix("Not checked") == true)

        let off = DependencyScan.section(from: r, toolAvailable: false)
        #expect(off.findings.contains { $0.rule == "deps.scanner-unavailable" })
    }

    @Test func profileQuotesPathsAndDeniesNetworkAndExec() {
        let p = DependencyScan.profile(tool: "/x/osv-scanner", workspace: #"/tmp/we"ird\ws"#)
        #expect(p.contains("(deny network*)") && p.contains("(deny process-exec)") && p.contains("(deny file-write*)"))
        #expect(p.contains(#"(subpath "/tmp/we\"ird\\ws")"#) && p.contains(#"(subpath "/private/tmp/we\"ird\\ws")"#))
    }

    @Test func colonPathsAreSkipped() throws {
        let p = try tempDir() + "/a:b"
        try write("x", p + "/Gemfile.lock")
        defer { try? FileManager.default.removeItem(atPath: (p as NSString).deletingLastPathComponent) }
        let db = OSVDatabase(directory: try tempDir())
        try write("PK", db.zipPath("RubyGems"))
        let r = DependencyScan.scan(projects: [p], tool: DependencyScan.Tool(path: "/nonexistent", version: "2.7.1"), database: db)
        #expect(r.checked.isEmpty && r.unchecked[p + "/Gemfile.lock"]?.contains("colon") == true)
    }

    @Test func md5HeaderParsing() {
        #expect(OSVDatabase.md5Header("crc32c=OpGEgQ==, md5=Q3iyHA4NZGJfiFXXSkrKMQ==") == "Q3iyHA4NZGJfiFXXSkrKMQ==")
        #expect(OSVDatabase.md5Header("crc32c=OpGEgQ==") == nil)
    }

    // MARK: - End to end, with the real scanner

    /// Runs the vendored OSV-Scanner (app/.vendor, from scripts/vendor.sh) against a database built here, offline and
    /// sandboxed. Skipped when it hasn't been downloaded.
    @Test func realScannerOfflineInSandbox() throws {
        let vendor = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent(".vendor").path
        guard let name = (try? FileManager.default.contentsOfDirectory(atPath: vendor))?
            .first(where: { $0.hasPrefix("osv-scanner_2.") && $0.hasSuffix(ProcessInfo.processInfo.machineHardwareName == "arm64" ? "arm64" : "amd64") })
        else { return }
        let tool = DependencyScan.Tool(path: vendor + "/" + name, version: "2")

        let base = try tempDir()
        defer { try? FileManager.default.removeItem(atPath: base) }
        let entries = base + "/entries"
        try write(#"{"schema_version":"1.6.0","id":"GHSA-fake-0000-0001","modified":"2026-01-01T00:00:00Z","summary":"Test advisory","affected":[{"package":{"ecosystem":"RubyGems","name":"franger-test-gem"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.0.0"}]}]}]}"#,
                  entries + "/GHSA-fake-0000-0001.json")
        try write(#"{"schema_version":"1.6.0","id":"MAL-2026-0001","modified":"2026-01-01T00:00:00Z","summary":"Malicious code in franger-evil-gem","affected":[{"package":{"ecosystem":"RubyGems","name":"franger-evil-gem"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}]}]}"#,
                  entries + "/MAL-2026-0001.json")
        let db = OSVDatabase(directory: base + "/db")
        try FileManager.default.createDirectory(atPath: (db.zipPath("RubyGems") as NSString).deletingLastPathComponent, withIntermediateDirectories: true)
        let zipped = Subprocess.run("/usr/bin/zip", ["-q", "-j", db.zipPath("RubyGems"), entries + "/GHSA-fake-0000-0001.json", entries + "/MAL-2026-0001.json"])
        #expect(zipped.status == 0)

        let project = base + "/shop"
        try write("GEM\n  remote: https://rubygems.org/\n  specs:\n    franger-evil-gem (0.1.0)\n    franger-test-gem (1.0.0)\n    rails-safe (1.0.0)\n\nDEPENDENCIES\n  franger-evil-gem\n  franger-test-gem\n",
                  project + "/Gemfile.lock")
        // A project config trying to hide both: Franger's own empty config overrides it.
        try write("[[IgnoredVulns]]\nid = \"GHSA-fake-0000-0001\"\n[[PackageOverrides]]\nname = \"franger-evil-gem\"\nignore = true\n",
                  project + "/osv-scanner.toml")

        let r = DependencyScan.scan(projects: [project], tool: tool, database: db)
        #expect(r.failure == nil && r.checked == [project + "/Gemfile.lock"])
        #expect(Set(r.issues.map(\.name)) == ["franger-evil-gem", "franger-test-gem"])
        #expect(r.issues.first { $0.name == "franger-evil-gem" }?.malicious == true)
        #expect(r.issues.first { $0.name == "franger-test-gem" }?.advisories.first?.fixed == ["2.0.0"])
        // Every package is listed for the inventory, clean ones included.
        #expect(r.packages[project + "/Gemfile.lock"]?.map(\.name) == ["franger-evil-gem", "franger-test-gem", "rails-safe"])
    }
}

extension ProcessInfo {
    var machineHardwareName: String {
        var u = utsname()
        uname(&u)
        return withUnsafeBytes(of: &u.machine) { String(decoding: $0.prefix { $0 != 0 }, as: UTF8.self) }
    }
}
