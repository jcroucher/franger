import Foundation
import Testing
@testable import FrangerCore

@Suite struct DependencyWatchTests {
    func tempDir() throws -> String {
        let d = FileManager.default.temporaryDirectory.appendingPathComponent("frdw-\(UUID().uuidString.prefix(8))").path
        try FileManager.default.createDirectory(atPath: d, withIntermediateDirectories: true)
        return d
    }
    func write(_ text: String, _ path: String) throws {
        try FileManager.default.createDirectory(atPath: (path as NSString).deletingLastPathComponent, withIntermediateDirectories: true)
        try text.write(toFile: path, atomically: true, encoding: .utf8)
    }
    func kinds(_ r: LockfileSources.Report) -> [String: LockfileSources.Kind] {
        Dictionary(r.unusual.map { ($0.package, $0.kind) }, uniquingKeysWith: { a, _ in a })
    }

    @Test func npmLockSources() throws {
        let d = try tempDir(); defer { try? FileManager.default.removeItem(atPath: d) }
        try write(#"""
        {"lockfileVersion":3,"packages":{
          "":{"name":"app"},
          "node_modules/left-pad":{"version":"1.3.0","resolved":"https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz"},
          "node_modules/@acme/core":{"version":"1.0.0","resolved":"https://npm.acme.internal/@acme/core/-/core-1.0.0.tgz"},
          "node_modules/plain":{"version":"1.0.0","resolved":"http://evil.example/plain-1.0.0.tgz"},
          "node_modules/fork":{"version":"1.0.0","resolved":"git+ssh://git@github.com/someone/fork.git#abc123"},
          "node_modules/tar":{"version":"1.0.0","resolved":"https://example.com/downloads/tar.tgz"},
          "node_modules/x/node_modules/local":{"resolved":"file:../local"},
          "node_modules/linked":{"resolved":"packages/linked","link":true}
        }}
        """#, d + "/package-lock.json")
        let r = LockfileSources.report(for: d + "/package-lock.json")
        #expect(r.supported)
        #expect(r.hosts == ["registry.npmjs.org", "npm.acme.internal", "evil.example", "github.com", "example.com"])
        #expect(kinds(r) == ["@acme/core": .registry, "plain": .insecureHTTP, "fork": .git, "tar": .tarball])

        // Addresses that a parser could read two ways are never taken for the default registry.
        for tricky in ["https://evil.example?@registry.npmjs.org/x/-/x-1.tgz", "https://evil.example#@registry.npmjs.org/x/-/x-1.tgz",
                       "https://registry.npmjs.org\\@evil.example/x/-/x-1.tgz", "https://user@registry.npmjs.org/x/-/x-1.tgz",
                       "https://registry.npmjs.org:evil/x/-/x-1.tgz"] {
            let src = try #require(LockfileSources.classify(tricky, package: "x"))
            #expect(!LockfileSources.defaultRegistries.contains(src.host), "\(tricky) → \(src.host)")
        }
        #expect(LockfileSources.classify("https://evil.example?@registry.npmjs.org/x/-/x-1.tgz", package: "x")?.host == "evil.example")
        #expect(LockfileSources.classify("git@github.com:o/r.git", package: "r")?.host == "github.com")

        // v1, nested
        try write(#"{"lockfileVersion":1,"dependencies":{"a":{"version":"1.0.0","resolved":"http://x.example/a.tgz","dependencies":{"b":{"version":"github:o/b#abc"}}}}}"#,
                  d + "/v1/package-lock.json")
        #expect(kinds(LockfileSources.report(for: d + "/v1/package-lock.json")) == ["a": .insecureHTTP, "b": .git])
    }

    @Test func yarnPnpmAndBundlerSources() throws {
        let d = try tempDir(); defer { try? FileManager.default.removeItem(atPath: d) }
        try write("""
        # yarn lockfile v1
        left-pad@^1.3.0:
          version "1.3.0"
          resolved "https://registry.yarnpkg.com/left-pad/-/left-pad-1.3.0.tgz#abc"

        "@scope/thing@^1.0.0", "@scope/thing@^1.1.0":
          version "1.1.0"
          resolved "http://mirror.example/@scope/thing/-/thing-1.1.0.tgz"
        """, d + "/v1/yarn.lock")
        #expect(kinds(LockfileSources.report(for: d + "/v1/yarn.lock")) == ["@scope/thing": .insecureHTTP])

        try write("""
        __metadata:
          version: 8

        "builder@exec:./build.js":
          version: 0.0.0
          resolution: "builder@exec:./build.js#./build.js::hash=1"

        "left-pad@npm:^1.3.0":
          resolution: "left-pad@npm:1.3.0"

        "patched@patch:x":
          resolution: "patched@patch:left-pad@npm%3A1.3.0#./p.patch"

        "fork@https://github.com/o/fork.git":
          resolution: "fork@https://github.com/o/fork.git#commit=abc"
        """, d + "/berry/yarn.lock")
        #expect(kinds(LockfileSources.report(for: d + "/berry/yarn.lock")) == ["builder": .exec, "fork": .git])

        try write("""
        lockfileVersion: '9.0'
        packages:
          left-pad@1.3.0:
            resolution: {integrity: sha512-abc}
          odd@1.0.0:
            resolution: {tarball: https://files.example/odd-1.0.0.tgz}
        """, d + "/pnpm-lock.yaml")
        #expect(kinds(LockfileSources.report(for: d + "/pnpm-lock.yaml")) == ["odd": .tarball])

        try write("""
        GIT
          remote: https://github.com/rails/rails.git
          revision: abc
          specs:
            rails (7.1.0)
              actionpack (= 7.1.0)

        PATH
          remote: engines/local
          specs:
            local (0.1.0)

        GEM
          remote: http://rubygems.org/
          specs:
            rack (3.0.0)
        """, d + "/Gemfile.lock")
        let gems = LockfileSources.report(for: d + "/Gemfile.lock")
        #expect(kinds(gems) == ["rails": .git, "": .insecureHTTP])
        #expect(gems.hosts == ["github.com", "rubygems.org"])
        #expect(!LockfileSources.report(for: d + "/Cargo.lock").supported)
    }

    @Test func inventoryTracksChangesAndFirstSeen() throws {
        let d = try tempDir(); defer { try? FileManager.default.removeItem(atPath: d) }
        let lockPath = d + "/p/package-lock.json"
        try write("{}", lockPath)
        let lock = DependencyScan.Lockfile(project: d + "/p", path: lockPath, ecosystem: "npm")
        let inv = DependencyInventory(directory: d + "/data")
        func result(_ pkgs: [(String, String)], checked: Bool = true) -> DependencyScan.Result {
            var r = DependencyScan.Result()
            r.lockfiles = [lock]
            if checked { r.checked = [lockPath]; r.packages = [lockPath: pkgs.map { .init(name: $0.0, version: $0.1) }] }
            return r
        }
        func src(_ hosts: Set<String>) -> [String: LockfileSources.Report] { var s = LockfileSources.Report(); s.hosts = hosts; return [lockPath: s] }
        let t0 = Date(timeIntervalSince1970: 1_800_000_000)

        let first = inv.record(result([("left-pad", "1.3.0"), ("@scope/x", "1.0.0")]), sources: src(["registry.npmjs.org"]), now: t0)
        #expect(first.changes[lockPath]?.firstCheck == true)
        #expect(SSHInventory.facts(inv.path, home: d)?.mode == 0o600)

        let t1 = t0.addingTimeInterval(10 * 86400)
        let second = inv.record(result([("left-pad", "1.3.1"), ("@scope/x", "1.0.0"), ("new-thing", "0.1.0")]),
                                sources: src(["registry.npmjs.org", "npm.evil.example"]), now: t1)
        let c = try #require(second.changes[lockPath])
        #expect(!c.firstCheck && c.added == [.init(name: "new-thing", version: "0.1.0")] && c.removed.isEmpty)
        #expect(c.updated == [.init(name: "left-pad", from: "1.3.0", to: "1.3.1")] && c.newHosts == ["npm.evil.example"])
        #expect(second.firstSeen(lockPath, .init(name: "@scope/x", version: "1.0.0")) == t0)       // kept
        #expect(second.firstSeen(lockPath, .init(name: "new-thing", version: "0.1.0")) == t1)

        // A lockfile that couldn't be checked keeps its record; it isn't treated as emptied.
        _ = inv.record(result([], checked: false), sources: [:], now: t1)
        let third = inv.record(result([("left-pad", "1.3.1"), ("@scope/x", "1.0.0"), ("new-thing", "0.1.0")]),
                               sources: src(["registry.npmjs.org", "npm.evil.example"]), now: t1)
        #expect(third.changes[lockPath]?.isEmpty == true)
        // A re-check with nothing new keeps showing the changes found before (until the lockfile changes again).
        let kept = third.keepingChanges(from: second)
        #expect(kept.changes[lockPath] == c)
        let fourth = inv.record(result([("left-pad", "1.3.2"), ("@scope/x", "1.0.0"), ("new-thing", "0.1.0")]),
                                sources: src(["registry.npmjs.org", "npm.evil.example"]), now: t1)
        #expect(fourth.keepingChanges(from: second).changes[lockPath]?.updated == [.init(name: "left-pad", from: "1.3.1", to: "1.3.2")])
    }

    @Test func findingsForSourcesChangesAndLongHeldMalware() throws {
        let lock = DependencyScan.Lockfile(project: "/fixture/p", path: "/fixture/p/package-lock.json", ecosystem: "npm")
        var r = DependencyScan.Result()
        r.lockfiles = [lock]; r.checked = [lock.path]
        let evil = DependencyScan.Issue(lockfile: lock, name: "evil", version: "1.0.0",
                                        advisories: [.init(id: "MAL-2026-1", aliases: [], summary: "", score: nil, label: nil, fixed: [])])
        r.issues = [evil]
        var src = LockfileSources.Report()
        src.hosts = ["registry.npmjs.org", "npm.evil.example", "evil.example"]
        src.unusual = [.init(kind: .insecureHTTP, host: "evil.example", package: "plain"), .init(kind: .git, host: "github.com", package: "fork")]
        var record = DependencyInventory.Record()
        record.changes[lock.path] = .init(firstCheck: false, added: [.init(name: "evil", version: "1.0.0")], newHosts: ["npm.evil.example"])
        let now = Date()
        record.firstSeen[lock.path] = ["evil@1.0.0": now.addingTimeInterval(-21 * 86400).timeIntervalSince1970]

        let section = DependencyScan.section(from: r, toolAvailable: true, sources: [lock.path: src], inventory: record, now: now)
        let rules = Set(section.findings.map(\.rule))
        #expect(rules.isSuperset(of: ["deps.malicious", "deps.source-insecure", "deps.source-new-host", "deps.source-direct"]))
        let m = try #require(section.findings.first { $0.rule == "deps.malicious" })
        #expect(m.title.hasPrefix("Malicious package you've had for a while") && m.evidence.contains("Franger first saw it"))
        #expect(section.findings.first?.rule == "deps.malicious")                 // most severe first
        let flags = section.entries.first?.flags ?? []
        #expect(flags.contains { $0.hasPrefix("Since the last check: 1 added, new source npm.evil.example") })
        #expect(flags.contains("Downloads from evil.example, npm.evil.example"))

        // A first check never reports "new source": everything is new then.
        record.changes[lock.path]?.firstCheck = true
        #expect(!DependencyScan.section(from: r, toolAvailable: true, sources: [lock.path: src], inventory: record).findings.contains { $0.rule == "deps.source-new-host" })
    }
}
