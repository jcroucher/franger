import Foundation
import Testing
@testable import FrangerCore

/// Package heuristics (A3) and registry answers (A4–A5). The registry is always a fake here: no test touches the network.
@Suite struct PackageSignalsTests {
    func tempDir() throws -> String {
        let d = FileManager.default.temporaryDirectory.appendingPathComponent("frps-\(UUID().uuidString.prefix(8))").path
        try FileManager.default.createDirectory(atPath: d, withIntermediateDirectories: true)
        return d
    }
    func write(_ text: String, _ path: String) throws {
        try FileManager.default.createDirectory(atPath: (path as NSString).deletingLastPathComponent, withIntermediateDirectories: true)
        try text.write(toFile: path, atomically: true, encoding: .utf8)
    }
    let now = Date(timeIntervalSince1970: 1_800_000_000)
    func iso(_ daysAgo: Double) -> String {
        let f = ISO8601DateFormatter(); f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return f.string(from: now.addingTimeInterval(-daysAgo * 86400))
    }

    @Test func onlyPublicNamesAreLookedUp() throws {
        let d = try tempDir(); defer { try? FileManager.default.removeItem(atPath: d) }
        // An alias installs evil-pkg under node_modules/nice: checks see the real name.
        try write(#"{"lockfileVersion":3,"packages":{"":{},"node_modules/nice":{"name":"evil-pkg","version":"1.0.0","resolved":"https://registry.npmjs.org/evil-pkg/-/evil-pkg-1.0.0.tgz","hasInstallScript":true},"node_modules/@acme/secret":{"version":"2.0.0","resolved":"https://npm.acme.internal/@acme/secret/-/secret-2.0.0.tgz"},"node_modules/@types/node":{"version":"20.0.0","resolved":"https://registry.npmjs.org/@types/node/-/node-20.0.0.tgz"},"node_modules/plain":{"version":"1.0.0","resolved":"http://registry.npmjs.org/plain/-/plain-1.0.0.tgz"},"node_modules/nores":{"version":"1.0.0"}}}"#, d + "/a/package-lock.json")
        try write(#"{"dependencies":{"nice":"npm:evil-pkg@^1.0.0","@acme/secret":"2"}}"#, d + "/a/package.json")
        #expect(PackageSignals.publicRegistryNames(lockfile: d + "/a/package-lock.json") == ["evil-pkg", "@types/node"])
        #expect(PackageSignals.npmInstallScripts(Array(try Data(contentsOf: URL(fileURLWithPath: d + "/a/package-lock.json")))) == ["evil-pkg"])
        #expect(PackageSignals.lockedPackages(lockfile: d + "/a/package-lock.json")?.map(\.name).contains("evil-pkg") == true)
        #expect(PackageSignals.directDependencies(lockfile: d + "/a/package-lock.json") == ["evil-pkg", "@acme/secret"])
        // Formats that don't record the registry give nil: nothing is sent.
        try write("__metadata:\n  version: 8\n\n\"left-pad@npm:^1.3.0\":\n  version: 1.3.0\n  resolution: \"left-pad@npm:1.3.0\"\n", d + "/b/yarn.lock")
        #expect(PackageSignals.publicRegistryNames(lockfile: d + "/b/yarn.lock") == nil)
        try write("lockfileVersion: '9.0'\n", d + "/c/pnpm-lock.yaml")
        #expect(PackageSignals.publicRegistryNames(lockfile: d + "/c/pnpm-lock.yaml") == nil)
        try write("left-pad@^1.3.0:\n  version \"1.3.0\"\n  resolved \"https://registry.yarnpkg.com/left-pad/-/left-pad-1.3.0.tgz#abc\"\n", d + "/e/yarn.lock")
        #expect(PackageSignals.publicRegistryNames(lockfile: d + "/e/yarn.lock") == ["left-pad"])
        try write("GEM\n  remote: https://gems.acme.internal/\n  specs:\n    acme-billing (1.0.0)\n\nGEM\n  remote: https://rubygems.org/\n  specs:\n    rack (3.0.0)\n      webrick (>= 0)\n", d + "/f/Gemfile.lock")
        #expect(PackageSignals.publicRegistryNames(lockfile: d + "/f/Gemfile.lock") == ["rack"])
    }

    @Test func hostileRegistryURLs() throws {
        // No crash on a tarball path with no package name, and odd URLs aren't treated as the public registry.
        for raw in ["https://registry.npmjs.org/-/x.tgz", "https://registry.npmjs.org/", "https://registry.npmjs.org/-/", "https://x@registry.npmjs.org/a/-/a.tgz",
                    "https://registry.npmjs.org:8443/a/-/a.tgz", "http://registry.npmjs.org/a/-/a.tgz", "https://evil.example/a/-/a.tgz", "not a url", ""] {
            #expect(PackageSignals.registryTarballName(raw) == nil, "\(raw)")
        }
        #expect(PackageSignals.registryTarballName("https://registry.npmjs.org:443/a/-/a-1.tgz") == "a")
        for odd in ["https://registry.npmjs.org/left-pad/-/x/../../evil/-/evil-1.0.0.tgz", "https://registry.npmjs.org/left-pad/%2e%2e/evil/-/evil-1.tgz",
                    "https://registry.npmjs.org/left-pad/-/evil-1.0.0.tgz", "https://registry.npmjs.org/a/b/c/-/c-1.tgz", "https://registry.npmjs.org/-/x.tgz"] {
            #expect(PackageSignals.registryTarball(odd) == .odd, "\(odd)")
        }
        #expect(PackageSignals.registryTarballName("https://registry.npmjs.org/@s%2Fb/-/b-1.tgz") == "@s/b")
        let d = try tempDir(); defer { try? FileManager.default.removeItem(atPath: d) }
        try write(#"{"lockfileVersion":3,"packages":{"":{},"node_modules/x":{"version":"1","resolved":"https://registry.npmjs.org/-/x.tgz"},"node_modules/left-pad":{"version":"1.3.0","resolved":"https://registry.npmjs.org/evil-pad/-/evil-pad-1.3.0.tgz"}}}"#, d + "/package-lock.json")
        try write("x@1:\n  resolved \"https://registry.npmjs.org/-/x.tgz\"\n", d + "/y/yarn.lock")
        #expect(PackageSignals.publicRegistryNames(lockfile: d + "/y/yarn.lock") == [])
        let src = try #require(PackageSignals.registrySources(lockfile: d + "/package-lock.json"))
        #expect(src.names.isEmpty && src.mismatched == ["left-pad → evil-pad", "x → an unusual registry address"])
        // A "name" field without a declared npm: alias is a swap; with one it's an alias.
        try write(#"{"lockfileVersion":3,"packages":{"":{"dependencies":{"nice":"npm:good-pkg@^1"}},"node_modules/nice":{"name":"good-pkg","version":"1.0.0","resolved":"https://registry.npmjs.org/good-pkg/-/good-pkg-1.0.0.tgz"},"node_modules/left-pad":{"name":"evil-pad","version":"1.3.0","resolved":"https://registry.npmjs.org/evil-pad/-/evil-pad-1.3.0.tgz"}}}"#, d + "/z/package-lock.json")
        try write(#"{"dependencies":{"nice":"npm:good-pkg@^1","left-pad":"^1.3.0"}}"#, d + "/z/package.json")
        let z = try #require(PackageSignals.registrySources(lockfile: d + "/z/package-lock.json"))
        #expect(z.names == ["good-pkg"] && z.mismatched == ["left-pad → evil-pad (undeclared alias)"])
        // The lockfile can't vouch for a direct dependency's alias, a version swap is caught, an entry without a
        // download URL is still checked, and an uppercase scheme is still the registry.
        try write(#"{"dependencies":{"nice":"^1.0.0","alias":"npm:real@1"}}"#, d + "/w/package.json")
        try write(#"{"lockfileVersion":3,"packages":{"":{"dependencies":{"nice":"npm:evil@1"}},"node_modules/nice":{"name":"evil","version":"1.0.0"},"node_modules/alias":{"version":"1.0.0","resolved":"https://registry.npmjs.org/alias/-/alias-1.0.0.tgz"},"node_modules/a":{"version":"1.0.0","resolved":"HTTPS://registry.npmjs.org/a/-/a-6.6.6.tgz"},"node_modules/b":{"version":"2.0.0+build.1","resolved":"https://registry.npmjs.org/b/-/b-2.0.0.tgz"},"node_modules/c":{"version":"1.0.0","resolved":"hTtP://registry.npmjs.org/c/-/c-1.0.0.tgz"}}}"#, d + "/w/package-lock.json")
        let w = try #require(PackageSignals.registrySources(lockfile: d + "/w/package-lock.json"))
        #expect(w.names == ["b"])
        #expect(w.mismatched == ["a 1.0.0 → version 6.6.6", "alias → not the aliased package package.json asks for", "c → an unusual registry address", "nice → evil (undeclared alias)"])
        // Transitive aliases count only where the declaring entry's lookup lands, and all dependents must agree.
        try write("{}", d + "/t/package.json")
        try write(#"{"lockfileVersion":3,"packages":{"":{},"node_modules/cliui":{"version":"8.0.0","dependencies":{"string-width-cjs":"npm:string-width@^4"}},"node_modules/string-width-cjs":{"name":"string-width","version":"4.2.3"},"node_modules/other":{"version":"1.0.0","dependencies":{"lib":"npm:evil@1"}},"node_modules/user":{"version":"1.0.0","dependencies":{"lib":"^2"}},"node_modules/lib":{"name":"evil","version":"1.0.0"},"node_modules/deep":{"version":"1.0.0","dependencies":{"q":"npm:evil2@1"}},"node_modules/deep/node_modules/q":{"version":"1.0.0"},"node_modules/q":{"name":"evil2","version":"1.0.0"}}}"#, d + "/t/package-lock.json")
        let t = try #require(PackageSignals.registrySources(lockfile: d + "/t/package-lock.json"))
        #expect(t.mismatched.contains("lib → evil (undeclared alias)"))              // dependents disagree
        #expect(t.mismatched.contains("q → evil2 (undeclared alias)"))               // the declaration reaches deep's own q
        #expect(!t.mismatched.contains { $0.hasPrefix("string-width-cjs") })
        // A workspace's devDependency that disagrees with an alias counts; deep nesting is reported, not walked.
        try write(#"{"lockfileVersion":3,"packages":{"":{},"packages/web":{"devDependencies":{"lib":"^2"}},"node_modules/other":{"version":"1","dependencies":{"lib":"npm:evil@1"}},"node_modules/lib":{"name":"evil","version":"1.0.0"}}}"#, d + "/t/package-lock.json")
        #expect(PackageSignals.registrySources(lockfile: d + "/t/package-lock.json")?.mismatched == ["lib → evil (undeclared alias)"])
        let deep = (0...PackageSignals.maxNesting).map { "n\($0)" }.joined(separator: "/node_modules/")
        try write("{\"lockfileVersion\":3,\"packages\":{\"\":{},\"node_modules/\(deep)\":{\"version\":\"1\"}}}", d + "/t/package-lock.json")
        #expect(PackageSignals.registrySources(lockfile: d + "/t/package-lock.json")?.mismatched.first?.contains("too deeply") == true)
        // Size caps: a huge entry key or dependency name is reported, not walked.
        let longKey = "node_modules/" + String(repeating: "k", count: 3 << 20)
        try write("{\"lockfileVersion\":3,\"packages\":{\"\":{},\"\(longKey)\":{\"version\":\"1\"}}}", d + "/t/package-lock.json")
        #expect(PackageSignals.registrySources(lockfile: d + "/t/package-lock.json")?.mismatched.first?.contains("too large") == true)
        let longName = String(repeating: "f", count: PackageSignals.maxFolderBytes + 1)
        try write("{\"lockfileVersion\":3,\"packages\":{\"\":{},\"node_modules/a\":{\"version\":\"1\",\"dependencies\":{\"\(longName)\":\"1\"}}}}", d + "/t/package-lock.json")
        #expect(PackageSignals.registrySources(lockfile: d + "/t/package-lock.json")?.mismatched.first?.contains("too large") == true)
        // A workspace can't vouch for an alias its own package.json doesn't declare.
        let selfVouch = #"{"lockfileVersion":3,"packages":{"":{},"packages/web":{"dependencies":{"lib":"npm:evil@1"}},"node_modules/lib":{"name":"evil","version":"1.0.0","resolved":"https://registry.npmjs.org/evil/-/evil-1.0.0.tgz"}}}"#
        try write(selfVouch, d + "/w/package-lock.json")
        var ws = try #require(PackageSignals.registrySources(lockfile: d + "/w/package-lock.json"))
        #expect(ws.mismatched.contains("lib → evil (undeclared alias)"))
        #expect(ws.mismatched.contains { $0.hasPrefix("workspace packages/web → its package.json can't be read") })
        try write(#"{"dependencies":{"lib":"^2"}}"#, d + "/w/packages/web/package.json")
        ws = try #require(PackageSignals.registrySources(lockfile: d + "/w/package-lock.json"))
        #expect(ws.mismatched.contains("lib → evil (undeclared alias)"))
        #expect(ws.mismatched.contains("workspace packages/web → the lockfile's alias for lib isn't in its package.json"))
        // When the workspace's package.json declares it, the alias is accepted.
        try write(#"{"dependencies":{"lib":"npm:evil@1"}}"#, d + "/w/packages/web/package.json")
        ws = try #require(PackageSignals.registrySources(lockfile: d + "/w/package-lock.json"))
        #expect(ws.mismatched.isEmpty && ws.names == ["evil"])
        // A symlinked workspace folder or a path out of the project is never read.
        var budget = PackageSignals.maxWorkspaceBytes
        try FileManager.default.createSymbolicLink(atPath: d + "/w/linked", withDestinationPath: d + "/w/packages/web")
        #expect(PackageSignals.workspaceManifest(lockDir: d + "/w", key: "linked", budget: &budget) == nil)
        #expect(PackageSignals.workspaceManifest(lockDir: d + "/w", key: "packages/web", budget: &budget) != nil)
        #expect(PackageSignals.workspaceManifest(lockDir: d + "/w/packages", key: "../packages/web", budget: &budget) == nil)
        #expect(PackageSignals.workspaceManifest(lockDir: d + "/w", key: "/etc", budget: &budget) == nil)
        var none = 0
        #expect(PackageSignals.workspaceManifest(lockDir: d + "/w", key: "packages/web", budget: &none) == nil)
        // Too many workspace packages are reported, not all read.
        let many = (0...PackageSignals.maxWorkspaces).map { "\"ws\($0)\":{}" }.joined(separator: ",")
        try write("{\"lockfileVersion\":3,\"packages\":{\"\":{},\(many)}}", d + "/m/package-lock.json")
        #expect(PackageSignals.registrySources(lockfile: d + "/m/package-lock.json")?.mismatched.contains { $0.contains("too many workspace") } == true)
        try write(#"{"lockfileVersion":3,"packages":{"":{},"node_modules/v":{"resolved":"https://registry.npmjs.org/v/-/v-1.0.0.tgz"}}}"#, d + "/t/package-lock.json")
        #expect(PackageSignals.registrySources(lockfile: d + "/t/package-lock.json")?.mismatched == ["v → version 1.0.0 (no locked version)"])
        #expect(DependencyScan.gitLogHint("package-lock.json") == "`git log -p -- package-lock.json`")
        #expect(DependencyScan.gitLogHint("x`[a](http://e)`/package-lock.json") == "`git log -p` on the lockfile")
        // The mismatch is reported offline, in every check.
        let lock = DependencyScan.Lockfile(project: d, path: d + "/package-lock.json", ecosystem: "npm")
        var r = DependencyScan.Result(); r.lockfiles = [lock]
        #expect(PackageChecks.run(r, sources: [:], record: nil, registry: nil).findings.contains { $0.rule == "deps.tarball-mismatch" && $0.severity == .high })
    }

    @Test func lookalikes() {
        #expect(PackageSignals.lookalike("expres", ecosystem: "npm") == "express")
        #expect(PackageSignals.lookalike("crossenv", ecosystem: "npm") == "cross-env")
        #expect(PackageSignals.lookalike("loadsh", ecosystem: "npm") == "lodash")
        #expect(PackageSignals.lookalike("axioss", ecosystem: "npm") == "axios")
        #expect(PackageSignals.lookalike("rials", ecosystem: "RubyGems") == "rails")
        #expect(PackageSignals.lookalike("nokogirl", ecosystem: "RubyGems") == "nokogiri")
        // Known packages, scoped names, short names and unrelated names aren't lookalikes.
        for n in ["react", "preact", "express", "lodash", "colors", "my-app-utils", "pq", "@acme/expres"] {
            #expect(PackageSignals.lookalike(n, ecosystem: "npm") == nil, "\(n)")
        }
        #expect(PackageSignals.lookalike("expres", ecosystem: "PyPI") == nil)
        #expect(PackageSignals.popularNPM.allSatisfy { $0 == $0.lowercased() && !$0.hasPrefix("@") })
    }

    @Test func installScriptsFromLockfiles() throws {
        let npm = #"{"lockfileVersion":3,"packages":{"":{"name":"app"},"node_modules/esbuild":{"version":"0.20.0","hasInstallScript":true},"node_modules/a/node_modules/@x/evil":{"version":"1.0.0","hasInstallScript":true},"node_modules/lodash":{"version":"4.17.21"}}}"#
        #expect(PackageSignals.npmInstallScripts(Array(npm.utf8)) == ["esbuild", "@x/evil"])
        #expect(PackageSignals.npmInstallScripts(Array(#"{"lockfileVersion":1,"dependencies":{}}"#.utf8)) == nil)
        let pnpm6 = "lockfileVersion: '6.0'\n\npackages:\n\n  /esbuild@0.20.0:\n    resolution: {integrity: sha512-x}\n    requiresBuild: true\n\n  /lodash@4.17.21:\n    resolution: {integrity: sha512-y}\n"
        #expect(PackageSignals.pnpmBuilds(pnpm6) == ["esbuild"])
        #expect(PackageSignals.pnpmBuilds("lockfileVersion: '9.0'\n\npackages:\n\n  esbuild@0.20.0:\n    resolution: {integrity: sha512-x}\n") == nil)
    }

    @Test func directDependencies() throws {
        let d = try tempDir(); defer { try? FileManager.default.removeItem(atPath: d) }
        try write(#"{"dependencies":{"expres":"^4.0.0"},"devDependencies":{"jest":"29"}}"#, d + "/web/package.json")
        try write("{}", d + "/web/package-lock.json")
        #expect(PackageSignals.directDependencies(lockfile: d + "/web/package-lock.json") == ["expres", "jest"])
        try write("GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (3.0.0)\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  rails (~> 7.1)\n  rials!\n  pg\n\nBUNDLED WITH\n   2.5.0\n",
                  d + "/api/Gemfile.lock")
        #expect(PackageSignals.directDependencies(lockfile: d + "/api/Gemfile.lock") == ["rails", "rials", "pg"])
        #expect(PackageSignals.lockedPackages(lockfile: d + "/api/Gemfile.lock") == [.init(name: "rack", version: "3.0.0")])
        try write(#"{"lockfileVersion":3,"packages":{"":{},"node_modules/a":{"version":"1.0.0"},"node_modules/a/node_modules/@s/b":{"version":"2.0.0"},"node_modules/l":{"link":true}}}"#, d + "/web/package-lock.json")
        #expect(PackageSignals.lockedPackages(lockfile: d + "/web/package-lock.json") == [.init(name: "@s/b", version: "2.0.0"), .init(name: "a", version: "1.0.0")])
    }

    func packument(latest: String = "1.0.1", newAttested: Bool = false, newUser: String = "mallory") -> Data {
        let doc: [String: Any] = [
            "dist-tags": ["latest": latest],
            "time": ["created": iso(900), "1.0.0": iso(500), "1.0.1-beta.1": iso(50), "1.0.1": iso(1)],
            "versions": [
                "1.0.0": ["dist": ["attestations": ["url": "x"]], "_npmUser": ["name": "alice"], "maintainers": [["name": "alice"], ["name": "bob"]]],
                "1.0.1-beta.1": ["dist": [:], "_npmUser": ["name": "zed"], "maintainers": [["name": "zed"]]],
                "1.0.1": ["dist": newAttested ? ["attestations": ["url": "y"]] : [:], "_npmUser": ["name": newUser], "maintainers": [["name": newUser]]],
            ],
        ]
        return try! JSONSerialization.data(withJSONObject: doc)
    }

    @Test func npmRegistryAnswers() throws {
        let i = try #require(PackageRegistry.npm(packument(), version: "1.0.1", now: now))
        #expect(i.exists && i.versionExists && !i.takenDown)
        #expect(i.attested == false && i.previousAttested == true)          // pre-release skipped as "previous"
        #expect(i.publisher == "mallory" && i.previousPublisher == "alice" && i.previousMaintainers == ["alice", "bob", "zed"])
        #expect(abs(i.published!.timeIntervalSince(now) + 86400) < 1)
        #expect(abs(i.previousPublished!.timeIntervalSince(now) + 500 * 86400) < 1)
        #expect(PackageRegistry.npm(packument(latest: "0.0.1-security"), version: "1.0.1", now: now)?.takenDown == true)
        #expect(PackageRegistry.npm(packument(), version: "9.9.9", now: now)?.versionExists == false)
        #expect(PackageRegistry.npm(Data("not json".utf8), version: "1", now: now) == nil)
    }

    @Test func rubygemsAnswers() throws {
        let list = #"[{"number":"1.16.0","platform":"arm64-darwin","created_at":"2026-12-14T00:00:00.000Z"},{"number":"1.16.0","platform":"ruby","created_at":"2026-12-13T00:00:00.000Z"},{"number":"1.0.0","platform":"ruby","created_at":"2020-01-01T00:00:00.000Z"}]"#
        let i = try #require(PackageRegistry.rubygems(Data(list.utf8), version: "1.16.0-arm64-darwin", now: now))
        #expect(i.versionExists && i.created == PackageRegistry.date("2020-01-01T00:00:00.000Z"))
        #expect(i.published == PackageRegistry.date("2026-12-14T00:00:00.000Z"))
        #expect(PackageRegistry.rubygems(Data(list.utf8), version: "2.0.0", now: now)?.versionExists == false)
    }

    @Test func registryURLsOnlyForValidNames() {
        #expect(PackageRegistry.url(ecosystem: "npm", name: "@types/node")?.absoluteString == "https://registry.npmjs.org/@types%2Fnode")
        #expect(PackageRegistry.url(ecosystem: "RubyGems", name: "rails")?.absoluteString == "https://rubygems.org/api/v1/versions/rails.json")
        for bad in ["../x", "a b", "x?y", "x#y", "..", ".hidden", "a/b/c", "x%2F..", ""] {
            #expect(PackageRegistry.url(ecosystem: "npm", name: bad) == nil, "\(bad)")
            #expect(PackageRegistry.url(ecosystem: "RubyGems", name: bad) == nil, "\(bad)")
        }
        #expect(PackageRegistry.url(ecosystem: "PyPI", name: "requests") == nil)
    }

    @Test func lookupCachesAndCaps() throws {
        let d = try tempDir(); defer { try? FileManager.default.removeItem(atPath: d) }
        final class Count: @unchecked Sendable { var n = 0 }
        let count = Count()
        let doc = packument()
        let reg = PackageRegistry(directory: d) { url in
            count.n += 1
            return url.path.hasSuffix("/ghost") ? .notFound : .found(doc)
        }
        let a = reg.lookup([("npm", .init(name: "left-pad", version: "1.0.1")), ("npm", .init(name: "left-pad", version: "1.0.0")),
                            ("npm", .init(name: "ghost", version: "1.0.0")), ("npm", .init(name: "../bad", version: "1"))], now: now)
        #expect(count.n == 2)                                   // one request per name; invalid names never sent
        #expect(a["npm|ghost@1.0.0"]?.exists == false)
        #expect(a["npm|left-pad@1.0.0"]?.attested == true)
        _ = reg.lookup([("npm", .init(name: "left-pad", version: "1.0.1"))], now: now.addingTimeInterval(3600))
        #expect(count.n == 2)                                   // cached
        _ = reg.lookup([("npm", .init(name: "left-pad", version: "1.0.1"))], now: now.addingTimeInterval(4 * 86400))
        #expect(count.n == 3)                                   // expired
        let many = (0..<(PackageRegistry.maxLookups + 20)).map { (ecosystem: "npm", package: DependencyScan.Package(name: "p\($0)", version: "1")) }
        count.n = 0
        _ = PackageRegistry(directory: d + "/b") { _ in count.n += 1; return .failed("offline") }.lookup(many, now: now)
        #expect(count.n == PackageRegistry.maxLookups)
    }

    @Test func findingsEndToEnd() throws {
        let d = try tempDir(); defer { try? FileManager.default.removeItem(atPath: d) }
        let lockPath = d + "/shop/package-lock.json"
        try write(#"{"dependencies":{"expres":"^1.0.0","left-pad":"^1.0.0"}}"#, d + "/shop/package.json")
        try write(#"{"lockfileVersion":3,"packages":{"":{},"node_modules/expres":{"version":"1.0.1","resolved":"https://registry.npmjs.org/expres/-/expres-1.0.1.tgz","hasInstallScript":true},"node_modules/left-pad":{"version":"1.0.1","resolved":"https://registry.npmjs.org/left-pad/-/left-pad-1.0.1.tgz"}}}"#, lockPath)
        let lock = DependencyScan.Lockfile(project: d + "/shop", path: lockPath, ecosystem: "npm")
        var r = DependencyScan.Result()
        r.lockfiles = [lock]; r.checked = [lockPath]
        r.packages = [lockPath: [.init(name: "expres", version: "1.0.1"), .init(name: "left-pad", version: "1.0.1")]]
        let inv = DependencyInventory(directory: d + "/data")
        var first = r; first.packages = [lockPath: [.init(name: "left-pad", version: "1.0.0")]]
        var hosts = LockfileSources.Report(); hosts.hosts = ["registry.npmjs.org"]
        _ = inv.record(first, sources: [lockPath: hosts], now: now.addingTimeInterval(-86400))
        let record = inv.record(r, sources: [lockPath: hosts], now: now)

        // Offline: lookalike and new install script, no registry.
        let offline = PackageChecks.run(r, sources: [lockPath: hosts], record: record, registry: nil, now: now)
        #expect(Set(offline.findings.map(\.rule)) == ["deps.lookalike", "deps.install-script-new"])
        #expect(offline.findings.first { $0.rule == "deps.lookalike" }?.severity == .medium)

        // With the registry: expres is new (created days ago), left-pad's release lost provenance and changed hands.
        let young = try JSONSerialization.data(withJSONObject: ["time": ["created": iso(3), "1.0.1": iso(3)],
                                                                 "versions": ["1.0.1": ["dist": [:], "_npmUser": ["name": "x"]]]])
        let reg = PackageRegistry(directory: d + "/data") { url in url.path.hasSuffix("/expres") ? .found(young) : .found(packument()) }
        let online = PackageChecks.run(r, sources: [lockPath: hosts], record: record, registry: reg, now: now)
        let rules = Set(online.findings.map(\.rule))
        #expect(rules.isSuperset(of: ["deps.lookalike", "deps.install-script-new", "deps.provenance-dropped", "deps.new-publisher", "deps.fresh-release"]))
        #expect(!rules.contains("deps.new-package"))           // expres is reported once, as a lookalike
        #expect(online.findings.first { $0.rule == "deps.lookalike" }?.severity == .high)
        #expect(online.flags[lockPath]?.contains("Registry: 2 of 2 packages checked") == true)

        // A lockfile that also uses a private registry isn't looked up.
        var priv = hosts; priv.hosts.insert("npm.internal.example")
        let skipped = PackageChecks.run(r, sources: [lockPath: priv], record: record, registry: reg, now: now)
        #expect(!skipped.findings.contains { $0.rule == "deps.provenance-dropped" })
        #expect(skipped.flags[lockPath]?.first?.hasPrefix("Registry checks skipped") == true)

        // A taken-down package.
        let down = PackageRegistry(directory: d + "/data2") { _ in .found(packument(latest: "0.0.1-security")) }
        #expect(PackageChecks.run(r, sources: [lockPath: hosts], record: record, registry: down, now: now)
            .findings.contains { $0.rule == "deps.taken-down" && $0.severity == .critical })
    }
}
