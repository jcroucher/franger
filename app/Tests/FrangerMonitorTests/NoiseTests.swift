import Foundation
import Testing
@testable import FrangerMonitor

/// Patterns from a real Mac's first days of monitoring that were reported as incidents but are routine, next to
/// the stealer behaviour they resemble, which must still be reported. Synthetic paths and programs only.
struct NoiseTests {
    let h = Fixture.home
    var keychain: String { h + "/Library/Keychains/login.keychain-db" }
    let chrome = Fixture.Proc(path: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", signingID: "com.google.Chrome",
                              teamID: "EQHXZ8M8AV", platform: false, flags: 0x1_0001, pid: 500)
    let teams = Fixture.Proc(path: "/Applications/Microsoft Teams.app/Contents/MacOS/MSTeams", signingID: "com.microsoft.teams2",
                             teamID: "UBF8T346G9", platform: false, flags: 0x1_0001, pid: 510)
    let testingChrome = Fixture.Proc(path: "/fixture/cache/puppeteer/Google Chrome for Testing", signingID: "Google Chrome for Testing",
                                     platform: false, flags: 0x2, pid: 520)
    let node = Fixture.Proc(path: "/opt/homebrew/bin/node", signingID: "node", teamID: "HX7739G8FX", platform: false, flags: 0x1_0001, pid: 530)

    /// The installed apps' teams, as ContainerTeams would find them.
    var trust: TrustPolicy {
        var t = TrustPolicy()
        t.home = Fixture.home
        t.containerTeam = { ["com.microsoft.teams2": "UBF8T346G9"][$0] }
        t.ghBuilds = ["/opt/homebrew/Cellar/gh/2.105.0/bin/gh": String(repeating: "A1", count: 20)]
        return t
    }

    func run(_ lines: [String]) throws -> MonitorEngine {
        let engine = try MonitorEngine(rules: Fixture.rules, trust: trust, store: nil, config: Fixture.quick)
        _ = try Fixture.run(lines, engine: engine)
        return engine
    }

    func copies(_ lines: [String]) throws -> [Incident] {
        let engine = try run(lines)
        return engine.drain().incidents.filter { $0.kind == .copied }
    }

    @Test func keychainSavesAndCachesAreNotCopies() throws {
        // A signed app using the keychain: macOS saves it next to itself (journal and lock files), the app writes caches.
        #expect(try copies([
            Fixture.open(keychain, proc: chrome, seq: 1, global: 1),
            Fixture.create(h + "/Library/Keychains", name: "login.keychain-db.sb-c6433273-1pSsaJ", proc: chrome, seq: 2, global: 2),
            Fixture.open(keychain, proc: chrome, seq: 3, global: 3),
            Fixture.create(h + "/Library/Keychains", name: ".fl34AC2A0A", proc: chrome, seq: 4, global: 4),
            Fixture.open(keychain, proc: testingChrome, seq: 5, global: 5),
            Fixture.create("/private/var/folders/9k/T/puppeteer_dev_chrome_profile-M0UAmj", name: "GPUPersistentCache", proc: testingChrome, seq: 6, global: 6),
        ]).isEmpty)
    }

    @Test func copiesThatLookLikeCopiesAreStillReported() throws {
        // Same name elsewhere, an archive, or Apple's copy tools under any name.
        let cp = Fixture.Proc(path: "/bin/cp", signingID: "com.apple.cp", pid: 540)
        let found = try copies([
            Fixture.open(keychain, proc: node, seq: 1, global: 1),
            Fixture.create("/private/tmp/x", name: "login.keychain-db", proc: node, seq: 2, global: 2),
            Fixture.open(keychain, proc: chrome, seq: 3, global: 3),
            Fixture.create("/private/tmp/y", name: "out.zip", proc: chrome, seq: 4, global: 4),
            Fixture.open(h + "/.ssh/id_ed25519", proc: cp, seq: 5, global: 5),
            Fixture.create("/private/tmp/z", name: "k", proc: cp, seq: 6, global: 6),
        ])
        #expect(found.count == 3)
        #expect(found.allSatisfy { $0.severity == .high })
    }

    @Test func anAppReadingItsOwnSandboxIsTheOwner() throws {
        let cookies = h + "/Library/Containers/com.microsoft.teams2/Data/Library/Cookies/Cookies.binarycookies"
        var helper = teams
        helper.signingID = "com.microsoft.teams2.helper"
        helper.pid = 511
        // An ad-hoc program can claim any signing ID, so it's never the owner.
        var impostor = testingChrome
        impostor.signingID = "com.microsoft.teams2"
        impostor.pid = 512
        // Same signing ID, another developer's team: not the owner.
        var otherTeam = teams
        otherTeam.teamID = "ZZZZZZZZZZ"
        otherTeam.pid = 513
        let engine = try run([
            Fixture.open(cookies, proc: teams, seq: 1, global: 1),
            Fixture.open(cookies, proc: helper, seq: 2, global: 2),
            Fixture.open(cookies, proc: impostor, seq: 3, global: 3),
            Fixture.open(cookies, proc: otherTeam, seq: 4, global: 4),
        ])
        let out = engine.drain()
        #expect(out.accesses.map(\.trust) == [.owner("com.microsoft.teams2"), .owner("com.microsoft.teams2"), .none, .none])
        let t = trust
        // Another app, a look-alike ID, a container nobody's installed app owns, or a path that only contains the
        // folder name somewhere else: not the owner.
        #expect(t.ownContainer(of: ProcessIdentity(executablePath: "/x", signingID: "com.google.Chrome", teamID: "EQHXZ8M8AV", pid: 1), path: cookies) == nil)
        #expect(t.ownContainer(of: ProcessIdentity(executablePath: "/x", signingID: "com.microsoft.teams2x", teamID: "UBF8T346G9", pid: 1), path: cookies) == nil)
        #expect(t.ownContainer(of: ProcessIdentity(executablePath: "/x", signingID: "com.example.unknown", teamID: "UBF8T346G9", pid: 1),
                               path: h + "/Library/Containers/com.example.unknown/Data/x") == nil)
        #expect(t.ownContainer(of: ProcessIdentity(executablePath: "/x", signingID: "com.microsoft.teams2", teamID: "UBF8T346G9", pid: 1),
                               path: "/private/tmp/fake/Library/Containers/com.microsoft.teams2/Data/x") == nil)
        // Apple's programs: only Apple's containers.
        #expect(t.ownContainer(of: ProcessIdentity(executablePath: "/x", signingID: "com.apple.Safari", platformBinary: true, pid: 1),
                               path: h + "/Library/Containers/com.apple.Safari/Data/x") == "com.apple.Safari")
        #expect(t.ownContainer(of: ProcessIdentity(executablePath: "/x", signingID: "com.microsoft.teams2", platformBinary: true, pid: 1),
                               path: cookies) == nil)
    }

    @Test func aKnownUnsignedBuildGoesQuietAfterADay() throws {
        let gh = Fixture.Proc(path: "/opt/homebrew/Cellar/gh/2.105.0/bin/gh", signingID: "a.out", platform: false, flags: 0x2, pid: 550)
        let hosts = h + "/.config/gh/hosts.yml"
        let engine = try run([
            Fixture.open(hosts, proc: gh, seq: 1, global: 1, time: "2026-12-11T04:18:53.000000000Z"),
            Fixture.open(hosts, proc: gh, seq: 2, global: 2, time: "2026-12-11T09:00:00.000000000Z"),  // same day: still reported
            Fixture.open(hosts, proc: gh, seq: 3, global: 3, time: "2026-12-13T09:00:00.000000000Z"),  // two days on: quiet
        ])
        let flagged = engine.drain().incidents.filter { $0.kind == .unattributed }
        #expect(flagged.count == 2)
        // A new build (different hash) is news again.
        var updated = gh
        updated.cdhash = String(repeating: "B2", count: 20)
        let e2 = try run([
            Fixture.open(hosts, proc: gh, seq: 1, global: 1, time: "2026-12-11T04:18:53.000000000Z"),
            Fixture.open(hosts, proc: updated, seq: 2, global: 2, time: "2026-12-13T09:00:00.000000000Z"),
        ])
        #expect(e2.drain().incidents.filter { $0.kind == .unattributed }.count == 2)
    }
}

extension NoiseTests {
    @Test func copiesUnderAnyNameOfFileCredentialsAreMedium() throws {
        var node2 = node, node3 = node
        node2.pid = 531
        node3.pid = 532
        let found = try copies([
            // node reading an SSH key, then writing a file with an unrelated name: medium.
            Fixture.open(h + "/.ssh/id_ed25519", proc: node, seq: 1, global: 1),
            Fixture.create("/private/tmp/stage", name: "a1", proc: node, seq: 2, global: 2),
            // Same, but into a cache folder: not reported.
            Fixture.open(h + "/.aws/credentials", proc: node2, seq: 3, global: 3),
            Fixture.create(h + "/Library/Caches/com.example", name: "blob", proc: node2, seq: 4, global: 4),
            // A package token file then npm's cache: not a file credential, not reported.
            Fixture.open(h + "/.npmrc", proc: node3, seq: 5, global: 5),
            Fixture.create(h + "/.npm/_cacache/tmp", name: "x9", proc: node3, seq: 6, global: 6),
        ])
        #expect(found.map(\.severity) == [.medium])
        #expect(found.first?.categories == [.sshKey])
    }

    @Test func unsignedReadsOfTheMostSensitiveKindsNeverGoQuiet() throws {
        let tool = Fixture.Proc(path: "/opt/homebrew/Cellar/tool/1/bin/tool", signingID: "tool", platform: false, flags: 0x2, pid: 560)
        var script = tool
        script.path = "/fixture/bin/python3.12"
        script.pid = 561
        let engine = try run([
            Fixture.open(h + "/.ssh/id_ed25519", proc: tool, seq: 1, global: 1, time: "2026-12-11T04:18:53.000000000Z"),
            Fixture.open(h + "/.ssh/id_ed25519", proc: tool, seq: 2, global: 2, time: "2026-12-14T04:18:53.000000000Z"),
            Fixture.open(h + "/.aws/credentials", proc: script, seq: 3, global: 3, time: "2026-12-11T04:18:53.000000000Z"),
            Fixture.open(h + "/.aws/credentials", proc: script, seq: 4, global: 4, time: "2026-12-14T04:18:53.000000000Z"),
        ])
        #expect(engine.drain().incidents.filter { $0.kind == .unattributed }.count == 4)
    }
}

extension NoiseTests {
    @Test func onlyApplesOwnKeychainUsersAreAPIUse() throws {
        let p = TrustPolicy()
        func trust(_ id: String, platform: Bool = true, team: String? = nil, path: String = "/System/Library/CoreServices/x") -> Trust {
            p.classify(ProcessIdentity(executablePath: path, signingID: id, teamID: team, platformBinary: platform, pid: 1),
                       category: .keychainFile, path: h + "/Library/Keychains/login.keychain-db")
        }
        #expect(trust("com.apple.sharingd", path: "/usr/libexec/sharingd") == TrustPolicy.keychainAPI)
        // Other /usr/libexec helpers read paths they're given; a daemon's ID elsewhere in libexec doesn't count either.
        #expect(trust("com.apple.sftp-server", path: "/usr/libexec/sftp-server") == .none)
        #expect(trust("com.apple.sharingd", path: "/usr/libexec/other") == .none)
        #expect(trust("com.apple.mail", path: "/System/Applications/Mail.app/Contents/MacOS/Mail") == TrustPolicy.keychainAPI)
        // An Apple binary copied anywhere else keeps Apple's signature, so location decides.
        #expect(trust("com.apple.sharingd", path: "/private/tmp/sharingd") == .none)
        #expect(trust("com.apple.mail", path: "/fixture/home/Mail.app/Contents/MacOS/Mail") == .none)
        // Tools that could send the raw file away, interpreters, and any third-party program: judged as usual.
        // Command-line tool folders fail closed, whatever the name; Apple's `security` tool is never the keychain itself.
        #expect(trust("com.apple.unlisted", path: "/usr/bin/unlisted") == .none)
        #expect(trust("com.apple.unlisted", path: "/private/tmp/unlisted") == .none)
        #expect(trust("com.apple.unlisted", path: "/Library/Developer/CommandLineTools/usr/bin/unlisted") == .none)
        // Apple's security tool at its real path is judged by its command at launch (StealerRules), not by the open;
        // a copy of it elsewhere isn't.
        #expect(trust("com.apple.security", path: "/usr/bin/security") == TrustPolicy.securityTool)
        #expect(trust("com.apple.security", path: "/private/tmp/security") == .none)
        for tool in ["com.apple.curl", "com.apple.nc", "com.apple.scp", "com.apple.cat", "com.apple.osascript", "com.apple.python3",
                     "com.apple.perl5.34", "com.apple.zsh"] {
            #expect(trust(tool) == .none, "\(tool)")
        }
        #expect(trust("python3", path: "/usr/bin/python3") == .none)
        #expect(trust("com.google.Chrome", platform: false, team: "EQHXZ8M8AV") == .none)
    }
}

extension NoiseTests {
    @Test func aLaterKeychainReadDoesNotHideAnEarlierKeyRead() throws {
        // node reads an SSH key, then the keychain, then writes an unrelated file: still the SSH key, medium.
        let found = try copies([
            Fixture.open(h + "/.ssh/id_ed25519", proc: node, seq: 1, global: 1),
            Fixture.open(keychain, proc: node, seq: 2, global: 2),
            Fixture.create("/private/tmp/stage", name: "a1", proc: node, seq: 3, global: 3),
        ])
        #expect(found.map(\.categories) == [[.sshKey]])
    }

    @Test func aFolderMerelyNamedCacheIsNotACache() throws {
        let found = try copies([
            Fixture.open(h + "/.ssh/id_ed25519", proc: node, seq: 1, global: 1),
            Fixture.create("/private/tmp/x/Cache", name: "a1", proc: node, seq: 2, global: 2),
        ])
        #expect(found.count == 1)
    }
}

extension NoiseTests {
    @Test func cloningOrMovingTheKeychainIsNeverAPIUse() throws {
        let finder = Fixture.Proc(path: "/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder", signingID: "com.apple.finder", pid: 570)
        let found = try copies([
            Fixture.clone(keychain, toDir: "/private/tmp/x", name: "k", proc: finder, seq: 1, global: 1),
            Fixture.rename(keychain, toDir: "/private/tmp/y", name: "k", proc: finder, seq: 2, global: 2),
        ])
        #expect(found.count == 2)
    }
}

extension NoiseTests {
    @Test func manyEnvReadsDoNotPushOutAKeyRead() throws {
        var lines = [Fixture.open(h + "/.ssh/id_ed25519", proc: node, seq: 1, global: 1)]
        for i in 0..<6 { lines.append(Fixture.open(h + "/p\(i)/.env", proc: node, seq: 2 + i, global: 2 + i)) }
        lines.append(Fixture.create("/private/tmp/stage", name: "a1", proc: node, seq: 9, global: 9))
        #expect(try copies(lines).map(\.categories) == [[.sshKey]])
    }
}

extension NoiseTests {
    @Test func keyReadsDoNotPushOutAKeychainRead() throws {
        var lines: [String] = []
        for i in 0..<5 { lines.append(Fixture.open(h + "/.ssh/id_\(i)", proc: node, seq: 1 + i, global: 1 + i)) }
        lines.append(Fixture.open(keychain, proc: node, seq: 7, global: 7))
        for i in 0..<5 { lines.append(Fixture.open(h + "/.aws/cfg\(i)", proc: node, seq: 8 + i, global: 8 + i)) }
        lines.append(Fixture.create(h + "/Library/Caches/x", name: "login.keychain-db", proc: node, seq: 20, global: 20))
        let found = try copies(lines)
        #expect(found.map(\.categories) == [[.keychainFile]])
        #expect(found.first?.severity == .high)
    }
}

extension NoiseTests {
    @Test func envReadsDoNotPushOutAKeychainRead() throws {
        var lines = [Fixture.open(keychain, proc: node, seq: 1, global: 1)]
        for i in 0..<8 { lines.append(Fixture.open(h + "/p\(i)/.env", proc: node, seq: 2 + i, global: 2 + i)) }
        lines.append(Fixture.create("/private/tmp/out", name: "login.keychain-db", proc: node, seq: 20, global: 20))
        #expect(try copies(lines).map(\.categories) == [[.keychainFile]])
    }
}

extension NoiseTests {
    @Test func otherKeychainFilesDoNotPushOutTheLoginKeychain() throws {
        // Increasing times within the copy window, so "latest" is well defined.
        func t(_ ms: Int) -> String { String(format: "2026-12-11T04:18:53.%03d000000Z", ms) }
        var lines = [Fixture.open(keychain, proc: node, seq: 1, global: 1, time: t(0))]
        for i in 0..<6 {
            lines.append(Fixture.open(h + "/Library/Keychains/other\(i).keychain-db", proc: node, seq: 2 + i, global: 2 + i, time: t(10 + i * 10)))
        }
        for i in 0..<6 {
            lines.append(Fixture.open(h + "/Library/Keychains/other0.keychain-db", proc: node, seq: 10 + i, global: 10 + i, time: t(100 + i * 10)))
        }
        lines.append(Fixture.create("/private/tmp/out", name: "login.keychain-db", proc: node, seq: 30, global: 30,
                                    time: "2026-12-11T04:18:54.000000000Z"))
        let found = try copies(lines)
        #expect(found.count == 1)
        #expect(found.first?.paths.contains(keychain) == true)
    }
}

extension NoiseTests {
    @Test func aFloodOfDecoysIsReportedAndCannotHideTheRealFile() throws {
        func t(_ ms: Int) -> String { String(format: "2026-12-11T04:18:53.%03d000000Z", ms) }
        var lines = [Fixture.open(keychain, proc: node, seq: 1, global: 1, time: t(0))]
        for i in 0..<40 {
            lines.append(Fixture.open(h + "/Library/Keychains/decoy\(i).keychain-db", proc: node, seq: 2 + i, global: 2 + i, time: t(10 + i * 10)))
        }
        lines.append(Fixture.create("/private/tmp/out", name: "login.keychain-db", proc: node, seq: 60, global: 60,
                                    time: "2026-12-11T04:18:54.000000000Z"))
        let engine = try run(lines)
        let incidents = engine.drain().incidents
        #expect(incidents.filter { $0.kind == .copied }.first?.paths.contains(keychain) == true)
        let sweeps = incidents.filter { $0.kind == .stealerBehaviour && $0.title.contains("at once") }
        #expect(Set(sweeps.map(\.title)).count == 1)
        #expect(sweeps.first?.paths.contains(keychain) == true)
    }

    @Test func aSweepingProcessCopyingUnderAnyNameIsReported() throws {
        func t(_ ms: Int) -> String { String(format: "2026-12-11T04:18:53.%03d000000Z", ms) }
        var lines: [String] = []
        // Decoys on both sides of the real file, then a create with an unrelated name in an unremarkable place.
        for i in 0..<300 {
            let path = i == 150 ? keychain : h + "/Library/Keychains/decoy\(i).keychain-db"
            lines.append(Fixture.open(path, proc: node, seq: 1 + i, global: 1 + i, time: t(i * 3)))
        }
        lines.append(Fixture.create("/private/tmp/out", name: "blob", proc: node, seq: 400, global: 400,
                                    time: "2026-12-11T04:18:54.500000000Z"))
        let out = try run(lines).drain().incidents
        #expect(out.filter { $0.kind == .copied }.count == 1)
        // A handful of reports as the sweep doubles, not one per file; the real file is named first.
        let sweeps = out.filter { $0.kind == .stealerBehaviour }
        #expect(sweeps.count <= 6)
        #expect(sweeps.allSatisfy { $0.paths.count <= 20 })
        #expect(sweeps.last?.paths.first == keychain) // reports after the real file was read name it first
    }

    @Test func aSweepIsTiedToTheProgramThatRead() throws {
        // The sweeping program execs another one in the same process, which then writes a file: still a possible copy.
        func t(_ ms: Int) -> String { String(format: "2026-12-11T04:18:53.%03d000000Z", ms) }
        var lines: [String] = []
        for i in 0..<20 {
            // Keychain files: only the sweep makes an unrelated name count (SSH keys count under any name anyway).
            lines.append(Fixture.open(h + "/Library/Keychains/k\(i).keychain-db", proc: node, seq: 1 + i, global: 1 + i, time: t(i * 10)))
        }
        var next = node
        next.path = "/usr/bin/true"
        next.signingID = "com.apple.true"
        next.teamID = nil
        next.platform = true
        next.flags = 0x2600_0001
        next.cdhash = String(repeating: "C3", count: 20)
        lines.append(Fixture.create("/private/tmp/out", name: "blob", proc: next, seq: 50, global: 50, time: t(500)))
        #expect(try run(lines).drain().incidents.filter { $0.kind == .copied }.count == 1)
    }
}

extension NoiseTests {
    @Test func floodsOfOtherKindsDoNotEvictOneKeyRead() throws {
        func t(_ ms: Int) -> String { String(format: "2026-12-11T04:18:53.%03d000000Z", ms) }
        let key = h + "/.ssh/id_work"
        var lines = [Fixture.open(key, proc: node, seq: 1, global: 1, time: t(0))]
        var n = 2
        let folders = [h + "/Library/Keychains", h + "/.aws", h + "/.config/gh", h + "/.docker"]
        for (k, dir) in folders.enumerated() {
            for i in 0..<512 {
                let name = dir.hasSuffix("Keychains") ? "f\(i).keychain-db" : (dir.hasSuffix(".aws") ? "credentials\(i)" : "f\(i)")
                lines.append(Fixture.open(dir + "/" + name, proc: node, seq: n, global: n, time: t(1 + k * 200 + i / 3)))
                n += 1
            }
        }
        lines.append(Fixture.create("/private/tmp/out", name: "id_work", proc: node, seq: n, global: n, time: "2026-12-11T04:18:54.500000000Z"))
        let copies = try run(lines).drain().incidents.filter { $0.kind == .copied }
        #expect(copies.contains { $0.paths.contains(key) })
    }

    @Test func aSweepIsReportedAgainAfterTheDedupeWindow() throws {
        var lines: [String] = []
        for i in 0..<20 {
            lines.append(Fixture.open(h + "/Library/Keychains/a\(i).keychain-db", proc: node, seq: 1 + i, global: 1 + i,
                                      time: String(format: "2026-12-11T04:18:53.%03d000000Z", i * 10)))
        }
        for i in 0..<20 { // the same process, the same files, 20 minutes later
            lines.append(Fixture.open(h + "/Library/Keychains/a\(i).keychain-db", proc: node, seq: 100 + i, global: 100 + i,
                                      time: String(format: "2026-12-11T04:38:53.%03d000000Z", i * 10)))
        }
        let sweeps = try run(lines).drain().incidents.filter { $0.kind == .stealerBehaviour }
        #expect(sweeps.count == 2)
    }

    @Test func storedSweepListsNameTheRealFileEvenAfterManyDecoys() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("franger-sweep-store-\(UUID().uuidString)").path
        defer { try? FileManager.default.removeItem(atPath: dir) }
        let store = try MonitorStore(directory: dir)
        store.home = Fixture.home
        let engine = try MonitorEngine(rules: Fixture.rules, trust: trust, store: store, config: Fixture.quick)
        func t(_ ms: Int) -> String { String(format: "2026-12-11T04:18:53.%03d000000Z", ms) }
        var lines: [String] = []
        for i in 0..<60 {
            let path = i == 50 ? keychain : h + "/Library/Keychains/decoy\(i).keychain-db"
            lines.append(Fixture.open(path, proc: node, seq: 1 + i, global: 1 + i, time: t(i * 10)))
        }
        let (provider, _) = try Fixture.run(lines, engine: engine)
        try engine.flush(health: provider.health)
        let stored = try store.incidents().filter { $0.kind == .stealerBehaviour }
        #expect(stored.count == 1)
        #expect(stored.first?.paths.first == keychain)
    }
}

extension NoiseTests {
    @Test func patternDecoysCannotOutrankOrDrownTheRealKey() throws {
        func t(_ ms: Int) -> String { String(format: "2026-12-11T04:18:53.%03d000000Z", ms) }
        var lines: [String] = []
        for i in 0..<60 { // id_decoyN match the id_* pattern; the real id_ed25519 comes late
            let path = i == 55 ? h + "/.ssh/id_ed25519" : h + "/.ssh/id_decoy\(i)"
            lines.append(Fixture.open(path, proc: node, seq: 1 + i, global: 1 + i, time: t(i * 10)))
        }
        let sweeps = try run(lines).drain().incidents.filter { $0.kind == .stealerBehaviour }
        #expect(sweeps.count <= 2 + 8 + 2, "\(sweeps.count) \(Set(sweeps.map(\.title)))") // doublings + capped pattern reports + the canonical one
        #expect(sweeps.last?.paths.first == h + "/.ssh/id_ed25519")
    }

    @Test func foldingKeepsEarlierEvidence() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("franger-fold-\(UUID().uuidString)").path
        defer { try? FileManager.default.removeItem(atPath: dir) }
        let store = try MonitorStore(directory: dir)
        func incident(_ paths: [String], _ s: Int) -> Incident {
            Incident(kind: .multiCategory, severity: .high, title: "t", detail: "d", firstSeen: Date(timeIntervalSince1970: Double(s)),
                     lastSeen: Date(timeIntervalSince1970: Double(s)), count: 1, accessorKey: "k", categories: [], paths: paths,
                     process: ProcessIdentity(executablePath: "/x", pid: 1), responsiblePath: nil, origin: nil)
        }
        _ = try store.upsert(incident(["/early/a", "/early/b"], 1000), dedupe: "d", window: 600)
        _ = try store.upsert(incident((0..<30).map { "/late/\($0)" }, 1010), dedupe: "d", window: 600)
        let paths = try store.incidents().first?.paths ?? []
        #expect(paths.count == 20)
        #expect(paths.contains("/early/a") && paths.contains("/early/b")) // earlier evidence kept
        #expect(paths.contains("/late/0"))                                 // and the newest report's trigger
    }
}

extension NoiseTests {
    @Test func onlyTheRealLocationIsCanonical() {
        #expect(MonitorEngine.wellKnownRank(h + "/.ssh/id_ed25519", home: h) == 2)
        #expect(MonitorEngine.wellKnownRank("/private/tmp/a/.ssh/id_ed25519", home: h) == 1)
        #expect(MonitorEngine.wellKnownRank(h + "/x/login.keychain-db", home: h) == 1)
        #expect(MonitorEngine.wellKnownRank(h + "/.ssh/config", home: h) == 0)
    }
}

extension NoiseTests {
    @Test func repeatedCanonicalPathsDoNotCrowdOutOthers() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("franger-canon-\(UUID().uuidString)").path
        defer { try? FileManager.default.removeItem(atPath: dir) }
        let store = try MonitorStore(directory: dir)
        store.home = h
        func incident(_ paths: [String]) -> Incident {
            Incident(kind: .stealerBehaviour, severity: .high, title: "t", detail: "d", firstSeen: Date(timeIntervalSince1970: 1000),
                     lastSeen: Date(timeIntervalSince1970: 1000), count: 1, accessorKey: "k", categories: [], paths: paths,
                     process: ProcessIdentity(executablePath: "/x", pid: 1), responsiblePath: nil, origin: nil)
        }
        let key = h + "/.ssh/id_ed25519", rsa = h + "/.ssh/id_rsa"
        _ = try store.upsert(incident([key, key, key, key, key]), dedupe: "d", window: 600)
        _ = try store.upsert(incident([key, key, key, key, rsa]), dedupe: "d", window: 600)
        let paths = try store.incidents().first?.paths ?? []
        #expect(Set(paths) == [key, rsa])
    }
}

extension NoiseTests {
    @Test func oneAccessIsReportedOnceNotAlsoAsUnsigned() throws {
        // An unsigned program started by node opens the keychain: "code started by node", not also "unsigned program".
        let nodeProc = Fixture.Proc(path: "/opt/homebrew/bin/node", signingID: "node", teamID: "HX7739G8FX", platform: false,
                                    flags: 0x1_0001, pid: 600, ppid: 100)
        var child = testingChrome
        child.pid = 601
        child.ppid = 600
        let engine = try run([
            Fixture.exec("/opt/homebrew/bin/node", args: ["node", "test.js"], proc: Fixture.Proc(path: "/bin/zsh", signingID: "com.apple.zsh", pid: 600, ppid: 100), seq: 1, global: 1),
            Fixture.exec(testingChrome.path, args: ["chrome"], proc: nodeProc, seq: 2, global: 2),
            Fixture.open(keychain, proc: child, seq: 3, global: 3),
        ])
        let kinds = engine.drain().incidents.map(\.kind)
        #expect(kinds.contains(.packageScript), "\(kinds)")
        #expect(!kinds.contains(.unattributed), "\(kinds)")
    }
}

extension NoiseTests {
    @Test func securityCommandsAreClassified() {
        func c(_ args: [String]) -> Behaviour? { StealerRules.classify(executable: "/usr/bin/security", signingID: "com.apple.security", args: ["security"] + args) }
        #expect(c(["-i"]) == .keychainHidden)
        #expect(c([]) == .keychainHidden)
        #expect(c(["-qi"]) == .keychainHidden)
        #expect(c(["-p", "pick item", "find-generic-password", "-s", "x"]) == .keychainLookup) // "i" in -p's value isn't -i
        #expect(c(["-qpi", "find-generic-password", "-s", "x"]) == .keychainLookup)              // -p's value attached: "i"
        #expect(c(["find-generic-password", "-s", "x"]) == .keychainLookup)
        #expect(c(["find-generic-password", "-a", "me", "-w", "-s", "Claude Code-credentials"]) == .keychainOwnToken)
        #expect(c(["find-generic-password", "-s", "gh:github.com", "-wa", "me"]) == .keychainGhToken)
        // Any other shape is a printed password: extra options, attached values, a stray argument, a different command.
        #expect(c(["find-generic-password", "-w", "-s", "Claude Code-credentials", "-l", "x"]) == .keychainSecretRead)
        #expect(c(["find-generic-password", "-w", "-sClaude Code-credentials"]) == .keychainSecretRead)
        #expect(c(["find-generic-password", "-w", "-s", "Claude Code-credentials", "stray"]) == .keychainSecretRead)
        #expect(c(["find-internet-password", "-w", "-s", "Claude Code-credentials"]) == .keychainSecretRead)
        #expect(c(["export", "-k", "login.keychain"]) == .keychainDump)
        #expect(c(["-p", "x", "-z", "find-generic-password", "-s", "y"]) == nil) // unknown global option: no lookup trust
        #expect(c(["find-generic-password", "-w", "-s", "Chrome Safe Storage"]) == .keychainSecretRead)
        // Only one plain -s, with the exact name: security uses the last -s, so repeats or combined flags don't count.
        #expect(c(["find-generic-password", "-w", "-s", "Claude Code-credentials", "-s", "Chrome Safe Storage"]) == .keychainSecretRead)
        #expect(c(["find-generic-password", "-ws", "Claude Code-credentials"]) == .keychainSecretRead)
        #expect(c(["find-generic-password", "-w", "-s", "Claude Code-credentials-evil"]) == .keychainSecretRead)
        #expect(c(["find-generic-password", "-a", "-s", "-w", "-s", "Chrome Safe Storage"]) == .keychainSecretRead) // "-s" as -a's value
        #expect(c(["dump-keychain", "-d"]) == .keychainDump)
        #expect(c(["set-key-partition-list", "-S", "apple:"]) == nil) // unrecognised: no trust, judged as usual
    }

    @Test func securityIsTrustedOnlyAfterARecognisedLookup() throws {
        let sec = Fixture.Proc(path: "/usr/bin/security", signingID: "com.apple.security", pid: 700)
        let launcher = Fixture.Proc(path: "/bin/zsh", signingID: "com.apple.zsh", pid: 700)
        let lookup = try run([
            Fixture.exec("/usr/bin/security", args: ["security", "find-generic-password", "-s", "x"], proc: launcher, seq: 1, global: 1),
            Fixture.open(keychain, proc: sec, seq: 2, global: 2),
        ]).drain()
        #expect(lookup.accesses.map(\.trust) == [TrustPolicy.securityTool])
        let unknown = try run([
            Fixture.exec("/usr/bin/security", args: ["security", "set-key-partition-list"], proc: launcher, seq: 1, global: 1),
            Fixture.open(keychain, proc: sec, seq: 2, global: 2),
        ]).drain()
        #expect(unknown.accesses.map(\.trust) == [.none])
        let hidden = try run([
            Fixture.exec("/usr/bin/security", args: ["security", "-i"], proc: launcher, seq: 1, global: 1),
            Fixture.open(keychain, proc: sec, seq: 2, global: 2),
        ]).drain()
        #expect(hidden.accesses.map(\.trust) == [.none])
        #expect(hidden.incidents.contains { $0.behaviour == .keychainHidden })
    }

    @Test func hidingFollowsTheEngine() {
        let now = Date()
        func excl(_ c: AssetCategory?, created: Date = Date(timeIntervalSince1970: 2000)) -> MonitorStore.Exclusion {
            MonitorStore.Exclusion(id: 1, accessor: "k", category: c, createdAt: created, expiresAt: now.addingTimeInterval(3600), note: "")
        }
        func inc(_ cats: [AssetCategory], seen: Double = 1000, behaviour: Behaviour? = nil) -> Incident {
            Incident(kind: .unattributed, severity: .high, title: "t", detail: "d", firstSeen: Date(timeIntervalSince1970: seen),
                     lastSeen: Date(timeIntervalSince1970: seen), count: 1, accessorKey: "k", categories: cats, paths: [],
                     process: ProcessIdentity(executablePath: "/x", pid: 1), responsiblePath: nil, origin: nil, behaviour: behaviour)
        }
        #expect(MonitorStore.hides([excl(.keychainFile)], inc([.keychainFile])))
        #expect(!MonitorStore.hides([excl(.keychainFile)], inc([.keychainFile, .sshKey])))        // every kind must be covered
        #expect(!MonitorStore.hides([excl(nil)], inc([.canary])))                               // decoys need their own
        #expect(!MonitorStore.hides([excl(.keychainFile)], inc([.keychainFile], seen: 3000)))   // raised since: shown
        #expect(!MonitorStore.hides([excl(nil)], inc([.keychainFile], behaviour: .keychainDump)))
    }

    @Test func clearingHidesKeepsAndRecords() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("franger-clear-\(UUID().uuidString)").path
        defer { try? FileManager.default.removeItem(atPath: dir) }
        let store = try MonitorStore(directory: dir)
        func inc(_ t: Double) -> Incident {
            Incident(kind: .unattributed, severity: .medium, title: "old", detail: "d", firstSeen: Date(timeIntervalSince1970: t),
                     lastSeen: Date(timeIntervalSince1970: t), count: 1, accessorKey: "k", categories: [.keychainFile], paths: ["/a"],
                     process: ProcessIdentity(executablePath: "/x", pid: 1), responsiblePath: nil, origin: nil)
        }
        _ = try store.upsert(inc(1000), dedupe: "same", window: 600)
        try store.clearIncidents(by: "a test", now: Date(timeIntervalSince1970: 1100))
        #expect(try store.incidents().map(\.title) == ["Alerts cleared"])
        // Clearing again with nothing new records nothing.
        try store.clearIncidents(by: "a test", now: Date(timeIntervalSince1970: 1110))
        #expect(try store.incidents().first?.count == 1)
        // Within the fold window, but after clearing: a new incident with a fresh count.
        _ = try store.upsert(inc(1200), dedupe: "same", window: 600)
        #expect(try store.incidents().first { $0.title == "old" }?.count == 1)
        // A flush written after the clear with an older event time still shows (clearing goes by row).
        _ = try store.upsert(inc(900), dedupe: "other", window: 600)
        #expect(try store.incidents().contains { $0.firstSeen == Date(timeIntervalSince1970: 900) })
        // A second real clear folds into the one record, which stays at the top.
        try store.clearIncidents(by: "a test", now: Date(timeIntervalSince1970: 1300))
        let after = try store.incidents()
        #expect(after.map(\.title) == ["Alerts cleared"])
        #expect(after.first?.count == 2)
        #expect(try store.incidents(includeCleared: true).count == 4)
    }

    @Test func aNewExclusionIsReported() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("franger-excl-\(UUID().uuidString)").path
        defer { try? FileManager.default.removeItem(atPath: dir) }
        let store = try MonitorStore(directory: dir)
        let engine = try MonitorEngine(rules: Fixture.rules, trust: trust, store: store, config: Fixture.quick)
        try store.addExclusion(accessor: "team:X:y", category: .keychainFile, days: 30, note: "from a test")
        try engine.reloadExclusions(now: Date())
        #expect(engine.drain().incidents.contains { $0.kind == .settingsChanged && $0.detail.contains("team:X:y") })
    }

    @Test func anAgentPrintingSomeoneElsesPasswordIsReported() throws {
        let claude = Fixture.Proc(path: "/fixture/bin/claude", signingID: "claude", platform: false, flags: 0x2, pid: 800)
        let shell = Fixture.Proc(path: "/bin/zsh", signingID: "com.apple.zsh", pid: 801, ppid: 800)
        let lines = [
            Fixture.exec("/fixture/bin/claude", args: ["claude"], proc: Fixture.Proc(path: "/bin/zsh", signingID: "com.apple.zsh", pid: 800), seq: 1, global: 1),
            Fixture.exec("/usr/bin/security", args: ["security", "find-generic-password", "-w", "-s", "Chrome Safe Storage"], proc: shell, seq: 2, global: 2),
        ]
        _ = claude
        let found = try run(lines).drain().incidents
        #expect(found.contains { $0.behaviour == .keychainSecretRead }, "\(found.map(\.title))")
    }
}

extension NoiseTests {
    @Test func ownTokenReadsAreQuietOnlyFromTheOwningTool() throws {
        // All under an AI agent (codex), where a printed password is reported unless its owner launched it.
        func under(_ caller: Fixture.Proc, _ args: [String]) throws -> [Incident] {
            var c = caller
            c.pid = 912
            c.ppid = 911
            return try run([
                Fixture.exec("/fixture/bin/codex", args: ["codex"], proc: Fixture.Proc(path: "/bin/zsh", signingID: "com.apple.zsh", pid: 910), seq: 1, global: 1),
                Fixture.exec("/bin/zsh", args: ["zsh"], proc: Fixture.Proc(path: "/fixture/bin/codex", signingID: "codex", platform: false, flags: 0x2, pid: 911, ppid: 910), seq: 2, global: 2),
                Fixture.exec(caller.path, args: [(caller.path as NSString).lastPathComponent], proc: Fixture.Proc(path: "/bin/zsh", signingID: "com.apple.zsh", pid: 912, ppid: 911), seq: 3, global: 3),
                Fixture.exec("/usr/bin/security", args: args, proc: c, seq: 4, global: 4),
            ]).drain().incidents.filter { $0.kind == .stealerBehaviour }
        }
        let gh = ["security", "find-generic-password", "-s", "gh:github.com", "-wa", "me"]
        let claudeToken = ["security", "find-generic-password", "-a", "me", "-w", "-s", "Claude Code-credentials"]
        let brewGh = Fixture.Proc(path: "/opt/homebrew/Cellar/gh/2.105.0/bin/gh", signingID: "a.out", platform: false, flags: 0x2)
        let fakeGh = Fixture.Proc(path: "/private/tmp/x/gh", signingID: "gh", platform: false, flags: 0x2)
        let claude = Fixture.Proc(path: "/fixture/bin/claude", signingID: "com.anthropic.claude-code", teamID: "Q6L2SF6YDW", platform: false, flags: 0x1_0001)
        let shell = Fixture.Proc(path: "/bin/zsh", signingID: "com.apple.zsh")
        #expect(!(try under(brewGh, gh).isEmpty))                               // installed, but not known for a day yet
        var changed = brewGh
        changed.cdhash = String(repeating: "B2", count: 20)
        #expect(!(try under(changed, gh).isEmpty))                              // same path, different code
        #expect(!(try under(fakeGh, gh).isEmpty))                               // something named gh elsewhere
        var otherTeam = claude
        otherTeam.teamID = "ZZZZZZZZZZ"
        #expect(!(try under(otherTeam, claudeToken).isEmpty))                   // Claude Code's ID, another team
        #expect(!(try under(brewGh, claudeToken).isEmpty))                      // gh reading Claude's token
        #expect(try under(claude, claudeToken).isEmpty)                         // Claude Code, its own token
        #expect(!(try under(shell, claudeToken).isEmpty))                       // a shell, even under an agent
    }
}

extension NoiseTests {
    @Test func aKnownGhBuildMayReadItsOwnToken() throws {
        // Franger saw this gh build two days earlier (baseline), so its own token read under an agent is quiet.
        var brewGh = Fixture.Proc(path: "/opt/homebrew/Cellar/gh/2.105.0/bin/gh", signingID: "a.out", platform: false, flags: 0x2)
        brewGh.pid = 912
        brewGh.ppid = 911
        let lines = [
            Fixture.open(h + "/.config/gh/hosts.yml", proc: brewGh, seq: 1, global: 1, time: "2026-12-09T04:18:53.000000000Z"),
            Fixture.exec("/fixture/bin/codex", args: ["codex"], proc: Fixture.Proc(path: "/bin/zsh", signingID: "com.apple.zsh", pid: 910), seq: 2, global: 2),
            Fixture.exec("/bin/zsh", args: ["zsh"], proc: Fixture.Proc(path: "/fixture/bin/codex", signingID: "codex", platform: false, flags: 0x2, pid: 911, ppid: 910), seq: 3, global: 3),
            Fixture.exec("/usr/bin/security", args: ["security", "find-generic-password", "-s", "gh:github.com", "-wa", "me"], proc: brewGh, seq: 4, global: 4),
        ]
        let found = try run(lines).drain().incidents.filter { $0.kind == .stealerBehaviour }
        #expect(found.isEmpty, "\(found.map(\.title))")
    }
}

extension NoiseTests {
    @Test func onlyAKnownHomebrewGhBuildQualifies() throws {
        func underAgent(_ caller: Fixture.Proc, learnedFrom: String) throws -> [Incident] {
            var c = caller
            c.pid = 912
            c.ppid = 911
            return try run([
                Fixture.open(learnedFrom, proc: c, seq: 1, global: 1, time: "2026-12-09T04:18:53.000000000Z"),
                Fixture.exec("/fixture/bin/codex", args: ["codex"], proc: Fixture.Proc(path: "/bin/zsh", signingID: "com.apple.zsh", pid: 910), seq: 2, global: 2),
                Fixture.exec("/bin/zsh", args: ["zsh"], proc: Fixture.Proc(path: "/fixture/bin/codex", signingID: "codex", platform: false, flags: 0x2, pid: 911, ppid: 910), seq: 3, global: 3),
                Fixture.exec("/usr/bin/security", args: ["security", "find-generic-password", "-s", "gh:github.com", "-wa", "me"], proc: c, seq: 4, global: 4),
            ]).drain().incidents.filter { $0.kind == .stealerBehaviour }
        }
        let hosts = h + "/.config/gh/hosts.yml"
        // A day-old fake gh outside the Cellar, a renamed Apple shell, a renamed team-signed binary: all reported.
        #expect(!(try underAgent(Fixture.Proc(path: "/private/tmp/x/bin/gh", signingID: "gh", platform: false, flags: 0x2), learnedFrom: hosts).isEmpty))
        #expect(!(try underAgent(Fixture.Proc(path: "/opt/homebrew/Cellar/gh/1/bin/gh", signingID: "com.apple.zsh"), learnedFrom: hosts).isEmpty))
        #expect(!(try underAgent(Fixture.Proc(path: "/opt/homebrew/Cellar/gh/1/bin/gh", signingID: "x", teamID: "ZZZZZZZZZZ", platform: false,
                                               flags: 0x1_0001), learnedFrom: hosts).isEmpty))
        // Another binary placed in Homebrew's gh folder, learned from ~/.npmrc for days: not the installed gh.
        let planted = Fixture.Proc(path: "/opt/homebrew/Cellar/gh/9.9.9/bin/gh", signingID: "a.out", platform: false, flags: 0x2)
        #expect(!(try underAgent(planted, learnedFrom: h + "/.npmrc").isEmpty))
        // The installed gh, known for days: its own token read is quiet.
        let brewGh = Fixture.Proc(path: "/opt/homebrew/Cellar/gh/2.105.0/bin/gh", signingID: "a.out", platform: false, flags: 0x2)
        #expect(try underAgent(brewGh, learnedFrom: hosts).isEmpty)
    }
}

extension NoiseTests {
    @Test func claudeLoginRequiresVerifiedShellAndMatchingLookup() throws {
        let login = #"security find-generic-password -a "me" -w -s "Claude Code-credentials""#
        func replay(_ command: String, service: String = "Claude Code-credentials",
                    team: String = "Q6L2SF6YDW", platform: Bool = true) throws -> [Incident] {
            let path = h + "/.local/share/claude/versions/2.1.340"
            let claude = Fixture.Proc(path: path, signingID: "com.anthropic.claude-code", teamID: team,
                                      platform: false, flags: 0x1_0001, pid: 501, ppid: 500)
            let shell = Fixture.Proc(path: "/bin/sh", signingID: "com.apple.sh", platform: platform, pid: 501, ppid: 500)
            let tool = Fixture.Proc(path: "/usr/bin/security", signingID: "com.apple.security", pid: 501, ppid: 500)
            let escaped = command.replacingOccurrences(of: "\"", with: "\\\"")
            return try run([
                Fixture.exec(path, args: ["claude"], proc: Fixture.Proc(pid: 500), seq: 1, global: 1),
                Fixture.exec("/bin/sh", args: ["sh", "-c", escaped], proc: claude, seq: 2, global: 2),
                Fixture.exec(tool.path, args: ["security", "find-generic-password", "-a", "me", "-w", "-s", service],
                             proc: shell, seq: 3, global: 3),
                Fixture.open(keychain, proc: tool, seq: 4, global: 4),
            ]).drain().incidents
        }
        #expect(try replay(login).isEmpty)
        #expect(try replay(login + " | cat").contains { $0.behaviour == .keychainOwnToken })
        #expect(try replay(login, team: "ZZZZZZZZZZ").contains { $0.behaviour == .keychainOwnToken })
        #expect(try replay(login, platform: false).contains { $0.behaviour == .keychainOwnToken })
        for service in ["Chrome Safe Storage", "gh:github.com", "claude code-credentials"] {
            let alerts = try replay(login, service: service)
            #expect(alerts.contains { $0.kind == .stealerBehaviour && $0.severity == .high })
            #expect(alerts.contains { $0.kind == .agentRead })
        }
    }
}
