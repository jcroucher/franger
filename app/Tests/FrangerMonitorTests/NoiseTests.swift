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

    func copies(_ lines: [String]) throws -> [Incident] {
        let (_, engine) = try Fixture.run(lines)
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
        let (_, engine) = try Fixture.run([
            Fixture.open(cookies, proc: teams, seq: 1, global: 1),
            Fixture.open(cookies, proc: helper, seq: 2, global: 2),
            Fixture.open(cookies, proc: impostor, seq: 3, global: 3),
        ])
        let out = engine.drain()
        #expect(out.accesses.map(\.trust) == [.owner("com.microsoft.teams2"), .owner("com.microsoft.teams2"), .none])
        #expect(out.incidents.allSatisfy { $0.process.pid == 512 })
        // Another signed app reading Teams' container isn't its owner either.
        #expect(TrustPolicy.ownContainer(of: ProcessIdentity(executablePath: "/x", signingID: "com.google.Chrome", teamID: "EQHXZ8M8AV", pid: 1),
                                         path: cookies) == nil)
        #expect(TrustPolicy.ownContainer(of: ProcessIdentity(executablePath: "/x", signingID: "com.microsoft.teams2x", teamID: "T", pid: 1),
                                         path: cookies) == nil)
    }

    @Test func aKnownUnsignedBuildGoesQuietAfterADay() throws {
        let gh = Fixture.Proc(path: "/opt/homebrew/Cellar/gh/2.105.0/bin/gh", signingID: "a.out", platform: false, flags: 0x2, pid: 550)
        let hosts = h + "/.config/gh/hosts.yml"
        let (_, engine) = try Fixture.run([
            Fixture.open(hosts, proc: gh, seq: 1, global: 1, time: "2026-12-11T04:18:53.000000000Z"),
            Fixture.open(hosts, proc: gh, seq: 2, global: 2, time: "2026-12-11T09:00:00.000000000Z"),  // same day: still reported
            Fixture.open(hosts, proc: gh, seq: 3, global: 3, time: "2026-12-13T09:00:00.000000000Z"),  // two days on: quiet
        ])
        let flagged = engine.drain().incidents.filter { $0.kind == .unattributed }
        #expect(flagged.count == 2)
        // A new build (different hash) is news again.
        var updated = gh
        updated.cdhash = String(repeating: "B2", count: 20)
        let (_, e2) = try Fixture.run([
            Fixture.open(hosts, proc: gh, seq: 1, global: 1, time: "2026-12-11T04:18:53.000000000Z"),
            Fixture.open(hosts, proc: updated, seq: 2, global: 2, time: "2026-12-13T09:00:00.000000000Z"),
        ])
        #expect(e2.drain().incidents.filter { $0.kind == .unattributed }.count == 2)
    }
}
