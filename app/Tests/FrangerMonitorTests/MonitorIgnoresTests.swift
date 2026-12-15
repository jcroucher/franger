import Foundation
import Testing
@testable import FrangerMonitor

/// Ignored files quiet routine .env alerts only. Synthetic events only.
struct MonitorIgnoresTests {
    let h = Fixture.home
    var shell: Fixture.Proc { Fixture.Proc(path: "/bin/zsh", signingID: "com.apple.zsh", pid: 200, ppid: 100) }
    var claude: String {
        Fixture.exec("/opt/homebrew/bin/node", args: ["node", "/opt/homebrew/lib/node_modules/@anthropic-ai/claude-code/cli.js"],
                     proc: shell, seq: 1, global: 1)
    }
    func cat(_ pid: Int) -> Fixture.Proc { Fixture.Proc(path: "/bin/cat", signingID: "com.apple.cat", pid: pid, ppid: 200) }

    func engine() throws -> MonitorEngine {
        let e = try MonitorEngine(rules: Fixture.rules, store: nil, config: Fixture.quick)
        e.ignores = MonitorIgnores(names: [".env.test"], paths: ["\(h)/Projects/shop/config/.env.ci"])
        return e
    }

    @Test func matching() {
        let i = MonitorIgnores(names: ["*.e2e.env"], paths: ["/a/.env.ci"])
        #expect(i.matches("/x/staging.e2e.env") && i.matches("/a/.env.ci") && !i.matches("/b/.env.ci") && !i.matches("/a/.env"))
    }

    @Test func routineEnvAlertsAreQuieted() throws {
        let lines = [claude,
                     Fixture.open("\(h)/Projects/shop/.env.test", proc: cat(300), seq: 2, global: 2),
                     Fixture.open("\(h)/Projects/shop/config/.env.ci", proc: cat(301), seq: 3, global: 3),
                     Fixture.open("\(h)/Projects/shop/.env", proc: cat(302), seq: 4, global: 4)]
        let (_, e) = try Fixture.run(lines, engine: try engine())
        let incidents = e.drain().incidents
        // Only the .env that isn't ignored raises the agent alert; no first-reader alerts for the ignored ones either.
        #expect(incidents.filter { $0.kind == .agentRead }.flatMap(\.paths) == ["\(h)/Projects/shop/.env"])
        #expect(!incidents.contains { $0.paths.contains { $0.hasSuffix(".env.test") || $0.hasSuffix(".env.ci") } })
    }

    @Test func ignoredReadsDontTeachTheBaseline() throws {
        // The same program reads an ignored .env.test, then a real .env: the second is still new.
        let tool = Fixture.Proc(path: "/usr/local/bin/tool", signingID: "tool", teamID: "ABCDE12345", platform: false, flags: 0x1, pid: 500, ppid: 1)
        let lines = [Fixture.open("\(h)/Projects/shop/.env.test", proc: tool, seq: 1, global: 1),
                     Fixture.open("\(h)/Projects/shop/.env", proc: tool, seq: 2, global: 2)]
        let learned = try MonitorEngine(rules: Fixture.rules, store: nil, config: Fixture.quick, now: Date(timeIntervalSince1970: 0))
        learned.ignores = try engine().ignores
        let (_, e) = try Fixture.run(lines, engine: learned)
        let fresh = e.drain().incidents.filter { $0.kind == .newAccessor }
        #expect(fresh.flatMap(\.paths) == ["\(h)/Projects/shop/.env"], "\(fresh.map { $0.title + " " + $0.paths.joined() })")
    }

    @Test func theftPatternsStillCount() throws {
        // A copy of an ignored .env is still reported, and the ignore never covers SSH keys.
        let thief = Fixture.Proc(path: "/Users/Shared/.x/agent", signingID: nil, platform: false, flags: 0x2, pid: 900, ppid: 1)
        let lines = [Fixture.open("\(h)/Projects/shop/.env.test", proc: thief, seq: 1, global: 1),
                     Fixture.clone("\(h)/Projects/shop/.env.test", toDir: "/private/tmp", name: "loot", proc: thief, seq: 2, global: 2)]
        let (_, e) = try Fixture.run(lines, engine: try engine())
        #expect(e.drain().incidents.contains { $0.kind == .copied })
        let ssh = MonitorIgnores(names: ["id_ed25519"])
        let a = SensitiveAccess(time: Date(), kind: .open, path: "\(h)/.ssh/id_ed25519", destination: nil, rules: ["ssh-key"], category: .sshKey,
                                write: false, process: ProcessIdentity(executablePath: "/bin/cat", pid: 1), responsiblePath: nil, trust: .none)
        #expect(!ssh.quiets(a))
    }

    @Test func settingsChangesAreReported() throws {
        let e = try engine()
        e.settingsChanged([], file: "/d/settings.json", at: Date())
        #expect(e.drain().incidents.isEmpty)
        e.settingsChanged(["Now ignored in every project: *.env"], file: "/d/settings.json", at: Date())
        let i = e.drain().incidents
        #expect(i.count == 1 && i[0].kind == .settingsChanged && i[0].detail.contains("*.env"))
    }
}
