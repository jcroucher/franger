import Foundation
import Testing
@testable import FrangerMonitor

/// Decoy credentials (plan D1) in the monitor: any access is an alert, except Franger, Apple's indexers and backup
/// or security software. Synthetic events and a pretend home only.
@Suite struct CanaryMonitorTests {
    let h = Fixture.home
    var decoyKey: String { h + "/.ssh/id_ed25519_backup" }
    var decoyAWS: String { h + "/.aws/credentials.bak" }
    var decoyEnv: String { h + "/payments-api-archive/.env" }

    func rules() -> RuleSet { RuleSet.defaults(home: h, frangerData: nil, canaries: [decoyKey, decoyAWS, decoyEnv]) }

    func run(_ lines: [String], trust: TrustPolicy = TrustPolicy(), learning: Bool = false) throws -> MonitorEngine {
        var c = Fixture.quick
        if learning { c.learningPeriod = 7 * 86_400 }
        let engine = try MonitorEngine(rules: rules(), trust: trust, store: nil, config: c)
        _ = try Fixture.run(lines, engine: engine)
        return engine
    }

    @Test func decoyRuleWinsAndTheDefaultPlacesPassThePreFilter() {
        let r = rules()
        for p in [decoyKey, decoyAWS, decoyEnv] { #expect(r.match(p).first?.category == .canary) }
        #expect(r.match(h + "/.ssh/id_ed25519").first?.category == .sshKey)
        // franger-es pre-filters with the built-in rules only (it never reads the decoy list), so every default
        // decoy place must already be interesting without it.
        let builtIn = RuleSet.defaults(home: h, frangerData: nil)
        for p in [decoyKey, decoyAWS, decoyEnv] { #expect(builtIn.isInteresting(p), "\(p)") }
    }

    /// A decoy list naming Franger's data, a protected env file or a .env.keys file can't take over their rules.
    @Test func decoysNeverReplaceStrongerRules() {
        let protected = "/fixture/app/.env", keys = "/fixture/app/.env.keys", data = "/fixture/franger-data/keys/k"
        let r = RuleSet.defaults(home: h, frangerData: "/fixture/franger-data", protectedEnvFiles: [protected],
                                 canaries: [protected, keys, data])
        #expect(r.match(protected).first?.category == .protectedEnv)
        #expect(r.match(keys).first?.category == .envKeys)
        #expect(r.match(data).first?.category == .frangerData)
    }

    @Test func anyOtherProgramOpeningADecoyIsHigh() throws {
        let stealer = Fixture.Proc(path: "/private/tmp/.x/update", signingID: nil, platform: false, flags: 0x2, pid: 700)
        let cat = Fixture.Proc(pid: 701) // Apple-signed cat: still an alert
        let e = try run([Fixture.open(decoyKey, proc: stealer, seq: 1, global: 1),
                         Fixture.open(decoyEnv, proc: cat, seq: 2, global: 2)], learning: true)
        let incidents = e.drain().incidents
        #expect(incidents.count == 2)
        #expect(incidents.allSatisfy { $0.kind == .canary && $0.severity == .high })
        #expect(incidents.first?.title.contains("opened a decoy") == true)
        #expect(incidents.first?.detail.contains("~/.ssh/id_ed25519_backup") == false) // fixture home isn't the real one
        // No second, overlapping incident (unsigned program, new accessor) for the same access.
        #expect(!incidents.contains { $0.kind == .unattributed || $0.kind == .newAccessor })
    }

    @Test func indexersBackupAndFrangerAreExpected() throws {
        let spotlight = Fixture.Proc(path: "/System/Library/Frameworks/CoreServices.framework/mdworker_shared",
                                     signingID: "com.apple.mdworker_shared", pid: 800)
        let backup = Fixture.Proc(path: "/Applications/Backblaze.app/Contents/MacOS/bztransmit", signingID: "com.backblaze.bztransmit",
                                  teamID: "G4K4BQ7S8J", platform: false, pid: 801)
        let franger = Fixture.Proc(path: "/Applications/Franger.app/Contents/MacOS/frangerctl", signingID: "frangerctl", teamID: nil,
                                   platform: false, pid: 802, cdhash: String(repeating: "B2", count: 20))
        var trust = TrustPolicy()
        trust.frangerBinaries = [franger.path: franger.cdhash.lowercased()]
        let e = try run([Fixture.open(decoyAWS, proc: spotlight, seq: 1, global: 1),
                         Fixture.open(decoyAWS, proc: backup, seq: 2, global: 2),
                         Fixture.open(decoyKey, proc: franger, seq: 3, global: 3)], trust: trust)
        let out = e.drain()
        #expect(out.incidents.isEmpty)
        #expect(out.accesses.count == 3) // still recorded
    }

    @Test func deletingOrMovingADecoyIsReported() throws {
        let p = Fixture.Proc(path: "/usr/local/bin/tool", signingID: "tool", teamID: "ABCDE12345", platform: false, pid: 900)
        let unlink = Fixture.line("unlink", body: #"{"target":\#(Fixture.file(decoyAWS))}"#, proc: p, seq: 1, global: 1)
        let move = Fixture.rename(decoyEnv, toDir: "/private/tmp", name: "loot", proc: p, seq: 2, global: 2)
        let titles = try run([unlink, move]).drain().incidents.map(\.title)
        #expect(titles.contains { $0.contains("deleted a decoy") })
        #expect(titles.contains { $0.contains("moved a decoy") })
    }

    @Test func onlyADecoyExclusionSilencesIt() throws {
        let p = Fixture.Proc(path: "/usr/local/bin/tool", signingID: "tool", teamID: "ABCDE12345", platform: false, pid: 950)
        let accessor = ProcessIdentity(executablePath: p.path, signingID: p.signingID, teamID: p.teamID, pid: 0).accessorKey
        func engine(_ category: AssetCategory?) throws -> MonitorEngine {
            let e = try MonitorEngine(rules: rules(), store: nil, config: Fixture.quick)
            e.addExclusion(.init(id: 1, accessor: accessor, category: category, createdAt: Date(timeIntervalSince1970: 0),
                                 expiresAt: .distantFuture, note: ""))
            _ = try Fixture.run([Fixture.open(decoyKey, proc: p, seq: 1, global: 1)], engine: e)
            return e
        }
        #expect(try engine(nil).drain().incidents.count == 1)      // "everything" for this program: decoys still alert
        #expect(try engine(.canary).drain().incidents.isEmpty)     // a decoy exclusion the user made on purpose
    }
}
