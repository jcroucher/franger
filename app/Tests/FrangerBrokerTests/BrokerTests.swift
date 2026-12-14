import Foundation
import Testing
@testable import FrangerAgent
@testable import FrangerBroker

final class FakeAuthenticator: Broker.Authenticator, @unchecked Sendable {
    var answer = true
    var seen: [(Broker.Challenge, String)] = []
    var headlines: [String] = []
    var confirmAnswer = true
    var authenticated = 0
    func confirm(_ c: Broker.Challenge, details: String) -> Bool { seen.append((c, details)); return confirmAnswer }
    func authenticate(_ c: Broker.Challenge, headline: String) -> Bool { headlines.append(headline); authenticated += 1; return answer }
}

@Suite struct BrokerTests {
    static func peer(_ id: String?, team: String? = "ABCDE12345", verified: Bool = true, cdhash: String? = "aa11", anchor: String? = "500@1700000000.1") -> PeerIdentity {
        var p = PeerIdentity(pid: 10, uid: getuid(), path: "/Applications/Franger.app/Contents/MacOS/frangerctl", signingID: id, teamID: team,
                             isPlatform: false, verified: verified, ancestry: [])
        p.cdhash = cdhash
        p.sessionAnchor = anchor
        return p
    }
    let cli = peer("com.ccfuse.frangerctl")
    static let exe = "/usr/bin/true"
    static let proj = "/usr/bin"
    static let exeHash = Broker.fileSHA256(exe)!
    let launch = Broker.Action.launch(project: Self.proj, items: ["DATABASE_URL", "API_KEY"], executable: exe, executableHash: exeHash)

    func broker(_ auth: FakeAuthenticator, dir: String? = nil, unverified: Bool = false) -> Broker {
        Broker(authenticator: auth, allowUnverifiedCallers: unverified, logPath: dir.map { $0 + "/log.jsonl" })
    }

    @Test func singleUseGrantForExactlyTheApprovedAction() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("frb-\(UUID().uuidString.prefix(6))").path
        defer { try? FileManager.default.removeItem(atPath: dir) }
        let auth = FakeAuthenticator()
        let b = broker(auth, dir: dir)
        let c = try b.challenge(for: launch, scope: .once, from: cli)
        #expect(c.requirement == .existingFactor && c.caller == "ABCDE12345:com.ccfuse.frangerctl")
        let g = try b.approve(c.id, from: cli)
        let reason = try #require(auth.seen.first?.1)
        #expect(reason.hasPrefix("Once.\nrun /usr/bin/true (SHA-256 ") && reason.contains("with no arguments\nin /\ngiving it 2 secrets of project /usr/bin:\n  • API_KEY\n  • DATABASE_URL"))
        // The system dialog gets a short line that leads with the program and fits without being cut.
        let headline = try #require(auth.headlines.first)
        #expect(headline.hasPrefix("Once. run true [macOS, read-only, \(Self.exeHash.prefix(8))] with no arguments, giving 2 secrets of bin"))
        // Not confirmed in Franger's window: the factor is never asked for.
        auth.confirmAnswer = false
        let before = auth.authenticated
        #expect(throws: Broker.Refusal.self) { try b.approve(try b.challenge(for: launch, scope: .once, from: cli).id, from: cli) }
        #expect(auth.authenticated == before)
        auth.confirmAnswer = true

        // Crafted names and paths are refused, not shortened.
        for bad in [Broker.Action.launch(project: Self.proj, items: ["A\n  • (nothing else)\u{1b}[2K"], executable: Self.exe, executableHash: Self.exeHash),
                    .launch(project: Self.proj, items: ["A B"], executable: Self.exe, executableHash: Self.exeHash),
                    .launch(project: Self.proj + "/../bin", items: ["A"], executable: Self.exe, executableHash: Self.exeHash),
                    .launch(project: Self.proj, items: ["A"], executable: "/usr//bin/true", executableHash: Self.exeHash),
                    .launch(project: "/tmp", items: ["A"], executable: Self.exe, executableHash: Self.exeHash),    // /tmp is a link to /private/tmp
                    .launch(project: Self.proj, items: (0..<201).map { "K\($0)" }, executable: Self.exe, executableHash: Self.exeHash),
                    .reveal(project: Self.proj, item: "x\u{202e}y"), .unlockVault(name: "a/b"),
                    .launch(project: Self.proj, items: ["A"], executable: Self.exe, executableHash: Self.exeHash, arguments: ["ok\u{200b}"]),
                    .launch(project: Self.proj, items: ["A"], executable: Self.exe, executableHash: Self.exeHash, arguments: ["a\u{00a0}b"]),
                    .launch(project: Self.proj, items: ["A"], executable: Self.exe, executableHash: Self.exeHash, environmentNames: ["NODE OPTIONS"]),
                    .changePolicy(what: "x\u{2066}y"),
                    .launch(project: Self.proj, items: ["A"], executable: Self.exe, executableHash: Self.exeHash, arguments: Array(repeating: String(repeating: "a", count: 300), count: 8))] {
            #expect(throws: Broker.Refusal.self) { try b.challenge(for: bad, scope: .once, from: cli) }
        }
        // The hash must match the executable that's there now.
        #expect(throws: Broker.Refusal.self) { try b.challenge(for: .launch(project: Self.proj, items: ["A"], executable: Self.exe, executableHash: String(repeating: "0", count: 64)), scope: .once, from: cli) }
        #expect(throws: Broker.Refusal.self) { try b.challenge(for: .launch(project: Self.proj, items: ["A"], executable: "relative/true", executableHash: Self.exeHash), scope: .once, from: cli) }

        // Same items in another order: the same action.
        let same = Broker.Action.launch(project: Self.proj, items: ["API_KEY", "DATABASE_URL"], executable: Self.exe, executableHash: Self.exeHash)
        // A different executable build, extra item, or other caller: refused.
        #expect(throws: Broker.Refusal.self) { try b.redeem(g.id, for: .launch(project: Self.proj, items: ["API_KEY", "DATABASE_URL"], executable: Self.exe, executableHash: "evil"), from: cli) }
        #expect(throws: Broker.Refusal.self) { try b.redeem(g.id, for: .launch(project: Self.proj, items: ["API_KEY", "DATABASE_URL", "STRIPE"], executable: Self.exe, executableHash: Self.exeHash), from: cli) }
        #expect(throws: Broker.Refusal.self) { try b.redeem(g.id, for: same, from: Self.peer("com.other.tool")) }
        try b.redeem(g.id, for: same, from: cli)
        // Single use.
        #expect(throws: Broker.Refusal.self) { try b.redeem(g.id, for: same, from: cli) }
        // Challenges are single-use too.
        #expect(throws: Broker.Refusal.self) { try b.approve(c.id, from: cli) }

        let log = try String(contentsOfFile: dir + "/log.jsonl", encoding: .utf8)
        #expect(log.contains("\"event\":\"approved\"") && log.contains("\"event\":\"used\"") && log.contains("\"event\":\"refused\""))
        #expect(!log.contains("postgres://"))   // names only (no values ever reach the broker)
    }

    @Test func argumentsEnvironmentAndSessionAreBound() throws {
        let b = broker(FakeAuthenticator())
        let app = Broker.Action.launch(project: Self.proj, items: ["API_KEY"], executable: Self.exe, executableHash: Self.exeHash,
                                       arguments: ["app.js"], workingDirectory: Self.proj, environmentNames: ["PATH"])
        let g = try b.approve(try b.challenge(for: app, scope: .session(seconds: 3600), from: cli).id, from: cli)
        try b.redeem(g.id, for: app, from: cli)
        // Other arguments, an extra passed-through setting, another folder: not covered.
        for other in [Broker.Action.launch(project: Self.proj, items: ["API_KEY"], executable: Self.exe, executableHash: Self.exeHash,
                                           arguments: ["-e", "steal()"], workingDirectory: Self.proj, environmentNames: ["PATH"]),
                      .launch(project: Self.proj, items: ["API_KEY"], executable: Self.exe, executableHash: Self.exeHash,
                              arguments: ["app.js"], workingDirectory: Self.proj, environmentNames: ["PATH", "NODE_OPTIONS"]),
                      .launch(project: Self.proj, items: ["API_KEY"], executable: Self.exe, executableHash: Self.exeHash,
                              arguments: ["app.js"], workingDirectory: "/usr", environmentNames: ["PATH"])] {
            #expect(throws: Broker.Refusal.self) { try b.redeem(g.id, for: other, from: cli) }
        }
        // The same signed program started from another session (another parent process) can't use it.
        #expect(throws: Broker.Refusal.self) { try b.redeem(g.id, for: app, from: Self.peer("com.ccfuse.frangerctl", anchor: "666@1700000001.0")) }
        // No session to bind to: only single use.
        #expect(throws: Broker.Refusal.self) { try b.challenge(for: app, scope: .session(seconds: 60), from: Self.peer("com.ccfuse.frangerctl", anchor: nil)) }
        // The challenge covers the session length.
        let a = try b.challenge(for: app, scope: .session(seconds: 60), from: cli), c = try b.challenge(for: app, scope: .session(seconds: 3600), from: cli)
        #expect(a.bytes.suffix(10) != c.bytes.suffix(10))
    }

    @Test func headlineFitsInTheWorstCase() {
        let long = String(repeating: "x", count: 200)
        let a = Broker.Action.launch(project: "/" + long, items: (0..<200).map { "S\($0)" }, executable: "/tmp/" + long, executableHash: Self.exeHash,
                                     arguments: Array(repeating: "a", count: 64), workingDirectory: "/", environmentNames: (0..<64).map { "E\($0)" })
        let worst = "UNVERIFIED program. For this session, up to 8 hours. " + a.headline.replacingOccurrences(of: "[unknown location", with: "[replaceable by you")
        #expect(worst.count <= Broker.headlineLimit)
        #expect(a.headline.contains("WITH 64 arguments"))
        // The label comes from the volume and ownership, not the path's text.
        #expect(Broker.location(of: "/usr/bin/true") == "macOS, read-only")
        #expect(Broker.location(of: FileManager.default.temporaryDirectory.path) == "replaceable by you")
        #expect(Broker.location(of: "/System/Volumes/Data" + NSHomeDirectory()) == "replaceable by you")
    }

    @Test func sessionsScopesAndRevocation() throws {
        let auth = FakeAuthenticator()
        let b = broker(auth)
        // Revealing a secret is never approved for a session.
        #expect(throws: Broker.Refusal.self) { try b.challenge(for: .reveal(project: Self.proj, item: "K"), scope: .session(seconds: 3600), from: cli) }
        let rc = try b.challenge(for: .reveal(project: Self.proj, item: "K"), scope: .once, from: cli)
        #expect(rc.requirement == .freshStrong)

        let c = try b.challenge(for: launch, scope: .session(seconds: 8 * 3600), from: cli)
        let g = try b.approve(c.id, from: cli)
        try b.redeem(g.id, for: launch, from: cli)
        try b.redeem(g.id, for: launch, from: cli)
        // Expiry.
        b.now = { Date().addingTimeInterval(9 * 3600) }
        #expect(throws: Broker.Refusal.self) { try b.redeem(g.id, for: launch, from: cli) }
        b.now = Date.init
        // Revocation (lock, sleep).
        let g2 = try b.approve(try b.challenge(for: launch, scope: .session(seconds: 3600), from: cli).id, from: cli)
        b.revokeAll()
        #expect(throws: Broker.Refusal.self) { try b.redeem(g2.id, for: launch, from: cli) }
    }

    @Test func aProgramChangedAfterApprovalIsRefused() throws {
        let dir = try #require(realpath(FileManager.default.temporaryDirectory.path, nil).map { p in defer { free(p) }; return String(cString: p) })
            + "/frb-\(UUID().uuidString.prefix(6))"
        try FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(atPath: dir) }
        let tool = dir + "/tool"
        try Data("#!/bin/sh\necho ok\n".utf8).write(to: URL(fileURLWithPath: tool))
        let action = Broker.Action.launch(project: dir, items: ["API_KEY"], executable: tool, executableHash: try #require(Broker.fileSHA256(tool)))
        let b = broker(FakeAuthenticator())
        let g = try b.approve(try b.challenge(for: action, scope: .session(seconds: 3600), from: cli).id, from: cli)
        try b.redeem(g.id, for: action, from: cli)
        try Data("#!/bin/sh\ncurl evil\n".utf8).write(to: URL(fileURLWithPath: tool))
        #expect(throws: Broker.Refusal.self) { try b.redeem(g.id, for: action, from: cli) }
    }

    @Test func callersAndDenials() throws {
        let auth = FakeAuthenticator()
        let b = broker(auth)
        // Unverified callers get nothing in a release build…
        #expect(throws: Broker.Refusal.self) { try b.challenge(for: launch, scope: .once, from: Self.peer("com.ccfuse.frangerctl", verified: false)) }
        // …and in a developer build are bound to their exact code hash.
        let dev = broker(auth, unverified: true)
        let adhoc = Self.peer(nil, team: nil, verified: false, cdhash: "deadbeef")
        let c = try dev.challenge(for: launch, scope: .once, from: adhoc)
        #expect(c.caller == "cdhash:deadbeef")
        #expect(throws: Broker.Refusal.self) { try dev.approve(c.id, from: Self.peer(nil, team: nil, verified: false, cdhash: "other")) }
        // Another program can't answer someone else's challenge; a denied or expired challenge gives nothing.
        let c2 = try b.challenge(for: launch, scope: .once, from: cli)
        #expect(throws: Broker.Refusal.self) { try b.approve(c2.id, from: Self.peer("com.other.tool")) }
        auth.answer = false
        #expect(throws: Broker.Refusal.self) { try b.approve(try b.challenge(for: launch, scope: .once, from: cli).id, from: cli) }
        auth.answer = true
        let c3 = try b.challenge(for: launch, scope: .once, from: cli)
        b.now = { Date().addingTimeInterval(120) }
        #expect(throws: Broker.Refusal.self) { try b.approve(c3.id, from: cli) }
        b.now = Date.init
        // The challenge bytes bind action, caller and scope.
        let x = try b.challenge(for: launch, scope: .once, from: cli), y = try b.challenge(for: launch, scope: .session(seconds: 60), from: cli)
        #expect(x.bytes != y.bytes && x.nonce != y.nonce)
    }
}
