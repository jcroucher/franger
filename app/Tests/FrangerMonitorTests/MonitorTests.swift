import Foundation
import Testing
@testable import FrangerMonitor

struct RuleTests {
    let rules = Fixture.rules
    let h = Fixture.home

    @Test func categoriesAndPriority() {
        #expect(rules.match("\(h)/.ssh/id_ed25519").first?.category == .sshKey)
        #expect(rules.match("\(h)/.ssh/id_ed25519.pub").isEmpty)
        #expect(rules.match("\(h)/.ssh/known_hosts").isEmpty)
        #expect(rules.match("\(h)/.aws/credentials").first?.category == .cloudCredentials)
        #expect(rules.match("/fixture/x/.env.example").isEmpty)
        #expect(rules.match("/fixture/x/.env.local").first?.category == .dotenv)
        #expect(rules.match("/fixture/x/.env.keys").map(\.id) == ["env-keys"])
        // A protected env file matches both rules; the specific one wins, both are recorded.
        #expect(rules.match("/fixture/app/.env").map(\.id) == ["protected-env", "dotenv"])
        #expect(rules.match("/fixture/franger-data/keys/device.json").first?.category == .frangerData)
        #expect(rules.match("\(h)/Library/Application Support/Google/Chrome/Default/Login Data").first?.category == .browserSecrets)
    }

    @Test func watchedFoldersRankBelowSpecificRules() {
        let r = RuleSet.defaults(home: h, frangerData: nil, watched: ["/fixture/w"])
        #expect(r.match("/fixture/w/.env").map(\.id) == ["dotenv", "watch:/fixture/w"])
    }

    @Test func familiarPaths() {
        #expect(PathDisplay.familiar("/private/tmp/x/.env", home: h) == "/tmp/x/.env")
        #expect(PathDisplay.familiar("\(h)/.ssh/id_rsa", home: h) == "~/.ssh/id_rsa")
        #expect(PathDisplay.familiar("/private/etcetera", home: h) == "/private/etcetera")
    }

    @Test func trustIsByIdentityNotPath() {
        let t = TrustPolicy()
        let spotlight = ProcessIdentity(executablePath: "/System/Library/mds", signingID: "com.apple.mds", platformBinary: true, pid: 1)
        #expect(t.classify(spotlight, category: .passwordManager) == .platformIndexer("Spotlight"))
        // Same signing ID but not Apple-signed: no trust.
        let fake = ProcessIdentity(executablePath: "/tmp/mds", signingID: "com.apple.mds", adhocSigned: true, pid: 2)
        #expect(t.classify(fake, category: .passwordManager) == .none)
        let intego = ProcessIdentity(executablePath: "/Library/x", signingID: "com.intego.x", teamID: "TCG22P5KE4", pid: 3)
        #expect(t.classify(intego, category: .sshKey) == .securitySoftware("Intego"))
        let bitwarden = ProcessIdentity(executablePath: "/Applications/Bitwarden.app/x", signingID: "com.bitwarden.desktop", teamID: "LTZ2PFU5D6", pid: 4)
        #expect(t.classify(bitwarden, category: .passwordManager) == .owner("Bitwarden"))
        #expect(t.classify(bitwarden, category: .sshKey) == .none) // owners only own their own store
        #expect(t.classify(bitwarden, category: .frangerData) == .none)
    }
}

struct ParserTests {
    let h = Fixture.home

    @Test func parsesOpenWithProvenance() throws {
        let p = Fixture.Proc(path: "/usr/bin/head", signingID: "com.apple.head", pid: 501, ppid: 400, responsible: 300)
        let (provider, engine) = try Fixture.run([
            Fixture.exec("/Applications/Terminal.app/Contents/MacOS/Terminal", args: [], proc: Fixture.Proc(path: "/x", pid: 300), seq: 1, global: 1),
            Fixture.open("\(h)/.aws/credentials", proc: p, seq: 1, global: 2),
        ])
        let a = try #require(engine.drain().accesses.first)
        #expect(a.process.signingID == "com.apple.head" && a.process.platformBinary && a.process.pid == 501 && a.process.ppid == 400)
        #expect(a.responsiblePath == "/Applications/Terminal.app/Contents/MacOS/Terminal")
        #expect(a.rules == ["aws"] && a.category == .cloudCredentials && !a.write)
        #expect(a.time == EsloggerParser.date("2026-12-11T04:18:53.383008914Z"))
        #expect(provider.health.byType == ["open": 1, "exec": 1] && provider.health.dropped == 0)
        #expect(provider.health.schemaVersions == ["schema 1 / version 11"] && provider.health.schemaDrift.isEmpty)
    }

    @Test func uninterestingOpensAreSkippedWithoutFullDecode() throws {
        let lines = (1...3000).map { Fixture.open("/usr/share/file\($0)", seq: $0, global: $0) }
        let (provider, engine) = try Fixture.run(lines)
        #expect(engine.drain().accesses.isEmpty)
        #expect(provider.health.lines == 3000)
        #expect(provider.health.fullParses == 3) // only the 1-in-1000 drift samples
    }

    @Test func toleratesSpacedJSON() throws {
        // Same events with spaces after colons and commas (as Python's json.dumps writes them).
        func spaced(_ l: String) -> String { l.replacingOccurrences(of: "\":", with: "\": ").replacingOccurrences(of: ",\"", with: ", \"") }
        let (provider, engine) = try Fixture.run([
            spaced(Fixture.open("/usr/share/x", seq: 1, global: 1)),
            spaced(Fixture.open("\(h)/.netrc", seq: 2, global: 2)),
            spaced(Fixture.open("/usr/share/y", seq: 4, global: 4)),
        ])
        #expect(engine.drain().accesses.map(\.path) == ["\(h)/.netrc"])
        #expect(provider.health.droppedByType == ["open": 1] && provider.health.parseFailures == 0)
        #expect(provider.health.fullParses == 1)
    }

    @Test func detectsDroppedEvents() throws {
        let (provider, _) = try Fixture.run([
            Fixture.open("/a", seq: 1, global: 1), Fixture.open("/b", seq: 2, global: 2),
            Fixture.open("/c", seq: 7, global: 9), // 4 opens lost, 6 events lost overall
        ])
        #expect(provider.health.droppedByType == ["open": 4])
        #expect(provider.health.droppedGlobal == 6)
    }

    @Test func reportsSchemaDriftUnknownShapesAndGarbage() throws {
        let (provider, _) = try Fixture.run([
            Fixture.line("open", body: #"{"fflag":1,"file":\#(Fixture.file(h + "/.ssh/id_rsa"))}"#, seq: 1, global: 1, version: 12),
            Fixture.line("clone", body: #"{"surprise":true}"#, seq: 1, global: 2),
            "not json at all",
            #"{"event":{"open":"#,
        ])
        #expect(provider.health.schemaDrift == ["schema 1 / version 12"])
        #expect(provider.health.unknownShape == ["clone": 1])
        #expect(provider.health.parseFailures == 2)
    }

    @Test func execArgumentsAreNeverStored() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("franger-monitor-store-\(UUID().uuidString)").path
        defer { try? FileManager.default.removeItem(atPath: dir) }
        let store = try MonitorStore(directory: dir)
        let engine = try MonitorEngine(rules: Fixture.rules, store: store, config: Fixture.quick)
        let secret = "sk_live_FAKEFAKEFAKE1234567890"
        let p = Fixture.Proc(path: "/fixture/bin/tool", signingID: "tool", platform: false, flags: 0x2, pid: 77)
        let (provider, _) = try Fixture.run([
            Fixture.exec("/fixture/bin/tool", args: ["tool", "--token=\(secret)"], proc: p, seq: 1, global: 1),
            Fixture.open("\(h)/.ssh/id_ed25519", proc: p, seq: 1, global: 2),
        ], engine: engine)
        try engine.flush(health: provider.health)
        #expect(provider.health.execWithArguments == 1)
        let bytes = try Data(contentsOf: URL(fileURLWithPath: store.path))
        let wal = (try? Data(contentsOf: URL(fileURLWithPath: store.path + "-wal"))) ?? Data()
        #expect(!(bytes + wal).contains(Data(secret.utf8)))
        #expect(try store.accessCount() == 1)
        let attrs = try FileManager.default.attributesOfItem(atPath: store.path)
        #expect((attrs[.posixPermissions] as? NSNumber)?.intValue == 0o600)
    }

    @Test func ownEventsAreIgnored() throws {
        let me = Fixture.Proc(pid: Int(getpid()))
        let (provider, engine) = try Fixture.run([Fixture.open("\(h)/.ssh/id_rsa", proc: me, seq: 1, global: 1)])
        #expect(engine.drain().accesses.isEmpty && provider.health.ownEvents == 1)
    }

    @Test func longLinesAreSplitAcrossReads() throws {
        let p = Fixture.Proc(path: "/" + String(repeating: "x", count: 200_000))
        let (_, engine) = try Fixture.run([Fixture.open("\(h)/.netrc", proc: p, seq: 1, global: 1)])
        #expect(engine.drain().accesses.count == 1)
    }
}

struct IncidentTests {
    let h = Fixture.home
    let adhoc = Fixture.Proc(path: "/private/tmp/sim/bin/reader", signingID: "reader-55554944", platform: false, flags: 0x2, pid: 900, responsible: 800)

    @Test func multiCategoryAcrossOneProcessTree() throws {
        let cat = Fixture.Proc(path: "/bin/cat", pid: 901, responsible: 800)
        let head = Fixture.Proc(path: "/usr/bin/head", signingID: "com.apple.head", pid: 902, responsible: 800)
        let (_, engine) = try Fixture.run([
            Fixture.open("\(h)/.ssh/id_ed25519", proc: cat, seq: 1, global: 1),
            Fixture.open("\(h)/.aws/credentials", proc: head, seq: 2, global: 2),
        ])
        // Two Apple tools under one parent, two kinds: could be ordinary shell use, so not reported...
        #expect(!engine.drain().incidents.contains { $0.kind == .multiCategory })
        // ...but a third kind, or an unsigned sibling, is.
        let kube = Fixture.Proc(path: "/usr/bin/python3", signingID: "com.apple.python3", pid: 904, responsible: 800)
        _ = try Fixture.run([Fixture.open("\(h)/.kube/config", proc: kube, seq: 3, global: 3)], engine: engine)
        let multi = engine.drain().incidents.filter { $0.kind == .multiCategory }
        #expect(multi.count == 1 && multi[0].severity == .medium)
        #expect(Set(multi[0].categories) == [.sshKey, .cloudCredentials, .containerConfig])
    }

    @Test func oneProgramAcrossCategoriesIsHighAndGrows() throws {
        let p = Fixture.Proc(path: "/usr/bin/python3", signingID: "com.apple.python3", pid: 910, ppid: 909)
        let (_, engine) = try Fixture.run([
            Fixture.open("\(h)/.ssh/id_ed25519", proc: p, seq: 1, global: 1),
            Fixture.open("\(h)/.aws/credentials", proc: p, seq: 2, global: 2),
            Fixture.open("\(h)/.aws/config", proc: p, seq: 3, global: 3),     // same kind: no new report
            Fixture.open("\(h)/.kube/config", proc: p, seq: 4, global: 4),   // third kind: reported again
        ])
        let multi = engine.drain().incidents.filter { $0.kind == .multiCategory }
        #expect(multi.map(\.categories.count) == [2, 3] && multi.allSatisfy { $0.severity == .high })
    }

    @Test func sameTerminalDifferentShellsDoNotCorrelate() throws {
        // git (ssh) in one tab and aws in another: same responsible process (the terminal), different parents.
        let ssh = Fixture.Proc(path: "/usr/bin/ssh", signingID: "com.apple.openssh", pid: 920, ppid: 701, responsible: 700)
        let aws = Fixture.Proc(path: "/opt/homebrew/bin/aws", signingID: "aws", platform: false, flags: 0x2, pid: 921, ppid: 702, responsible: 700)
        let (_, engine) = try Fixture.run([
            Fixture.open("\(h)/.ssh/id_ed25519", proc: ssh, seq: 1, global: 1),
            Fixture.open("\(h)/.aws/credentials", proc: aws, seq: 2, global: 2),
        ])
        #expect(!engine.drain().incidents.contains { $0.kind == .multiCategory })
    }

    @Test func plainEnvFilesAloneDoNotCorrelate() throws {
        let node = Fixture.Proc(path: "/opt/homebrew/bin/node", signingID: "node", platform: false, flags: 0x2, pid: 50)
        let (_, engine) = try Fixture.run([
            Fixture.open("/fixture/x/.env", proc: node, seq: 1, global: 1),
            Fixture.open("/fixture/y/.env.local", proc: node, seq: 2, global: 2),
        ])
        #expect(engine.drain().incidents.filter { $0.kind != .newAccessor }.isEmpty)
    }

    @Test func unsignedReaderAndCopies() throws {
        let cp = Fixture.Proc(path: "/bin/cp", signingID: "com.apple.cp", pid: 903, responsible: 800)
        let (_, engine) = try Fixture.run([
            Fixture.open("\(h)/.ssh/id_ed25519", proc: adhoc, seq: 1, global: 1),
            Fixture.clone("\(h)/.ssh/id_ed25519", toDir: "/private/tmp/out", name: "k", proc: cp, seq: 1, global: 2),
            Fixture.rename("/fixture/app/.env.keys", toDir: "/private/tmp/out", name: "keys", proc: cp, seq: 1, global: 3),
        ])
        let out = engine.drain()
        let kinds = out.incidents.map(\.kind)
        #expect(kinds.contains(.unattributed))
        let copies = out.incidents.filter { $0.kind == .copied }
        #expect(copies.count == 2)
        #expect(copies.first?.severity == .high && copies.last?.severity == .medium)
        #expect(out.accesses.first(where: { $0.kind == .clone })?.destination == "/private/tmp/out/k")
        #expect(out.incidents.first(where: { $0.kind == .unattributed })?.process.accessorKey.hasPrefix("binary:/private/tmp/sim/bin/reader") == true)
    }

    /// Live M4 run: `cp` of an SSH key produced open + create, no clone event.
    @Test func readThenCreateIsAPossibleCopy() throws {
        let cp = Fixture.Proc(path: "/bin/cp", signingID: "com.apple.cp", pid: 904, responsible: 800)
        let other = Fixture.Proc(path: "/bin/cp", signingID: "com.apple.cp", pid: 905, responsible: 800)
        let (_, engine) = try Fixture.run([
            Fixture.open("\(h)/.ssh/id_ed25519", proc: cp, seq: 1, global: 1, time: "2026-12-11T04:18:53.100000000Z"),
            Fixture.create("/private/tmp/out", name: "key", proc: cp, seq: 1, global: 2, time: "2026-12-11T04:18:53.200000000Z"),
            // A different process creating a file, and a create long after a read, are not copies.
            Fixture.create("/private/tmp/out", name: "other", proc: other, seq: 2, global: 3, time: "2026-12-11T04:18:53.300000000Z"),
            Fixture.open("\(h)/.aws/credentials", proc: other, seq: 2, global: 4, time: "2026-12-11T04:18:54.000000000Z"),
            Fixture.create("/private/tmp/out", name: "late", proc: other, seq: 3, global: 5, time: "2026-12-11T04:19:30.000000000Z"),
        ])
        let copies = engine.drain().incidents.filter { $0.kind == .copied }
        #expect(copies.count == 1)
        #expect(copies.first?.title == "SSH key possibly copied by com.apple.cp")
        #expect(copies.first?.severity == .high)
        #expect(copies.first?.detail.contains("/tmp/out/key") == true)
    }

    @Test func frangerStoreAccessByOthers() throws {
        let p = Fixture.Proc(path: "/usr/bin/python3", signingID: "com.apple.python3", pid: 60)
        var trust = TrustPolicy()
        let pinned = String(repeating: "a1", count: 20)
        trust.frangerBinaries = ["/Applications/Franger.app/Contents/MacOS/Franger": pinned,
                                 "/Applications/Franger.app/Contents/MacOS/frangerctl": pinned]
        let engine = try MonitorEngine(rules: Fixture.rules, trust: trust, store: nil, config: Fixture.quick)
        let own = Fixture.Proc(path: "/Applications/Franger.app/Contents/MacOS/Franger", signingID: "com.shincro.franger", platform: false, flags: 0x2, pid: 61)
        _ = try Fixture.run([
            Fixture.open("/fixture/franger-data/keys/device.json", proc: own, seq: 1, global: 1),
            Fixture.open("/fixture/franger-data/keys/device.json", proc: p, seq: 2, global: 2),
        ], engine: engine)
        let incidents = engine.drain().incidents
        #expect(incidents.filter { $0.kind != .newAccessor }.map(\.kind) == [.frangerStore])
        #expect(incidents.first?.process.pid == 60)
    }

    /// Franger's credential inventory reads several stores in a row, which is the multi-credential pattern. From
    /// Franger's own folder it raises nothing. Homebrew's gitleaks, forked by the app for the secret scan, may read
    /// project env files, but nothing else, and not when frangerctl (whose `run` starts the user's code) or anything
    /// else started it, or once its pid holds another program.
    @Test func frangersOwnScanRaisesNothing() throws {
        var trust = TrustPolicy()
        let pinned = String(repeating: "a1", count: 20)
        trust.frangerBinaries = ["/Applications/Franger.app/Contents/MacOS/Franger": pinned,
                                 "/Applications/Franger.app/Contents/MacOS/frangerctl": pinned]
        trust.scannerHashes = [pinned]
        var config = Fixture.quick
        config.learningPeriod = 0
        let engine = try MonitorEngine(rules: Fixture.rules, trust: trust, store: nil, config: config)
        let dir = "/Applications/Franger.app/Contents/MacOS"
        let gl = "/opt/homebrew/Cellar/gitleaks/8.30.1/bin/gitleaks"
        let app = Fixture.Proc(path: dir + "/Franger", signingID: "com.shincro.franger", platform: false, flags: 0x2, pid: 61, ppid: 1, responsible: 61)
        let ctl = Fixture.Proc(path: dir + "/frangerctl", signingID: "frangerctl", platform: false, flags: 0x2, pid: 62, ppid: 61, responsible: 61)
        func leaks(_ pid: Int, parent: Int, path: String = gl) -> Fixture.Proc {
            Fixture.Proc(path: path, signingID: "gitleaks", platform: false, flags: 0x2, pid: pid, ppid: parent, responsible: 61)
        }
        func fork(_ parent: Fixture.Proc, child: Int, seq: Int) -> String {
            Fixture.line("fork", body: #"{"child":\#(Fixture.process(Fixture.Proc(path: parent.path, pid: child, ppid: parent.pid)))}"#,
                         proc: parent, seq: seq, global: seq)
        }
        _ = try Fixture.run([
            Fixture.open("\(h)/.ssh/id_ed25519", proc: app, seq: 1, global: 1),
            Fixture.open("\(h)/.aws/credentials", proc: app, seq: 2, global: 2),
            Fixture.open("\(h)/.npmrc", proc: app, seq: 3, global: 3),
            Fixture.open("\(h)/Library/Keychains/login.keychain-db", proc: app, seq: 4, global: 4),
            Fixture.open("\(h)/.ssh/id_rsa", proc: ctl, seq: 5, global: 5),
            Fixture.open("\(h)/.config/gh/hosts.yml", proc: ctl, seq: 6, global: 6),
            fork(app, child: 63, seq: 7),
            Fixture.open("/fixture/proj/.env.keys", proc: leaks(63, parent: 61), seq: 8, global: 8),
            Fixture.open("/fixture/proj/.env", proc: leaks(63, parent: 61), seq: 9, global: 9),
            Fixture.open("/fixture/app/.env", proc: leaks(63, parent: 61), seq: 10, global: 10),
        ], engine: engine)
        let out = engine.drain()
        #expect(out.accesses.count == 9 && out.accesses.allSatisfy { $0.trust == .franger })
        #expect(out.incidents.isEmpty)

        let node = Fixture.Proc(path: "/opt/homebrew/bin/node", signingID: "node", platform: false, flags: 0x2, pid: 66, ppid: 61, responsible: 61)
        let other = Fixture.Proc(path: "/bin/zsh", signingID: "com.apple.zsh", pid: 70, ppid: 1, responsible: 70)
        _ = try Fixture.run([
            // The app's gitleaks reading an SSH key.
            Fixture.open("\(h)/.ssh/id_ed25519", proc: leaks(63, parent: 61), seq: 11, global: 11),
            // gitleaks under frangerctl (as `frangerctl run -- gitleaks …` would start it).
            fork(ctl, child: 64, seq: 12),
            Fixture.open("/fixture/a/.env.keys", proc: leaks(64, parent: 62), seq: 13, global: 13),
            // Forked by the app, but exec'd into something else.
            fork(app, child: 66, seq: 14),
            Fixture.line("exec", body: #"{"target":\#(Fixture.process(node)),"args":["node"],"cwd":\#(Fixture.file("/fixture"))}"#,
                         proc: Fixture.Proc(path: app.path, pid: 66, ppid: 61), seq: 15, global: 15),
            Fixture.open("/fixture/b/.env.keys", proc: node, seq: 16, global: 16),
            // The app's old gitleaks pid reused by a shell's child.
            fork(other, child: 63, seq: 17),
            Fixture.open("/fixture/c/.env.keys", proc: leaks(63, parent: 70), seq: 18, global: 18),
            // Homebrew's gitleaks replaced after the monitor started (a different cdhash), forked by the app.
            fork(app, child: 68, seq: 21),
            Fixture.open("/fixture/e/.env.keys", proc: { var p = leaks(68, parent: 61); p.cdhash = String(repeating: "C3", count: 20); return p }(),
                         seq: 22, global: 22),
            // A gitleaks look-alike path.
            fork(app, child: 67, seq: 19),
            Fixture.open("/fixture/d/.env.keys", proc: leaks(67, parent: 61, path: "/opt/homebrew/Cellar/gitleaks/../../../tmp/gitleaks"),
                         seq: 20, global: 20),
        ], engine: engine)
        let later = engine.drain()
        #expect(later.accesses.count == 6 && later.accesses.allSatisfy { $0.trust == .none })
        _ = pinned
        let flagged = Set(later.incidents.filter { $0.kind == .unattributed }.flatMap(\.paths))
        #expect(flagged == ["\(h)/.ssh/id_ed25519", "/fixture/a/.env.keys", "/fixture/b/.env.keys", "/fixture/c/.env.keys", "/fixture/d/.env.keys",
                           "/fixture/e/.env.keys"])
    }

    /// Trust follows the code hash recorded at start, not the folder: another program at Franger's own path (copied
    /// in, or swapped in while monitoring) is judged like any other, and so is one it forks.
    @Test func frangerTrustNeedsMatchingCodeHash() throws {
        var trust = TrustPolicy()
        trust.frangerBinaries = ["/Applications/Franger.app/Contents/MacOS/Franger": String(repeating: "a1", count: 20)]
        let engine = try MonitorEngine(rules: Fixture.rules, trust: trust, store: nil, config: Fixture.quick)
        var impostor = Fixture.Proc(path: "/Applications/Franger.app/Contents/MacOS/Franger", signingID: "evil", platform: false,
                                    flags: 0x2, pid: 81, ppid: 1, responsible: 81)
        impostor.cdhash = String(repeating: "B2", count: 20)
        let planted = Fixture.Proc(path: "/Applications/Franger.app/Contents/MacOS/helper", signingID: "evil", platform: false,
                                   flags: 0x2, pid: 82, ppid: 1, responsible: 82)
        let child = Fixture.Proc(path: "/opt/homebrew/Cellar/gitleaks/8.30.1/bin/gitleaks", signingID: "gitleaks", platform: false,
                                 flags: 0x2, pid: 83, ppid: 81, responsible: 81)
        _ = try Fixture.run([
            Fixture.open("\(h)/.ssh/id_ed25519", proc: impostor, seq: 1, global: 1),
            Fixture.open("\(h)/.aws/credentials", proc: planted, seq: 2, global: 2),
            Fixture.line("fork", body: #"{"child":\#(Fixture.process(Fixture.Proc(path: impostor.path, pid: 83, ppid: 81, cdhash: impostor.cdhash)))}"#,
                         proc: impostor, seq: 3, global: 3),
            Fixture.open("/fixture/p/.env.keys", proc: child, seq: 4, global: 4),
        ], engine: engine)
        let out = engine.drain()
        #expect(out.accesses.count == 3 && out.accesses.allSatisfy { $0.trust == .none })
        #expect(Set(out.incidents.filter { $0.kind == .unattributed }.map(\.process.pid)) == [81, 82, 83])
    }

    @Test func codeHashOfARealBinary() {
        // /bin/ls is Apple-signed: a 20-byte cdhash, stable across calls. A missing file has none.
        let a = CodeHash.cdhash(ofFileAt: "/bin/ls"), b = CodeHash.cdhash(ofFileAt: "/bin/ls")
        #expect(a?.count == 40 && a == b)
        #expect(CodeHash.cdhash(ofFileAt: "/nonexistent/franger") == nil)
    }

    @Test func expectedAccessorsRaiseNothing() throws {
        let spotlight = Fixture.Proc(path: "/System/Library/Frameworks/CoreServices.framework/mds", signingID: "com.apple.mds", pid: 70, responsible: 70)
        let (_, engine) = try Fixture.run([
            Fixture.open("\(h)/.ssh/id_ed25519", proc: spotlight, seq: 1, global: 1),
            Fixture.open("\(h)/.aws/credentials", proc: spotlight, seq: 2, global: 2),
            Fixture.open("\(h)/Library/Application Support/Bitwarden/data.json", proc: spotlight, seq: 3, global: 3),
        ])
        let out = engine.drain()
        #expect(out.accesses.count == 3 && out.accesses.allSatisfy { $0.trust == .platformIndexer("Spotlight") })
        #expect(out.incidents.isEmpty)
    }

    @Test func repeatsAreFoldedAndIncidentsDeduplicatedInStore() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("franger-monitor-store-\(UUID().uuidString)").path
        defer { try? FileManager.default.removeItem(atPath: dir) }
        let store = try MonitorStore(directory: dir)
        let engine = try MonitorEngine(rules: Fixture.rules, store: store, config: Fixture.quick)
        let lines = (1...5).map { Fixture.open("\(h)/.ssh/id_ed25519", proc: adhoc, seq: $0, global: $0) }
            + [Fixture.open("\(h)/.ssh/id_ed25519", proc: adhoc, seq: 6, global: 6, time: "2026-12-11T04:19:30.000000000Z")]
        let (provider, _) = try Fixture.run(lines, engine: engine)
        try engine.flush(health: provider.health)
        #expect(try store.accessCount() == 2)  // 4 repeats within 5s folded
        let unattributed = try store.incidents().filter { $0.kind == .unattributed }
        #expect(unattributed.count == 1 && unattributed[0].count == 2)
        #expect(try store.health()?.repeatsSuppressed == 4)
    }
}

struct BaselineTests {
    let h = Fixture.home

    func store() throws -> (MonitorStore, String) {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("franger-monitor-store-\(UUID().uuidString)").path
        return (try MonitorStore(directory: dir), dir)
    }

    @Test func learnsThenReportsNewAccessors() throws {
        let (s, dir) = try store()
        defer { try? FileManager.default.removeItem(atPath: dir) }
        var config = MonitorEngine.Config()
        config.learningPeriod = 3600
        let git = Fixture.Proc(path: "/usr/bin/ssh", signingID: "com.apple.openssh", pid: 10, ppid: 5, responsible: 10)
        // Learning: first sight recorded silently.
        let e1 = try MonitorEngine(rules: Fixture.rules, store: s, config: config, now: Date(timeIntervalSince1970: 1_796_962_000))
        _ = try Fixture.run([Fixture.open("\(h)/.ssh/id_ed25519", proc: git, seq: 1, global: 1)], engine: e1)
        #expect(e1.drain().incidents.isEmpty)
        try e1.flush(health: nil)
        #expect(try s.baseline().map(\.accessor) == ["apple:com.apple.openssh"])
        // After learning (an hour and a half later): known pair stays quiet, a new one is reported.
        let e2 = try MonitorEngine(rules: Fixture.rules, store: s, config: config)
        let newcomer = Fixture.Proc(path: "/usr/bin/curl", signingID: "com.apple.curl", pid: 11, ppid: 6, responsible: 11)
        _ = try Fixture.run([
            Fixture.open("\(h)/.ssh/id_ed25519", proc: git, seq: 1, global: 1, time: "2026-12-11T06:00:00.000000000Z"),
            Fixture.open("\(h)/.netrc", proc: newcomer, seq: 2, global: 2, time: "2026-12-11T06:00:01.000000000Z"),
        ], engine: e2)
        let incidents = e2.drain().incidents
        #expect(incidents.map(\.kind) == [.newAccessor])
        #expect(incidents.first?.process.signingID == "com.apple.curl")
        try e2.flush(health: nil)
        let known = try s.baseline().first { $0.accessor == "apple:com.apple.openssh" }
        #expect(known?.count == 2 && known!.firstSeen < known!.lastSeen)
    }

    @Test func exclusionsSuppressAndExpire() throws {
        let (s, dir) = try store()
        defer { try? FileManager.default.removeItem(atPath: dir) }
        let reader = Fixture.Proc(path: "/fixture/bin/r", signingID: nil, platform: false, flags: 0x2, pid: 20)
        let key = "binary:/fixture/bin/r#" + String(repeating: "A1", count: 20)
        // Fixture events are dated 2026-12-11; an exclusion made then for 1 day covers them.
        let made = Date(timeIntervalSince1970: 1_796_962_000)
        try s.addExclusion(accessor: key, category: .sshKey, days: 1, note: "test", now: made)
        let engine = try MonitorEngine(rules: Fixture.rules, store: s, config: Fixture.quick, now: made)
        _ = try Fixture.run([Fixture.open("\(h)/.ssh/id_ed25519", proc: reader, seq: 1, global: 1),
                             Fixture.open("\(h)/.aws/config", proc: reader, seq: 2, global: 2)], engine: engine)
        let kinds = engine.drain().incidents.map { $0.categories }
        #expect(!kinds.contains([.sshKey]))       // excluded category is quiet
        #expect(kinds.contains([.cloudCredentials])) // others are not
        #expect(try s.exclusions(activeAt: made.addingTimeInterval(2 * 86_400)).isEmpty) // expired
        #expect(throws: MonitorStore.StoreError.self) { try s.addExclusion(accessor: key, category: nil, days: 0, note: "") }
    }
}

struct ThroughputTests {
    /// Firehose budget. M0 live run: eslogger emitted ~8,800 events/s average (bursts ~20k/s). The parser must
    /// handle realistic (~1.7 KB) lines well above that: 50,000 lines/s in release (25,000 in debug), under 64 MB growth.
    @Test func keepsUpWithTheFirehose() throws {
        let n = 500_000
        let path = FileManager.default.temporaryDirectory.appendingPathComponent("franger-firehose-\(UUID().uuidString).jsonl").path
        defer { try? FileManager.default.removeItem(atPath: path) }
        FileManager.default.createFile(atPath: path, contents: nil)
        let out = try FileHandle(forWritingTo: URL(fileURLWithPath: path))
        var chunk = ""
        var bytes = 0
        // Developer tools often run from inside the home folder (node, language servers, agent CLIs).
        let homeTool = Fixture.Proc(path: "\(Fixture.home)/.local/share/tool/bin/node", signingID: nil, teamID: nil, platform: false, flags: 0x2)
        for i in 1...n {
            let line: String
            if i % 5000 == 0 {
                line = Fixture.open("\(Fixture.home)/.ssh/id_ed25519", proc: Fixture.Proc(pid: 1000 + i), seq: i, global: i)
            } else if i % 2 == 0 { // half the noise is under the home folder, opened by a program that lives there too
                line = Fixture.open("\(Fixture.home)/Projects/app/node_modules/pkg\(i % 977)/index.js", proc: homeTool, seq: i, global: i)
            } else if i % 3 == 0 {
                line = Fixture.open("\(Fixture.home)/Library/Caches/com.example.app/Cache.db-wal", proc: homeTool, seq: i, global: i)
            } else {
                line = Fixture.open("/System/Library/Frameworks/Foo.framework/Versions/A/Resources/file\(i % 977).plist", seq: i, global: i)
            }
            chunk += line + "\n"
            if i % 10_000 == 0 { bytes += chunk.utf8.count; out.write(Data(chunk.utf8)); chunk = "" }
        }
        try out.close()

        let engine = try MonitorEngine(rules: Fixture.rules, store: nil, config: Fixture.quick)
        let fd = Darwin.open(path, O_RDONLY)
        defer { close(fd) }
        let provider = EsloggerProvider(fileDescriptor: fd, interest: Fixture.rules.isInteresting)
        let rssBefore = residentBytes()
        let start = Date()
        provider.run(engine.handle)
        let elapsed = Date().timeIntervalSince(start)
        let growth = residentBytes() - rssBefore
        let rate = Double(n) / elapsed
        print("THROUGHPUT lines=\(n) bytes=\(bytes) avgLine=\(bytes / n) seconds=\(String(format: "%.2f", elapsed)) "
              + "rate=\(Int(rate))/s rssGrowthMB=\(growth / 1_048_576) fullParses=\(provider.health.fullParses)")
        #expect(provider.health.lines == n)
        #expect(engine.stats.sensitive == n / 5000)
        #if DEBUG
        #expect(rate > 25_000) // debug builds: ~3x the M0 average
        #else
        #expect(rate > 50_000) // release (what the app ships): measured ~141k/s on an M-series Mac with per-rule gates
        #endif
        #expect(growth < 64 * 1_048_576)
    }

    func residentBytes() -> Int {
        var info = mach_task_basic_info()
        var count = mach_msg_type_number_t(MemoryLayout<mach_task_basic_info>.size / MemoryLayout<natural_t>.size)
        let kr = withUnsafeMutablePointer(to: &info) {
            $0.withMemoryRebound(to: integer_t.self, capacity: Int(count)) { task_info(mach_task_self_, task_flavor_t(MACH_TASK_BASIC_INFO), $0, &count) }
        }
        return kr == KERN_SUCCESS ? Int(info.resident_size) : 0
    }
}
