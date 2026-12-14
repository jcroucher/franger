import Darwin
import Foundation
import Testing
@testable import FrangerCore

/// Guided SSH fixes against throwaway keys made here with ssh-keygen in temporary folders, and a throwaway ssh-agent
/// on its own socket. Never the real ~/.ssh, SSH_AUTH_SOCK, data folder or /etc/ssh. The passphrases are test
/// values; passing them to ssh-keygen -P below is only to check the result.
@Suite(.serialized) struct SSHRemediationTests {
    static let pass = Array("correct horse battery".utf8)

    struct Env {
        let home: String
        let data: String
        var log: SSHRemediation.AuditLog { SSHRemediation.AuditLog(path: data + "/ssh-actions.jsonl") }
        var ssh: String { home + "/.ssh" }
    }

    func makeEnv() throws -> Env {
        let base = FileManager.default.temporaryDirectory.appendingPathComponent("fr-\(UUID().uuidString.prefix(6))").path
        try FileManager.default.createDirectory(atPath: base + "/h/.ssh", withIntermediateDirectories: true)
        try FileManager.default.createDirectory(atPath: base + "/d", withIntermediateDirectories: true)
        chmod(base + "/h/.ssh", 0o700)
        return Env(home: base + "/h", data: base + "/d")
    }

    func cleanup(_ e: Env) { try? FileManager.default.removeItem(atPath: (e.home as NSString).deletingLastPathComponent) }

    @discardableResult
    func sh(_ exe: String, _ args: [String], env: [String: String] = ["PATH": "/usr/bin:/bin"]) throws -> (Int32, String) {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: exe)
        p.arguments = args
        p.environment = env
        let out = Pipe()
        p.standardOutput = out
        p.standardError = out
        p.standardInput = FileHandle.nullDevice
        try p.run()
        let data = out.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        return (p.terminationStatus, String(decoding: data, as: UTF8.self))
    }

    func keygen(_ path: String, type: [String] = ["-t", "ed25519"], passphrase: String = "") throws {
        let (code, out) = try sh("/usr/bin/ssh-keygen", type + ["-q", "-N", passphrase, "-C", "test", "-f", path])
        #expect(code == 0, "\(out)")
    }

    func scan(_ e: Env, agent: String? = nil) -> SSHInventory.Report {
        SSHInventory.scan(home: e.home, environment: agent.map { ["SSH_AUTH_SOCK": $0] } ?? [:], systemConfig: nil)
    }

    func findings(_ e: Env, _ r: SSHInventory.Report) -> [Finding] {
        SSHInventory.findings(from: r) + CredentialInventory.findings(from: CredentialInventory.scan(home: e.home))
    }

    func plans(_ e: Env, rule: String, agent: String? = nil) throws -> [SSHRemediation.Plan] {
        let r = scan(e, agent: agent)
        let f = try #require(findings(e, r).first { $0.rule == rule }, "no \(rule) finding")
        return SSHRemediation.plans(for: f, report: r, home: e.home)
    }

    func run(_ e: Env, _ plan: SSHRemediation.Plan, passphrase: [UInt8]? = nil, lifetime: Int? = nil, agent: String? = nil,
             tools: SSHRemediation.Tools = .init()) -> SSHRemediation.Outcome {
        SSHRemediation.run(plan, passphrase: passphrase, lifetime: lifetime, home: e.home, environment: agent.map { ["SSH_AUTH_SOCK": $0] } ?? [:],
                           tools: tools, dataDirectory: e.data, log: e.log)
    }

    func digest(_ path: String) -> Data? { FileManager.default.contents(atPath: path) }

    // MARK: Passphrase

    @Test func addPassphraseKeepsTheKeyAndVerifies() throws {
        let e = try makeEnv()
        defer { cleanup(e) }
        let key = e.ssh + "/id_ed25519"
        try keygen(key)
        // An interrupted earlier run left a working folder: it's cleaned up first.
        try FileManager.default.createDirectory(atPath: e.ssh + "/.franger-work-old", withIntermediateDirectories: false)
        FileManager.default.createFile(atPath: e.ssh + "/.franger-work-old/key", contents: Data("stale".utf8))
        let fpBefore = try #require(scan(e).keys.first?.fingerprint)

        let plan = try #require(try plans(e, rule: "credentials.ssh-no-passphrase").first)
        #expect(plan.needsNewPassphrase && !plan.fingerprintChanges && plan.fingerprint == fpBefore)
        #expect(plan.change.contains("ssh-keygen -p") && !plan.change.contains("-N") && !plan.change.contains("-P"))

        let out = run(e, plan, passphrase: Self.pass)
        #expect(out.status == .verified, "\(out.message) \(out.checks)")
        let k = try #require(scan(e).keys.first)
        #expect(k.protection == .encrypted && k.fingerprint == fpBefore)
        #expect(SSHInventory.facts(key, home: e.home)?.mode == 0o600)
        // The passphrase works, and a wrong one doesn't.
        let (ok, pub) = try sh("/usr/bin/ssh-keygen", ["-y", "-P", String(decoding: Self.pass, as: UTF8.self), "-f", key])
        #expect(ok == 0 && pub.hasPrefix("ssh-ed25519 "))
        #expect(try sh("/usr/bin/ssh-keygen", ["-y", "-P", "wrong passphrase", "-f", key]).0 != 0)
        // No working folders or copies left behind.
        #expect(try FileManager.default.contentsOfDirectory(atPath: e.ssh).filter { $0.hasPrefix(".franger") }.isEmpty)
        // The audit log records it, without the passphrase.
        let log = try #require(e.log.entries().last)
        #expect(log.status == SSHRemediation.Status.verified.rawValue && log.fingerprint == fpBefore)
        let raw = String(decoding: FileManager.default.contents(atPath: e.log.path) ?? Data(), as: UTF8.self)
        #expect(!raw.contains("correct horse"))
        #expect(SSHInventory.facts(e.log.path, home: e.home)?.mode == 0o600)
    }

    @Test func addPassphraseToALegacyPEMKey() throws {
        let e = try makeEnv()
        defer { cleanup(e) }
        try keygen(e.ssh + "/legacy", type: ["-t", "rsa", "-b", "2048", "-m", "PEM"])
        try FileManager.default.removeItem(atPath: e.ssh + "/legacy.pub") // fingerprint must come from the key itself
        let plan = try #require(try plans(e, rule: "credentials.ssh-no-passphrase").first)
        let out = run(e, plan, passphrase: Self.pass)
        #expect(out.status == .verified, "\(out.message) \(out.checks)")
        let k = try #require(scan(e).keys.first)
        #expect(k.protection == .encrypted && k.files.first?.format == "OpenSSH" && k.algorithm == "RSA")
    }

    @Test func addPassphraseRefusesUnsafeSituations() throws {
        let e = try makeEnv()
        defer { cleanup(e) }
        let key = e.ssh + "/id_ed25519"
        try keygen(key)
        let original = digest(key)

        // Too short.
        var plan = try #require(try plans(e, rule: "credentials.ssh-no-passphrase").first)
        #expect(run(e, plan, passphrase: Array("short".utf8)).status == .failed)
        #expect(digest(key) == original)

        // The file changed after the plan was made.
        plan = try #require(try plans(e, rule: "credentials.ssh-no-passphrase").first)
        let fh = try FileHandle(forWritingTo: URL(fileURLWithPath: key))
        try fh.seekToEnd(); try fh.write(contentsOf: Data("\n".utf8)); try fh.close()
        let changed = digest(key)
        #expect(run(e, plan, passphrase: Self.pass).status == .failed)
        #expect(digest(key) == changed)

        // ssh-keygen fails, or asks something unexpected: the original stays and no copy is left.
        let tools = e.data + "/tools"
        try FileManager.default.createDirectory(atPath: tools, withIntermediateDirectories: true)
        for (name, script) in [("fails", "#!/bin/sh\necho 'Saving key failed: disk full'\nexit 1\n"),
                               ("asks", "#!/bin/sh\nprintf 'Enter old passphrase: '\nread x\nexit 0\n")] {
            try script.write(toFile: tools + "/" + name, atomically: true, encoding: .utf8)
            chmod(tools + "/" + name, 0o755)
            var t = SSHRemediation.Tools()
            t.sshKeygen = tools + "/" + name
            plan = try #require(try plans(e, rule: "credentials.ssh-no-passphrase").first)
            let out = run(e, plan, passphrase: Self.pass, tools: t)
            #expect(out.status == .failed && out.message.contains("unchanged"), "\(name): \(out.message)")
            #expect(digest(key) == changed)
            #expect(try FileManager.default.contentsOfDirectory(atPath: e.ssh).filter { $0.hasPrefix(".franger") }.isEmpty)
        }

        // Hard-linked or encrypted keys get no plan.
        try keygen(e.ssh + "/locked", passphrase: "already-has-one")
        let r = scan(e)
        let lockedPath = e.ssh + "/locked"
        #expect(!findings(e, r).contains { $0.rule == "credentials.ssh-no-passphrase" && $0.path == lockedPath })
    }

    // MARK: Permissions

    @Test func permissionFixesAreNarrowAndRefuseLinks() throws {
        let e = try makeEnv()
        defer { cleanup(e) }
        let key = e.ssh + "/work"
        try keygen(key, passphrase: "already-has-one")
        chmod(key, 0o644)
        chmod(e.ssh, 0o777)
        let pubMode = SSHInventory.facts(key + ".pub", home: e.home)?.mode

        let keyPlan = try #require(try plans(e, rule: "ssh.key-permissions").first)
        #expect(keyPlan.change.hasPrefix("chmod 600"))
        #expect(run(e, keyPlan).status == .verified)
        #expect(SSHInventory.facts(key, home: e.home)?.mode == 0o600)
        #expect(SSHInventory.facts(key + ".pub", home: e.home)?.mode == pubMode) // nothing else touched

        let dirPlan = try #require(try plans(e, rule: "ssh.dir-permissions").first)
        #expect(run(e, dirPlan).status == .verified)
        #expect(SSHInventory.facts(e.ssh, home: e.home)?.mode == 0o700)

        // Swapped for a symlink after the plan: refused, and the link's target is untouched.
        chmod(key, 0o644)
        let plan = try #require(try plans(e, rule: "ssh.key-permissions").first)
        let target = e.data + "/elsewhere"
        FileManager.default.createFile(atPath: target, contents: Data("x".utf8), attributes: [.posixPermissions: 0o644])
        try FileManager.default.moveItem(atPath: key, toPath: e.data + "/moved")
        try FileManager.default.createSymbolicLink(atPath: key, withDestinationPath: target)
        #expect(run(e, plan).status == .failed)
        #expect(SSHInventory.facts(target, home: e.home)?.mode == 0o644)

        // A hard link: changing it would change the other name too.
        try FileManager.default.removeItem(atPath: key)
        try FileManager.default.moveItem(atPath: e.data + "/moved", toPath: key)
        try FileManager.default.linkItem(atPath: key, toPath: e.data + "/hardlink")
        let linked = try #require(try plans(e, rule: "ssh.key-permissions").first)
        let out = run(e, linked)
        #expect(out.status == .failed && out.message.contains("hard links"))
        #expect(SSHInventory.facts(key, home: e.home)?.mode == 0o644)
    }

    // MARK: Agents

    final class Agent {
        let socket: String
        let process: Process
        init(dir: String) throws {
            socket = dir + "/agent.sock"
            process = Process()
            process.executableURL = URL(fileURLWithPath: "/usr/bin/ssh-agent")
            process.arguments = ["-D", "-a", socket]
            process.environment = ["PATH": "/usr/bin:/bin"]
            process.standardOutput = FileHandle.nullDevice
            process.standardError = FileHandle.nullDevice
            try process.run()
            for _ in 0..<50 where !FileManager.default.fileExists(atPath: socket) { usleep(50_000) }
        }
        deinit { process.terminate(); process.waitUntilExit() }
    }

    @Test func unloadAndReloadAgainstAThrowawayAgent() throws {
        let e = try makeEnv()
        defer { cleanup(e) }
        let agent = try Agent(dir: e.data)
        let key = e.ssh + "/id_ed25519"
        try keygen(key)
        let (added, msg) = try sh("/usr/bin/ssh-add", [key], env: ["PATH": "/usr/bin:/bin", "SSH_AUTH_SOCK": agent.socket])
        #expect(added == 0, "\(msg)")

        var list = try plans(e, rule: "ssh.agent-constraints-unknown", agent: agent.socket)
        #expect(list.map(\.title).contains { $0.hasPrefix("Remove") } && list.map(\.title).contains { $0.hasPrefix("Reload") })
        let reload = try #require(list.first { $0.needsLifetime })
        #expect(!reload.needsPassphrase && !reload.change.contains(" -c"))
        var out = run(e, reload, lifetime: 900, agent: agent.socket)
        #expect(out.status == .verified, "\(out.message) \(out.checks)")
        #expect(scan(e, agent: agent.socket).keys.first?.isLoaded == true)

        // Encrypting the file leaves it loaded: the outcome says so and offers to remove it.
        let encrypt = try #require(try plans(e, rule: "credentials.ssh-no-passphrase", agent: agent.socket).first)
        out = run(e, encrypt, passphrase: Self.pass, agent: agent.socket)
        #expect(out.status == .verified && out.checks.contains { $0.contains("Still loaded") })
        let unload = try #require(out.followUps.first)
        out = run(e, unload, agent: agent.socket)
        #expect(out.status == .verified, "\(out.message)")
        #expect(scan(e, agent: agent.socket).keys.first?.isLoaded == false)

        // Not loaded any more: nothing to unload or reload.
        let r = scan(e, agent: agent.socket)
        #expect(SSHRemediation.agentPlans(for: try #require(r.keys.first), agent: try #require(r.agents.first), home: e.home).isEmpty)
    }

    @Test func reloadAnEncryptedKeyNeedsTheRightPassphrase() throws {
        let e = try makeEnv()
        defer { cleanup(e) }
        let agent = try Agent(dir: e.data)
        let key = e.ssh + "/id_ed25519"
        try keygen(key)
        _ = try sh("/usr/bin/ssh-add", [key], env: ["PATH": "/usr/bin:/bin", "SSH_AUTH_SOCK": agent.socket])
        let encrypt = try #require(try plans(e, rule: "credentials.ssh-no-passphrase").first)
        #expect(run(e, encrypt, passphrase: Self.pass).status == .verified)

        var reload = try #require(try plans(e, rule: "ssh.agent-constraints-unknown", agent: agent.socket).first { $0.needsLifetime })
        #expect(reload.needsPassphrase)
        // A socket in a folder others can write to could be swapped after the check: refused, key stays loaded.
        chmod(e.data, 0o777)
        let unsafe = run(e, reload, passphrase: Self.pass, lifetime: 900, agent: agent.socket)
        #expect(unsafe.status == .failed && unsafe.message.contains("won't send a key"))
        #expect(scan(e, agent: agent.socket).keys.first?.isLoaded == true)
        chmod(e.data, 0o755)
        var out = run(e, reload, passphrase: Array("not the passphrase".utf8), lifetime: 900, agent: agent.socket)
        #expect(out.status == .partial && out.message.contains("Wrong passphrase") && out.message.contains("no longer loaded"))
        #expect(scan(e, agent: agent.socket).keys.first?.isLoaded == false)

        // Load it again (test-only askpass helper with the test passphrase), then reload with the right passphrase.
        let tmp = e.data + "/pw"
        try "#!/bin/sh\necho 'correct horse battery'\n".write(toFile: tmp, atomically: true, encoding: .utf8)
        chmod(tmp, 0o700)
        _ = try sh("/usr/bin/ssh-add", [key], env: ["PATH": "/usr/bin:/bin", "SSH_AUTH_SOCK": agent.socket, "SSH_ASKPASS": tmp, "SSH_ASKPASS_REQUIRE": "force", "DISPLAY": "x"])
        reload = try #require(try plans(e, rule: "ssh.agent-constraints-unknown", agent: agent.socket).first { $0.needsLifetime })
        out = run(e, reload, passphrase: Self.pass, lifetime: 900, agent: agent.socket)
        #expect(out.status == .verified, "\(out.message) \(out.checks)")
        #expect(scan(e, agent: agent.socket).keys.first?.isLoaded == true)
    }

    @Test func agentThatRefusesRemovalIsReported() throws {
        let e = try makeEnv()
        defer { cleanup(e) }
        let sock = e.data + "/refuse.sock"
        let agent = try SSHInventoryTests.FakeAgent(reply: SSHInventory.Wire.encode([5]), path: sock)
        let plan = SSHRemediation.Plan(kind: .unload(agentSocket: sock, agentName: "Secretive", blob: SSHInventoryTests.ed25519(1), keyName: "k"),
                                       title: "t", summary: "", change: "", impact: [], fingerprint: nil, fingerprintChanges: false,
                                       needsPassphrase: false, needsNewPassphrase: false, needsLifetime: false, target: "k", snapshot: nil)
        let out = run(e, plan, agent: sock)
        #expect(out.status == .failed && out.message.contains("Remove it in Secretive"))
        _ = agent
    }

    // MARK: Settings

    @Test func configEditsChangeOneLineAndKeepABackup() throws {
        let e = try makeEnv()
        defer { cleanup(e) }
        let config = e.ssh + "/config"
        let text = "# my settings\nHost *\n    ForwardAgent yes\n    UseKeychain yes\n\n# jump box\nHost bastion\n  ForwardAgent=yes\n"
        try text.write(toFile: config, atomically: true, encoding: .utf8)
        chmod(config, 0o600)

        let plan = try #require(try plans(e, rule: "ssh.forward-agent-all").first)
        #expect(plan.change.contains("-    ForwardAgent yes") && plan.change.contains("+    ForwardAgent no"))
        let out = run(e, plan)
        #expect(out.status == .verified, "\(out.message) \(out.checks)")
        let after = try String(contentsOfFile: config, encoding: .utf8)
        #expect(after == text.replacingOccurrences(of: "    ForwardAgent yes", with: "    ForwardAgent no"))
        #expect(SSHInventory.facts(config, home: e.home)?.mode == 0o600)
        let backups = try FileManager.default.contentsOfDirectory(atPath: e.data + "/ssh-config-backups")
        #expect(backups.count == 1)
        #expect(try String(contentsOfFile: e.data + "/ssh-config-backups/" + backups[0], encoding: .utf8) == text)
        let r = scan(e)
        #expect(!r.config.forwardAgentAll && r.config.forwardAgentHosts == ["bastion"])

        // Per-host fix, with the `=` spelling.
        let host = try #require(try plans(e, rule: "ssh.forward-agent-hosts").first)
        let hostOut = run(e, host)
        #expect(hostOut.status == .verified, "\(hostOut.message) \(hostOut.checks)")
        #expect(try String(contentsOfFile: config, encoding: .utf8).contains("  ForwardAgent no\n"))

        // A concurrent edit after the plan: nothing is written.
        let keychain = try #require(try plans(e, rule: "ssh.use-keychain").first)
        try (try String(contentsOfFile: config, encoding: .utf8) + "Host extra\n").write(toFile: config, atomically: false, encoding: .utf8)
        let edited = digest(config)
        #expect(run(e, keychain).status == .failed)
        #expect(digest(config) == edited)

        // A symlinked config gets no plan.
        let real = e.data + "/real-config"
        try "Host *\n  ForwardAgent yes\n".write(toFile: real, atomically: true, encoding: .utf8)
        try FileManager.default.removeItem(atPath: config)
        try FileManager.default.createSymbolicLink(atPath: config, withDestinationPath: real)
        #expect(try plans(e, rule: "ssh.forward-agent-all").isEmpty)
    }
}
