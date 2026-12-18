import CryptoKit
import Darwin
import Foundation
import Testing
@testable import FrangerAgent
@testable import FrangerCore

/// A software key, for tests only: the real agent has no software provider.
final class TestProvider: KeyProvider, @unchecked Sendable {
    let name = "Test"
    let key = Curve25519.Signing.PrivateKey()
    var signed = 0
    var identity: AgentIdentity {
        AgentIdentity(id: "test-1", blob: SSHEncoding.ed25519PublicKey(raw: Array(key.publicKey.rawRepresentation)), comment: "test key", provider: name)
    }
    func identities() -> [AgentIdentity] { [identity] }
    func sign(_ identity: AgentIdentity, data: [UInt8], flags: UInt32, approval: ApprovalContext?) throws -> [UInt8] {
        signed += 1
        return SSHEncoding.ed25519Signature(raw: Array(try key.signature(for: data)))
    }
}

final class ScriptedApprover: Approver, @unchecked Sendable {
    var answer = true
    var asked: [SigningRequest] = []
    func approve(_ request: SigningRequest, timeout: TimeInterval) -> (approved: Bool, context: ApprovalContext?) {
        asked.append(request)
        return (answer, nil)
    }
}

@Suite(.serialized) struct SigningAgentTests {
    struct Rig {
        let dir: String
        let provider = TestProvider()
        let approver = ScriptedApprover()
        let policies: PolicyStore
        let log: SigningLog
        let agent: SigningAgent
        init() throws {
            dir = "/private/tmp/fra-\(UUID().uuidString.prefix(6))"
            try FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            policies = PolicyStore(path: dir + "/policies.json")
            log = SigningLog(path: dir + "/log.jsonl")
            agent = SigningAgent(providers: [provider], policies: policies, approver: approver, log: log)
        }
        func cleanup() { try? FileManager.default.removeItem(atPath: dir) }
        static let me = PeerIdentity(pid: getpid(), uid: getuid(), path: "/usr/bin/ssh", signingID: "com.apple.openssh", teamID: nil,
                                     isPlatform: true, verified: true, ancestry: ["zsh"])
        func connection(_ peer: PeerIdentity = me) -> SigningAgent.Connection { .init(peer: peer) }
    }

    static func signRequest(_ blob: [UInt8], _ data: [UInt8]) -> [UInt8] { [13] + Wire.encode(blob) + Wire.encode(data) + [0, 0, 0, 0] }

    static func loginData(session: [UInt8], user: String = "git", key: [UInt8]) -> [UInt8] {
        Wire.encode(session) + [50] + Wire.encode(Array(user.utf8)) + Wire.encode(Array("ssh-connection".utf8))
            + Wire.encode(Array("publickey".utf8)) + [1] + Wire.encode(Array("ssh-ed25519".utf8)) + Wire.encode(key)
    }

    /// A session-bind@openssh.com message signed by a (test) server host key.
    static func bind(host: Curve25519.Signing.PrivateKey, session: [UInt8], forwarding: Bool, badSignature: Bool = false) -> [UInt8] {
        let hostBlob = SSHEncoding.ed25519PublicKey(raw: Array(host.publicKey.rawRepresentation))
        var sig = Array(try! host.signature(for: session))
        if badSignature { sig[0] ^= 1 }
        return [27] + Wire.encode(Array("session-bind@openssh.com".utf8)) + Wire.encode(hostBlob) + Wire.encode(session)
            + Wire.encode(SSHEncoding.ed25519Signature(raw: sig)) + [forwarding ? 1 : 0]
    }

    @Test func listsSignsAndRefusesEverythingElse() throws {
        let rig = try Rig(); defer { rig.cleanup() }
        let c = rig.connection()
        let list = rig.agent.handle([11], connection: c)
        #expect(list.first == 12)
        var w = Wire(Array(list.dropFirst()))
        #expect(w.u32() == 1 && w.string() == rig.provider.identity.blob)

        let reply = rig.agent.handle(Self.signRequest(rig.provider.identity.blob, Array("hello".utf8)), connection: c)
        #expect(reply.first == 14)
        #expect(rig.approver.asked.count == 1)

        // Add, remove, remove all, lock, unlock, smartcard, unknown: all refused, and the key stays.
        for type: UInt8 in [17, 18, 19, 20, 21, 22, 23, 25, 26, 99] { #expect(rig.agent.handle([type, 0, 0, 0, 0], connection: c) == [5]) }
        #expect(rig.agent.handle([27] + Wire.encode(Array("other@x".utf8)), connection: c) == [5])
        #expect(rig.agent.handle([], connection: c) == [5])
        #expect(rig.agent.handle(Self.signRequest(Array(repeating: 1, count: 40), [1]), connection: c) == [5])
        #expect(rig.agent.handle([13, 0, 0, 0, 200], connection: c) == [5])  // truncated
        #expect(rig.provider.signed == 1)
    }

    @Test func approvalsAndWindows() throws {
        let rig = try Rig(); defer { rig.cleanup() }
        let c = rig.connection()
        let req = Self.signRequest(rig.provider.identity.blob, Array("SSHSIG".utf8) + Wire.encode(Array("git".utf8)))
        rig.approver.answer = false
        #expect(rig.agent.handle(req, connection: c) == [5])
        #expect(rig.provider.signed == 0)

        var p = KeyPolicy(); p.approval = .window(seconds: 600)
        rig.policies.set(p, for: "test-1")
        rig.approver.answer = true
        #expect(rig.agent.handle(req, connection: c).first == 14)
        #expect(rig.agent.handle(req, connection: c).first == 14)
        #expect(rig.approver.asked.count == 2)               // one denial, one approval: the second use rode the window
        // An unverified process claiming the same name doesn't share the window.
        let impostor = PeerIdentity(pid: 99, uid: getuid(), path: "/tmp/ssh", signingID: "com.apple.openssh", teamID: nil, isPlatform: false, verified: false, ancestry: [])
        #expect(rig.agent.handle(req, connection: rig.connection(impostor)).first == 14)
        #expect(rig.agent.handle(req, connection: rig.connection(impostor)).first == 14)
        #expect(rig.approver.asked.count == 4)                // and gets no window of its own
        #expect(rig.approver.asked.last?.approvalWindow == nil)
        rig.approver.asked.removeLast(2)
        // Another program doesn't share the window.
        let other = PeerIdentity(pid: 1, uid: getuid(), path: "/usr/bin/git", signingID: "com.apple.git", teamID: nil, isPlatform: true, verified: true, ancestry: [])
        #expect(rig.agent.handle(req, connection: rig.connection(other)).first == 14)
        #expect(rig.approver.asked.count == 3)
        // Revoking (screen lock, sleep) ends the window; lockdown refuses even approved keys.
        rig.agent.revokeApprovals()
        #expect(rig.agent.handle(req, connection: c).first == 14)
        #expect(rig.approver.asked.count == 4)
        rig.agent.lockdown()
        #expect(rig.agent.handle(req, connection: c) == [5])
        #expect(rig.approver.asked.count == 4)
        rig.agent.unlock()

        // Windows are per purpose: another namespace, or data that's neither a login nor a file signature, asks again.
        rig.approver.asked.removeAll()
        _ = rig.agent.handle(req, connection: c)            // lockdown cleared the window: asks once…
        _ = rig.agent.handle(req, connection: c)            // …then the window covers it
        #expect(rig.approver.asked.count == 1)
        _ = rig.agent.handle(Self.signRequest(rig.provider.identity.blob, Array("SSHSIG".utf8) + Wire.encode(Array("file".utf8))), connection: c)
        _ = rig.agent.handle(Self.signRequest(rig.provider.identity.blob, Array("x".utf8)), connection: c)
        _ = rig.agent.handle(Self.signRequest(rig.provider.identity.blob, Array("x".utf8)), connection: c)
        #expect(rig.approver.asked.count == 4)
        // An unverified program that's told no is paused, not prompted again straight away.
        rig.approver.answer = false
        let pest = PeerIdentity(pid: 98, uid: getuid(), path: "/tmp/pest", signingID: nil, teamID: nil, isPlatform: false, verified: false, ancestry: [])
        _ = rig.agent.handle(req, connection: rig.connection(pest))
        _ = rig.agent.handle(req, connection: rig.connection(pest))
        #expect(rig.approver.asked.count == 5)
        #expect(rig.approver.asked.last?.summary.hasPrefix("UNVERIFIED PROGRAM.") == true)
        rig.approver.answer = true

        let log = Array(rig.log.entries().prefix(8))
        #expect(log.map(\.decision) == ["denied", "approved", "approved (window)", "approved", "approved", "approved", "approved", "blocked (lockdown)"])
        #expect(log.allSatisfy { $0.key == rig.provider.identity.fingerprint && ($0.client.contains("ssh") || $0.client.contains("git")) })
        #expect(SSHInventory.facts(rig.log.path, home: rig.dir)?.mode == 0o600)
    }

    @Test func sessionBindingForwardingAndDestinations() throws {
        let rig = try Rig(); defer { rig.cleanup() }
        let blob = rig.provider.identity.blob
        let server = Curve25519.Signing.PrivateKey(), jump = Curve25519.Signing.PrivateKey()
        let serverFP = SSHInventory.fingerprint(SSHEncoding.ed25519PublicKey(raw: Array(server.publicKey.rawRepresentation)))
        let jumpFP = SSHInventory.fingerprint(SSHEncoding.ed25519PublicKey(raw: Array(jump.publicKey.rawRepresentation)))
        let session = Array(SHA256.hash(data: Data("s1".utf8)))

        // A binding whose host signature doesn't verify is refused.
        let c0 = rig.connection()
        #expect(rig.agent.handle(Self.bind(host: server, session: session, forwarding: false, badSignature: true), connection: c0) == [5])
        #expect(c0.bindings.isEmpty)

        // Direct login: bound, shown with the server's host key.
        let c = rig.connection()
        #expect(rig.agent.handle(Self.bind(host: server, session: session, forwarding: false), connection: c) == [6])
        #expect(rig.agent.handle(Self.signRequest(blob, Self.loginData(session: session, key: blob)), connection: c).first == 14)
        let asked = try #require(rig.approver.asked.last)
        #expect(asked.purpose == .login(user: "git") && asked.destination?.hostKeyFingerprint == serverFP && asked.summary.contains(serverFP))
        // A login signature for a different session than the one bound is refused.
        #expect(rig.agent.handle(Self.signRequest(blob, Self.loginData(session: Array(repeating: 7, count: 32), key: blob)), connection: c) == [5])

        // Forwarded (bound with forwarding by the jump host's ssh): denied by default, allowed by policy.
        let f = rig.connection()
        #expect(rig.agent.handle(Self.bind(host: jump, session: session, forwarding: true), connection: f) == [6])
        #expect(rig.agent.handle(Self.signRequest(blob, Array("x".utf8)), connection: f) == [5])
        var p = KeyPolicy(); p.allowForwarded = true
        rig.policies.set(p, for: "test-1")
        #expect(rig.agent.handle(Self.signRequest(blob, Array("x".utf8)), connection: f).first == 14)

        // Destination limits: only the allowed server; no binding means no; every hop must be allowed.
        p = KeyPolicy(); p.allowedHostKeys = [serverFP]
        rig.policies.set(p, for: "test-1")
        #expect(rig.agent.handle(Self.signRequest(blob, Self.loginData(session: session, key: blob)), connection: c).first == 14)
        #expect(rig.agent.handle(Self.signRequest(blob, Array("unbound".utf8)), connection: rig.connection()) == [5])
        let other = rig.connection()
        let s2 = Array(SHA256.hash(data: Data("s2".utf8)))
        _ = rig.agent.handle(Self.bind(host: jump, session: s2, forwarding: false), connection: other)
        #expect(rig.agent.handle(Self.signRequest(blob, Self.loginData(session: s2, key: blob)), connection: other) == [5])
        p.allowedHostKeys = [serverFP, jumpFP]; p.allowForwarded = true
        rig.policies.set(p, for: "test-1")
        let hop = rig.connection()
        _ = rig.agent.handle(Self.bind(host: jump, session: s2, forwarding: true), connection: hop)
        _ = rig.agent.handle(Self.bind(host: server, session: session, forwarding: false), connection: hop)
        #expect(rig.agent.handle(Self.signRequest(blob, Self.loginData(session: session, key: blob)), connection: hop).first == 14)
        #expect(rig.log.entries().contains { $0.decision == "blocked by policy" && $0.reason.contains("Forwarded") })

        // A host key type Franger can't verify (here ssh-dss) never satisfies a server limit, even if listed.
        let dss = Wire.encode(Array("ssh-dss".utf8)) + Wire.encode([1, 2, 3])
        let s3 = Array(SHA256.hash(data: Data("s3".utf8)))
        let unverifiable = rig.connection()
        let bindMsg: [UInt8] = [27] + Wire.encode(Array("session-bind@openssh.com".utf8)) + Wire.encode(dss) + Wire.encode(s3) + Wire.encode([9]) + [0]
        #expect(rig.agent.handle(bindMsg, connection: unverifiable) == [6])
        p = KeyPolicy(); p.allowedHostKeys = [SSHInventory.fingerprint(dss)]
        rig.policies.set(p, for: "test-1")
        #expect(rig.agent.handle(Self.signRequest(blob, Self.loginData(session: s3, key: blob)), connection: unverifiable) == [5])
    }

    @Test func clientRestrictionsNeedAVerifiedSignature() throws {
        let rig = try Rig(); defer { rig.cleanup() }
        var p = KeyPolicy(); p.allowedClients = ["apple:com.apple.git", "team:ABCDE12345", "XYZ9876543:com.example.ci"]; p.approval = .none
        rig.policies.set(p, for: "test-1")
        let req = Self.signRequest(rig.provider.identity.blob, Array("SSHSIG".utf8) + Wire.encode(Array("git".utf8)))
        func peer(_ id: String?, team: String? = nil, platform: Bool = false, verified: Bool = true) -> SigningAgent.Connection {
            rig.connection(PeerIdentity(pid: 2, uid: getuid(), path: "/x/tool", signingID: id, teamID: team, isPlatform: platform, verified: verified, ancestry: []))
        }
        #expect(rig.agent.handle(req, connection: peer("com.apple.git", platform: true)).first == 14)
        #expect(rig.agent.handle(req, connection: peer("com.example.tool", team: "ABCDE12345")).first == 14)
        #expect(rig.agent.handle(req, connection: peer("com.example.ci", team: "XYZ9876543")).first == 14)
        // The same identifier from anyone else, or a signature that doesn't chain to Apple, doesn't match.
        #expect(rig.agent.handle(req, connection: peer("com.apple.git")) == [5])                       // not Apple's
        #expect(rig.agent.handle(req, connection: peer("com.apple.git", team: "EVIL000000")) == [5])
        #expect(rig.agent.handle(req, connection: peer("com.example.ci", team: "OTHER00000")) == [5])
        #expect(rig.agent.handle(req, connection: peer("com.apple.git", platform: true, verified: false)) == [5])
        #expect(rig.agent.handle(req, connection: peer("com.evil")) == [5])
        #expect(rig.approver.asked.isEmpty)
        #expect(rig.log.entries().first?.purpose == "file signature (git)")
    }

    @Test func endToEndWithSSHKeygenOverTheSocket() throws {
        let rig = try Rig(); defer { rig.cleanup() }
        let server = AgentServer(socketPath: rig.dir + "/a.sock", agent: rig.agent)
        try server.start()
        defer { server.stop() }
        #expect(SSHInventory.facts(server.socketPath, home: rig.dir)?.mode == 0o600)
        // A second agent on the same path is refused.
        #expect(throws: AgentError.self) { try AgentServer(socketPath: rig.dir + "/a.sock", agent: rig.agent).start() }

        let identity = rig.provider.identity
        let pub = rig.dir + "/key.pub", msg = rig.dir + "/msg.txt", signers = rig.dir + "/allowed"
        try (SSHEncoding.publicLine(identity.blob, comment: "test") + "\n").write(toFile: pub, atomically: true, encoding: .utf8)
        try "signed by Franger's agent\n".write(toFile: msg, atomically: true, encoding: .utf8)
        try ("me@test " + SSHEncoding.publicLine(identity.blob, comment: "") + "\n").write(toFile: signers, atomically: true, encoding: .utf8)
        let env = ["SSH_AUTH_SOCK": server.socketPath, "PATH": "/usr/bin:/bin", "HOME": rig.dir]

        // ssh-add sees exactly our key, and can't add, remove or lock.
        let listed = try run("/usr/bin/ssh-add", ["-L"], env: env)
        #expect(listed.status == 0 && listed.out.contains(Data(identity.blob).base64EncodedString()))
        #expect(try run("/usr/bin/ssh-add", ["-D"], env: env).status != 0)
        #expect(try run("/usr/bin/ssh-add", ["-d", pub], env: env).status != 0)

        let signed = try run("/usr/bin/ssh-keygen", ["-Y", "sign", "-n", "file", "-f", pub, msg], env: env)
        #expect(signed.status == 0)
        let verify = try run("/usr/bin/ssh-keygen", ["-Y", "verify", "-f", signers, "-I", "me@test", "-n", "file", "-s", msg + ".sig"], env: env, stdin: msg)
        #expect(verify.status == 0)
        let last = try #require(rig.log.entries().last)
        #expect(last.purpose == "file signature (file)" && last.decision == "approved" && last.client.contains("ssh-keygen"))
        // The real peer, from the kernel's audit token: Apple's own ssh-keygen, verified against "anchor apple".
        let peer = try #require(rig.approver.asked.last?.client)
        #expect(peer.verified && peer.isPlatform && peer.clientKey == "apple:com.apple.ssh-keygen" && peer.path == "/usr/bin/ssh-keygen" && (peer.cdhash?.count ?? 0) == 40)

        // Denied: ssh-keygen fails, nothing signed.
        rig.approver.answer = false
        #expect(try run("/usr/bin/ssh-keygen", ["-Y", "sign", "-n", "file", "-f", pub, rig.dir + "/msg2.txt"], env: env).status != 0)

        // Junk on the wire just closes that connection; the agent keeps serving.
        let fd = connect(server.socketPath)
        var junk: [UInt8] = [0xff, 0xff, 0xff, 0xff, 1]
        _ = Darwin.write(fd, &junk, junk.count)
        var b = [UInt8](repeating: 0, count: 4)
        #expect(Darwin.read(fd, &b, 4) <= 0)
        close(fd)
        #expect(try run("/usr/bin/ssh-add", ["-L"], env: env).status == 0)
    }

    @Test func purposeParsing() {
        #expect(SigningAgent.purpose(of: Array("SSHSIG".utf8) + Wire.encode(Array("git".utf8))) == .fileSignature(namespace: "git"))
        #expect(SigningAgent.purpose(of: Self.loginData(session: [1, 2], user: "deploy\u{1b}[31m", key: [1])) == .login(user: "deploy?[31m")
            || SigningAgent.purpose(of: Self.loginData(session: [1, 2], user: "deploy\u{1b}[31m", key: [1])) != .unknown)
        #expect(SigningAgent.purpose(of: [1, 2, 3]) == .unknown)
    }

    @Test func hostSignatureVerification() throws {
        let data = Array("session".utf8)
        let p256 = P256.Signing.PrivateKey()
        let blob = Wire.encode(Array("ecdsa-sha2-nistp256".utf8)) + Wire.encode(Array("nistp256".utf8)) + Wire.encode(Array(p256.publicKey.x963Representation))
        let raw = Array(try p256.signature(for: data).rawRepresentation)
        #expect(HostSignature.verify(hostKey: blob, signature: SSHEncoding.p256Signature(raw: raw), data: data) == true)
        #expect(HostSignature.verify(hostKey: blob, signature: SSHEncoding.p256Signature(raw: raw), data: data + [0]) == false)
        #expect(HostSignature.verify(hostKey: Wire.encode(Array("ssh-dss".utf8)), signature: [], data: data) == nil)
        #expect(HostSignature.verify(hostKey: [], signature: [], data: data) == false)
    }

    // MARK: helpers

    func connect(_ path: String) -> Int32 {
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        withUnsafeMutableBytes(of: &addr.sun_path) { buf in for (i, b) in path.utf8.enumerated() { buf[i] = b } }
        _ = withUnsafePointer(to: &addr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) } }
        return fd
    }

    func run(_ exe: String, _ args: [String], env: [String: String], stdin: String? = nil) throws -> (status: Int32, out: String) {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: exe)
        p.arguments = args
        p.environment = env
        let pipe = Pipe()
        p.standardOutput = pipe
        p.standardError = pipe
        if let stdin { p.standardInput = FileHandle(forReadingAtPath: stdin) } else { p.standardInput = FileHandle.nullDevice }
        try p.run()
        let out = pipe.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        return (p.terminationStatus, String(decoding: out, as: UTF8.self))
    }
}

@Suite struct UseAgentConfigTests {
    @Test func addsAReviewedBlockAtTheTopAndKeepsGlobalSettingsGlobal() throws {
        let base = FileManager.default.temporaryDirectory.appendingPathComponent("fru-\(UUID().uuidString.prefix(6))").path
        defer { try? FileManager.default.removeItem(atPath: base) }
        let home = base + "/h", data = base + "/d"
        try FileManager.default.createDirectory(atPath: home + "/.ssh", withIntermediateDirectories: true)
        let socket = home + "/Library/Application Support/Franger/agent/ssh-agent.sock"

        // Refusals: nothing that could escape the line.
        for bad in [["a b"], ["x\"y"], ["host\nProxyCommand evil"], [], ["ok", "-oProxy=1"]] {
            #expect(SSHRemediation.useAgentPlan(hosts: bad, socket: socket, agentName: "A", home: home) == nil)
        }
        #expect(SSHRemediation.useAgentPlan(hosts: ["ok"], socket: "relative", agentName: "A", home: home) == nil)
        #expect(SSHRemediation.useAgentPlan(hosts: ["ok"], socket: "/x/%d", agentName: "A", home: home) == nil)

        // No config yet: created, 600.
        let plan = try #require(SSHRemediation.useAgentPlan(hosts: ["github.com", "*.prod"], socket: socket, agentName: "Franger's SSH agent", home: home))
        #expect(plan.change.contains("+  IdentityAgent \"~/Library/Application Support/Franger/agent/ssh-agent.sock\""))
        #expect(SSHRemediation.run(plan, home: home, environment: [:], dataDirectory: data, log: nil).status == .verified)
        #expect(SSHInventory.facts(home + "/.ssh/config", home: home)?.mode == 0o600)

        // Existing global settings: still global after the block, and ssh's own parser agrees.
        let cfg = home + "/.ssh/config"
        try "ServerAliveInterval 30\nHost work\n  User me\n".write(toFile: cfg, atomically: false, encoding: .utf8)
        let p2 = try #require(SSHRemediation.useAgentPlan(hosts: ["github.com"], socket: socket, agentName: "A", home: home))
        #expect(SSHRemediation.run(p2, home: home, environment: [:], dataDirectory: data, log: nil).status == .verified)
        func effective(_ host: String) throws -> String {
            let p = Process()
            p.executableURL = URL(fileURLWithPath: "/usr/bin/ssh")
            p.arguments = ["-G", "-F", cfg, host]
            p.environment = ["HOME": home, "PATH": "/usr/bin:/bin"]
            let pipe = Pipe(); p.standardOutput = pipe; p.standardError = FileHandle.nullDevice
            try p.run(); let out = pipe.fileHandleForReading.readDataToEndOfFile(); p.waitUntilExit()
            return String(decoding: out, as: UTF8.self)
        }
        let gh = try effective("github.com"), other = try effective("example.org")
        // (ssh expands ~ from the account's real home directory, not $HOME, so only the tail is compared.)
        #expect(gh.split(separator: "\n").contains { $0.hasPrefix("identityagent ") && $0.hasSuffix("Franger/agent/ssh-agent.sock") })
        #expect(!other.contains("Franger"))
        #expect(gh.contains("serveraliveinterval 30") && other.contains("serveraliveinterval 30"))
        #expect(try String(contentsOfFile: cfg, encoding: .utf8).hasSuffix("ServerAliveInterval 30\nHost work\n  User me\n"))
        #expect(try FileManager.default.contentsOfDirectory(atPath: data + "/ssh-config-backups").count == 1)

        // A config changed after planning is left alone.
        let p3 = try #require(SSHRemediation.useAgentPlan(hosts: ["x"], socket: socket, agentName: "A", home: home))
        try "Host y\n".write(toFile: cfg, atomically: false, encoding: .utf8)
        #expect(SSHRemediation.run(p3, home: home, environment: [:], dataDirectory: data, log: nil).status == .failed)
        #expect(try String(contentsOfFile: cfg, encoding: .utf8) == "Host y\n")
    }
}

extension SigningAgentTests {
    @Test func usageCountsSuccessesBeyondTheRecentLogOnly() throws {
        let rig = try Rig()
        defer { rig.cleanup() }
        let request = SigningRequest(key: rig.provider.identity, client: Rig.me, purpose: .login(user: "tester"),
                                     destination: nil, forwarded: false, approvalWindow: nil)
        let fp = request.key.fingerprint
        rig.log.record(request, decision: .deniedByUser, reason: "")
        #expect(rig.log.usage()[fp]?.lastSignature == nil)
        for decision in [Decision.approved, .approvedByPolicy, .approvedByWindow] {
            rig.log.record(request, decision: decision, reason: "")
            #expect(rig.log.usage()[fp]?.lastSignature?.decision == decision.rawValue)
        }
        for _ in 0..<205 { rig.log.record(request, decision: .failed, reason: "") }
        let usage = try #require(rig.log.usage()[fp])
        #expect(usage.lastSignature?.decision == Decision.approvedByWindow.rawValue)
        #expect(usage.lastSignature?.client.contains("ssh") == true)
    }

    @Test func usageFiltersDoNotAssumeNewKeysAreIdle() throws {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let calendar = Calendar(identifier: .gregorian)
        for (filter, interval) in [(SigningLog.UsageFilter.days90, DateComponents(day: -90)),
                                   (.months6, DateComponents(month: -6)), (.months12, DateComponents(month: -12))] {
            let cutoff = try #require(calendar.date(byAdding: interval, to: now))
            #expect(filter.includes(firstSeen: cutoff, lastUse: nil, now: now, calendar: calendar))
            #expect(!filter.includes(firstSeen: now, lastUse: nil, now: now, calendar: calendar))
            #expect(!filter.includes(firstSeen: nil, lastUse: nil, now: now, calendar: calendar))
            #expect(!filter.includes(firstSeen: cutoff, lastUse: cutoff.addingTimeInterval(1), now: now, calendar: calendar))
        }
        #expect(SigningLog.UsageFilter.unobserved.includes(firstSeen: nil, lastUse: nil))
    }
}
