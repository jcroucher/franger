import CryptoKit
import Foundation
import Testing
@testable import FrangerAgent
@testable import FrangerCore

@Suite(.serialized) struct SecureEnclaveAndKnownHostsTests {
    func tempDir() throws -> String {
        let d = "/private/tmp/frse-\(UUID().uuidString.prefix(6))"
        try FileManager.default.createDirectory(atPath: d, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        return d
    }

    func line(_ key: Curve25519.Signing.PrivateKey) -> String { SSHEncoding.publicLine(SSHEncoding.ed25519PublicKey(raw: Array(key.publicKey.rawRepresentation)), comment: "") }
    func fp(_ key: Curve25519.Signing.PrivateKey) -> String { SSHInventory.fingerprint(SSHEncoding.ed25519PublicKey(raw: Array(key.publicKey.rawRepresentation))) }

    @Test func knownHostsLookup() throws {
        let home = try tempDir(); defer { try? FileManager.default.removeItem(atPath: home) }
        try FileManager.default.createDirectory(atPath: home + "/.ssh", withIntermediateDirectories: true)
        let a = Curve25519.Signing.PrivateKey(), b = Curve25519.Signing.PrivateKey(), c = Curve25519.Signing.PrivateKey(), d = Curve25519.Signing.PrivateKey()
        let text = """
            github.com,140.82.112.3 \(line(a))
            *.prod.example,!db.prod.example \(line(b))
            [git.example]:2222 \(line(c))
            @revoked github.com \(line(d))
            @cert-authority *.example \(line(d))
            hashed.example \(line(d))

            """
        let file = home + "/.ssh/known_hosts"
        try text.write(toFile: file, atomically: true, encoding: .utf8)
        // Hash names the way ssh does (ssh-keygen -H rewrites the file and keeps a .old copy).
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/ssh-keygen")
        p.arguments = ["-H", "-f", file]
        p.standardOutput = FileHandle.nullDevice; p.standardError = FileHandle.nullDevice
        try p.run(); p.waitUntilExit()
        let hashed = try String(contentsOfFile: file, encoding: .utf8)
        #expect(hashed.contains("|1|") && !hashed.contains("hashed.example"))

        #expect(KnownHosts.lookup("github.com", home: home).map(\.fingerprint) == [fp(a)])      // revoked line skipped
        #expect(KnownHosts.lookup("GitHub.com", home: home).map(\.fingerprint) == [fp(a)])
        #expect(KnownHosts.lookup("hashed.example", home: home).map(\.fingerprint) == [fp(d)])
        #expect(KnownHosts.lookup("git.example", port: 2222, home: home).map(\.fingerprint) == [fp(c)])
        #expect(KnownHosts.lookup("git.example", home: home).isEmpty)
        #expect(KnownHosts.lookup("web.example", home: home).isEmpty)                         // CA lines aren't host keys
        // ssh-keygen -H leaves patterns as they are.
        #expect(KnownHosts.lookup("api.prod.example", home: home).map(\.fingerprint) == [fp(b)])
        #expect(KnownHosts.lookup("db.prod.example", home: home).isEmpty)
    }

    @Test(.enabled(if: SecureEnclaveProvider.isAvailable))
    func secureEnclaveKeySignsThroughTheAgent() throws {
        let dir = try tempDir(); defer { try? FileManager.default.removeItem(atPath: dir) }
        // Franger-approval keys don't ask the Enclave for Touch ID, so this runs without a prompt. The test approver says yes.
        let provider = SecureEnclaveProvider(path: dir + "/keys.json")
        let k = try provider.create(name: "test key", protection: .frangerApproval)
        #expect(k.name == "test-key" && SSHInventory.facts(provider.path, home: dir)?.mode == 0o600)
        let stored = try #require(String(data: try Data(contentsOf: URL(fileURLWithPath: provider.path)), encoding: .utf8))
        #expect(stored.contains("handle"))   // only the Enclave's wrapped handle is stored, never key material
        #expect(throws: AgentError.self) { try provider.create(name: "  ", protection: .frangerApproval) }

        let approver = ScriptedApprover()
        let agent = SigningAgent(providers: [provider], policies: PolicyStore(path: dir + "/p.json"), approver: approver, log: SigningLog(path: dir + "/log.jsonl"))
        let server = AgentServer(socketPath: dir + "/a.sock", agent: agent)
        try server.start(); defer { server.stop() }

        let identity = provider.identity(k)
        let pub = dir + "/k.pub", msg = dir + "/m.txt", allowed = dir + "/allowed"
        try (SSHEncoding.publicLine(identity.blob, comment: k.name) + "\n").write(toFile: pub, atomically: true, encoding: .utf8)
        try "hello from the enclave\n".write(toFile: msg, atomically: true, encoding: .utf8)
        try ("me " + SSHEncoding.publicLine(identity.blob, comment: "") + "\n").write(toFile: allowed, atomically: true, encoding: .utf8)
        let env = ["SSH_AUTH_SOCK": server.socketPath, "PATH": "/usr/bin:/bin", "HOME": dir]
        // ssh-keygen agrees on the fingerprint of our ecdsa-sha2-nistp256 encoding.
        let l = try run("/usr/bin/ssh-keygen", ["-l", "-f", pub], env: env)
        #expect(l.out.contains(identity.fingerprint) && l.out.contains("ECDSA"))
        #expect(try run("/usr/bin/ssh-keygen", ["-Y", "sign", "-n", "git", "-f", pub, msg], env: env).status == 0)
        #expect(try run("/usr/bin/ssh-keygen", ["-Y", "verify", "-f", allowed, "-I", "me", "-n", "git", "-s", msg + ".sig"], env: env, stdin: msg).status == 0)
        #expect(approver.asked.count == 1)

        // The inventory sees the agent socket as Franger's when it's at the standard place, and its keys as Enclave keys.
        #expect(SSHInventory.kind(of: "/Users/x/Library/Application Support/Franger/agent/ssh-agent.sock") == .franger)

        try provider.delete(k.id)
        #expect(provider.identities().isEmpty)
    }

    func run(_ exe: String, _ args: [String], env: [String: String], stdin: String? = nil) throws -> (status: Int32, out: String) {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: exe)
        p.arguments = args
        p.environment = env
        let pipe = Pipe()
        p.standardOutput = pipe; p.standardError = pipe
        p.standardInput = stdin.flatMap { FileHandle(forReadingAtPath: $0) } ?? FileHandle.nullDevice
        try p.run()
        let out = pipe.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        return (p.terminationStatus, String(decoding: out, as: UTF8.self))
    }
}

extension SecureEnclaveAndKnownHostsTests {
    @Test func renamingStoredKeyPreservesIdentityAndHandle() throws {
        let dir = try tempDir()
        defer { try? FileManager.default.removeItem(atPath: dir) }
        let provider = SecureEnclaveProvider(path: dir + "/keys.json")
        let key = SecureEnclaveProvider.StoredKey(id: "fixture", name: "old", handle: Data([1,2,3]),
            publicKey: Data(repeating: 4, count: 65), protection: .touchIDEveryUse, created: Date(timeIntervalSince1970: 123))
        try provider.save([key])
        try provider.rename(key.id, to: "Work laptop")
        let new = try #require(provider.stored().first)
        #expect(new.name == "Work laptop")
        #expect(new.id == key.id && new.handle == key.handle && new.publicKey == key.publicKey && new.created == key.created)
        #expect(throws: Error.self) { try provider.rename(key.id, to: "   ") }
    }
}
