@testable import FrangerSecrets
import CryptoKit
import Foundation
import LocalAuthentication
import Testing

/// End to end on throwaway projects in the temp folder. Secure Enclave key without biometry: no prompts.
@Suite(.enabled(if: SecureEnclave.isAvailable))
struct ProtectAndRunTests {
    let base = FileManager.default.temporaryDirectory.appendingPathComponent("franger-m2-test-\(UUID().uuidString)").path
    var project: String { base + "/project" }
    let fm = FileManager.default

    func setUp(env: String = "A=alpha\nSECRET=\"s3cr3t value\"\nLITERAL='$(touch pwned)'\nURL=http://x/${NOT_EXPANDED}\n") throws -> (KeyStore, String) {
        try fm.createDirectory(atPath: project, withIntermediateDirectories: true)
        try write(env, ".env", mode: 0o640)
        let store = try KeyStore(directory: base + "/data/keys")
        return (store, try store.initialise(requireBiometry: false))
    }

    func write(_ text: String, _ rel: String, mode: Int = 0o600) throws {
        try text.write(toFile: project + "/" + rel, atomically: false, encoding: .utf8)
        try fm.setAttributes([.posixPermissions: mode], ofItemAtPath: project + "/" + rel)
    }

    func read(_ rel: String) throws -> String { try String(contentsOfFile: project + "/" + rel, encoding: .utf8) }

    /// Runs `printenv` in the child, writing to a file, and returns what the child saw.
    func childEnvironment(_ prepared: Launcher.Prepared) throws -> [String: String] {
        let out = base + "/child-env.txt"
        let status = try Launcher.run(["/usr/bin/env", "-0"], environment: prepared.environment, stdoutPath: out)
        #expect(status == 0)
        let text = try String(contentsOfFile: out, encoding: .utf8)
        try? fm.removeItem(atPath: out)
        return Dictionary(text.split(separator: "\0").compactMap { kv in
            kv.firstIndex(of: "=").map { (String(kv[..<$0]), String(kv[kv.index(after: $0)...])) }
        }, uniquingKeysWith: { a, _ in a })
    }

    @Test func previewChangesNothingThenApplyEncryptsAndRuns() throws {
        let (store, _) = try setUp(env: "A=alpha\nSECRET=\"s3cr3t value\"\nLITERAL='$ (not a substitution)'\nREF='${NOT_EXPANDED}'\n")
        let before = try read(".env")
        let plan = try Protector.plan(project: project, store: store)
        #expect(try read(".env") == before)
        #expect(plan.blockers.isEmpty)
        #expect(plan.files.map(\.keysToEncrypt) == [["A", "SECRET", "LITERAL", "REF"]])

        let results = try Protector.apply(plan, store: store, factor: .secureEnclave(LAContext()))
        #expect(results.first?.encryptedKeys.count == 4)
        let after = try read(".env")
        #expect(!after.contains("alpha") && !after.contains("s3cr3t"))
        #expect(after.contains("DOTENV_PUBLIC_KEY=\""))
        #expect(try fm.attributesOfItem(atPath: project + "/.env")[.posixPermissions] as? Int == 0o640) // mode kept
        #expect(!fm.fileExists(atPath: project + "/.env.keys"))

        // A second run of protect has nothing to do.
        let again = try Protector.plan(project: project, store: store)
        #expect(again.files.allSatisfy { !$0.needsChange && $0.keySource == .franger })

        let baseEnv = ["PATH": "/usr/bin:/bin", "A": "from-shell", "DOTENV_PRIVATE_KEY": "leak", "FRANGER_DATA_DIR": "/x"]
        let prepared = try Launcher.prepare(project: project, store: store, factor: .secureEnclave(LAContext()), baseEnvironment: baseEnv)
        #expect(prepared.decrypted == 4)
        #expect(prepared.shadowed == ["A"])
        let seen = try childEnvironment(prepared)
        #expect(seen["SECRET"] == "s3cr3t value")
        #expect(seen["REF"] == "${NOT_EXPANDED}")       // never expanded
        #expect(seen["A"] == "from-shell")              // the environment wins, like dotenvx
        #expect(seen["DOTENV_PRIVATE_KEY"] == nil)      // keys never reach the child
        #expect(seen["FRANGER_DATA_DIR"] == nil)
        #expect(seen.keys.contains { $0.hasPrefix("DOTENV_PUBLIC_KEY") } == false)
    }

    @Test func commandSubstitutionBlocksAndNothingIsWritten() throws {
        let (store, _) = try setUp()
        let before = try read(".env")
        let plan = try Protector.plan(project: project, store: store)
        #expect(plan.blockers.count == 1)
        #expect(throws: Protector.ProtectError.self) { try Protector.apply(plan, store: store, factor: .secureEnclave(LAContext())) }
        #expect(try read(".env") == before)
        #expect(try store.entries().isEmpty)
        #expect(!fm.fileExists(atPath: project + "/pwned"))
    }

    @Test func editsAfterPreviewAreNeverOverwritten() throws {
        let (store, _) = try setUp(env: "A=1\n")
        let plan = try Protector.plan(project: project, store: store)
        try write("A=1\nB=added later\n", ".env")
        #expect(throws: Protector.ProtectError.self) { try Protector.apply(plan, store: store, factor: .secureEnclave(LAContext())) }
        #expect(try read(".env") == "A=1\nB=added later\n")
    }

    @Test func importsAndRemovesDotenvxKeysFile() throws {
        // A project already using dotenvx: encrypted .env plus a plaintext .env.keys.
        let (store, code) = try setUp(env: "")
        let (priv, pub) = try Dotenvx.generateKeyPair()
        let (text, _) = try DotenvDocument("TOKEN=abc123\nPLAIN_LATER=xyz\n").encrypted(toPublicKey: pub, publicKeyName: "DOTENV_PUBLIC_KEY", fileName: ".env")
        try write(text, ".env")
        try write("#/---/\nDOTENV_PRIVATE_KEY=\(priv.data.hex)\n", ".env.keys")

        let plan = try Protector.plan(project: project, store: store)
        #expect(plan.files.first?.keySource == .keysFile(project.resolvingRealPath + "/.env.keys"))
        _ = try Protector.apply(plan, store: store, factor: .recoveryCode(code), removeKeysFiles: true)
        #expect(!fm.fileExists(atPath: project + "/.env.keys"))
        let prepared = try Launcher.prepare(project: project, store: store, factor: .recoveryCode(code), baseEnvironment: [:])
        #expect(prepared.environment["TOKEN"] == "abc123")

        // Nothing in the project folder holds the private key any more.
        for name in try fm.contentsOfDirectory(atPath: project) {
            #expect(!(try read(name)).contains(priv.data.hex))
        }
    }

    @Test func refusesSymlinksAndHardLinks() throws {
        let (store, _) = try setUp(env: "A=1\n")
        try "B=2\n".write(toFile: base + "/outside.env", atomically: false, encoding: .utf8)
        try fm.createSymbolicLink(atPath: project + "/.env.local", withDestinationPath: base + "/outside.env")
        try fm.linkItem(atPath: project + "/.env", toPath: base + "/hardlink-copy")
        let plan = try Protector.plan(project: project, store: store)
        #expect(plan.blockers.count == 2)
        #expect(throws: Protector.ProtectError.self) { try Protector.apply(plan, store: store, factor: .secureEnclave(LAContext())) }
        #expect(try String(contentsOfFile: base + "/outside.env", encoding: .utf8) == "B=2\n")
        #expect(try read(".env") == "A=1\n")
        #expect(throws: (any Error).self) { try Protector.plan(project: project, files: ["../outside.env"], store: store) }
    }
}

extension ProtectAndRunTests {
    /// A planted .env that names another project's public key and carries its ciphertexts must not be decrypted.
    @Test func keysOnlyOpenForTheirOwnProject() throws {
        let (store, _) = try setUp(env: "SECRET=victim-value\n")
        _ = try Protector.apply(try Protector.plan(project: project, store: store), store: store, factor: .secureEnclave(LAContext()))
        let attacker = base + "/attacker"
        try fm.createDirectory(atPath: attacker, withIntermediateDirectories: true)
        try fm.copyItem(atPath: project + "/.env", toPath: attacker + "/.env")
        #expect(throws: Launcher.LaunchError.self) {
            try Launcher.prepare(project: attacker, store: store, factor: .secureEnclave(LAContext()), baseEnvironment: [:])
        }
        // Renaming the file inside the real project doesn't work either.
        try fm.copyItem(atPath: project + "/.env", toPath: project + "/.env.other")
        #expect(throws: Launcher.LaunchError.self) {
            try Launcher.prepare(project: project, files: [".env.other"], store: store, factor: .secureEnclave(LAContext()), baseEnvironment: [:])
        }
        // And protect refuses to adopt it.
        #expect(!(try Protector.plan(project: attacker, store: store)).blockers.isEmpty)
        // The real project still works.
        let ok = try Launcher.prepare(project: project, files: [".env"], store: store, factor: .secureEnclave(LAContext()), baseEnvironment: [:])
        #expect(ok.environment["SECRET"] == "victim-value")
    }
}

extension String {
    var resolvingRealPath: String { Protector.realpath(self) ?? self }
}
