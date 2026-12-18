import Foundation
import Testing
@testable import FrangerCore

/// Decoy credentials (plan D1). Every test uses a throwaway home and data folder in the temp directory, never the
/// real ones.
@Suite struct CanaryTests {
    struct Sandbox {
        let root: String, home: String, data: String
        init() throws {
            root = FileManager.default.temporaryDirectory.appendingPathComponent("franger-canary-\(UUID().uuidString)").path
            home = root + "/home"
            data = root + "/data"
            try FileManager.default.createDirectory(atPath: home, withIntermediateDirectories: true)
        }
        func cleanup() { try? FileManager.default.removeItem(atPath: root) }
    }

    @Test func plantStatusAndRemove() throws {
        let s = try Sandbox(); defer { s.cleanup() }
        var planted: [Canaries.Entry] = []
        for kind in Canaries.Kind.allCases {
            planted.append(try Canaries.plant(kind, home: s.home, dataDirectory: s.data))
        }
        #expect(Canaries.load(dataDirectory: s.data).count == 3)
        for e in planted {
            #expect(Canaries.status(e) == .inPlace)
            var st = stat()
            #expect(lstat(e.path, &st) == 0 && st.st_mode & 0o777 == 0o600)
        }
        let env = planted.first { $0.kind == .dotenv }!
        #expect(env.createdFolders == [s.home + "/payments-api-archive"])
        #expect(Set(Canaries.intactPaths(dataDirectory: s.data)) == Set(planted.map(\.path)))
        // Planting the same place twice is refused, and so is anything already there.
        #expect(throws: Canaries.CanaryError.self) { try Canaries.plant(.aws, home: s.home, dataDirectory: s.data) }

        // Removal deletes the file and the folder Franger made, and keeps folders it didn't make.
        #expect(try Canaries.remove(env, dataDirectory: s.data) == .removed)
        #expect(!FileManager.default.fileExists(atPath: env.path))
        #expect(!FileManager.default.fileExists(atPath: s.home + "/payments-api-archive"))
        let key = planted.first { $0.kind == .sshKey }!
        #expect(try Canaries.remove(key, dataDirectory: s.data) == .removed)
        #expect(Canaries.load(dataDirectory: s.data).map(\.kind) == [.aws])
    }

    @Test func neverOverwritesFollowsLinksOrLeavesHome() throws {
        let s = try Sandbox(); defer { s.cleanup() }
        let fm = FileManager.default
        // An existing file stays exactly as it was.
        try fm.createDirectory(atPath: s.home + "/.aws", withIntermediateDirectories: true)
        try "mine".write(toFile: s.home + "/.aws/credentials.bak", atomically: false, encoding: .utf8)
        #expect(throws: Canaries.CanaryError.self) { try Canaries.plant(.aws, home: s.home, dataDirectory: s.data) }
        #expect(try String(contentsOfFile: s.home + "/.aws/credentials.bak", encoding: .utf8) == "mine")
        // A link at the file name, or a linked folder on the way, is refused (the target stays untouched).
        try fm.createDirectory(atPath: s.root + "/elsewhere", withIntermediateDirectories: true)
        try fm.createSymbolicLink(atPath: s.home + "/.ssh", withDestinationPath: s.root + "/elsewhere")
        #expect(throws: Canaries.CanaryError.self) { try Canaries.plant(.sshKey, home: s.home, dataDirectory: s.data) }
        try fm.createDirectory(atPath: s.home + "/proj", withIntermediateDirectories: true)
        try fm.createSymbolicLink(atPath: s.home + "/proj/.env", withDestinationPath: s.root + "/elsewhere/target")
        #expect(throws: Canaries.CanaryError.self) { try Canaries.plant(.dotenv, home: s.home, path: s.home + "/proj/.env", dataDirectory: s.data) }
        #expect(try fm.contentsOfDirectory(atPath: s.root + "/elsewhere").isEmpty)
        // Outside the home folder, or with "..", is refused.
        for bad in [s.root + "/elsewhere/.env", s.home + "/../elsewhere/.env", s.home + "/a//.env", s.home + "/"] {
            #expect(throws: Canaries.CanaryError.self) { try Canaries.plant(.dotenv, home: s.home, path: bad, dataDirectory: s.data) }
        }
        // A failed plant leaves no folders behind and records nothing.
        #expect(!fm.fileExists(atPath: s.home + "/payments-api-archive"))
        #expect(Canaries.load(dataDirectory: s.data).isEmpty)
    }

    @Test func aChangedDecoyIsReportedAndNeverDeleted() throws {
        let s = try Sandbox(); defer { s.cleanup() }
        let e = try Canaries.plant(.dotenv, home: s.home, dataDirectory: s.data)
        try "someone's real data now\n".write(toFile: e.path, atomically: false, encoding: .utf8)
        #expect(Canaries.status(e) == .changed)
        #expect(Canaries.intactPaths(dataDirectory: s.data).isEmpty)
        let section = Canaries.section(dataDirectory: s.data, home: s.home)
        #expect(section.findings.map(\.rule) == ["canaries.tampered"])
        #expect(section.entries.first?.tag == "Changed")
        #expect(try Canaries.remove(e, dataDirectory: s.data) == .keptChanged)
        #expect(FileManager.default.fileExists(atPath: e.path)) // left alone
        #expect(Canaries.load(dataDirectory: s.data).isEmpty)

        // Replaced by a link: changed, and the link target is never read or removed.
        let e2 = try Canaries.plant(.aws, home: s.home, dataDirectory: s.data)
        try FileManager.default.removeItem(atPath: e2.path)
        #expect(Canaries.status(e2) == .missing)
        try FileManager.default.createSymbolicLink(atPath: e2.path, withDestinationPath: e.path)
        #expect(Canaries.status(e2) == .changed)
        #expect(try Canaries.remove(e2, dataDirectory: s.data) == .keptChanged)
        #expect(FileManager.default.fileExists(atPath: e.path))
    }

    @Test func contentsLookRealButAreUnusable() throws {
        let key = Canaries.content(for: .sshKey)
        #expect(key.hasPrefix("-----BEGIN OPENSSH PRIVATE KEY-----\n") && key.hasSuffix("-----END OPENSSH PRIVATE KEY-----\n"))
        // Franger's own reader sees an unencrypted ed25519 key, as a thief would.
        let header = CredentialInventory.sshKeyProtection(key)
        #expect(header?.1 == "ssh-ed25519")
        // The two check numbers differ, so OpenSSH rejects it as corrupt.
        let b64 = key.split(separator: "\n").dropFirst().dropLast().joined()
        let blob = [UInt8](Data(base64Encoded: b64)!)
        var i = 15 // "openssh-key-v1\0"
        func u32() -> Int { defer { i += 4 }; return blob[i..<i + 4].reduce(0) { $0 << 8 | Int($1) } }
        func skip() { i += u32() }
        skip(); skip(); skip() // cipher, kdf, kdf options
        #expect(u32() == 1)
        skip() // public key
        let privLen = u32()
        #expect(privLen % 8 == 0)
        #expect(u32() != u32())
        // Fresh values each time.
        #expect(Canaries.content(for: .aws) != Canaries.content(for: .aws))
        #expect(Canaries.content(for: .aws).contains("aws_access_key_id = AKIA"))
        #expect(Canaries.content(for: .dotenv).contains("DATABASE_URL="))
    }

    @Test func inventoriesHideOnlyIntactDecoys() throws {
        let s = try Sandbox(); defer { s.cleanup() }
        let e = try Canaries.plant(.sshKey, home: s.home, dataDirectory: s.data)
        let decoys = Canaries.hiddenKeyPaths(dataDirectory: s.data)
        #expect(decoys == [e.path])
        #expect(CredentialInventory.sshKeys(home: s.home, decoys: decoys).isEmpty)
        #expect(!CredentialInventory.sshKeys(home: s.home, decoys: []).isEmpty) // it really does look like a key
        let r = SSHInventory.scan(home: s.home, environment: [:], systemConfig: nil, agents: .none, decoys: decoys)
        #expect(!r.keys.contains { k in k.files.contains { $0.facts.path == e.path } })
        let shown = SSHInventory.scan(home: s.home, environment: [:], systemConfig: nil, agents: .none, decoys: [])
        #expect(shown.keys.contains { k in k.files.contains { $0.facts.path == e.path } })
        // A registry naming a real key can't hide it: the bytes don't match.
        try FileManager.default.removeItem(atPath: e.path)
        try Canaries.content(for: .sshKey).write(toFile: e.path, atomically: false, encoding: .utf8)
        #expect(Canaries.intactPaths(dataDirectory: s.data).isEmpty)
    }

    /// Someone who can edit the decoy list can also hash any file. A key whose check numbers match (one OpenSSH
    /// would load) is never hidden, even when the list names it with the right hash.
    @Test func aForgedListCantHideAUsableKey() throws {
        let s = try Sandbox(); defer { s.cleanup() }
        let decoy = Canaries.content(for: .sshKey)
        #expect(Canaries.isUnusableKey(Array(decoy.utf8)))
        // Same file with the check numbers made equal: structurally a working key (random bytes, not a real one).
        let lines = decoy.split(separator: "\n").map(String.init)
        var blob = [UInt8](Data(base64Encoded: lines.dropFirst().dropLast().joined())!)
        var i = 15
        func u32() -> Int { defer { i += 4 }; return blob[i..<i + 4].reduce(0) { $0 << 8 | Int($1) } }
        func skip() { i += u32() }
        skip(); skip(); skip(); _ = u32(); skip(); _ = u32()
        for k in 0..<4 { blob[i + 4 + k] = blob[i + k] }
        let usable = "-----BEGIN OPENSSH PRIVATE KEY-----\n" + Data(blob).base64EncodedString() + "\n-----END OPENSSH PRIVATE KEY-----\n"
        #expect(!Canaries.isUnusableKey(Array(usable.utf8)))
        try FileManager.default.createDirectory(atPath: s.home + "/.ssh", withIntermediateDirectories: true)
        let path = s.home + "/.ssh/id_ed25519"
        try usable.write(toFile: path, atomically: false, encoding: .utf8)
        let forged = Canaries.Entry(kind: .sshKey, path: path, sha256: Canaries.hash(Array(usable.utf8)), created: Date(), createdFolders: [])
        try Canaries.save([forged], dataDirectory: s.data)
        #expect(Canaries.intactPaths(dataDirectory: s.data) == [path]) // the hash alone would have passed
        #expect(Canaries.hiddenKeyPaths(dataDirectory: s.data).isEmpty)
        #expect(!CredentialInventory.sshKeys(home: s.home, decoys: Canaries.hiddenKeyPaths(dataDirectory: s.data)).isEmpty)
        // Encrypted or garbage files never count as decoys either.
        #expect(!Canaries.isUnusableKey(Array("-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n".utf8)))
        #expect(!Canaries.isUnusableKey([]))
    }

    @Test func aDamagedListIsAnErrorNotEmpty() throws {
        let s = try Sandbox(); defer { s.cleanup() }
        #expect(try Canaries.loadChecked(dataDirectory: s.data).isEmpty) // no list yet: fine
        try FileManager.default.createDirectory(atPath: s.data, withIntermediateDirectories: true)
        try "{not json".write(toFile: Canaries.registryPath(dataDirectory: s.data), atomically: false, encoding: .utf8)
        #expect(throws: Canaries.CanaryError.self) { try Canaries.loadChecked(dataDirectory: s.data) }
        let section = Canaries.section(dataDirectory: s.data, home: s.home)
        guard case .unavailable = section.coverage else { Issue.record("Unreadable registry reported as empty"); return }
        #expect(throws: Canaries.CanaryError.self) {
            try Canaries.plant(.aws, home: s.home, dataDirectory: s.data)
        }
    }
}
