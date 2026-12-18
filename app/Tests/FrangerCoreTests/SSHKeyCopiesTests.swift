import Foundation
import Testing
@testable import FrangerCore

struct SSHKeyCopiesTests {
    let fixture = SSHInventoryTests()

    @Test func findsRenamedCopiesWithDifferentProtectionAndSkipsAliases() throws {
        let home = try fixture.makeHome()
        defer { try? FileManager.default.removeItem(atPath: home) }
        let fm = FileManager.default
        try fm.createDirectory(atPath: home + "/Downloads", withIntermediateDirectories: true)
        let blob = SSHInventoryTests.ed25519(22)
        let priv = SSHInventoryTests.privateKey(cipher: "none", publicBlob: blob)
        let encrypted = SSHInventoryTests.privateKey(cipher: "aes256-ctr", publicBlob: blob)
        try fixture.write(encrypted, home, ".ssh/original")
        try fixture.write(SSHInventoryTests.publicLine(blob, comment: ""), home, ".ssh/original.pub")
        try fixture.write(priv, home, "Downloads/renamed.backup")
        try fixture.write(priv, home, "Downloads/decoy")
        try fm.createSymbolicLink(atPath: home + "/Downloads/link", withDestinationPath: home + "/.ssh/original")
        try fm.linkItem(atPath: home + "/.ssh/original", toPath: home + "/.ssh/alias")
        let result = SSHKeyCopies.scan(roots: [home, home + "/Downloads"], excluding: [home + "/Downloads/decoy"])
        #expect(result.groups.count == 1)
        let group = try #require(result.groups.first)
        #expect(group.fingerprint == SSHInventory.fingerprint(blob))
        #expect(group.copies.count == 2)
        #expect(group.exposed)
        #expect(group.copies.contains { $0.protection == .encrypted })
        #expect(group.copies.contains { $0.protection == .unencrypted && $0.path.hasSuffix("renamed.backup") })
        #expect(SSHKeyCopies.scan(roots: [home], excluding: [], limit: 1).limited)
    }

    @Test func keySpecificSearchAndExactPEMMatches() throws {
        let home = try fixture.makeHome()
        defer { try? FileManager.default.removeItem(atPath: home) }
        let pem = "-----BEGIN RSA PRIVATE KEY-----\n" + String(repeating: "A", count: 96) + "\n-----END RSA PRIVATE KEY-----\n"
        let open = SSHInventoryTests.privateKey(cipher: "none", publicBlob: SSHInventoryTests.ed25519(28))
        for name in ["one", "two"] {
            try fixture.write(pem, home, ".ssh/" + name + ".pem")
            try fixture.write(open, home, ".ssh/" + name)
        }
        let inventory = SSHInventory.scan(home: home, environment: [:], systemConfig: nil, agents: .none, decoys: [])
        #expect(SSHInventory.findings(from: inventory).contains { $0.rule == "ssh.duplicate-key" && $0.severity == .high })
        #expect(SSHKeyCopies.scan(roots: [home], excluding: []).groups.count == 2)
        let pemKey = try fixture.key(inventory, file: "one.pem")
        let filtered = SSHKeyCopies.scan(roots: [home], key: pemKey, excluding: [])
        #expect(filtered.groups.count == 1)
        #expect(filtered.groups.first?.fingerprint == nil)
        #expect(filtered.groups.first?.copies.count == 2)
        try FileManager.default.removeItem(atPath: home + "/.ssh/two.pem")
        #expect(SSHKeyCopies.scan(roots: [home], key: pemKey, excluding: []).groups.isEmpty)
    }
}
