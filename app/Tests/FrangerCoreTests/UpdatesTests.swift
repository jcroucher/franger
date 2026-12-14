import CryptoKit
import Foundation
import Testing
@testable import FrangerCore

@Suite struct UpdatesTests {
    let k1 = Curve25519.Signing.PrivateKey(), k2 = Curve25519.Signing.PrivateKey(), k3 = Curve25519.Signing.PrivateKey()
    var policy: Updates.Policy {
        .init(channel: "stable", keys: [.init(id: "a", publicKey: k1.publicKey.rawRepresentation),
                                         .init(id: "b", publicKey: k2.publicKey.rawRepresentation),
                                         .init(id: "c", publicKey: k3.publicKey.rawRepresentation)], threshold: 2)
    }
    let now = Date(timeIntervalSince1970: 1_800_000_000)

    func manifest(build: Int = 20, published: TimeInterval = -3600, valid: TimeInterval = 7 * 86_400, channel: String = "stable",
                  url: String = "https://example.invalid/Franger.zip") -> Updates.Manifest {
        .init(product: "Franger", channel: channel, version: "1.\(build)", build: build, published: now.addingTimeInterval(published),
              expires: now.addingTimeInterval(published + valid), securityFix: false, notes: "",
              assets: [.init(arch: "arm64", url: url, size: 5, sha256: String(repeating: "a", count: 64))])
    }

    func check(_ data: Data, installed: Int = 10, seen: Int = 0) throws -> Updates.Verdict {
        try Updates.verify(data, policy: policy, installedBuild: installed, highestSeen: seen, now: now)
    }

    @Test func acceptsAThresholdSignedFreshNewerManifest() throws {
        let signed = try Updates.sign(manifest(), with: [("a", k1), ("c", k3)])
        #expect(try check(signed) == .update(manifest()))
        #expect(try check(signed, installed: 20) == .upToDate(manifest()))
    }

    @Test func refusals() throws {
        // Not enough distinct valid signatures: one key, the same key twice, an unknown key, a wrong key under a known id.
        #expect(throws: Updates.Refusal.self) { try check(try Updates.sign(manifest(), with: [("a", k1)])) }
        #expect(throws: Updates.Refusal.self) { try check(try Updates.sign(manifest(), with: [("a", k1), ("a", k1)])) }
        #expect(throws: Updates.Refusal.self) { try check(try Updates.sign(manifest(), with: [("a", k1), ("z", k2)])) }
        #expect(throws: Updates.Refusal.self) { try check(try Updates.sign(manifest(), with: [("a", k1), ("b", Curve25519.Signing.PrivateKey())])) }
        // Changed after signing.
        let good = try Updates.sign(manifest(), with: [("a", k1), ("b", k2)])
        var s = try JSONDecoder().decode(Updates.Signed.self, from: good)
        s = .init(manifest: Data(String(decoding: s.manifest, as: UTF8.self).replacingOccurrences(of: "\"build\":20", with: "\"build\":99").utf8), signatures: s.signatures)
        #expect(throws: Updates.Refusal.self) { try check(try JSONEncoder().encode(s)) }
        // A signature without the domain prefix (made for some other message) doesn't count.
        let body = try JSONDecoder().decode(Updates.Signed.self, from: good).manifest
        let bare = Updates.Signed(manifest: body, signatures: [.init(keyID: "a", signature: try k1.signature(for: body)), .init(keyID: "b", signature: try k2.signature(for: body))])
        #expect(throws: Updates.Refusal.self) { try check(try JSONEncoder().encode(bare)) }
        // Expired, from the future, too long-lived, other channel, rollback, non-https.
        let sign = { (m: Updates.Manifest) in try Updates.sign(m, with: [("a", self.k1), ("b", self.k2)]) }
        #expect(throws: Updates.Refusal.self) { try check(try sign(manifest(published: -10 * 86_400, valid: 7 * 86_400))) }
        #expect(throws: Updates.Refusal.self) { try check(try sign(manifest(published: 86_400))) }
        #expect(throws: Updates.Refusal.self) { try check(try sign(manifest(valid: 90 * 86_400))) }
        #expect(throws: Updates.Refusal.self) { try check(try sign(manifest(channel: "beta"))) }
        #expect(throws: Updates.Refusal.self) { try check(try sign(manifest(build: 15)), seen: 20) }
        #expect(throws: Updates.Refusal.self) { try check(try sign(manifest(url: "http://example.invalid/x"))) }
        #expect(throws: Updates.Refusal.self) { try check(Data("not json".utf8)) }
        // One key listed under two ids doesn't count twice.
        let doubled = Updates.Policy(channel: "stable", keys: [.init(id: "a", publicKey: k1.publicKey.rawRepresentation),
                                                                .init(id: "a2", publicKey: k1.publicKey.rawRepresentation),
                                                                .init(id: "b", publicKey: k2.publicKey.rawRepresentation)], threshold: 2)
        #expect(throws: Updates.Refusal.self) {
            try Updates.verify(try Updates.sign(manifest(), with: [("a", k1), ("a2", k1)]), policy: doubled, installedBuild: 1, highestSeen: 0, now: now)
        }
    }

    @Test func downloadAndSeenStore() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("fru-\(UUID().uuidString.prefix(6))").path
        try FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(atPath: dir) }
        let file = dir + "/f.zip"
        try Data("hello".utf8).write(to: URL(fileURLWithPath: file))
        let hash = SHA256.hash(data: Data("hello".utf8)).map { String(format: "%02x", $0) }.joined()
        try Updates.checkDownload(at: file, asset: .init(arch: "arm64", url: "https://x", size: 5, sha256: hash))
        #expect(throws: Updates.Refusal.self) { try Updates.checkDownload(at: file, asset: .init(arch: "arm64", url: "https://x", size: 4, sha256: hash)) }
        #expect(throws: Updates.Refusal.self) { try Updates.checkDownload(at: file, asset: .init(arch: "arm64", url: "https://x", size: 6, sha256: hash)) }
        #expect(throws: Updates.Refusal.self) { try Updates.checkDownload(at: file, asset: .init(arch: "arm64", url: "https://x", size: 5, sha256: String(repeating: "0", count: 64))) }

        let seen = Updates.SeenStore(path: dir + "/state.json")
        #expect(seen.highestSeen == 0)
        seen.record(20); seen.record(12)
        #expect(seen.highestSeen == 20)
        #expect(SSHInventory.facts(seen.path, home: dir)?.mode == 0o600)
    }

    @Test func codeSignatureRequirement() throws {
        // Apple's own app satisfies "anchor apple" but not a Developer ID requirement for some team.
        try Updates.checkSignature(appAt: "/System/Applications/Calculator.app", teamID: "", requirement: "anchor apple")
        #expect(throws: Updates.Refusal.self) { try Updates.checkSignature(appAt: "/System/Applications/Calculator.app", teamID: "ABCDE12345") }
    }
}
