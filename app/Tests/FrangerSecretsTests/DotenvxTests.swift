@testable import FrangerSecrets
import Foundation
import Testing

struct DotenvxTests {
    struct Vector: Decodable { let privateKey, publicKey, plaintext, ciphertext: String }

    static let vectors: [Vector] = {
        let url = Bundle.module.url(forResource: "dotenvx-vectors", withExtension: "json")!
        return try! JSONDecoder().decode([Vector].self, from: Data(contentsOf: url))
    }()

    func key(_ hex: String) -> SecretBytes { SecretBytes(Data(hex: hex)!) }

    /// Vectors come from an independent Python implementation (scripts/oracle/dotenvx-vectors.py).
    @Test func decryptsOracleVectors() throws {
        for v in Self.vectors {
            #expect(try Dotenvx.publicKey(for: key(v.privateKey)) == v.publicKey)
            #expect(try Dotenvx.decrypt(v.ciphertext, privateKey: key(v.privateKey)) == v.plaintext)
        }
    }

    @Test func roundTripAndFreshness() throws {
        let (priv, pub) = try Dotenvx.generateKeyPair()
        for v in Self.vectors {
            let a = try Dotenvx.encrypt(v.plaintext, toPublicKey: pub)
            let b = try Dotenvx.encrypt(v.plaintext, toPublicKey: pub)
            #expect(a != b) // fresh ephemeral key and nonce every time
            #expect(a.hasPrefix("encrypted:"))
            #expect(try Dotenvx.decrypt(a, privateKey: priv) == v.plaintext)
        }
    }

    @Test func v3EncodingIsReadToo() throws {
        let v = Self.vectors[0]
        let payload = v.ciphertext.dropFirst("encrypted:".count)
        let kid = String(v.publicKey.prefix(10))
        let v3 = "DOTENV-CIPHERTEXT-3-SECP256K1-AES256GCM-\(kid)-\(payload)"
        #expect(try Dotenvx.decrypt(v3, privateKey: key(v.privateKey)) == v.plaintext)
        let wrongKid = "DOTENV-CIPHERTEXT-3-SECP256K1-AES256GCM-0000000000-\(payload)"
        #expect(throws: Dotenvx.CryptoError.wrongKey) { try Dotenvx.decrypt(wrongKid, privateKey: key(v.privateKey)) }
        #expect(try Dotenvx.normalisePublicKey("DOTENV-PUBLIC-KEY-3-SECP256K1-\(v.publicKey)?custody=x") == v.publicKey)
    }

    @Test func wrongKeyOrTamperingFails() throws {
        let v = Self.vectors[0]
        let (other, _) = try Dotenvx.generateKeyPair()
        #expect(throws: Dotenvx.CryptoError.wrongKey) { try Dotenvx.decrypt(v.ciphertext, privateKey: other) }
        var bytes = Data(base64Encoded: String(v.ciphertext.dropFirst(10)))!
        bytes[bytes.count - 1] ^= 1
        #expect(throws: Dotenvx.CryptoError.wrongKey) {
            try Dotenvx.decrypt("encrypted:" + bytes.base64EncodedString(), privateKey: key(v.privateKey))
        }
        #expect(throws: (any Error).self) { try Dotenvx.decrypt("encrypted:AAAA", privateKey: key(v.privateKey)) }
        #expect(throws: Dotenvx.CryptoError.notEncrypted) { try Dotenvx.decrypt("plain", privateKey: key(v.privateKey)) }
    }

    @Test func acceptsUncompressedPublicKeys() throws {
        let (priv, pub) = try Dotenvx.generateKeyPair()
        let k = try Dotenvx.privateKeyObject(priv)
        let unc = k.publicKey.uncompressedRepresentation.hex
        #expect(try Dotenvx.normalisePublicKey(unc) == pub)
        #expect(throws: Dotenvx.CryptoError.badPublicKey) { try Dotenvx.normalisePublicKey("02" + String(repeating: "0", count: 64)) }
    }

    @Test func wipeClearsBytes() {
        let s = SecretBytes([1, 2, 3])
        s.wipe()
        #expect(s.withBytes { Array($0) } == [0, 0, 0])
    }

    @Test func shellQuotingIsLiteral() throws {
        #expect(shellQuoted("/Users/me/Projects/app") == "/Users/me/Projects/app")
        let hostile = ["x$(touch pwned)", "a b", "it's", "x;rm -rf ~", "`id`", "", "ünï"]
        for name in hostile {
            // Ask a real shell to echo the quoted value back: it must come back unchanged and run nothing.
            let p = Process()
            p.executableURL = URL(fileURLWithPath: "/bin/sh")
            p.arguments = ["-c", "printf %s " + shellQuoted(name)]
            p.currentDirectoryURL = FileManager.default.temporaryDirectory
            let out = Pipe(); p.standardOutput = out
            try p.run(); p.waitUntilExit()
            #expect(String(decoding: out.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self) == name)
        }
        #expect(!FileManager.default.fileExists(atPath: FileManager.default.temporaryDirectory.appendingPathComponent("pwned").path))
    }
}
