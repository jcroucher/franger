@testable import FrangerSecrets
import CryptoKit
import Foundation
import LocalAuthentication
import Testing

/// Uses a temporary folder and a Secure Enclave key without a biometry requirement, so no Touch ID prompt appears.
struct KeyStoreTests {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent("franger-keys-test-\(UUID().uuidString)").path

    @Test(.enabled(if: SecureEnclave.isAvailable))
    func wrapAndUnwrapWithEachFactor() throws {
        let store = try KeyStore(directory: dir)
        let code = try store.initialise(requireBiometry: false)
        #expect(throws: (any Error).self) { try store.initialise(requireBiometry: false) }
        let (priv, pub) = try Dotenvx.generateKeyPair()
        let entry = try store.store(privateKey: priv, publicKey: pub, projectPath: "/fixture/a", fileName: ".env", factor: .secureEnclave(LAContext()))
        #expect(entry.wraps.count == 2)

        let viaSE = try store.unwrap(entry, with: .secureEnclave(LAContext()))
        #expect(viaSE.data == priv.data)
        let viaCode = try store.unwrap(entry, with: .recoveryCode(code.lowercased().replacingOccurrences(of: "-", with: " ")))
        #expect(viaCode.data == priv.data)

        // Reopening finds the same entry; storing the same key again doesn't duplicate it.
        let reopened = try KeyStore(directory: dir)
        #expect(try reopened.entry(projectPath: "/fixture/a", fileName: ".env")?.id == entry.id)
        _ = try reopened.store(privateKey: priv, publicKey: pub, projectPath: "/fixture/a", fileName: ".env", factor: .secureEnclave(LAContext()))
        #expect(try reopened.entries().count == 1)
    }

    @Test(.enabled(if: SecureEnclave.isAvailable))
    func wrongFactorsAndTamperingFail() throws {
        let store = try KeyStore(directory: dir)
        _ = try store.initialise(requireBiometry: false)
        let (priv, pub) = try Dotenvx.generateKeyPair()
        let entry = try store.store(privateKey: priv, publicKey: pub, projectPath: "/fixture/a", fileName: ".env", factor: .secureEnclave(LAContext()))

        let (otherCode, _) = try RecoveryCode.generate()
        #expect(throws: (any Error).self) { try store.unwrap(entry, with: .recoveryCode(otherCode)) }
        #expect(throws: (any Error).self) { try store.unwrap(entry, with: .recoveryCode("not a code")) }

        // A wrapped key moved onto another project's entry fails: the entry id is authenticated.
        let (priv2, pub2) = try Dotenvx.generateKeyPair()
        var other = try store.store(privateKey: priv2, publicKey: pub2, projectPath: "/fixture/b", fileName: ".env", factor: .secureEnclave(LAContext()))
        other.wraps = entry.wraps
        #expect(throws: (any Error).self) { try store.unwrap(other, with: .secureEnclave(LAContext())) }

        // A mismatched private key is refused at store time.
        #expect(throws: (any Error).self) { try store.store(privateKey: priv2, publicKey: pub, projectPath: "/x", fileName: ".env", factor: .secureEnclave(LAContext())) }
    }

    @Test(.enabled(if: SecureEnclave.isAvailable))
    func filesAreOwnerOnlyAndHoldNoPlainKeys() throws {
        let store = try KeyStore(directory: dir)
        let code = try store.initialise(requireBiometry: false)
        let (priv, pub) = try Dotenvx.generateKeyPair()
        let entry = try store.store(privateKey: priv, publicKey: pub, projectPath: "/fixture/a", fileName: ".env", factor: .secureEnclave(LAContext()))
        let fm = FileManager.default
        #expect(try fm.attributesOfItem(atPath: dir)[.posixPermissions] as? Int == 0o700)
        for f in ["device.json", "projects/\(entry.id).json"] {
            #expect(try fm.attributesOfItem(atPath: dir + "/" + f)[.posixPermissions] as? Int == 0o600)
            let bytes = try Data(contentsOf: URL(fileURLWithPath: dir + "/" + f))
            let text = String(decoding: bytes, as: UTF8.self)
            #expect(bytes.range(of: priv.data) == nil)
            #expect(!text.contains(priv.data.hex) && !text.contains(priv.data.base64EncodedString()))
            #expect(!text.contains(code) && !text.contains(code.replacingOccurrences(of: "-", with: "")))
        }
    }

    @Test func recoveryCodeEncoding() throws {
        let bytes: [UInt8] = Array(0..<20)
        let code = RecoveryCode.encode(bytes)
        #expect(code.count == 39) // 32 characters + 7 dashes
        #expect(RecoveryCode.decode(code) == bytes)
        #expect(RecoveryCode.decode(code.replacingOccurrences(of: "0", with: "O")) == bytes)
        #expect(RecoveryCode.decode(String(code.dropLast())) == nil)
        let a = try RecoveryCode.privateKey(from: code), b = try RecoveryCode.privateKey(from: code.lowercased())
        #expect(a.publicKey.x963Representation == b.publicKey.x963Representation)
    }
}
