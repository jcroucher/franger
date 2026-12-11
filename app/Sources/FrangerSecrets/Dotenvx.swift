import CryptoKit
import Foundation
import P256K

/// Owns a secret byte buffer and wipes it when released. Best effort: Swift may copy values it passes
/// around, but the long-lived copy is cleared and never logged or persisted unwrapped.
public final class SecretBytes: @unchecked Sendable {
    private var storage: [UInt8]

    public init(_ bytes: [UInt8]) { storage = bytes }
    public convenience init(_ data: Data) { self.init([UInt8](data)) }

    public var count: Int { storage.count }

    public func withBytes<R>(_ body: (UnsafeRawBufferPointer) throws -> R) rethrows -> R {
        try storage.withUnsafeBytes(body)
    }

    public var data: Data { Data(storage) } // short-lived copies only, e.g. to hand to a crypto API

    public func wipe() {
        storage.withUnsafeMutableBytes { p in
            if let base = p.baseAddress { memset_s(base, p.count, 0, p.count) }
        }
    }

    deinit { wipe() }
}

/// The Dotenvx value format, implemented natively (docs/m0/dotenvx.md §1, option b).
///
/// Classic (v2) values: `encrypted:` + base64(ephemeralPub65 ‖ nonce16 ‖ tag16 ‖ ciphertext), ECIES on
/// secp256k1 with HKDF-SHA256(ephemeralPub65 ‖ sharedPoint65) and AES-256-GCM. v3 values
/// (`DOTENV-CIPHERTEXT-3-SECP256K1-AES256GCM-<kid>-<base64>`) carry the same payload and are read too.
/// Franger writes classic values. It never runs `$(…)` or expands `${…}`.
public enum Dotenvx {
    public static let classicPrefix = "encrypted:"
    public static let v3CiphertextPrefix = "DOTENV-CIPHERTEXT-3-SECP256K1-AES256GCM-"
    public static let v3PublicKeyPrefix = "DOTENV-PUBLIC-KEY-3-SECP256K1-"

    public enum CryptoError: Error, Equatable, CustomStringConvertible {
        case notEncrypted, malformed(String), wrongKey, badPublicKey, badPrivateKey

        public var description: String {
            switch self {
            case .notEncrypted: "value is not encrypted"
            case .malformed(let why): "malformed encrypted value (\(why))"
            case .wrongKey: "value was not encrypted to this key, or was altered"
            case .badPublicKey: "invalid public key"
            case .badPrivateKey: "invalid private key"
            }
        }
    }

    public static func isEncrypted(_ value: String) -> Bool {
        value.hasPrefix(classicPrefix) || value.hasPrefix(v3CiphertextPrefix)
    }

    /// New key pair: private key bytes (32) and compressed public key as 66 lowercase hex characters.
    public static func generateKeyPair() throws -> (privateKey: SecretBytes, publicKey: String) {
        let k = try P256K.KeyAgreement.PrivateKey(format: .compressed)
        return (SecretBytes(k.rawRepresentation), k.publicKey.dataRepresentation.hex)
    }

    public static func publicKey(for privateKey: SecretBytes) throws -> String {
        try privateKeyObject(privateKey).publicKey.dataRepresentation.hex
    }

    /// Accepts a compressed (02/03…) or uncompressed (04…) hex key, or the v3 encoding (custody hint ignored).
    public static func normalisePublicKey(_ text: String) throws -> String {
        var s = text
        if s.hasPrefix(v3PublicKeyPrefix) {
            s = String(s.dropFirst(v3PublicKeyPrefix.count))
            if let q = s.firstIndex(of: "?") { s = String(s[..<q]) }
        }
        guard let bytes = Data(hex: s.lowercased()) else { throw CryptoError.badPublicKey }
        switch bytes.count {
        case 33:
            guard (try? P256K.KeyAgreement.PublicKey(dataRepresentation: bytes, format: .compressed)) != nil else { throw CryptoError.badPublicKey }
            return bytes.hex
        case 65:
            guard let key = try? P256K.KeyAgreement.PublicKey(dataRepresentation: bytes, format: .uncompressed),
                  let hex = compressedHex(fromUncompressed: key) else { throw CryptoError.badPublicKey }
            return hex
        default:
            throw CryptoError.badPublicKey
        }
    }

    public static func encrypt(_ plaintext: String, toPublicKey publicKeyHex: String) throws -> String {
        let pubHex = try normalisePublicKey(publicKeyHex)
        guard let pubBytes = Data(hex: pubHex),
              let recipient = try? P256K.KeyAgreement.PublicKey(dataRepresentation: pubBytes, format: .compressed)
        else { throw CryptoError.badPublicKey }
        let ephemeral = try P256K.KeyAgreement.PrivateKey(format: .uncompressed)
        let ephemeralPub = ephemeral.publicKey.uncompressedRepresentation
        let key = try deriveKey(ephemeralPub: ephemeralPub,
                                shared: ephemeral.sharedSecretFromKeyAgreement(with: recipient, format: .uncompressed))
        var nonceBytes = [UInt8](repeating: 0, count: 16)
        guard SecRandomCopyBytes(kSecRandomDefault, 16, &nonceBytes) == errSecSuccess else { throw CryptoError.malformed("no randomness") }
        let box = try AES.GCM.seal(Data(plaintext.utf8), using: key, nonce: AES.GCM.Nonce(data: nonceBytes))
        let payload = ephemeralPub + Data(nonceBytes) + box.tag + box.ciphertext
        return classicPrefix + payload.base64EncodedString()
    }

    public static func decrypt(_ value: String, privateKey: SecretBytes) throws -> String {
        let encoded: Substring
        if value.hasPrefix(classicPrefix) {
            encoded = value.dropFirst(classicPrefix.count)
        } else if value.hasPrefix(v3CiphertextPrefix) {
            let rest = value.dropFirst(v3CiphertextPrefix.count)
            guard let dash = rest.firstIndex(of: "-") else { throw CryptoError.malformed("no key id") }
            let kid = rest[..<dash]
            let pub = try publicKey(for: privateKey)
            guard kid.count == 10, pub.hasPrefix(kid.lowercased()) else { throw CryptoError.wrongKey }
            encoded = rest[rest.index(after: dash)...]
        } else {
            throw CryptoError.notEncrypted
        }
        guard let payload = lenientBase64(encoded) else { throw CryptoError.malformed("not base64") }
        guard payload.count >= 65 + 16 + 16, payload.first == 0x04 else { throw CryptoError.malformed("too short") }
        let ephemeralPub = payload.prefix(65)
        let nonce = payload.dropFirst(65).prefix(16)
        let tag = payload.dropFirst(81).prefix(16)
        let ciphertext = payload.dropFirst(97)
        guard let ephemeral = try? P256K.KeyAgreement.PublicKey(dataRepresentation: ephemeralPub, format: .uncompressed) else {
            throw CryptoError.malformed("bad ephemeral key")
        }
        let shared = try privateKeyObject(privateKey).sharedSecretFromKeyAgreement(with: ephemeral, format: .uncompressed)
        let key = try deriveKey(ephemeralPub: Data(ephemeralPub), shared: shared)
        do {
            let box = try AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: nonce), ciphertext: ciphertext, tag: tag)
            let plain = try AES.GCM.open(box, using: key)
            guard let s = String(data: plain, encoding: .utf8) else { throw CryptoError.malformed("not UTF-8") }
            return s
        } catch let e as CryptoError {
            throw e
        } catch {
            throw CryptoError.wrongKey
        }
    }

    // MARK: - Internals

    static func privateKeyObject(_ key: SecretBytes) throws -> P256K.KeyAgreement.PrivateKey {
        guard key.count == 32, let k = try? key.withBytes({ try P256K.KeyAgreement.PrivateKey(dataRepresentation: Data($0)) })
        else { throw CryptoError.badPrivateKey }
        return k
    }

    static func deriveKey(ephemeralPub: Data, shared: some ContiguousBytes) throws -> SymmetricKey {
        var ikm = ephemeralPub
        shared.withUnsafeBytes { ikm.append(contentsOf: $0) }
        guard ikm.count == 130 else { throw CryptoError.malformed("unexpected shared point size") }
        defer { ikm.resetBytes(in: 0..<ikm.count) }
        return HKDF<CryptoKit.SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: ikm), salt: Data(), info: Data(), outputByteCount: 32)
    }

    static func compressedHex(fromUncompressed key: P256K.KeyAgreement.PublicKey) -> String? {
        let u = key.uncompressedRepresentation
        guard u.count == 65, let lastY = u.last else { return nil }
        return (Data([lastY & 1 == 0 ? 0x02 : 0x03]) + u[1..<33]).hex
    }

    /// Node's base64 decoder accepts URL-safe characters and missing padding; so does this.
    static func lenientBase64<S: StringProtocol>(_ s: S) -> Data? {
        var t = s.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        t = t.trimmingCharacters(in: .whitespaces)
        while t.count % 4 != 0 { t += "=" }
        return Data(base64Encoded: t)
    }
}

extension Data {
    init?(hex: String) {
        guard hex.count % 2 == 0 else { return nil }
        var out = Data(capacity: hex.count / 2)
        var i = hex.startIndex
        while i < hex.endIndex {
            let j = hex.index(i, offsetBy: 2)
            guard let b = UInt8(hex[i..<j], radix: 16) else { return nil }
            out.append(b)
            i = j
        }
        self = out
    }

    var hex: String { map { String(format: "%02x", $0) }.joined() }
}
