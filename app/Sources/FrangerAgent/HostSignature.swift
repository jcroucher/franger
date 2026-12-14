import CryptoKit
import Foundation
import FrangerCore
import Security

/// Checks a server's signature over the SSH session id from session-bind@openssh.com, so the destination shown and
/// enforced is the host that really took part in the key exchange. Ed25519, ECDSA P-256/384/521 and RSA (SHA-2).
/// Returns nil for key types Franger can't verify (shown as unverified; destination policies then refuse).
enum HostSignature {
    static func verify(hostKey: [UInt8], signature: [UInt8], data: [UInt8]) -> Bool? {
        var k = Wire(hostKey)
        var s = Wire(signature)
        guard let keyType = k.string().map({ String(decoding: $0, as: UTF8.self) }) else { return false }
        guard ["ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "ssh-rsa"].contains(keyType) else { return nil }
        guard let sigType = s.string().map({ String(decoding: $0, as: UTF8.self) }), let sig = s.string() else { return false }
        switch keyType {
        case "ssh-ed25519":
            guard sigType == "ssh-ed25519", let raw = k.string(), let key = try? Curve25519.Signing.PublicKey(rawRepresentation: raw) else { return false }
            return key.isValidSignature(sig, for: data)
        case "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521":
            guard sigType == keyType, k.string() != nil, let point = k.string() else { return false }
            var sw = Wire(sig)
            guard let r = sw.string(), let ss = sw.string() else { return false }
            switch keyType {
            case "ecdsa-sha2-nistp256":
                guard let key = try? P256.Signing.PublicKey(x963Representation: point),
                      let sg = try? P256.Signing.ECDSASignature(rawRepresentation: fixed(r, 32) + fixed(ss, 32)) else { return false }
                return key.isValidSignature(sg, for: SHA256.hash(data: data))
            case "ecdsa-sha2-nistp384":
                guard let key = try? P384.Signing.PublicKey(x963Representation: point),
                      let sg = try? P384.Signing.ECDSASignature(rawRepresentation: fixed(r, 48) + fixed(ss, 48)) else { return false }
                return key.isValidSignature(sg, for: SHA384.hash(data: data))
            default:
                guard let key = try? P521.Signing.PublicKey(x963Representation: point),
                      let sg = try? P521.Signing.ECDSASignature(rawRepresentation: fixed(r, 66) + fixed(ss, 66)) else { return false }
                return key.isValidSignature(sg, for: SHA512.hash(data: data))
            }
        case "ssh-rsa":
            guard let e = k.string(), let n = k.string() else { return false }
            let alg: SecKeyAlgorithm
            switch sigType {
            case "rsa-sha2-256": alg = .rsaSignatureMessagePKCS1v15SHA256
            case "rsa-sha2-512": alg = .rsaSignatureMessagePKCS1v15SHA512
            default: return false  // SHA-1 signatures aren't accepted
            }
            // PKCS#1 RSAPublicKey: SEQUENCE { INTEGER n, INTEGER e }
            let der = derSequence(derInteger(n) + derInteger(e))
            guard let key = SecKeyCreateWithData(Data(der) as CFData, [kSecAttrKeyType: kSecAttrKeyTypeRSA, kSecAttrKeyClass: kSecAttrKeyClassPublic] as CFDictionary, nil)
            else { return false }
            return SecKeyVerifySignature(key, alg, Data(data) as CFData, Data(sig) as CFData, nil)
        default:
            return nil
        }
    }

    /// An SSH mpint as a fixed-width big-endian number.
    static func fixed(_ b: [UInt8], _ n: Int) -> [UInt8] {
        let trimmed = Array(b.drop { $0 == 0 })
        return trimmed.count >= n ? Array(trimmed.suffix(n)) : [UInt8](repeating: 0, count: n - trimmed.count) + trimmed
    }

    static func derLength(_ n: Int) -> [UInt8] {
        if n < 0x80 { return [UInt8(n)] }
        var bytes: [UInt8] = []
        var v = n
        while v > 0 { bytes.insert(UInt8(v & 0xff), at: 0); v >>= 8 }
        return [0x80 | UInt8(bytes.count)] + bytes
    }
    static func derInteger(_ mpint: [UInt8]) -> [UInt8] {
        var v = Array(mpint.drop { $0 == 0 })
        if v.isEmpty { v = [0] }
        if v[0] & 0x80 != 0 { v.insert(0, at: 0) }
        return [0x02] + derLength(v.count) + v
    }
    static func derSequence(_ body: [UInt8]) -> [UInt8] { [0x30] + derLength(body.count) + body }
}
