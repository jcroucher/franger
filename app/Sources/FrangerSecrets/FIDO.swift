import CryptoKit
import Foundation

/// FIDO2 security keys (YubiKey) as key-store recipients, using the `hmac-secret` extension
/// (docs/m0/auth.md). Hardware access sits behind `FIDOAuthenticator`, so the logic here is tested
/// with a software authenticator, and the libfido2 implementation (FrangerFIDO2) stays small.
///
/// Recipient key: at enrolment, one assertion with a fixed salt yields a 32-byte secret that only this
/// credential on this physical key can produce. HKDF turns it into a P-256 key-agreement key; Franger
/// stores the public half. Wrapping to the YubiKey then needs no touch (ECDH to the public key, like the
/// recovery code). Unwrapping needs a fresh touch, which re-derives the private half.
///
/// Every unwrap is an assertion over a fresh, operation-bound challenge. Franger checks the signature
/// against the credential's public key, the RP ID hash, user presence and (when required) user
/// verification. A recorded assertion cannot be replayed: its signature covers an old challenge.
public enum FIDO {
    public static let rpID = "franger:keys"
    /// Fixed salt: hmac-secret output already depends on the credential's secret, so one salt lets a single
    /// assertion name every enrolled key (the authenticator picks the credential that is its own).
    static let hmacSalt = Data(CryptoKit.SHA256.hash(data: Data("franger/v1/fido2-recipient".utf8)))

    public struct Credential: Codable, Sendable, Hashable {
        public let rpID: String
        public let credentialID: Data
        public let publicKey: Data   // ES256, x ‖ y (64 bytes)
        public let requireUV: Bool   // hmac-secret differs with and without UV, so the mode is fixed at enrolment
        public init(rpID: String, credentialID: Data, publicKey: Data, requireUV: Bool) {
            self.rpID = rpID; self.credentialID = credentialID; self.publicKey = publicKey; self.requireUV = requireUV
        }
    }

    public struct Assertion: Sendable {
        public var credentialID: Data  // may be empty when the allow list had one entry
        public var authenticatorData: Data // raw (not CBOR-wrapped)
        public var signature: Data         // DER
        public var hmacSecret: Data
        public init(credentialID: Data, authenticatorData: Data, signature: Data, hmacSecret: Data) {
            self.credentialID = credentialID; self.authenticatorData = authenticatorData
            self.signature = signature; self.hmacSecret = hmacSecret
        }
    }

    /// What a verified assertion proved, for the audit trail. Never holds the hmac-secret.
    public struct Approval: Sendable {
        public let recipientID: String
        public let name: String
        public let userVerified: Bool
        public let signCount: UInt32
        public let challenge: Data
    }

    public enum FIDOError: Error, CustomStringConvertible, Equatable {
        case noDevice, notEnrolled, cancelled, timeout, pinRequired, pinInvalid, pinBlocked, unsupported(String),
             device(String), badAssertion(String), wrongKey

        public var description: String {
            switch self {
            case .noDevice: "no YubiKey found — insert it and try again"
            case .notEnrolled: "this YubiKey is not enrolled with Franger"
            case .cancelled: "YubiKey approval was cancelled"
            case .timeout: "YubiKey was not touched in time"
            case .pinRequired: "this YubiKey needs its FIDO2 PIN"
            case .pinInvalid: "wrong YubiKey PIN"
            case .pinBlocked: "YubiKey PIN is blocked (too many wrong attempts)"
            case .unsupported(let what): "this security key does not support \(what)"
            case .device(let what): "YubiKey error: \(what)"
            case .badAssertion(let what): "YubiKey response rejected: \(what)"
            case .wrongKey: "the YubiKey that answered is not the one this key is wrapped to"
            }
        }
    }

    // MARK: - Verification

    /// Checks an assertion for `clientDataHash` came from `credential`, with user presence (and UV if required).
    /// Returns the signature counter.
    @discardableResult
    static func verify(_ a: Assertion, credential: Credential, clientDataHash: Data) throws -> (signCount: UInt32, uv: Bool) {
        let ad = a.authenticatorData
        guard ad.count >= 37 else { throw FIDOError.badAssertion("authenticator data too short") }
        let bytes = [UInt8](ad)
        guard Data(bytes[0..<32]) == Data(CryptoKit.SHA256.hash(data: Data(credential.rpID.utf8))) else {
            throw FIDOError.badAssertion("relying party does not match")
        }
        let flags = bytes[32]
        guard flags & 0x01 != 0 else { throw FIDOError.badAssertion("user presence not confirmed") }
        let uv = flags & 0x04 != 0
        if credential.requireUV && !uv { throw FIDOError.badAssertion("user verification (PIN) required but not performed") }
        let count = bytes[33..<37].reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
        do {
            let key = try P256.Signing.PublicKey(rawRepresentation: credential.publicKey)
            let sig = try P256.Signing.ECDSASignature(derRepresentation: a.signature)
            guard key.isValidSignature(sig, for: ad + clientDataHash) else { throw FIDOError.badAssertion("signature does not verify") }
        } catch let e as FIDOError { throw e } catch {
            throw FIDOError.badAssertion("malformed signature or key")
        }
        guard a.hmacSecret.count == 32 else { throw FIDOError.badAssertion("hmac-secret missing") }
        return (count, uv)
    }

    /// The recipient key-agreement key derived from an hmac-secret output.
    static func recipientKey(hmacSecret: Data, credentialID: Data) throws -> P256.KeyAgreement.PrivateKey {
        for counter in 0..<16 {
            let k = HKDF<CryptoKit.SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: hmacSecret),
                                                     salt: Data("franger/v1/fido2-recipient".utf8),
                                                     info: credentialID + Data([UInt8(counter)]), outputByteCount: 32)
            if let key = k.withUnsafeBytes({ try? P256.KeyAgreement.PrivateKey(rawRepresentation: Data($0)) }) { return key }
        }
        throw FIDOError.badAssertion("could not derive a key")
    }

    /// A challenge naming the operation, so the signed assertion records what was approved.
    static func challenge(_ operation: String) -> Data {
        var nonce = [UInt8](repeating: 0, count: 32)
        _ = SecRandomCopyBytes(kSecRandomDefault, nonce.count, &nonce)
        let text = "franger/v1/approve\n\(operation)\n\(Data(nonce).hex)"
        return Data(CryptoKit.SHA256.hash(data: Data(text.utf8)))
    }
}

/// Talks to one security key. Implementations: libfido2 (FrangerFIDO2) and a software key in tests.
public protocol FIDOAuthenticator: AnyObject {
    /// Creates a non-resident ES256 credential with hmac-secret (one touch). Nothing is stored on the key.
    func makeCredential(rpID: String, clientDataHash: Data, userID: Data, userName: String, requireUV: Bool, pin: String?) throws -> (credentialID: Data, publicKey: Data)
    /// One assertion (one touch) with hmac-secret over `hmacSalt`, for any credential in `allow`.
    func getAssertion(rpID: String, clientDataHash: Data, allow: [Data], hmacSalt: Data, requireUV: Bool, pin: String?) throws -> FIDO.Assertion
}

/// A YubiKey offered as a factor. It touches the key only when a wrap actually needs it, at most once per
/// UV mode for the whole operation, and remembers which enrolled key answered.
public final class YubiKeyFactor: @unchecked Sendable {
    let authenticator: FIDOAuthenticator
    public let operation: String
    let pin: () -> String?
    private var resolved: [Bool: Result<(String, P256.KeyAgreement.PrivateKey), Error>] = [:] // keyed by UV mode
    public private(set) var approvals: [FIDO.Approval] = []
    /// Called just before the key waits for a touch (e.g. to print "touch your YubiKey").
    public var willTouch: ((String) -> Void)?

    /// `pin` is called only if an enrolled key requires user verification.
    public init(authenticator: FIDOAuthenticator, operation: String, pin: @escaping () -> String? = { nil }) {
        self.authenticator = authenticator
        self.operation = operation
        self.pin = pin
    }

    func key(for recipient: KeyStore.Recipient, among all: [KeyStore.Recipient]) throws -> P256.KeyAgreement.PrivateKey {
        guard let cred = recipient.fido else { throw FIDO.FIDOError.notEnrolled }
        let mode = cred.requireUV
        if resolved[mode] == nil {
            resolved[mode] = Result { try approve(among: all.filter { $0.fido?.requireUV == mode }, uv: mode) }
        }
        let (id, key) = try resolved[mode]!.get()
        guard id == recipient.id else { throw FIDO.FIDOError.wrongKey }
        return key
    }

    /// Fresh challenge → assertion → verify → derive → check it matches the enrolled recipient.
    func approve(among candidates: [KeyStore.Recipient], uv: Bool) throws -> (String, P256.KeyAgreement.PrivateKey) {
        guard let rpID = candidates.first?.fido?.rpID else { throw FIDO.FIDOError.notEnrolled }
        let challenge = FIDO.challenge(operation)
        willTouch?(operation)
        let a = try authenticator.getAssertion(rpID: rpID, clientDataHash: challenge, allow: candidates.compactMap { $0.fido?.credentialID },
                                               hmacSalt: FIDO.hmacSalt, requireUV: uv, pin: uv ? pin() : nil)
        let answered = a.credentialID.isEmpty && candidates.count == 1 ? candidates[0]
            : candidates.first { $0.fido?.credentialID == a.credentialID }
        guard let r = answered, let cred = r.fido else { throw FIDO.FIDOError.notEnrolled }
        let (count, didUV) = try FIDO.verify(a, credential: cred, clientDataHash: challenge)
        let key = try FIDO.recipientKey(hmacSecret: a.hmacSecret, credentialID: cred.credentialID)
        guard key.publicKey.x963Representation == r.publicKey else { throw FIDO.FIDOError.wrongKey }
        approvals.append(FIDO.Approval(recipientID: r.id, name: r.name ?? "YubiKey", userVerified: didUV, signCount: count, challenge: challenge))
        return (r.id, key)
    }
}
