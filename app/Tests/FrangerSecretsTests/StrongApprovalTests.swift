@testable import FrangerSecrets
import CryptoKit
import Foundation
import LocalAuthentication
import Testing

/// A software FIDO2 authenticator that follows the protocol the real key does: non-resident credentials
/// (the credential ID carries the per-credential secrets, here just looked up), ES256 signatures over
/// authenticatorData ‖ clientDataHash, hmac-secret that differs with and without UV, and a counter.
/// Knobs simulate a cancelled touch, a replayed assertion and a key that skips user verification.
final class SoftKey: FIDOAuthenticator {
    struct Cred { let signing: P256.Signing.PrivateKey; let credRandom: SymmetricKey; let credRandomUV: SymmetricKey }
    var creds: [Data: Cred] = [:]
    var counter: UInt32 = 0
    var touches = 0
    var cancelNext = false
    var replay: FIDO.Assertion?
    var lastAssertion: FIDO.Assertion?
    var hasPIN = false
    let pin = "123456"

    func makeCredential(rpID: String, clientDataHash: Data, userID: Data, userName: String, requireUV: Bool, pin: String?) throws -> (credentialID: Data, publicKey: Data) {
        touches += 1
        if cancelNext { cancelNext = false; throw FIDO.FIDOError.cancelled }
        if requireUV && pin != self.pin { throw FIDO.FIDOError.pinInvalid }
        let id = Data((0..<64).map { _ in UInt8.random(in: 0...255) })
        let c = Cred(signing: .init(), credRandom: SymmetricKey(size: .bits256), credRandomUV: SymmetricKey(size: .bits256))
        creds[id] = c
        return (id, c.signing.publicKey.rawRepresentation)
    }

    func getAssertion(rpID: String, clientDataHash: Data, allow: [Data], hmacSalt: Data, requireUV: Bool, pin: String?) throws -> FIDO.Assertion {
        if let r = replay { return r }
        guard let id = allow.first(where: { creds[$0] != nil }), let c = creds[id] else { throw FIDO.FIDOError.notEnrolled }
        touches += 1
        if cancelNext { cancelNext = false; throw FIDO.FIDOError.cancelled }
        let uv = requireUV && pin == self.pin
        if requireUV && !uv { throw FIDO.FIDOError.pinInvalid }
        counter += 1
        var ad = Data(CryptoKit.SHA256.hash(data: Data(rpID.utf8)))
        ad.append(uv ? 0x05 : 0x01)
        ad.append(contentsOf: withUnsafeBytes(of: counter.bigEndian, Array.init))
        let sig = try c.signing.signature(for: ad + clientDataHash).derRepresentation
        let hmac = Data(HMAC<CryptoKit.SHA256>.authenticationCode(for: hmacSalt, using: uv ? c.credRandomUV : c.credRandom))
        let a = FIDO.Assertion(credentialID: allow.count == 1 ? Data() : id, authenticatorData: ad, signature: sig, hmacSecret: hmac)
        lastAssertion = a
        return a
    }
}

@Suite(.serialized, .enabled(if: SecureEnclave.isAvailable))
struct StrongApprovalTests {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent("franger-m3-test-\(UUID().uuidString)").path
    var se: KeyStore.Factor { .secureEnclave(LAContext()) } // test SE key has no biometry ACL: no prompt

    func setUp() throws -> (KeyStore, String) {
        let store = try KeyStore(directory: dir)
        return (store, try store.initialise(requireBiometry: false))
    }

    func yk(_ key: SoftKey, _ op: String = "test") -> KeyStore.Factor { .yubiKey(YubiKeyFactor(authenticator: key, operation: op)) }

    func newEntry(_ store: KeyStore, _ req: Requirement, file: String = ".env", factor: KeyStore.Factor) throws -> (KeyStore.Entry, SecretBytes) {
        let (priv, pub) = try Dotenvx.generateKeyPair()
        return (try store.store(privateKey: priv, publicKey: pub, projectPath: "/fixture/p", fileName: file, requirement: req, factor: factor), priv)
    }

    @Test func enrolNeedsAnExistingFactorAndTwoTouches() throws {
        let (store, _) = try setUp()
        let key = SoftKey()
        let (otherCode, _) = try RecoveryCode.generate()
        #expect(throws: (any Error).self) { try store.enrollYubiKey(authenticator: key, name: "x", factor: .recoveryCode(otherCode)) }
        #expect(key.touches == 0)
        let (r, _) = try store.enrollYubiKey(authenticator: key, name: "primary", factor: se)
        #expect(key.touches == 2)
        #expect(r.kind == .fido2 && r.name == "primary")
        #expect(try store.recipients().count == 3)
    }

    @Test func policiesAreEnforcedByTheWraps() throws {
        let (store, code) = try setUp()
        let key = SoftKey()
        _ = try store.enrollYubiKey(authenticator: key, name: "primary", factor: se)

        let (yOnly, priv) = try newEntry(store, .yubiKey, factor: se)
        #expect(throws: (any Error).self) { try store.unwrap(yOnly, with: se) } // no Touch ID wrap exists
        #expect(try store.unwrap(yOnly, with: yk(key)).data == priv.data)

        let (both, priv2) = try newEntry(store, .touchIDAndYubiKey, file: ".env.production", factor: se)
        #expect(both.wraps.contains { $0.recipientIDs.count == 2 })
        #expect(throws: (any Error).self) { try store.unwrap(both, with: se) }
        #expect(throws: (any Error).self) { try store.unwrap(both, with: yk(key)) }
        #expect(try store.unwrap(both, with: .offering([se, yk(key)])).data == priv2.data)

        // Either: Touch ID is used and the YubiKey is not touched.
        let (either, _) = try newEntry(store, .touchIDOrYubiKey, file: ".env.staging", factor: se)
        let before = key.touches
        _ = try store.unwrap(either, with: .offering([se, yk(key)]))
        #expect(key.touches == before)

        // Recovery always works (explicit recovery path), including for locked keys.
        let (locked, priv3) = try newEntry(store, .deny, file: ".env.locked", factor: se)
        #expect(locked.wraps.count == 1)
        #expect(throws: (any Error).self) { try store.unwrap(locked, with: .offering([se, yk(key)])) }
        #expect(try store.unwrap(locked, with: .recoveryCode(code)).data == priv3.data)
    }

    @Test func requiredFactorMissingIsAnErrorNotAFallback() throws {
        let (store, _) = try setUp()
        #expect(throws: KeyStore.StoreError.self) { try newEntry(store, .yubiKey, factor: se) }
        #expect(throws: KeyStore.StoreError.self) { try newEntry(store, .touchIDAndYubiKey, factor: se) }
        #expect(try store.entries().isEmpty)
    }

    @Test func absentWrongCancelledAndReplayedKeysFail() throws {
        let (store, _) = try setUp()
        let key = SoftKey()
        _ = try store.enrollYubiKey(authenticator: key, name: "primary", factor: se)
        let (e, priv) = try newEntry(store, .yubiKey, factor: se)

        // A different (unenrolled) key: the authenticator has no matching credential.
        #expect(throws: FIDO.FIDOError.notEnrolled) { try store.unwrap(e, with: yk(SoftKey())) }

        // Cancelled touch.
        key.cancelNext = true
        #expect(throws: FIDO.FIDOError.cancelled) { try store.unwrap(e, with: yk(key)) }

        // Replay: an earlier, genuine assertion returned again for a fresh challenge.
        _ = try store.unwrap(e, with: yk(key))
        key.replay = key.lastAssertion
        #expect(throws: FIDO.FIDOError.self) { try store.unwrap(e, with: yk(key)) }
        key.replay = nil

        // Tampered signature.
        var bad = key.lastAssertion!
        bad.signature = Data(bad.signature.reversed())
        key.replay = bad
        #expect(throws: FIDO.FIDOError.self) { try store.unwrap(e, with: yk(key)) }
        key.replay = nil
        #expect(try store.unwrap(e, with: yk(key)).data == priv.data)
    }

    @Test func approvalsRecordTheOperation() throws {
        let (store, _) = try setUp()
        let key = SoftKey()
        _ = try store.enrollYubiKey(authenticator: key, name: "primary", factor: se)
        let (e, _) = try newEntry(store, .yubiKey, factor: se)
        let factor = YubiKeyFactor(authenticator: key, operation: "run npm in p")
        _ = try store.unwrap(e, with: .yubiKey(factor))
        _ = try store.unwrap(e, with: .yubiKey(factor)) // same operation: one touch covers it
        #expect(factor.approvals.count == 1)
        #expect(factor.approvals[0].name == "primary" && factor.approvals[0].userVerified == false)
    }

    @Test func pinRequiredKeysCheckUserVerification() throws {
        let (store, _) = try setUp()
        let key = SoftKey()
        #expect(throws: FIDO.FIDOError.pinInvalid) { try store.enrollYubiKey(authenticator: key, name: "pin", requireUV: true, pin: "000000", factor: se) }
        _ = try store.enrollYubiKey(authenticator: key, name: "pin", requireUV: true, pin: key.pin, factor: se)
        let (e, priv) = try newEntry(store, .yubiKey, factor: se)
        #expect(throws: FIDO.FIDOError.pinInvalid) {
            try store.unwrap(e, with: .yubiKey(YubiKeyFactor(authenticator: key, operation: "x", pin: { "999999" })))
        }
        #expect(try store.unwrap(e, with: .yubiKey(YubiKeyFactor(authenticator: key, operation: "x", pin: { key.pin }))).data == priv.data)
    }

    @Test func backupKeyAndRevocation() throws {
        let (store, _) = try setUp()
        let primary = SoftKey(), backup = SoftKey()
        let (p, _) = try store.enrollYubiKey(authenticator: primary, name: "primary", factor: se)
        let (e, priv) = try newEntry(store, .yubiKey, factor: se)
        // Enrolling the backup with only Touch ID can't re-wrap a YubiKey-only key: reported, not silently skipped.
        let (_, report) = try store.enrollYubiKey(authenticator: backup, name: "backup", factor: se)
        #expect(report.needsOtherFactor.count == 1)
        // With the primary inserted, a rewrap adds the backup.
        let r2 = try store.rewrapAll(factor: .offering([se, yk(primary)]))
        #expect(r2.updated.count == 1)
        let e2 = try #require(try store.entry(publicKey: e.publicKey))
        #expect(try store.unwrap(e2, with: yk(backup)).data == priv.data)

        // Revoke the primary, approving with something else.
        #expect(throws: (any Error).self) { try store.revoke(recipientID: p.id, factor: yk(primary)) } // can't approve its own removal
        let lockedOut = try store.revoke(recipientID: p.id, factor: se)
        #expect(lockedOut.isEmpty)
        let e3 = try #require(try store.entry(publicKey: e.publicKey))
        #expect(!e3.wraps.contains { $0.recipientIDs.contains(p.id) })
        #expect(throws: (any Error).self) { try store.unwrap(e3, with: yk(primary)) }
        #expect(try store.unwrap(e3, with: yk(backup)).data == priv.data)
    }

    @Test func downgradeNeedsTheCurrentFactors() throws {
        let (store, _) = try setUp()
        let key = SoftKey()
        _ = try store.enrollYubiKey(authenticator: key, name: "primary", factor: se)
        let (e, priv) = try newEntry(store, .touchIDAndYubiKey, factor: se)
        #expect(throws: (any Error).self) { try store.setRequirement(.touchID, for: e, factor: se) }
        #expect(try store.entry(publicKey: e.publicKey)?.requirement == .touchIDAndYubiKey)
        let down = try store.setRequirement(.touchID, for: e, factor: .offering([se, yk(key)]))
        #expect(down.requirement == .touchID)
        #expect(try store.unwrap(down, with: se).data == priv.data)
    }

    @Test func editedPolicyOrProjectFieldsDoNotWeakenAnything() throws {
        let (store, _) = try setUp()
        let key = SoftKey()
        _ = try store.enrollYubiKey(authenticator: key, name: "primary", factor: se)
        let (e, _) = try newEntry(store, .touchIDAndYubiKey, factor: se)
        let both: () -> KeyStore.Factor = { .offering([self.se, self.yk(key)]) }

        // Malware rewrites the stored policy to Touch ID, hoping the next rewrap downgrades the wraps.
        var forged = e
        forged.requirement = .touchID
        try store.write(forged)
        #expect(throws: (any Error).self) { try store.unwrap(forged, with: both()) }
        let report = try store.rewrapAll(factor: both())
        #expect(report.updated.isEmpty && report.needsOtherFactor.count == 1)
        let after = try #require(try store.entry(publicKey: e.publicKey))
        #expect(throws: (any Error).self) { try store.unwrap(after, with: se) }

        // Dropping the policy field entirely (pretending to be an M2 entry) fails the same way.
        var legacy = e
        legacy.requirement = nil
        #expect(throws: (any Error).self) { try store.unwrap(legacy, with: both()) }

        // Pointing the entry at another project fails too.
        var moved = e
        moved.projectPath = "/attacker/project"
        #expect(throws: (any Error).self) { try store.unwrap(moved, with: both()) }

        // The genuine entry still opens.
        try store.write(e)
        _ = try store.unwrap(e, with: both())
    }

    @Test func injectedRecipientIsRefused() throws {
        let (store, _) = try setUp()
        // Same-user malware appends its own key to device.json to receive future keys.
        let path = dir + "/device.json"
        var json = try JSONSerialization.jsonObject(with: Data(contentsOf: URL(fileURLWithPath: path))) as! [String: Any]
        var recipients = json["recipients"] as! [[String: Any]]
        let attacker = P256.KeyAgreement.PrivateKey()
        var injected = recipients.first { $0["kind"] as? String == "recovery" }!
        injected["id"] = KeyStore.recipientID(attacker.publicKey)
        injected["publicKey"] = attacker.publicKey.x963Representation.base64EncodedString()
        recipients.append(injected)
        json["recipients"] = recipients
        try JSONSerialization.data(withJSONObject: json).write(to: URL(fileURLWithPath: path))

        let (priv, pub) = try Dotenvx.generateKeyPair()
        #expect(throws: KeyStore.StoreError.self) {
            try store.store(privateKey: priv, publicKey: pub, projectPath: "/fixture/p", fileName: ".env", factor: se)
        }
        #expect(try store.entries().isEmpty)
        // Stripping the MAC to fake an old-format store doesn't work either.
        json.removeValue(forKey: "mac"); json["version"] = 1
        try JSONSerialization.data(withJSONObject: json).write(to: URL(fileURLWithPath: path))
        #expect(throws: KeyStore.StoreError.self) {
            try store.store(privateKey: priv, publicKey: pub, projectPath: "/fixture/p", fileName: ".env", factor: se)
        }
    }

    /// Rewrites device.json the way M2 wrote it: version 1, no store key, no MAC.
    func downgradeToV1(swapRecovery: Bool = false) throws {
        let path = dir + "/device.json"
        var json = try JSONSerialization.jsonObject(with: Data(contentsOf: URL(fileURLWithPath: path))) as! [String: Any]
        json.removeValue(forKey: "mac"); json.removeValue(forKey: "storeKeyWraps"); json["version"] = 1
        if swapRecovery {
            var recipients = json["recipients"] as! [[String: Any]]
            let i = recipients.firstIndex { $0["kind"] as? String == "recovery" }!
            let attacker = P256.KeyAgreement.PrivateKey()
            recipients[i]["id"] = KeyStore.recipientID(attacker.publicKey)
            recipients[i]["publicKey"] = attacker.publicKey.x963Representation.base64EncodedString()
            json["recipients"] = recipients
        }
        try JSONSerialization.data(withJSONObject: json).write(to: URL(fileURLWithPath: path))
    }

    @Test func m2FormatStoresAreRefused() throws {
        // Unauthenticated stores can't be told apart from forgeries (wrap labels are editable too), so none is trusted.
        let (store, _) = try setUp()
        _ = try newEntry(store, .touchID, factor: se)
        try downgradeToV1()
        #expect(throws: KeyStore.StoreError.self) { try newEntry(store, .touchID, file: ".env.two", factor: se) }
    }

    @Test func forgedOldFormatStoresAreRefused() throws {
        // Recovery recipient swapped for an attacker's, disguised as an M2 store.
        let (store, _) = try setUp()
        _ = try newEntry(store, .touchID, factor: se)
        try downgradeToV1(swapRecovery: true)
        #expect(throws: KeyStore.StoreError.self) { try newEntry(store, .touchID, file: ".env.two", factor: se) }
        #expect(try store.entries().count == 1)

        // An old-format store with no keys to check it against is refused rather than trusted.
        let dir2 = dir + "-empty"
        let empty = try KeyStore(directory: dir2)
        _ = try empty.initialise(requireBiometry: false)
        let path = dir2 + "/device.json"
        var json = try JSONSerialization.jsonObject(with: Data(contentsOf: URL(fileURLWithPath: path))) as! [String: Any]
        json.removeValue(forKey: "mac"); json.removeValue(forKey: "storeKeyWraps"); json["version"] = 1
        try JSONSerialization.data(withJSONObject: json).write(to: URL(fileURLWithPath: path))
        let (priv, pub) = try Dotenvx.generateKeyPair()
        #expect(throws: KeyStore.StoreError.self) {
            try empty.store(privateKey: priv, publicKey: pub, projectPath: "/fixture/p", fileName: ".env", factor: se)
        }
    }

    @Test func recoveryCodeRotation() throws {
        let (store, old) = try setUp()
        let key = SoftKey()
        _ = try store.enrollYubiKey(authenticator: key, name: "primary", factor: se)
        let (a, privA) = try newEntry(store, .touchID, factor: se)
        let (b, _) = try newEntry(store, .yubiKey, file: ".env.production", factor: se)
        // Touch ID alone can't open the YubiKey-only key, so nothing changes.
        #expect(throws: KeyStore.StoreError.self) { try store.beginRecoveryRotation(factor: se) }
        #expect(try store.unwrap(a, with: .recoveryCode(old)).data == privA.data)

        let new = try store.beginRecoveryRotation(factor: .offering([se, yk(key)]))
        // Until confirmed (say the process died before the code was shown), the old code still opens everything.
        #expect(try store.recoveryRotationPending())
        for e in [a, b] { _ = try store.unwrap(try #require(try store.entry(publicKey: e.publicKey)), with: .recoveryCode(old)) }
        #expect(throws: (any Error).self) { try store.finishRecoveryRotation(confirming: "0000-0000-0000-0000-0000-0000-0000-0000") }
        #expect(throws: (any Error).self) { try store.finishRecoveryRotation(confirming: old) } // old doesn't count as confirming
        #expect(try store.recoveryRotationPending())
        try store.finishRecoveryRotation(confirming: new)
        #expect(try !store.recoveryRotationPending())
        for e in [a, b] {
            let fresh = try #require(try store.entry(publicKey: e.publicKey))
            #expect(throws: (any Error).self) { try store.unwrap(fresh, with: .recoveryCode(old)) }
            _ = try store.unwrap(fresh, with: .recoveryCode(new))
        }
    }

    @Test func launcherRefusesRecoveryAndLockedKeys() throws {
        let (store, code) = try setUp()
        let key = SoftKey()
        _ = try store.enrollYubiKey(authenticator: key, name: "primary", factor: se)
        let project = FileManager.default.temporaryDirectory.appendingPathComponent("franger-m3-proj-\(UUID().uuidString)").path
        try FileManager.default.createDirectory(atPath: project, withIntermediateDirectories: true)
        try "API_KEY=fake-value-123\n".write(toFile: project + "/.env", atomically: true, encoding: .utf8)
        try "DB_URL=fake-db\n".write(toFile: project + "/.env.production", atomically: true, encoding: .utf8)
        let plan = try Protector.plan(project: project, files: [".env.production"], store: store)
        // Protect proves the stored key opens with the policy's factors before the file changes,
        // so Touch ID alone can't protect a file under a YubiKey policy.
        #expect(throws: (any Error).self) { try Protector.apply(plan, store: store, factor: se, requirement: .yubiKey) }
        #expect(String(decoding: FileManager.default.contents(atPath: project + "/.env.production")!, as: UTF8.self) == "DB_URL=fake-db\n")
        #expect(try store.entries().isEmpty) // the unused key was discarded
        _ = try Protector.apply(plan, store: store, factor: .offering([se, yk(key)]), requirement: .yubiKey)

        #expect(throws: Launcher.LaunchError.self) {
            try Launcher.prepare(project: project, files: [".env.production"], store: store, factor: .recoveryCode(code), baseEnvironment: [:])
        }
        #expect(throws: (any Error).self) {
            try Launcher.prepare(project: project, files: [".env.production"], store: store, factor: se, baseEnvironment: [:])
        }
        let ok = try Launcher.prepare(project: project, files: [".env.production"], store: store,
                                      factor: .offering([se, yk(key, "run env")]), baseEnvironment: [:])
        #expect(ok.environment["DB_URL"] == "fake-db")

        let entry = try #require(try store.entries().first)
        _ = try store.setRequirement(.deny, for: entry, factor: yk(key))
        #expect(throws: Launcher.LaunchError.self) {
            try Launcher.prepare(project: project, files: [".env.production"], store: store,
                                 factor: .offering([se, yk(key)]), baseEnvironment: [:])
        }
    }
}
