// M0 auth/key-storage feasibility spike.
// Probes which local key-protection mechanisms work for a given build/signing state.
// Never prints secret material. See spikes/auth/README.md.

import CryptoKit
import CryptoTokenKit
import Foundation
import LocalAuthentication
import Security

// MARK: - helpers

func line(_ ok: Bool?, _ label: String, _ detail: String = "") {
    let mark = ok == nil ? "  ?? " : (ok! ? "  OK " : "  NO ")
    print(mark + label + (detail.isEmpty ? "" : " — " + detail))
}

func describe(_ status: OSStatus) -> String {
    let msg = SecCopyErrorMessageString(status, nil) as String? ?? "unknown"
    return "OSStatus \(status) (\(msg))"
}

func laError(_ error: Error?) -> String {
    guard let error = error as NSError? else { return "" }
    return "\(error.domain) \(error.code): \(error.localizedDescription)"
}

let service = "dev.franger.m0-spike"

/// Wrap a 32-byte payload (stand-in for a dotenvx private key) to a P-256 recipient using
/// ephemeral ECDH + HKDF-SHA256 + AES-GCM. Returns (ephemeralPub, sealedBox).
func wrap(_ payload: Data, to recipient: P256.KeyAgreement.PublicKey) throws -> (Data, Data) {
    let eph = P256.KeyAgreement.PrivateKey()
    let shared = try eph.sharedSecretFromKeyAgreement(with: recipient)
    let key = shared.hkdfDerivedSymmetricKey(using: SHA256.self, salt: Data("franger-wrap-v0".utf8),
                                             sharedInfo: eph.publicKey.x963Representation, outputByteCount: 32)
    let box = try AES.GCM.seal(payload, using: key)
    return (eph.publicKey.x963Representation, box.combined!)
}

func unwrap(ephemeral: Data, sealed: Data, with secret: (P256.KeyAgreement.PublicKey) throws -> SharedSecret) throws -> Data {
    let ephPub = try P256.KeyAgreement.PublicKey(x963Representation: ephemeral)
    let shared = try secret(ephPub)
    let key = shared.hkdfDerivedSymmetricKey(using: SHA256.self, salt: Data("franger-wrap-v0".utf8),
                                             sharedInfo: ephemeral, outputByteCount: 32)
    return try AES.GCM.open(AES.GCM.SealedBox(combined: sealed), using: key)
}

// MARK: - probes

func probeLocalAuthentication() {
    print("LocalAuthentication")
    let ctx = LAContext()
    var err: NSError?
    let bio = ctx.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &err)
    let kind: String = switch ctx.biometryType {
        case .touchID: "Touch ID"
        case .faceID: "Face ID"
        case .opticID: "Optic ID"
        case .none: "none"
        @unknown default: "unknown"
    }
    line(bio, "biometrics available", bio ? kind : laError(err))
    err = nil
    let owner = LAContext().canEvaluatePolicy(.deviceOwnerAuthentication, error: &err)
    line(owner, "device-owner auth (biometrics or password)", owner ? "" : laError(err))
    err = nil
    let watch = LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometricsOrCompanion, error: &err)
    line(watch, "biometrics or companion device", watch ? "" : laError(err))
    // evaluatedPolicyDomainState changes when enrolled fingers change; useful for invalidation.
    line(ctx.domainState.biometry.stateHash != nil, "biometry domain state readable",
         "lets the broker detect fingerprint enrolment changes")
}

func probeLegacyKeychain() {
    print("File-based (legacy) login keychain")
    let account = "legacy-probe"
    let base: [CFString: Any] = [kSecClass: kSecClassGenericPassword, kSecAttrService: service, kSecAttrAccount: account]
    SecItemDelete(base as CFDictionary)
    var add = base
    add[kSecValueData] = Data((0..<32).map { _ in UInt8.random(in: 0...255) })
    let s = SecItemAdd(add as CFDictionary, nil)
    line(s == errSecSuccess, "add generic password", s == errSecSuccess ? "" : describe(s))
    var q = base
    q[kSecReturnData] = true
    var out: CFTypeRef?
    let r = SecItemCopyMatching(q as CFDictionary, &out)
    line(r == errSecSuccess && (out as? Data)?.count == 32, "read back", r == errSecSuccess ? "" : describe(r))
    SecItemDelete(base as CFDictionary)
    print("     note: any process running as this user that the item's ACL trusts can read it; the")
    print("           legacy ACL is per-app path/cdhash and is not a policy boundary for Franger.")
}

func probeDataProtectionKeychain(withACL: Bool) {
    let account = withACL ? "dp-acl-probe" : "dp-plain-probe"
    let base: [CFString: Any] = [kSecClass: kSecClassGenericPassword, kSecAttrService: service,
                                 kSecAttrAccount: account, kSecUseDataProtectionKeychain: true]
    SecItemDelete(base as CFDictionary)
    var add = base
    add[kSecValueData] = Data(count: 32)
    if withACL {
        var cfErr: Unmanaged<CFError>?
        guard let acl = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
                                                        .biometryCurrentSet, &cfErr) else {
            line(false, "create SecAccessControl", "\(cfErr!.takeRetainedValue())")
            return
        }
        add[kSecAttrAccessControl] = acl
    } else {
        add[kSecAttrAccessible] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
    }
    let s = SecItemAdd(add as CFDictionary, nil)
    let label = withACL ? "data-protection keychain item with .biometryCurrentSet ACL"
                        : "data-protection keychain item (no ACL)"
    line(s == errSecSuccess, label, s == errSecSuccess ? "" : describe(s))
    SecItemDelete(base as CFDictionary)
}

func probeSecureEnclave() {
    print("Secure Enclave (CryptoKit, key blob held by the app — no keychain entitlement needed?)")
    line(SecureEnclave.isAvailable, "SecureEnclave.isAvailable")
    guard SecureEnclave.isAvailable else { return }
    do {
        let k = try SecureEnclave.P256.KeyAgreement.PrivateKey()
        line(true, "create SE P-256 key (no ACL)", "opaque blob \(k.dataRepresentation.count) bytes")
        let restored = try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: k.dataRepresentation)
        let payload = Data((0..<32).map { _ in UInt8.random(in: 0...255) })
        let (eph, sealed) = try wrap(payload, to: restored.publicKey)
        let back = try unwrap(ephemeral: eph, sealed: sealed) { try restored.sharedSecretFromKeyAgreement(with: $0) }
        line(back == payload, "wrap/unwrap 32-byte secret via SE ECDH after blob round-trip")
    } catch {
        line(false, "SE key without ACL", "\(error)")
    }
    do {
        var cfErr: Unmanaged<CFError>?
        guard let acl = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                                                        [.privateKeyUsage, .biometryCurrentSet], &cfErr) else {
            line(false, "create SE ACL", "\(cfErr!.takeRetainedValue())"); return
        }
        _ = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: acl)
        line(true, "create SE key gated by .biometryCurrentSet", "use requires Touch ID; run `se-touch` to test")
    } catch {
        line(false, "create SE key gated by biometry", "\(error)")
    }
}

func probeTokens() {
    print("CryptoTokenKit (PIV smart cards, e.g. YubiKey PIV applet)")
    let ids = TKTokenWatcher().tokenIDs
    let external = ids.filter { !$0.hasPrefix("com.apple.setoken") }
    line(nil, "token IDs visible", ids.isEmpty ? "none" : ids.joined(separator: ", "))
    line(!external.isEmpty, "non-Secure-Enclave token present", external.isEmpty ? "plug in a YubiKey with PIV keys and re-run" : "")
    let q: [CFString: Any] = [kSecClass: kSecClassKey, kSecAttrAccessGroup: kSecAttrAccessGroupToken,
                              kSecReturnAttributes: true, kSecMatchLimit: kSecMatchLimitAll]
    var out: CFTypeRef?
    let s = SecItemCopyMatching(q as CFDictionary, &out)
    if s == errSecSuccess, let items = out as? [[String: Any]] {
        line(true, "token keys queryable from this process", "\(items.count) key(s)")
        for item in items {
            let token = item[kSecAttrTokenID as String] as? String ?? "?"
            let label = item[kSecAttrLabel as String] as? String ?? "?"
            let type = item[kSecAttrKeyType as String] as? String ?? "?"
            let bits = item[kSecAttrKeySizeInBits as String] as? Int ?? 0
            print("       - token=\(token) label=\(label) type=\(type) bits=\(bits)")
        }
    } else {
        line(s == errSecItemNotFound ? nil : false, "token keys query", describe(s))
    }
}

func printSigning() {
    print("Process")
    var code: SecCode?
    SecCodeCopySelf([], &code)
    var staticCode: SecStaticCode?
    if let code { SecCodeCopyStaticCode(code, [], &staticCode) }
    var info: CFDictionary?
    if let staticCode { SecCodeCopySigningInformation(staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &info) }
    let dict = info as? [String: Any] ?? [:]
    let team = dict[kSecCodeInfoTeamIdentifier as String] as? String
    let ident = dict[kSecCodeInfoIdentifier as String] as? String
    let ents = (dict[kSecCodeInfoEntitlementsDict as String] as? [String: Any])?.keys.sorted() ?? []
    line(nil, "signing identifier", ident ?? "unsigned/ad-hoc")
    line(nil, "team ID", team ?? "none")
    line(nil, "entitlements", ents.isEmpty ? "none" : ents.joined(separator: ", "))
}

// MARK: - interactive

func touch() async {
    let ctx = LAContext()
    ctx.localizedFallbackTitle = "" // hide "Enter Password": biometrics only
    do {
        try await ctx.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics,
                                     localizedReason: "test a Franger approval prompt (M0 spike)")
        line(true, "biometric approval succeeded")
    } catch {
        line(false, "biometric approval", laError(error))
    }
}

func seTouch() {
    do {
        var cfErr: Unmanaged<CFError>?
        guard let acl = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                                                        [.privateKeyUsage, .biometryCurrentSet], &cfErr) else {
            line(false, "create ACL", "\(cfErr!.takeRetainedValue())"); return
        }
        let k = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: acl)
        let payload = Data((0..<32).map { _ in UInt8.random(in: 0...255) })
        let (eph, sealed) = try wrap(payload, to: k.publicKey)
        line(true, "wrapped a 32-byte secret to an SE key that requires Touch ID", "now unwrapping (expect prompt)…")
        let ctx = LAContext()
        ctx.localizedReason = "unwrap a test secret (Franger M0 spike)"
        let restored = try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: k.dataRepresentation,
                                                                       authenticationContext: ctx)
        let back = try unwrap(ephemeral: eph, sealed: sealed) { try restored.sharedSecretFromKeyAgreement(with: $0) }
        line(back == payload, "unwrap after Touch ID", "secret recovered intact")
        // Second use with the same context: does LA reuse the evaluation?
        let again = try unwrap(ephemeral: eph, sealed: sealed) { try restored.sharedSecretFromKeyAgreement(with: $0) }
        line(again == payload, "second unwrap with same LAContext", "check whether a second prompt appeared")
    } catch {
        line(false, "SE Touch ID unwrap", "\(error)")
    }
}

// MARK: - main

let args = CommandLine.arguments.dropFirst()
switch args.first ?? "status" {
case "status":
    printSigning(); print()
    probeLocalAuthentication(); print()
    probeLegacyKeychain(); print()
    print("Data-protection keychain")
    probeDataProtectionKeychain(withACL: false)
    probeDataProtectionKeychain(withACL: true)
    print()
    probeSecureEnclave(); print()
    probeTokens()
case "touch":
    await touch()
case "se-touch":
    seTouch()
default:
    print("usage: auth-spike [status|touch|se-touch]")
    exit(2)
}
