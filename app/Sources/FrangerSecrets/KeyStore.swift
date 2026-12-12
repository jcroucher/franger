import CryptoKit
import Foundation
import LocalAuthentication
import Security

/// Broker-owned custody of Dotenvx private keys (docs/m0/auth.md "recipient" design, dotenvx.md option b).
///
/// Each project/environment key is wrapped to the recipient groups its policy (`Requirement`) allows,
/// plus the recovery code:
/// - **Secure Enclave** (this Mac, Touch ID on every unwrap). The SE key never leaves the chip; Franger
///   keeps only its encrypted handle.
/// - **YubiKey** (FIDO2 hmac-secret, a touch on every unwrap; see `FIDO`). Several can be enrolled (backup keys).
/// - **Recovery code** (offline, shown once). Only its public key is stored.
///
/// Wrapping: ephemeral P-256 ECDH to each recipient in a group → HKDF-SHA256 (salt = ephemeral ‖ recipient
/// public keys) → AES-256-GCM, with the entry id, file and public key as associated data so a wrapped key
/// can't be swapped onto another project. A group of two ("Touch ID and YubiKey") derives one key from
/// both shared secrets, so both factors are needed. Keys are never written to `.env.keys`, the `dotenvx`
/// keychain service or the environment, so upstream tools can't find them.
///
/// Integrity: the recipient list is authenticated with an HMAC under a random **store key**, itself wrapped
/// to every recipient. Anything that changes recipients or wraps a new key first opens the store key with
/// an enrolled factor and checks the MAC, so a recipient quietly added to `device.json` is refused rather
/// than silently receiving every future key. (Wholesale replacement of the folder by same-user malware is
/// out of reach without a signed build and keychain access groups; see docs/m3.)
///
/// Storage: JSON files in Franger's data folder (0700 folder, 0600 files, atomic writes). The
/// data-protection keychain needs a signed build (M0: -34018 unsigned); the files hold only wrapped
/// material, so moving them to the keychain later changes where they live, not what protects them.
public final class KeyStore: @unchecked Sendable {
    public let directory: String
    static let wrapInfo = Data("franger/v1/key-wrap".utf8)
    static let groupWrapInfo = Data("franger/v1/key-wrap-all".utf8)
    static let storeKeyAAD = Data("franger/v1|store-key".utf8)

    public enum StoreError: Error, CustomStringConvertible {
        case notInitialised, alreadyInitialised, noEntry(String), noUsableRecipient, corrupt(String),
             secureEnclaveUnavailable, recoveryCodeInvalid, unwrapFailed, io(String),
             tampered(String), requirementUnavailable(String), notAllowed(String), incomplete([String])

        public var description: String {
            switch self {
            case .notInitialised: "key store not set up yet (run `frangerctl keys init`)"
            case .alreadyInitialised: "key store is already set up"
            case .noEntry(let what): "no key held for \(what)"
            case .noUsableRecipient: "none of the offered factors can unlock this key"
            case .corrupt(let what): "key store file is damaged: \(what)"
            case .secureEnclaveUnavailable: "this Mac has no Secure Enclave"
            case .recoveryCodeInvalid: "recovery code is not valid"
            case .unwrapFailed: "could not unlock the key (cancelled, wrong factor, or the data was altered)"
            case .io(let what): what
            case .tampered(let what): "key store integrity check failed: \(what). Nothing was changed."
            case .requirementUnavailable(let what): what
            case .notAllowed(let what): what
            case .incomplete(let files): "these keys could not be opened with the factors offered: \(files.joined(separator: ", "))"
            }
        }
    }

    // MARK: - On-disk model

    public struct Recipient: Codable, Sendable, Hashable, Identifiable {
        public enum Kind: String, Codable, Sendable { case secureEnclave = "secure-enclave", recovery, fido2 }
        public let kind: Kind
        public let id: String
        public let publicKey: Data          // P-256 x9.63 key-agreement key
        public let secureEnclaveHandle: Data? // SE key's encrypted dataRepresentation (useless off this Mac)
        public let requiresBiometry: Bool
        public let createdAt: Date
        public var fido: FIDO.Credential? = nil
        public var name: String? = nil

        public var label: String {
            switch kind {
            case .secureEnclave: requiresBiometry ? "Touch ID (Secure Enclave)" : "Secure Enclave (no Touch ID — test key)"
            case .recovery: "Recovery code"
            case .fido2: "YubiKey “\(name ?? id)”" + (fido?.requireUV == true ? " with PIN" : "")
            }
        }
    }

    struct DeviceFile: Codable {
        var version = 2
        var recipients: [Recipient]
        var storeKeyWraps: [Wrap]? = nil
        var mac: Data? = nil
    }

    public struct Wrap: Codable, Sendable, Hashable {
        public let recipient: String // one recipient id, or several joined with "+" (all required)
        public let ephemeral: Data   // P-256 x9.63
        public let sealed: Data      // AES-GCM combined (nonce ‖ ciphertext ‖ tag)
        public var recipientIDs: [String] { recipient.split(separator: "+").map(String.init) }
    }

    public struct Entry: Codable, Sendable, Hashable, Identifiable {
        public var version = 1
        public let id: String          // random; part of the associated data
        public var projectPath: String // lookup hint; the key stays valid if the project moves
        public let fileName: String    // relative path of the env file within the project
        public let publicKey: String   // Dotenvx public key (compressed hex)
        public let createdAt: Date
        public var wraps: [Wrap]
        /// nil: stored before policies existed (wrapped to Touch ID and recovery, i.e. `.touchID`).
        public var requirement: Requirement? = nil

        public var effectiveRequirement: Requirement { requirement ?? .touchID }
        /// Authenticated with every wrap. Since M3 it includes the policy and project, so editing either field
        /// in the JSON makes the wraps fail to open instead of weakening the policy (e.g. before a rewrap).
        /// Entries from before policies existed (requirement nil) keep the M2 form; setting a requirement
        /// on one re-wraps it. Dropping the requirement from a newer entry changes the data, so that fails too.
        var associatedData: Data {
            guard let requirement else { return Data("franger/v1|\(id)|\(fileName)|\(publicKey)".utf8) }
            return Data("franger/v2|\(id)|\(fileName)|\(publicKey)|\(requirement.rawValue)|\(projectPath)".utf8)
        }
    }

    // MARK: - Setup

    public static var defaultDirectory: String {
        if let d = ProcessInfo.processInfo.environment["FRANGER_DATA_DIR"], !d.isEmpty { return d + "/keys" }
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        return base.appendingPathComponent("Franger/keys").path
    }

    public init(directory: String = KeyStore.defaultDirectory) throws {
        self.directory = directory
        try Self.makePrivateDirectory(directory)
        try Self.makePrivateDirectory(directory + "/projects")
    }

    /// Entries in an existing store, read without creating anything; empty if there is no store yet.
    public static func heldEntries(directory: String = KeyStore.defaultDirectory) -> [Entry] {
        guard FileManager.default.fileExists(atPath: directory + "/device.json") else { return [] }
        return (try? KeyStore(directory: directory).entries()) ?? []
    }

    /// Recipients of an existing store, read without creating anything (for status displays).
    public static func enrolledRecipients(directory: String = KeyStore.defaultDirectory) -> [Recipient] {
        guard FileManager.default.fileExists(atPath: directory + "/device.json") else { return [] }
        return (try? KeyStore(directory: directory).recipients()) ?? []
    }

    public var isInitialised: Bool { FileManager.default.fileExists(atPath: directory + "/device.json") }

    func readDevice() throws -> DeviceFile {
        guard let data = FileManager.default.contents(atPath: directory + "/device.json") else { throw StoreError.notInitialised }
        guard let file = try? Self.decoder.decode(DeviceFile.self, from: data) else { throw StoreError.corrupt("device.json") }
        return file
    }

    /// Unauthenticated read, for display and for opening keys (where every wrap is itself authenticated).
    public func recipients() throws -> [Recipient] { try readDevice().recipients }

    /// Creates the Secure Enclave key and a recovery code. Returns the recovery code: show it once, never store it.
    /// `requireBiometry` is false only in tests, so they never raise a Touch ID prompt.
    public func initialise(requireBiometry: Bool = true) throws -> String {
        guard !isInitialised else { throw StoreError.alreadyInitialised }
        guard SecureEnclave.isAvailable else { throw StoreError.secureEnclaveUnavailable }
        let se = try Self.makeSecureEnclaveKey(requireBiometry: requireBiometry)
        let (code, recoveryKey) = try RecoveryCode.generate()
        let recipients = [
            Recipient(kind: .secureEnclave, id: Self.recipientID(se.publicKey), publicKey: se.publicKey.x963Representation,
                      secureEnclaveHandle: se.dataRepresentation, requiresBiometry: requireBiometry, createdAt: Date()),
            Self.recoveryRecipient(recoveryKey),
        ]
        try saveDevice(recipients: recipients, storeKey: SymmetricKey(size: .bits256))
        return code
    }

    static func makeSecureEnclaveKey(requireBiometry: Bool) throws -> SecureEnclave.P256.KeyAgreement.PrivateKey {
        var flags: SecAccessControlCreateFlags = [.privateKeyUsage]
        if requireBiometry { flags.insert(.biometryAny) }
        var cfError: Unmanaged<CFError>?
        guard let acl = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, flags, &cfError) else {
            throw StoreError.io("access control: \(cfError?.takeRetainedValue().localizedDescription ?? "unknown")")
        }
        return try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: acl)
    }

    static func recoveryRecipient(_ key: P256.KeyAgreement.PrivateKey) -> Recipient {
        Recipient(kind: .recovery, id: recipientID(key.publicKey), publicKey: key.publicKey.x963Representation,
                  secureEnclaveHandle: nil, requiresBiometry: false, createdAt: Date())
    }

    // MARK: - Store key and integrity

    /// Opens the store key with `factor` and checks the recipient list's MAC.
    func verifiedDevice(_ factor: Factor, excluding: Set<String> = []) throws -> (recipients: [Recipient], storeKey: SymmetricKey) {
        let file = try readDevice()
        // Unauthenticated (M2-format) stores are refused, not upgraded: the recipient list and the wrap labels
        // in such a file can't be told apart from a forgery. M2 stores only ever existed in test folders.
        guard let wraps = file.storeKeyWraps, let mac = file.mac else {
            throw StoreError.tampered("the recipient list is not authenticated (a store from an older development build: set it up again)")
        }
        let raw = try open(wraps, aad: Self.storeKeyAAD, with: factor, recipients: file.recipients, excluding: excluding)
        let key = SymmetricKey(data: raw)
        guard HMAC<CryptoKit.SHA256>.isValidAuthenticationCode(mac, authenticating: try Self.macInput(file.recipients), using: key) else {
            throw StoreError.tampered("device.json was changed outside Franger")
        }
        return (file.recipients, key)
    }

    func saveDevice(recipients: [Recipient], storeKey: SymmetricKey) throws {
        let raw = storeKey.withUnsafeBytes { Data($0) }
        let wraps = try recipients.map { try Self.seal(raw, to: [$0], aad: Self.storeKeyAAD) }
        let mac = Data(HMAC<CryptoKit.SHA256>.authenticationCode(for: try Self.macInput(recipients), using: storeKey))
        try writeAtomically(try Self.encoder.encode(DeviceFile(recipients: recipients, storeKeyWraps: wraps, mac: mac)),
                            to: directory + "/device.json")
    }

    static func macInput(_ recipients: [Recipient]) throws -> Data {
        Data("franger/v1/recipients\n".utf8) + (try encoder.encode(recipients))
    }

    // MARK: - Entries

    public func entries() throws -> [Entry] {
        let dir = directory + "/projects"
        let names = (try? FileManager.default.contentsOfDirectory(atPath: dir)) ?? []
        return try names.filter { $0.hasSuffix(".json") }.sorted().map { name in
            guard let data = FileManager.default.contents(atPath: dir + "/" + name),
                  let e = try? Self.decoder.decode(Entry.self, from: data) else { throw StoreError.corrupt(name) }
            return e
        }
    }

    public func entry(projectPath: String, fileName: String) throws -> Entry? {
        try entries().first { $0.projectPath == projectPath && $0.fileName == fileName }
    }

    public func entry(publicKey: String) throws -> Entry? {
        try entries().first { $0.publicKey == publicKey }
    }

    /// Wraps `privateKey` under `requirement` (plus recovery) and saves it. `factor` must open the store key,
    /// which proves the recipient list is the one Franger wrote. Verifies the key matches `publicKey` first.
    @discardableResult
    public func store(privateKey: SecretBytes, publicKey: String, projectPath: String, fileName: String,
                      requirement: Requirement = .touchID, factor: Factor) throws -> Entry {
        guard try Dotenvx.publicKey(for: privateKey) == publicKey else { throw StoreError.corrupt("private key does not match public key") }
        if let existing = try entry(publicKey: publicKey) { return existing }
        let (recipients, _) = try verifiedDevice(factor)
        var entry = Entry(id: UUID().uuidString.lowercased(), projectPath: projectPath, fileName: fileName,
                          publicKey: publicKey, createdAt: Date(), wraps: [], requirement: requirement)
        entry.wraps = try privateKey.withBytes { try Self.wraps(Data($0), for: requirement, recipients: recipients, aad: entry.associatedData) }
        try write(entry)
        return entry
    }

    static func wraps(_ plain: Data, for requirement: Requirement, recipients: [Recipient], aad: Data) throws -> [Wrap] {
        let groups = try requirement.groups(recipients) + recipients.filter { $0.kind == .recovery }.map { [$0] }
        return try groups.map { try seal(plain, to: $0, aad: aad) }
    }

    /// Deletes an entry. Only for a key that was never written into an env file.
    func discard(_ entry: Entry) { unlink(directory + "/projects/\(entry.id).json") }

    func write(_ entry: Entry) throws {
        try writeAtomically(try Self.encoder.encode(entry), to: directory + "/projects/\(entry.id).json")
    }

    // MARK: - Policy, enrolment, revocation

    /// Re-wraps one key under a new policy. Opening it needs the factors of its *current* policy.
    @discardableResult
    public func setRequirement(_ requirement: Requirement, for entry: Entry, factor: Factor) throws -> Entry {
        let (recipients, _) = try verifiedDevice(factor)
        let key = try unwrap(entry, with: factor)
        var updated = entry
        updated.requirement = requirement
        updated.wraps = try key.withBytes { try Self.wraps(Data($0), for: requirement, recipients: recipients, aad: updated.associatedData) }
        try write(updated)
        return updated
    }

    public struct RewrapReport: Sendable {
        public var updated: [String] = []
        public var needsOtherFactor: [String] = [] // entries the offered factors couldn't open
    }

    /// Brings every entry's wraps up to date with the enrolled recipients (after enrolling a key).
    /// Only adds or refreshes wraps for keys the offered factors can open; never removes access.
    @discardableResult
    public func rewrapAll(factor: Factor) throws -> RewrapReport {
        let (recipients, _) = try verifiedDevice(factor)
        var report = RewrapReport()
        for e in try entries() {
            let label = (e.projectPath as NSString).lastPathComponent + "/" + e.fileName
            guard let key = try? unwrap(e, with: factor) else { report.needsOtherFactor.append(label); continue }
            var updated = e
            updated.wraps = try key.withBytes { try Self.wraps(Data($0), for: e.effectiveRequirement, recipients: recipients, aad: e.associatedData) }
            if Set(updated.wraps.map(\.recipient)) != Set(e.wraps.map(\.recipient)) {
                try write(updated)
                report.updated.append(label)
            }
        }
        return report
    }

    /// Enrols a YubiKey (two touches: create the credential, then derive its recipient key). Needs an
    /// existing factor (PLAN §5.1: enrolling a key is a privileged change). Existing entries are re-wrapped
    /// where `factor` can open them; see the returned report for the rest.
    public func enrollYubiKey(authenticator: FIDOAuthenticator, name: String, requireUV: Bool = false, pin: String? = nil,
                              factor: Factor) throws -> (Recipient, RewrapReport) {
        var (recipients, storeKey) = try verifiedDevice(factor)
        let cleanName = String(name.filter { !$0.isNewline }.prefix(40))
        var userID = [UInt8](repeating: 0, count: 32)
        _ = SecRandomCopyBytes(kSecRandomDefault, userID.count, &userID)
        let made = try authenticator.makeCredential(rpID: FIDO.rpID, clientDataHash: FIDO.challenge("enrol \(cleanName)"),
                                                    userID: Data(userID), userName: "franger-\(cleanName)", requireUV: requireUV, pin: pin)
        guard !recipients.contains(where: { $0.fido?.credentialID == made.credentialID }) else {
            throw StoreError.notAllowed("this YubiKey credential is already enrolled")
        }
        let cred = FIDO.Credential(rpID: FIDO.rpID, credentialID: made.credentialID, publicKey: made.publicKey, requireUV: requireUV)
        let challenge = FIDO.challenge("finish enrolling \(cleanName)")
        let a = try authenticator.getAssertion(rpID: cred.rpID, clientDataHash: challenge, allow: [cred.credentialID],
                                               hmacSalt: FIDO.hmacSalt, requireUV: requireUV, pin: pin)
        try FIDO.verify(a, credential: cred, clientDataHash: challenge)
        let key = try FIDO.recipientKey(hmacSecret: a.hmacSecret, credentialID: cred.credentialID)
        let r = Recipient(kind: .fido2, id: Self.recipientID(key.publicKey), publicKey: key.publicKey.x963Representation,
                          secureEnclaveHandle: nil, requiresBiometry: false, createdAt: Date(), fido: cred, name: cleanName)
        recipients.append(r)
        try saveDevice(recipients: recipients, storeKey: storeKey)
        return (r, try rewrapAll(factor: factor))
    }

    /// Removes a YubiKey: drops it from the recipient list and deletes every wrap that includes it.
    /// `factor` must open the store with a *different* recipient. Copies of the key store made before
    /// revocation still hold the old wraps: rotate the secrets if the key was lost or stolen.
    public func revoke(recipientID: String, factor: Factor) throws -> [String] {
        let (recipients, storeKey) = try verifiedDevice(factor, excluding: [recipientID])
        guard let target = recipients.first(where: { $0.id == recipientID }) else { throw StoreError.noEntry("recipient \(recipientID)") }
        guard target.kind == .fido2 else {
            throw StoreError.notAllowed("only YubiKeys can be revoked; use `keys rotate-recovery-code` for the recovery code")
        }
        var lockedOut: [String] = []
        for var e in try entries() {
            let before = e.wraps.count
            e.wraps.removeAll { $0.recipientIDs.contains(recipientID) }
            guard e.wraps.count != before else { continue }
            if e.wraps.allSatisfy({ $0.recipientIDs.allSatisfy { id in recipients.first { $0.id == id }?.kind == .recovery } }) {
                lockedOut.append((e.projectPath as NSString).lastPathComponent + "/" + e.fileName)
            }
            try write(e)
        }
        try saveDevice(recipients: recipients.filter { $0.id != recipientID }, storeKey: storeKey)
        return lockedOut
    }

    /// Step 1 of replacing the recovery code: adds a new code alongside the old one, which keeps working.
    /// Every key must open with `factor` first, so nothing is left behind. Show the returned code, then call
    /// `finishRecoveryRotation(confirming:)` with it typed back: a crash or a lost screen at any point before
    /// that leaves the old code working.
    public func beginRecoveryRotation(factor: Factor) throws -> String {
        let (recipients, storeKey) = try verifiedDevice(factor)
        var opened: [(Entry, SecretBytes)] = []
        var failed: [String] = []
        for e in try entries() {
            if let k = try? unwrap(e, with: factor) { opened.append((e, k)) } else { failed.append(e.fileName) }
        }
        guard failed.isEmpty else { throw StoreError.incomplete(failed) }
        let (code, key) = try RecoveryCode.generate()
        let new = Self.recoveryRecipient(key)
        for (e, k) in opened { // new wraps first, so the new code opens everything once it is listed
            var u = e
            u.wraps.append(try k.withBytes { try Self.seal(Data($0), to: [new], aad: e.associatedData) })
            try write(u)
        }
        try saveDevice(recipients: recipients + [new], storeKey: storeKey)
        return code
    }

    /// Step 2: proves the new code was recorded (it must open the store), then retires every other recovery code.
    public func finishRecoveryRotation(confirming code: String) throws {
        let (recipients, storeKey) = try verifiedDevice(.recoveryCode(code))
        let key = try RecoveryCode.privateKey(from: code)
        // Only the newest code (added last by beginRecoveryRotation) confirms; the old code must not retire the new one.
        guard let keep = recipients.last(where: { $0.kind == .recovery }), keep.publicKey == key.publicKey.x963Representation else {
            throw StoreError.recoveryCodeInvalid
        }
        let retired = Set(recipients.filter { $0.kind == .recovery && $0.id != keep.id }.map(\.id))
        guard !retired.isEmpty else { return }
        for var e in try entries() where e.wraps.contains(where: { $0.recipientIDs.contains(where: retired.contains) }) {
            guard e.wraps.contains(where: { $0.recipient == keep.id }) else { continue } // never strand a key
            e.wraps.removeAll { $0.recipientIDs.contains(where: retired.contains) }
            try write(e)
        }
        try saveDevice(recipients: recipients.filter { !retired.contains($0.id) }, storeKey: storeKey)
    }

    /// True while an old recovery code is still accepted because a rotation wasn't confirmed.
    public func recoveryRotationPending() throws -> Bool {
        try recipients().filter { $0.kind == .recovery }.count > 1
    }

    // MARK: - Unwrapping

    /// How the caller proves presence. The Secure Enclave path shows the context's reason in the Touch ID
    /// prompt; one LAContext can unlock several keys for the same approved action. `.offering` offers
    /// several factors at once: each is used only when a wrap needs it (a YubiKey is touched only for
    /// keys whose policy requires it).
    public indirect enum Factor {
        case secureEnclave(LAContext)
        case recoveryCode(String)
        case yubiKey(YubiKeyFactor)
        case offering([Factor])

        public var usesRecoveryCode: Bool {
            switch self {
            case .recoveryCode: true
            case .offering(let all): all.contains { $0.usesRecoveryCode }
            default: false
            }
        }
    }

    public func unwrap(_ entry: Entry, with factor: Factor) throws -> SecretBytes {
        let plain = try open(entry.wraps, aad: entry.associatedData, with: factor, recipients: try recipients())
        let secret = SecretBytes(plain)
        guard try Dotenvx.publicKey(for: secret) == entry.publicKey else { throw StoreError.unwrapFailed }
        return secret
    }

    /// Tries each wrap whose whole recipient group the factor can satisfy, cheapest first
    /// (no YubiKey touch if Touch ID alone will do).
    func open(_ wraps: [Wrap], aad: Data, with factor: Factor, recipients: [Recipient], excluding: Set<String> = []) throws -> Data {
        let offer = try Offer(factor, recipients: recipients)
        let byID = Dictionary(recipients.map { ($0.id, $0) }, uniquingKeysWith: { a, _ in a })
        let candidates: [(Wrap, [Recipient])] = wraps.compactMap { w in
            let group = w.recipientIDs.compactMap { byID[$0] }
            guard group.count == w.recipientIDs.count, !group.isEmpty,
                  group.allSatisfy({ offer.covers($0) && !excluding.contains($0.id) }) else { return nil }
            return (w, group)
        }.sorted { a, b in
            let fa = a.1.contains { $0.kind == .fido2 }, fb = b.1.contains { $0.kind == .fido2 }
            return fa != fb ? !fa : a.1.count < b.1.count
        }
        var lastError: Error = StoreError.noUsableRecipient
        for (w, group) in candidates {
            do {
                let eph = try P256.KeyAgreement.PublicKey(x963Representation: w.ephemeral)
                let shared = try group.map { try offer.agree($0, eph) }
                let key = try Self.kek(shared: shared, ephemeral: eph, group: group)
                return try AES.GCM.open(AES.GCM.SealedBox(combined: w.sealed), using: key, authenticating: aad)
            } catch let e as FIDO.FIDOError {
                lastError = e
            } catch {
                lastError = StoreError.unwrapFailed
            }
        }
        throw lastError
    }

    /// The factors on offer, resolved lazily and at most once each.
    final class Offer {
        private var agreeFns: [String: (P256.KeyAgreement.PublicKey) throws -> SharedSecret] = [:]

        init(_ factor: Factor, recipients: [Recipient]) throws {
            try add(factor, recipients)
        }

        func covers(_ r: Recipient) -> Bool { agreeFns[r.id] != nil }
        func agree(_ r: Recipient, _ eph: P256.KeyAgreement.PublicKey) throws -> SharedSecret { try agreeFns[r.id]!(eph) }

        private func add(_ factor: Factor, _ recipients: [Recipient]) throws {
            switch factor {
            case .offering(let all):
                for f in all { try add(f, recipients) }
            case .secureEnclave(let context):
                for r in recipients where r.kind == .secureEnclave {
                    guard let handle = r.secureEnclaveHandle else { continue }
                    var cached: Result<SecureEnclave.P256.KeyAgreement.PrivateKey, Error>?
                    agreeFns[r.id] = { eph in
                        if cached == nil {
                            cached = Result { try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: handle, authenticationContext: context) }
                        }
                        return try cached!.get().sharedSecretFromKeyAgreement(with: eph)
                    }
                }
            case .recoveryCode(let code):
                let key = try RecoveryCode.privateKey(from: code)
                guard let r = recipients.first(where: { $0.kind == .recovery && $0.publicKey == key.publicKey.x963Representation }) else {
                    throw StoreError.recoveryCodeInvalid
                }
                agreeFns[r.id] = { try key.sharedSecretFromKeyAgreement(with: $0) }
            case .yubiKey(let yk):
                let keys = recipients.filter { $0.kind == .fido2 }
                for r in keys {
                    agreeFns[r.id] = { try yk.key(for: r, among: keys).sharedSecretFromKeyAgreement(with: $0) }
                }
            }
        }
    }

    // MARK: - Helpers

    static func seal(_ plain: Data, to group: [Recipient], aad: Data) throws -> Wrap {
        let eph = P256.KeyAgreement.PrivateKey()
        let shared = try group.map { try eph.sharedSecretFromKeyAgreement(with: P256.KeyAgreement.PublicKey(x963Representation: $0.publicKey)) }
        let key = try kek(shared: shared, ephemeral: eph.publicKey, group: group)
        guard let combined = try AES.GCM.seal(plain, using: key, authenticating: aad).combined else { throw StoreError.io("seal failed") }
        return Wrap(recipient: group.map(\.id).joined(separator: "+"), ephemeral: eph.publicKey.x963Representation, sealed: combined)
    }

    /// One recipient: HKDF over the shared secret (the M2 format, unchanged). Several: HKDF over all the
    /// shared secrets concatenated, so every factor in the group is needed.
    static func kek(shared: [SharedSecret], ephemeral: P256.KeyAgreement.PublicKey, group: [Recipient]) throws -> SymmetricKey {
        let salt = group.reduce(ephemeral.x963Representation) { $0 + $1.publicKey }
        if shared.count == 1 {
            return shared[0].hkdfDerivedSymmetricKey(using: CryptoKit.SHA256.self, salt: salt, sharedInfo: wrapInfo, outputByteCount: 32)
        }
        var ikm = Data()
        for s in shared { s.withUnsafeBytes { ikm.append(contentsOf: $0) } }
        defer { ikm.resetBytes(in: 0..<ikm.count) }
        return HKDF<CryptoKit.SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: ikm), salt: salt, info: groupWrapInfo, outputByteCount: 32)
    }

    static func recipientID(_ key: P256.KeyAgreement.PublicKey) -> String {
        CryptoKit.SHA256.hash(data: key.x963Representation).prefix(8).map { String(format: "%02x", $0) }.joined()
    }

    static let encoder: JSONEncoder = {
        let e = JSONEncoder()
        e.outputFormatting = [.prettyPrinted, .sortedKeys]
        e.dateEncodingStrategy = .iso8601
        return e
    }()

    static let decoder: JSONDecoder = {
        let d = JSONDecoder()
        d.dateDecodingStrategy = .iso8601
        return d
    }()

    static func makePrivateDirectory(_ path: String) throws {
        let fm = FileManager.default
        var isDir: ObjCBool = false
        if fm.fileExists(atPath: path, isDirectory: &isDir) {
            let attrs = try fm.attributesOfItem(atPath: path)
            guard isDir.boolValue, attrs[.type] as? FileAttributeType == .typeDirectory else {
                throw StoreError.io("\(path) is not a folder")
            }
            guard (attrs[.ownerAccountID] as? NSNumber)?.uint32Value == getuid() else { throw StoreError.io("\(path) is owned by another user") }
        } else {
            try fm.createDirectory(atPath: path, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        }
        try fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: path)
    }

    func writeAtomically(_ data: Data, to path: String) throws {
        try AtomicFile.write(data, to: path, mode: 0o600)
    }
}

/// Offline recovery code: 160 random bits as 32 Crockford base32 characters in groups of four.
/// The code is high-entropy, so a fast KDF is enough; it deterministically yields a P-256 key.
public enum RecoveryCode {
    static let alphabet = Array("0123456789ABCDEFGHJKMNPQRSTVWXYZ")

    public static func generate() throws -> (code: String, key: P256.KeyAgreement.PrivateKey) {
        var bytes = [UInt8](repeating: 0, count: 20)
        guard SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes) == errSecSuccess else { throw KeyStore.StoreError.io("no randomness") }
        defer { memset_s(&bytes, bytes.count, 0, bytes.count) }
        let code = encode(bytes)
        return (code, try privateKey(from: code))
    }

    static func encode(_ bytes: [UInt8]) -> String {
        var bits = 0, value = 0
        var chars: [Character] = []
        for b in bytes {
            value = (value << 8) | Int(b); bits += 8
            while bits >= 5 { chars.append(alphabet[(value >> (bits - 5)) & 31]); bits -= 5 }
            value &= (1 << bits) - 1
        }
        return stride(from: 0, to: chars.count, by: 4).map { String(chars[$0..<min($0 + 4, chars.count)]) }.joined(separator: "-")
    }

    /// Accepts any case, spaces or dashes, and the usual look-alikes (O→0, I/L→1).
    static func decode(_ code: String) -> [UInt8]? {
        let cleaned = code.uppercased().filter { !" -\t\n".contains($0) }
            .map { $0 == "O" ? "0" : ($0 == "I" || $0 == "L") ? "1" : $0 }
        guard cleaned.count == 32 else { return nil }
        var bits = 0, value = 0
        var out: [UInt8] = []
        for c in cleaned {
            guard let i = alphabet.firstIndex(of: c) else { return nil }
            value = (value << 5) | i; bits += 5
            if bits >= 8 { out.append(UInt8((value >> (bits - 8)) & 0xFF)); bits -= 8 }
            value &= (1 << bits) - 1
        }
        return out.count == 20 ? out : nil
    }

    public static func privateKey(from code: String) throws -> P256.KeyAgreement.PrivateKey {
        guard var bytes = decode(code) else { throw KeyStore.StoreError.recoveryCodeInvalid }
        defer { memset_s(&bytes, bytes.count, 0, bytes.count) }
        for counter in 0..<16 { // a derived scalar is out of range with negligible probability
            let k = HKDF<CryptoKit.SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: bytes), salt: Data("franger/v1/recovery".utf8),
                                                     info: Data([UInt8(counter)]), outputByteCount: 32)
            if let key = k.withUnsafeBytes({ try? P256.KeyAgreement.PrivateKey(rawRepresentation: Data($0)) }) { return key }
        }
        throw KeyStore.StoreError.recoveryCodeInvalid
    }
}

/// Write-then-rename in the same folder, so a crash leaves either the old file or the new one, never half.
public enum AtomicFile {
    public static func write(_ data: Data, to path: String, mode: mode_t) throws {
        let dir = (path as NSString).deletingLastPathComponent
        let tmp = dir + "/.franger-tmp-\(UUID().uuidString)"
        let fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode)
        guard fd >= 0 else { throw KeyStore.StoreError.io("cannot create temporary file in \(dir): \(String(cString: strerror(errno)))") }
        var ok = fchmod(fd, mode) == 0
        if ok {
            ok = data.withUnsafeBytes { p -> Bool in
                var off = 0
                while off < p.count {
                    let n = Darwin.write(fd, p.baseAddress! + off, p.count - off)
                    if n <= 0 { return false }
                    off += n
                }
                return true
            }
        }
        ok = ok && (fcntl(fd, F_FULLFSYNC) != -1 || fsync(fd) == 0)
        close(fd)
        guard ok, rename(tmp, path) == 0 else {
            unlink(tmp)
            throw KeyStore.StoreError.io("could not write \(path)")
        }
    }
}
