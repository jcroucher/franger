import CryptoKit
import Foundation
import LocalAuthentication
import Security

/// Broker-owned custody of Dotenvx private keys (docs/m0/auth.md "recipient" design, dotenvx.md option b).
///
/// Each project/environment key is wrapped separately to every enrolled recipient:
/// - **Secure Enclave** (this Mac, Touch ID on every unwrap). The SE key never leaves the chip; Franger
///   keeps only its encrypted handle.
/// - **Recovery code** (offline, shown once). Only its public key is stored.
/// - FIDO2/YubiKey recipients follow once the hmac-secret spike is confirmed on hardware.
///
/// Wrapping: ephemeral P-256 ECDH to the recipient → HKDF-SHA256 (salt = ephemeral ‖ recipient public
/// keys) → AES-256-GCM, with the entry id, file and public key as associated data so a wrapped key can't
/// be swapped onto another project. Keys are never written to `.env.keys`, the `dotenvx` keychain
/// service or the environment, so upstream tools can't find them.
///
/// Storage: JSON files in Franger's data folder (0700 folder, 0600 files, atomic writes). The
/// data-protection keychain needs a signed build (M0: -34018 unsigned); the files hold only wrapped
/// material, so moving them to the keychain later changes where they live, not what protects them.
public final class KeyStore: @unchecked Sendable {
    public let directory: String
    static let wrapInfo = Data("franger/v1/key-wrap".utf8)

    public enum StoreError: Error, CustomStringConvertible {
        case notInitialised, alreadyInitialised, noEntry(String), noUsableRecipient, corrupt(String),
             secureEnclaveUnavailable, recoveryCodeInvalid, unwrapFailed, io(String)

        public var description: String {
            switch self {
            case .notInitialised: "key store not set up yet (run `frangerctl keys init`)"
            case .alreadyInitialised: "key store is already set up"
            case .noEntry(let what): "no key held for \(what)"
            case .noUsableRecipient: "none of the enrolled factors can unlock this key"
            case .corrupt(let what): "key store file is damaged: \(what)"
            case .secureEnclaveUnavailable: "this Mac has no Secure Enclave"
            case .recoveryCodeInvalid: "recovery code is not valid"
            case .unwrapFailed: "could not unlock the key (cancelled, wrong factor, or the data was altered)"
            case .io(let what): what
            }
        }
    }

    // MARK: - On-disk model

    public struct Recipient: Codable, Sendable, Hashable {
        public enum Kind: String, Codable, Sendable { case secureEnclave = "secure-enclave", recovery }
        public let kind: Kind
        public let id: String
        public let publicKey: Data          // P-256 x9.63
        public let secureEnclaveHandle: Data? // SE key's encrypted dataRepresentation (useless off this Mac)
        public let requiresBiometry: Bool
        public let createdAt: Date
    }

    struct DeviceFile: Codable { var version = 1; var recipients: [Recipient] }

    public struct Wrap: Codable, Sendable, Hashable {
        public let recipient: String
        public let ephemeral: Data // P-256 x9.63
        public let sealed: Data    // AES-GCM combined (nonce ‖ ciphertext ‖ tag)
    }

    public struct Entry: Codable, Sendable, Hashable, Identifiable {
        public var version = 1
        public let id: String          // random; part of the associated data
        public var projectPath: String // lookup hint; the key stays valid if the project moves
        public let fileName: String    // relative path of the env file within the project
        public let publicKey: String   // Dotenvx public key (compressed hex)
        public let createdAt: Date
        public var wraps: [Wrap]

        var associatedData: Data { Data("franger/v1|\(id)|\(fileName)|\(publicKey)".utf8) }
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

    public var isInitialised: Bool { FileManager.default.fileExists(atPath: directory + "/device.json") }

    public func recipients() throws -> [Recipient] {
        guard let data = FileManager.default.contents(atPath: directory + "/device.json") else { throw StoreError.notInitialised }
        guard let file = try? Self.decoder.decode(DeviceFile.self, from: data) else { throw StoreError.corrupt("device.json") }
        return file.recipients
    }

    /// Creates the Secure Enclave key and a recovery code. Returns the recovery code: show it once, never store it.
    /// `requireBiometry` is false only in tests, so they never raise a Touch ID prompt.
    public func initialise(requireBiometry: Bool = true) throws -> String {
        guard !isInitialised else { throw StoreError.alreadyInitialised }
        guard SecureEnclave.isAvailable else { throw StoreError.secureEnclaveUnavailable }
        var flags: SecAccessControlCreateFlags = [.privateKeyUsage]
        if requireBiometry { flags.insert(.biometryAny) }
        var cfError: Unmanaged<CFError>?
        guard let acl = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, flags, &cfError) else {
            throw StoreError.io("access control: \(cfError?.takeRetainedValue().localizedDescription ?? "unknown")")
        }
        let se = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: acl)
        let (code, recoveryKey) = try RecoveryCode.generate()
        let recipients = [
            Recipient(kind: .secureEnclave, id: Self.recipientID(se.publicKey), publicKey: se.publicKey.x963Representation,
                      secureEnclaveHandle: se.dataRepresentation, requiresBiometry: requireBiometry, createdAt: Date()),
            Recipient(kind: .recovery, id: Self.recipientID(recoveryKey.publicKey), publicKey: recoveryKey.publicKey.x963Representation,
                      secureEnclaveHandle: nil, requiresBiometry: false, createdAt: Date()),
        ]
        try writeAtomically(try Self.encoder.encode(DeviceFile(recipients: recipients)), to: directory + "/device.json")
        return code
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

    /// Wraps `privateKey` to every enrolled recipient and saves it. Verifies the key matches `publicKey` first.
    @discardableResult
    public func store(privateKey: SecretBytes, publicKey: String, projectPath: String, fileName: String) throws -> Entry {
        guard try Dotenvx.publicKey(for: privateKey) == publicKey else { throw StoreError.corrupt("private key does not match public key") }
        if let existing = try entry(publicKey: publicKey) { return existing }
        let id = UUID().uuidString.lowercased()
        var entry = Entry(id: id, projectPath: projectPath, fileName: fileName, publicKey: publicKey, createdAt: Date(), wraps: [])
        for r in try recipients() {
            let to = try P256.KeyAgreement.PublicKey(x963Representation: r.publicKey)
            let eph = P256.KeyAgreement.PrivateKey()
            let key = try Self.wrapKey(shared: eph.sharedSecretFromKeyAgreement(with: to), ephemeral: eph.publicKey, recipient: to)
            let sealed = try privateKey.withBytes { try AES.GCM.seal(Data($0), using: key, authenticating: entry.associatedData) }
            guard let combined = sealed.combined else { throw StoreError.io("seal failed") }
            entry.wraps.append(Wrap(recipient: r.id, ephemeral: eph.publicKey.x963Representation, sealed: combined))
        }
        try writeAtomically(try Self.encoder.encode(entry), to: directory + "/projects/\(id).json")
        return entry
    }

    // MARK: - Unwrapping

    /// How the caller proves presence. The Secure Enclave path shows `reason` in the Touch ID prompt;
    /// one LAContext can unlock several keys for the same approved action.
    public enum Factor {
        case secureEnclave(LAContext)
        case recoveryCode(String)
    }

    public func unwrap(_ entry: Entry, with factor: Factor) throws -> SecretBytes {
        let recipients = try recipients()
        let shared: (Wrap) throws -> SharedSecret
        let recipient: Recipient
        switch factor {
        case .secureEnclave(let context):
            guard let r = recipients.first(where: { $0.kind == .secureEnclave }), let handle = r.secureEnclaveHandle else {
                throw StoreError.noUsableRecipient
            }
            recipient = r
            let se: SecureEnclave.P256.KeyAgreement.PrivateKey
            do { se = try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: handle, authenticationContext: context) }
            catch { throw StoreError.unwrapFailed }
            shared = { try se.sharedSecretFromKeyAgreement(with: P256.KeyAgreement.PublicKey(x963Representation: $0.ephemeral)) }
        case .recoveryCode(let code):
            let key = try RecoveryCode.privateKey(from: code)
            guard let r = recipients.first(where: { $0.kind == .recovery && $0.publicKey == key.publicKey.x963Representation }) else {
                throw StoreError.recoveryCodeInvalid
            }
            recipient = r
            shared = { try key.sharedSecretFromKeyAgreement(with: P256.KeyAgreement.PublicKey(x963Representation: $0.ephemeral)) }
        }
        guard let wrap = entry.wraps.first(where: { $0.recipient == recipient.id }) else { throw StoreError.noUsableRecipient }
        do {
            let to = try P256.KeyAgreement.PublicKey(x963Representation: recipient.publicKey)
            let eph = try P256.KeyAgreement.PublicKey(x963Representation: wrap.ephemeral)
            let key = try Self.wrapKey(shared: shared(wrap), ephemeral: eph, recipient: to)
            let plain = try AES.GCM.open(AES.GCM.SealedBox(combined: wrap.sealed), using: key, authenticating: entry.associatedData)
            let secret = SecretBytes(plain)
            guard try Dotenvx.publicKey(for: secret) == entry.publicKey else { throw StoreError.unwrapFailed }
            return secret
        } catch let e as StoreError {
            throw e
        } catch {
            throw StoreError.unwrapFailed
        }
    }

    // MARK: - Helpers

    static func wrapKey(shared: SharedSecret, ephemeral: P256.KeyAgreement.PublicKey, recipient: P256.KeyAgreement.PublicKey) throws -> SymmetricKey {
        shared.hkdfDerivedSymmetricKey(using: CryptoKit.SHA256.self,
                                       salt: ephemeral.x963Representation + recipient.x963Representation,
                                       sharedInfo: wrapInfo, outputByteCount: 32)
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
