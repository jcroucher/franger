import CryptoKit
import Foundation
import FrangerCore
import LocalAuthentication
import Security

/// SSH keys made in this Mac's Secure Enclave (docs/ssh/plan.md phase 5). The private key never exists outside the
/// Enclave: Franger stores only its encrypted handle (`dataRepresentation`), which works on this Mac alone, plus
/// the public key and settings, in a 600 file. Losing the Mac or the file loses the key: keep a spare key.
///
/// Two kinds of protection, chosen when the key is made and fixed afterwards:
/// - `.touchIDEveryUse` (the default): the Enclave itself requires Touch ID or the login password for every
///   signature. Nothing in software can skip it, even with the handle file; approval windows can't apply.
/// - `.frangerApproval`: the Enclave signs whenever the Mac is unlocked; Franger's policy decides, and asks with
///   Touch ID or the password (so windows work). LIMITATION: the handle is in a file, and the Enclave will use it
///   for any process running as the user on this Mac. Malware running as you that reads the file can sign here
///   without asking (it still can't copy the key off the Mac). Fix planned for the signed release (M5): keep
///   handles in the data-protection keychain under Franger's access group, so only Franger can use them.
public final class SecureEnclaveProvider: KeyProvider, @unchecked Sendable {
    public let name = "Secure Enclave"
    public let path: String
    private let lock = NSLock()

    public enum Protection: String, Codable, Sendable, CaseIterable {
        case touchIDEveryUse = "Touch ID or password for every use (enforced by the Secure Enclave)"
        case frangerApproval = "Franger asks before use (approval windows allowed; weaker, see below)"
    }

    public struct StoredKey: Codable, Sendable, Identifiable {
        public let id: String
        public var name: String
        public let handle: Data          // Secure Enclave dataRepresentation: useless off this Mac
        public let publicKey: Data       // x9.63
        public let protection: Protection
        public let created: Date
    }

    public init(path: String = HistoryStore.defaultDirectory + "/agent/secure-enclave-keys.json") { self.path = path }

    public static var isAvailable: Bool { SecureEnclave.isAvailable }

    public func stored() -> [StoredKey] {
        lock.withLock {
            guard let data = SSHRemediation.readNoFollow(path, limit: 1 << 20) else { return [] }
            return (try? JSONDecoder().decode([StoredKey].self, from: Data(data))) ?? []
        }
    }

    public func identities() -> [AgentIdentity] { stored().map(identity) }

    public func identity(_ k: StoredKey) -> AgentIdentity {
        AgentIdentity(id: k.id, blob: SSHEncoding.p256PublicKey(x963: Array(k.publicKey)), comment: k.name, provider: name)
    }

    /// Makes a new key in the Secure Enclave. No prompt: the Enclave asks only when the key is used.
    @discardableResult
    public func create(name: String, protection: Protection) throws -> StoredKey {
        guard SecureEnclave.isAvailable else { throw AgentError("This Mac has no Secure Enclave.") }
        let clean = SSHInventory.display(name.trimmingCharacters(in: .whitespacesAndNewlines), limit: 80).replacingOccurrences(of: " ", with: "-")
        guard !clean.isEmpty else { throw AgentError("Give the key a name.") }
        var flags: SecAccessControlCreateFlags = [.privateKeyUsage]
        if protection == .touchIDEveryUse { flags.insert(.userPresence) }
        var error: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, flags, &error) else {
            throw AgentError("Couldn't set the key's protection.")
        }
        let key = try SecureEnclave.P256.Signing.PrivateKey(accessControl: access)
        let new = StoredKey(id: UUID().uuidString, name: clean, handle: key.dataRepresentation,
                               publicKey: key.publicKey.x963Representation, protection: protection, created: Date())
        try save(stored() + [new])
        return new
    }

    public func rename(_ id: String, to name: String) throws {
        var all = stored()
        guard let i = all.firstIndex(where: { $0.id == id }) else { throw AgentError("This key is no longer available.") }
        let clean = SSHInventory.display(name, limit: 80).trimmingCharacters(in: .whitespacesAndNewlines)
        guard !clean.isEmpty else { throw AgentError("Give the key a name.") }
        all[i].name = clean
        try save(all)
    }

    /// Forgets the key. The Enclave keeps nothing, so this destroys it: servers that trust only it lose access.
    public func delete(_ id: String) throws { try save(stored().filter { $0.id != id }) }

    public func sign(_ identity: AgentIdentity, data: [UInt8], flags: UInt32, approval: ApprovalContext?) throws -> [UInt8] {
        guard let k = stored().first(where: { $0.id == identity.id }) else { throw AgentError("The key is gone.") }
        let context = (approval as? LAApproval)?.context
        let key = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: k.handle, authenticationContext: context)
        let signature = try key.signature(for: data)
        return SSHEncoding.p256Signature(raw: Array(signature.rawRepresentation))
    }

    func save(_ keys: [StoredKey]) throws {
        try lock.withLock {
            let dir = (path as NSString).deletingLastPathComponent
            try FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            let data = try JSONEncoder().encode(keys)
            let temp = dir + "/.keys-\(UUID().uuidString.prefix(8))"
            guard SSHRemediation.writeNew(temp, Array(data), mode: 0o600) else { throw AgentError("Couldn't save the key list.") }
            guard Darwin.rename(temp, path) == 0 else { unlink(temp); throw AgentError("Couldn't save the key list.") }
        }
    }
}

/// An authenticated LocalAuthentication context: reused for the signature so the user is asked once.
public final class LAApproval: ApprovalContext, @unchecked Sendable {
    public let context: LAContext
    public init(_ context: LAContext) { self.context = context }
}

/// Approval with Touch ID, an Apple Watch or the login password (LocalAuthentication), with the request as the
/// reason. macOS draws the prompt, so another program can't click it for the user.
public struct LocalAuthApprover: Approver {
    public init() {}
    public func approve(_ request: SigningRequest, timeout: TimeInterval) -> (approved: Bool, context: ApprovalContext?) {
        let context = LAContext()
        context.localizedCancelTitle = "Deny"
        var ok = false
        let done = DispatchSemaphore(value: 0)
        context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: request.summary) { success, _ in
            ok = success
            done.signal()
        }
        if done.wait(timeout: .now() + timeout) == .timedOut {
            context.invalidate()
            return (false, nil)
        }
        return (ok, ok ? LAApproval(context) : nil)
    }
}
