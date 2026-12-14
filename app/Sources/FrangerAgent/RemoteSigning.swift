import CryptoKit
import Foundation
import FrangerCore

/// Remote signing, phase 6 of docs/ssh/plan.md: a PROTOTYPE, not wired into the app (`isEnabled` is false). Design:
/// docs/ssh/remote-approval.md.
///
/// A paired companion device (an iPhone or iPad app, not built yet) holds its own non-exportable SSH key. The Mac
/// sends it the exact data to sign; the companion checks the request itself (who sent it, freshness, replay, the
/// server's signature over the session, that the data is for that session), shows what it decided from the data,
/// not what the Mac claimed, and signs only after Face ID / Touch ID. The Mac checks the returned signature
/// against the companion's key and the original data before handing it to ssh. Anything missing fails closed.
public enum RemoteSigning {
    public static let isEnabled = false
    public static let maxLifetime: TimeInterval = 60
    public static let clockSkew: TimeInterval = 30
    static let version: UInt8 = 1

    // MARK: Identities

    /// Long-term identity of one side: a signing key (authenticates messages) and a key-agreement key (encryption).
    /// In a product both live in the Secure Enclave; here they're software keys so tests can run anywhere.
    public struct Identity: Sendable {
        public let id: String
        let signing: P256.Signing.PrivateKey
        let agreement: P256.KeyAgreement.PrivateKey
        public init(id: String = UUID().uuidString) {
            self.id = id; signing = .init(); agreement = .init()
        }
        public var publicIdentity: PublicIdentity {
            PublicIdentity(id: id, signing: signing.publicKey.x963Representation, agreement: agreement.publicKey.x963Representation)
        }
    }

    public struct PublicIdentity: Codable, Sendable, Hashable {
        public let id: String
        public let signing: Data
        public let agreement: Data
    }

    public struct PairedDevice: Codable, Sendable, Hashable, Identifiable {
        public var id: String { identity.id }
        public let identity: PublicIdentity
        public let name: String
        public let sshKey: Data           // the companion's SSH public key blob
        public let pairedAt: Date
        public var revoked: Bool
    }

    public struct Failure: Error, Sendable, CustomStringConvertible, Equatable {
        public let description: String
        init(_ d: String) { description = d }
    }

    // MARK: Messages

    /// What the companion receives. It carries the data to sign and the session binding, so the companion can
    /// decide for itself what the request is.
    public struct SignRequest: Codable, Sendable {
        public let requestID: String
        public let nonce: Data
        public let created: Date
        public let expires: Date
        public let keyFingerprint: String
        public let data: Data
        public let binding: Binding?
        public let client: String         // shown as "reported by the Mac", never trusted
        public let forwarded: Bool
    }

    public struct Binding: Codable, Sendable {
        public let hostKey: Data
        public let sessionID: Data
        public let signature: Data
    }

    public struct Cancel: Codable, Sendable { public let requestID: String }

    public struct SignResponse: Codable, Sendable {
        public let requestID: String
        public let nonce: Data
        public let dataHash: Data
        public let approved: Bool
        public let signature: Data?       // SSH signature blob
        public let reason: String
    }

    enum Body: Codable { case request(SignRequest), cancel(Cancel), response(SignResponse) }

    /// Envelope: sender id, recipient id, ephemeral key, and an encrypted, sender-signed body.
    /// Key = HKDF(ECDH(ephemeral, recipient)), with both ids and the ephemeral key in the info, so an envelope is
    /// readable only by its recipient and attributable only to its sender.
    struct Envelope: Codable {
        let version: UInt8
        let sender: String
        let recipient: String
        let ephemeral: Data
        let sealed: Data
    }

    struct Signed: Codable {
        let body: Data
        let signature: Data
    }

    static func seal(_ body: Body, from me: Identity, to them: PublicIdentity) throws -> Data {
        let encoded = try JSONEncoder().encode(body)
        let header = Data("\(version)|\(me.id)|\(them.id)".utf8)
        let sig = try me.signing.signature(for: header + encoded).rawRepresentation
        let plain = try JSONEncoder().encode(Signed(body: encoded, signature: sig))
        let eph = P256.KeyAgreement.PrivateKey()
        let theirs = try P256.KeyAgreement.PublicKey(x963Representation: them.agreement)
        let key = try sessionKey(eph.sharedSecretFromKeyAgreement(with: theirs), header: header, ephemeral: eph.publicKey.x963Representation)
        let box = try ChaChaPoly.seal(plain, using: key, authenticating: header)
        return try JSONEncoder().encode(Envelope(version: version, sender: me.id, recipient: them.id,
                                                 ephemeral: eph.publicKey.x963Representation, sealed: box.combined))
    }

    /// Opens an envelope addressed to `me` from one of `known` senders. Returns the sender and body.
    static func open(_ data: Data, as me: Identity, known: [PublicIdentity]) throws -> (PublicIdentity, Body) {
        guard data.count <= 1 << 20, let env = try? JSONDecoder().decode(Envelope.self, from: data), env.version == version else {
            throw Failure("Not a message Franger understands.")
        }
        guard env.recipient == me.id else { throw Failure("The message is for another device.") }
        guard let sender = known.first(where: { $0.id == env.sender }) else { throw Failure("The message is from a device that isn't paired.") }
        let header = Data("\(version)|\(env.sender)|\(env.recipient)".utf8)
        let eph = try P256.KeyAgreement.PublicKey(x963Representation: env.ephemeral)
        let key = try sessionKey(me.agreement.sharedSecretFromKeyAgreement(with: eph), header: header, ephemeral: env.ephemeral)
        guard let box = try? ChaChaPoly.SealedBox(combined: env.sealed), let plain = try? ChaChaPoly.open(box, using: key, authenticating: header),
              let signed = try? JSONDecoder().decode(Signed.self, from: plain) else { throw Failure("The message was altered or isn't for this device.") }
        let senderKey = try P256.Signing.PublicKey(x963Representation: sender.signing)
        guard let sig = try? P256.Signing.ECDSASignature(rawRepresentation: signed.signature),
              senderKey.isValidSignature(sig, for: header + signed.body) else { throw Failure("The message isn't signed by the paired device.") }
        guard let body = try? JSONDecoder().decode(Body.self, from: signed.body) else { throw Failure("Not a message Franger understands.") }
        return (sender, body)
    }

    static func sessionKey(_ secret: SharedSecret, header: Data, ephemeral: Data) -> SymmetricKey {
        secret.hkdfDerivedSymmetricKey(using: SHA256.self, salt: Data("franger-remote-signing-v1".utf8), sharedInfo: header + ephemeral, outputByteCount: 32)
    }

    // MARK: Pairing

    /// A one-time pairing code, shown on the Mac (as a QR code with the Mac's public identity) and scanned by the
    /// companion. Both sides prove they know it with an HMAC over everything exchanged, so a device that didn't
    /// see the code, or a changed key, fails. Valid for 5 minutes and 3 attempts.
    public final class PairingOffer: @unchecked Sendable {
        public let code: Data
        public let mac: PublicIdentity
        public let expires: Date
        private var attempts = 0
        private let lock = NSLock()
        public init(mac: PublicIdentity, now: Date = Date()) {
            var bytes = [UInt8](repeating: 0, count: 16)
            _ = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
            code = Data(bytes); self.mac = mac; expires = now.addingTimeInterval(300)
        }

        /// The Mac's side: check the companion's request; on success return the device and the Mac's confirmation.
        public func accept(_ request: PairRequest, now: Date = Date()) throws -> (PairedDevice, confirmation: Data) {
            let tries = lock.withLock { attempts += 1; return attempts }
            guard tries <= 3 else { throw Failure("Too many attempts. Start pairing again.") }
            guard now < expires else { throw Failure("The pairing code expired. Start pairing again.") }
            let transcript = Self.transcript(mac: mac, device: request.device, name: request.name, sshKey: request.sshKey)
            guard HMAC<SHA256>.isValidAuthenticationCode(request.proof, authenticating: transcript + Data("device".utf8), using: SymmetricKey(data: code)) else {
                throw Failure("The pairing code doesn't match.")
            }
            lock.withLock { attempts = 4 }  // one use
            let device = PairedDevice(identity: request.device, name: SSHInventory.display(request.name, limit: 60), sshKey: request.sshKey, pairedAt: now, revoked: false)
            return (device, Data(HMAC<SHA256>.authenticationCode(for: transcript + Data("mac".utf8), using: SymmetricKey(data: code))))
        }

        static func transcript(mac: PublicIdentity, device: PublicIdentity, name: String, sshKey: Data) -> Data {
            var t = Data("franger-pair-v1".utf8)
            for part in [Data(mac.id.utf8), mac.signing, mac.agreement, Data(device.id.utf8), device.signing, device.agreement, Data(name.utf8), sshKey] {
                t += withUnsafeBytes(of: UInt32(part.count).bigEndian) { Data($0) } + part
            }
            return t
        }
    }

    public struct PairRequest: Codable, Sendable {
        public let device: PublicIdentity
        public let name: String
        public let sshKey: Data
        public let proof: Data
    }

    // MARK: Transport

    /// Carries envelopes to the companion and back (in a product: the local network or a relay, over TLS). Nil
    /// means no answer in time: offline, locked or ignored, and the request fails.
    public protocol Transport: Sendable {
        func exchange(_ envelope: Data, timeout: TimeInterval) -> Data?
    }
}

// MARK: Mac side

/// Serves each paired, unrevoked companion's key through Franger's agent; each signature is made on the companion.
public final class RemoteProvider: KeyProvider, @unchecked Sendable {
    public let name = "Paired device"
    let me: RemoteSigning.Identity
    let transport: RemoteSigning.Transport
    private let lock = NSLock()
    private var devices: [RemoteSigning.PairedDevice]
    public var timeout: TimeInterval = 45
    var now: () -> Date = Date.init

    public init(identity: RemoteSigning.Identity, devices: [RemoteSigning.PairedDevice], transport: RemoteSigning.Transport) {
        me = identity; self.devices = devices; self.transport = transport
    }

    public func revoke(_ id: String) { lock.withLock { if let i = devices.firstIndex(where: { $0.id == id }) { devices[i].revoked = true } } }

    public func identities() -> [AgentIdentity] {
        lock.withLock { devices.filter { !$0.revoked } }.map {
            AgentIdentity(id: "remote:" + $0.id, blob: Array($0.sshKey), comment: "on \($0.name)", provider: name)
        }
    }

    /// Unused by `sign`: the agent supplies the binding through `sign(_:data:binding:client:forwarded:)`.
    public func sign(_ identity: AgentIdentity, data: [UInt8], flags: UInt32, approval: ApprovalContext?) throws -> [UInt8] {
        try sign(identity, data: data, binding: nil, client: "unknown", forwarded: false)
    }

    public func sign(_ identity: AgentIdentity, data: [UInt8], binding: RemoteSigning.Binding?, client: String, forwarded: Bool) throws -> [UInt8] {
        guard let device = lock.withLock({ devices.first { "remote:" + $0.id == identity.id && !$0.revoked } }) else {
            throw RemoteSigning.Failure("That device isn't paired any more.")
        }
        var nonce = [UInt8](repeating: 0, count: 32)
        _ = SecRandomCopyBytes(kSecRandomDefault, nonce.count, &nonce)
        let created = now()
        let request = RemoteSigning.SignRequest(requestID: UUID().uuidString, nonce: Data(nonce), created: created,
                                                expires: created.addingTimeInterval(RemoteSigning.maxLifetime),
                                                keyFingerprint: SSHInventory.fingerprint(Array(device.sshKey)), data: Data(data),
                                                binding: binding, client: client, forwarded: forwarded)
        let envelope = try RemoteSigning.seal(.request(request), from: me, to: device.identity)
        guard let answer = transport.exchange(envelope, timeout: timeout) else {
            // Tell the device to drop it, in case it shows up later.
            if let cancel = try? RemoteSigning.seal(.cancel(.init(requestID: request.requestID)), from: me, to: device.identity) {
                _ = transport.exchange(cancel, timeout: 2)
            }
            throw RemoteSigning.Failure("\(device.name) didn't answer. Nothing was signed.")
        }
        let (sender, body) = try RemoteSigning.open(answer, as: me, known: [device.identity])
        guard sender.id == device.id, case .response(let r) = body else { throw RemoteSigning.Failure("Unexpected answer.") }
        guard r.requestID == request.requestID, r.nonce == request.nonce else { throw RemoteSigning.Failure("The answer is for another request.") }
        guard now() < request.expires else { throw RemoteSigning.Failure("The answer came too late.") }
        guard r.dataHash == Data(SHA256.hash(data: data)) else { throw RemoteSigning.Failure("The device signed different data.") }
        guard r.approved, let sig = r.signature else { throw RemoteSigning.Failure("Denied on \(device.name)" + (r.reason.isEmpty ? "." : ": \(r.reason)")) }
        guard Self.verify(sshKey: Array(device.sshKey), signature: Array(sig), data: data) else {
            throw RemoteSigning.Failure("The device's signature doesn't check out against its key.")
        }
        return Array(sig)
    }

    /// The companion's key is ecdsa-sha2-nistp256 (Secure Enclave); the signature must verify over exactly `data`.
    static func verify(sshKey: [UInt8], signature: [UInt8], data: [UInt8]) -> Bool {
        HostSignature.verify(hostKey: sshKey, signature: signature, data: data) == true
    }
}

// MARK: Companion side

/// The logic a companion app would run, platform-neutral so it can be tested here. It holds the device identity and
/// its SSH key, the paired Macs, and the requests it has seen.
public final class CompanionCore: @unchecked Sendable {
    public struct Scope: Sendable, Equatable {
        public let purpose: SigningRequest.Purpose
        public let server: String?             // host key fingerprint, verified by the device
        public let serverVerified: Bool
        public let forwarded: Bool
        public let reportedClient: String      // as reported by the Mac
        public let macName: String
    }

    public let identity: RemoteSigning.Identity
    let sshKey: P256.Signing.PrivateKey      // in a product: a Secure Enclave key needing Face ID / Touch ID
    private var macs: [(PublicIdentity: RemoteSigning.PublicIdentity, name: String, revoked: Bool)] = []
    private var seen: [String: Date] = [:]   // request id → expiry
    private var cancelled: Set<String> = []
    private let lock = NSLock()
    var now: () -> Date = Date.init

    public init(identity: RemoteSigning.Identity = .init(), sshKey: P256.Signing.PrivateKey = .init()) {
        self.identity = identity; self.sshKey = sshKey
    }

    public var sshPublicKey: [UInt8] { SSHEncoding.p256PublicKey(x963: Array(sshKey.publicKey.x963Representation)) }

    /// Pairing from the companion's side, after scanning the Mac's QR code (its identity and the code).
    public func pairRequest(mac: RemoteSigning.PublicIdentity, code: Data, name: String) -> RemoteSigning.PairRequest {
        let t = RemoteSigning.PairingOffer.transcript(mac: mac, device: identity.publicIdentity, name: name, sshKey: Data(sshPublicKey))
        return .init(device: identity.publicIdentity, name: name, sshKey: Data(sshPublicKey),
                     proof: Data(HMAC<SHA256>.authenticationCode(for: t + Data("device".utf8), using: SymmetricKey(data: code))))
    }

    /// Completes pairing once the Mac's confirmation proves it knew the code too.
    public func confirm(mac: RemoteSigning.PublicIdentity, macName: String, code: Data, request: RemoteSigning.PairRequest, confirmation: Data) -> Bool {
        let t = RemoteSigning.PairingOffer.transcript(mac: mac, device: request.device, name: request.name, sshKey: request.sshKey)
        guard HMAC<SHA256>.isValidAuthenticationCode(confirmation, authenticating: t + Data("mac".utf8), using: SymmetricKey(data: code)) else { return false }
        lock.withLock { macs.append((mac, macName, false)) }
        return true
    }

    public func revoke(mac id: String) { lock.withLock { if let i = macs.firstIndex(where: { $0.PublicIdentity.id == id }) { macs[i].revoked = true } } }

    /// Handles one envelope. `approve` is the user's decision on the scope the device worked out (Face ID in a
    /// product). Returns the envelope to send back, or nil for messages that need no answer (or can't be answered).
    public func handle(_ envelope: Data, approve: (Scope) -> Bool) -> Data? {
        let known = lock.withLock { macs.filter { !$0.revoked }.map(\.PublicIdentity) }
        guard let (mac, body) = try? RemoteSigning.open(envelope, as: identity, known: known) else { return nil }
        let macName = lock.withLock { macs.first { $0.PublicIdentity.id == mac.id }?.name ?? "Mac" }
        switch body {
        case .cancel(let c):
            lock.withLock { _ = cancelled.insert(c.requestID) }
            return nil
        case .response:
            return nil
        case .request(let r):
            func answer(_ approved: Bool, _ sig: Data?, _ reason: String) -> Data? {
                try? RemoteSigning.seal(.response(.init(requestID: r.requestID, nonce: r.nonce, dataHash: Data(SHA256.hash(data: r.data)),
                                                        approved: approved, signature: sig, reason: reason)), from: identity, to: mac)
            }
            let t = now()
            // Replay and freshness: each request id once, only while it's fresh, never if cancelled.
            let replay: Bool = lock.withLock {
                seen = seen.filter { $0.value > t }
                if seen[r.requestID] != nil { return true }
                seen[r.requestID] = r.expires
                return false
            }
            if replay { return answer(false, nil, "This request was already handled.") }
            guard r.created <= t.addingTimeInterval(RemoteSigning.clockSkew), r.expires > t,
                  r.expires.timeIntervalSince(r.created) <= RemoteSigning.maxLifetime, r.nonce.count == 32 else {
                return answer(false, nil, "The request is stale.")
            }
            guard r.keyFingerprint == SSHInventory.fingerprint(sshPublicKey) else { return answer(false, nil, "Not this device's key.") }
            if lock.withLock({ cancelled.contains(r.requestID) }) { return answer(false, nil, "Cancelled on the Mac.") }

            // Decide what it is from the data and the binding, not from anything the Mac says about it.
            let purpose = SigningAgent.purpose(of: Array(r.data))
            var server: String?
            var serverVerified = false
            if let b = r.binding {
                guard HostSignature.verify(hostKey: Array(b.hostKey), signature: Array(b.signature), data: Array(b.sessionID)) == true else {
                    return answer(false, nil, "The server's signature over the session doesn't check out.")
                }
                if case .login = purpose {
                    var w = Wire(Array(r.data))
                    guard w.string() == Array(b.sessionID) else { return answer(false, nil, "The data isn't for the session the server signed.") }
                }
                server = SSHInventory.fingerprint(Array(b.hostKey))
                serverVerified = true
            }
            if case .unknown = purpose { return answer(false, nil, "Not an SSH login or a file signature.") }
            // A login must say which server it's for, checked above: a Mac that leaves the binding out gets nothing.
            if case .login = purpose, r.binding == nil { return answer(false, nil, "The login request doesn't say which server it's for.") }
            let scope = Scope(purpose: purpose, server: server, serverVerified: serverVerified, forwarded: r.forwarded,
                              reportedClient: SSHInventory.display(r.client, limit: 80), macName: macName)
            guard approve(scope) else { return answer(false, nil, "Denied.") }
            if lock.withLock({ cancelled.contains(r.requestID) }) { return answer(false, nil, "Cancelled on the Mac.") }
            guard let sig = try? sshKey.signature(for: r.data) else { return answer(false, nil, "Signing failed.") }
            return answer(true, Data(SSHEncoding.p256Signature(raw: Array(sig.rawRepresentation))), "")
        }
    }
}
