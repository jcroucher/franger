import CryptoKit
import Foundation
import Testing
@testable import FrangerAgent
@testable import FrangerCore

/// In-memory transport to a simulated companion, with hooks to drop, replay or tamper.
final class SimulatedLink: RemoteSigning.Transport, @unchecked Sendable {
    let companion: CompanionCore
    var approve: (CompanionCore.Scope) -> Bool = { _ in true }
    var offline = false
    var tamperResponse: ((Data) -> Data)?
    var sent: [Data] = []
    var scopes: [CompanionCore.Scope] = []
    init(_ c: CompanionCore) { companion = c }
    func exchange(_ envelope: Data, timeout: TimeInterval) -> Data? {
        sent.append(envelope)
        if offline { return nil }
        let out = companion.handle(envelope) { scope in self.scopes.append(scope); return self.approve(scope) }
        return out.map { tamperResponse?($0) ?? $0 }
    }
}

@Suite(.serialized) struct RemoteSigningTests {
    struct Pair {
        let mac = RemoteSigning.Identity()
        let companion = CompanionCore()
        let device: RemoteSigning.PairedDevice
        let link: SimulatedLink
        let provider: RemoteProvider
        init() throws {
            let offer = RemoteSigning.PairingOffer(mac: mac.publicIdentity)
            let req = companion.pairRequest(mac: mac.publicIdentity, code: offer.code, name: "iPad")
            let (device, confirmation) = try offer.accept(req)
            #expect(companion.confirm(mac: mac.publicIdentity, macName: "MacBook", code: offer.code, request: req, confirmation: confirmation))
            self.device = device
            link = SimulatedLink(companion)
            provider = RemoteProvider(identity: mac, devices: [device], transport: link)
        }
        var identity: AgentIdentity { provider.identities()[0] }
    }

    static let fileData = Array("SSHSIG".utf8) + Wire.encode(Array("git".utf8)) + Wire.encode([]) + Wire.encode(Array("sha512".utf8)) + Wire.encode([1, 2, 3])

    @Test func pairsAndSignsAfterTheDeviceDecides() throws {
        let p = try Pair()
        #expect(RemoteSigning.isEnabled == false)
        #expect(p.identity.comment == "on iPad" && p.identity.blob == p.companion.sshPublicKey)
        let sig = try p.provider.sign(p.identity, data: Self.fileData, binding: nil, client: "git", forwarded: false)
        #expect(HostSignature.verify(hostKey: p.companion.sshPublicKey, signature: sig, data: Self.fileData) == true)
        #expect(p.link.scopes.last?.purpose == .fileSignature(namespace: "git") && p.link.scopes.last?.macName == "MacBook")
    }

    @Test func loginScopeComesFromTheVerifiedBinding() throws {
        let p = try Pair()
        let server = Curve25519.Signing.PrivateKey()
        let hostKey = SSHEncoding.ed25519PublicKey(raw: Array(server.publicKey.rawRepresentation))
        let session = Array(SHA256.hash(data: Data("s".utf8)))
        let sig = SSHEncoding.ed25519Signature(raw: Array(try server.signature(for: session)))
        let login = SigningAgentTests.loginData(session: session, key: p.companion.sshPublicKey)
        let good = RemoteSigning.Binding(hostKey: Data(hostKey), sessionID: Data(session), signature: Data(sig))
        _ = try p.provider.sign(p.identity, data: login, binding: good, client: "ssh", forwarded: true)
        let scope = try #require(p.link.scopes.last)
        #expect(scope.purpose == .login(user: "git") && scope.serverVerified && scope.server == SSHInventory.fingerprint(hostKey) && scope.forwarded)

        // A binding the server didn't sign, or data for another session: the device refuses before asking.
        let asked = p.link.scopes.count
        var forged = Array(sig); forged[forged.count - 1] ^= 1
        #expect(throws: RemoteSigning.Failure.self) {
            try p.provider.sign(p.identity, data: login, binding: .init(hostKey: Data(hostKey), sessionID: Data(session), signature: Data(forged)), client: "ssh", forwarded: false)
        }
        let other = SigningAgentTests.loginData(session: Array(repeating: 9, count: 32), key: p.companion.sshPublicKey)
        #expect(throws: RemoteSigning.Failure.self) { try p.provider.sign(p.identity, data: other, binding: good, client: "ssh", forwarded: false) }
        // A login with the binding stripped by the Mac isn't signed.
        #expect(throws: RemoteSigning.Failure.self) { try p.provider.sign(p.identity, data: login, binding: nil, client: "ssh", forwarded: false) }
        // Data that's neither a login nor a file signature isn't signed.
        #expect(throws: RemoteSigning.Failure.self) { try p.provider.sign(p.identity, data: [1, 2, 3], binding: nil, client: "x", forwarded: false) }
        #expect(p.link.scopes.count == asked)
    }

    @Test func denialOfflineAndRevocationFailClosed() throws {
        let p = try Pair()
        p.link.approve = { _ in false }
        #expect(throws: RemoteSigning.Failure.self) { try p.provider.sign(p.identity, data: Self.fileData, binding: nil, client: "git", forwarded: false) }
        p.link.approve = { _ in true }

        // Offline: fails, and a cancel is sent so a late delivery is refused.
        p.link.offline = true
        let before = p.link.sent.count
        #expect(throws: RemoteSigning.Failure.self) { try p.provider.sign(p.identity, data: Self.fileData, binding: nil, client: "git", forwarded: false) }
        #expect(p.link.sent.count == before + 2)
        p.link.offline = false
        let lateRequest = p.link.sent[before], cancel = p.link.sent[before + 1]
        #expect(p.companion.handle(cancel) { _ in true } == nil)
        let late = try #require(p.companion.handle(lateRequest) { _ in Issue.record("asked for a cancelled request"); return true })
        let (_, body) = try RemoteSigning.open(late, as: p.mac, known: [p.device.identity])
        guard case .response(let r) = body else { Issue.record("no response"); return }
        #expect(!r.approved && r.signature == nil)

        // Revoked on the Mac: the key disappears. Revoked on the device: it no longer answers that Mac.
        let q = try Pair()
        q.companion.revoke(mac: q.mac.publicIdentity.id)
        #expect(throws: RemoteSigning.Failure.self) { try q.provider.sign(q.identity, data: Self.fileData, binding: nil, client: "git", forwarded: false) }
        p.provider.revoke(p.device.id)
        #expect(p.provider.identities().isEmpty)
    }

    @Test func replayStaleAndWrongDevice() throws {
        let p = try Pair()
        _ = try p.provider.sign(p.identity, data: Self.fileData, binding: nil, client: "git", forwarded: false)
        let request = try #require(p.link.sent.last)
        // Replaying the same request: refused without asking.
        let asked = p.link.scopes.count
        let replayed = try #require(p.companion.handle(request) { _ in true })
        guard case .response(let r) = try RemoteSigning.open(replayed, as: p.mac, known: [p.device.identity]).1 else { Issue.record("no response"); return }
        #expect(!r.approved && r.reason.contains("already") && p.link.scopes.count == asked)

        // Stale: a request delivered after it expired (device clock moved on).
        p.provider.now = { Date().addingTimeInterval(-120) }
        #expect(throws: RemoteSigning.Failure.self) { try p.provider.sign(p.identity, data: Self.fileData, binding: nil, client: "git", forwarded: false) }
        p.provider.now = Date.init

        // Another, unpaired Mac can't get a signature, and another device can't answer for this one.
        let stranger = RemoteSigning.Identity()
        let fake = RemoteProvider(identity: stranger, devices: [p.device], transport: p.link)
        #expect(throws: RemoteSigning.Failure.self) { try fake.sign(p.identity, data: Self.fileData, binding: nil, client: "git", forwarded: false) }
        let impostor = CompanionCore()
        let wrongLink = SimulatedLink(impostor)
        let misrouted = RemoteProvider(identity: p.mac, devices: [p.device], transport: wrongLink)
        #expect(throws: RemoteSigning.Failure.self) { try misrouted.sign(p.identity, data: Self.fileData, binding: nil, client: "git", forwarded: false) }
    }

    @Test func tamperedOrMismatchedAnswersAreRejected() throws {
        let p = try Pair()
        // Altered ciphertext.
        p.link.tamperResponse = { d in
            var env = try! JSONDecoder().decode(RemoteSigning.Envelope.self, from: d)
            var sealed = env.sealed; sealed[sealed.count - 20] ^= 1
            env = RemoteSigning.Envelope(version: env.version, sender: env.sender, recipient: env.recipient, ephemeral: env.ephemeral, sealed: sealed)
            return try! JSONEncoder().encode(env)
        }
        #expect(throws: RemoteSigning.Failure.self) { try p.provider.sign(p.identity, data: Self.fileData, binding: nil, client: "git", forwarded: false) }
        // A genuine answer from the device, but to a different request (signed different data).
        var stash: Data?
        p.link.tamperResponse = nil
        _ = try p.provider.sign(p.identity, data: Self.fileData, binding: nil, client: "git", forwarded: false)
        let otherData = Array("SSHSIG".utf8) + Wire.encode(Array("file".utf8)) + Wire.encode([]) + Wire.encode(Array("sha512".utf8)) + Wire.encode([9])
        p.link.tamperResponse = { d in if stash == nil { stash = d }; return d }
        _ = try p.provider.sign(p.identity, data: otherData, binding: nil, client: "git", forwarded: false)
        p.link.tamperResponse = { _ in stash! }
        #expect(throws: RemoteSigning.Failure.self) { try p.provider.sign(p.identity, data: Self.fileData, binding: nil, client: "git", forwarded: false) }
    }

    @Test func pairingNeedsTheCodeOnBothSides() throws {
        let mac = RemoteSigning.Identity()
        let companion = CompanionCore()
        let offer = RemoteSigning.PairingOffer(mac: mac.publicIdentity)
        // Wrong code: refused; after three attempts the offer is dead.
        let wrong = companion.pairRequest(mac: mac.publicIdentity, code: Data(repeating: 0, count: 16), name: "iPad")
        #expect(throws: RemoteSigning.Failure.self) { try offer.accept(wrong) }
        #expect(throws: RemoteSigning.Failure.self) { try offer.accept(wrong) }
        #expect(throws: RemoteSigning.Failure.self) { try offer.accept(wrong) }
        #expect(throws: RemoteSigning.Failure.self) { try offer.accept(companion.pairRequest(mac: mac.publicIdentity, code: offer.code, name: "iPad")) }
        // Expired.
        let old = RemoteSigning.PairingOffer(mac: mac.publicIdentity, now: Date().addingTimeInterval(-600))
        #expect(throws: RemoteSigning.Failure.self) { try old.accept(companion.pairRequest(mac: mac.publicIdentity, code: old.code, name: "iPad")) }
        // A swapped SSH key in transit breaks the proof; a confirmation from a Mac without the code is refused.
        let fresh = RemoteSigning.PairingOffer(mac: mac.publicIdentity)
        let req = companion.pairRequest(mac: mac.publicIdentity, code: fresh.code, name: "iPad")
        let swapped = RemoteSigning.PairRequest(device: req.device, name: req.name, sshKey: Data(CompanionCore().sshPublicKey), proof: req.proof)
        #expect(throws: RemoteSigning.Failure.self) { try fresh.accept(swapped) }
        #expect(!companion.confirm(mac: mac.publicIdentity, macName: "x", code: fresh.code, request: req, confirmation: Data(repeating: 1, count: 32)))
        // Used once only.
        let once = RemoteSigning.PairingOffer(mac: mac.publicIdentity)
        let r1 = companion.pairRequest(mac: mac.publicIdentity, code: once.code, name: "iPad")
        _ = try once.accept(r1)
        #expect(throws: RemoteSigning.Failure.self) { try once.accept(r1) }
    }
}
