import CryptoKit
import Foundation
import Security

/// Update checks (PLAN §8, M5): what decides whether Franger may install an update. No network here: a fetcher
/// hands in the bytes. Design: docs/m5/updates.md.
///
/// - **Authenticated metadata.** The manifest must carry valid Ed25519 signatures from at least `threshold`
///   different keys built into the app. Several keys let one be replaced (or one leaked) without stranding users.
/// - **Freshness.** Every manifest expires (at most 30 days after publication). An expired one is refused, so a
///   mirror or attacker can't keep serving an old "no updates" answer forever.
/// - **Anti-rollback and anti-freeze.** The build number must be newer than the installed one to install, and a
///   manifest older than the newest one already seen is refused outright.
/// - **The download** must have the manifest's exact size and SHA-256, and (signed release) a valid Developer ID
///   signature from Franger's team, checked by macOS against the team ID, not just "signed by someone".
public enum Updates {
    public struct Asset: Codable, Sendable, Hashable {
        public let arch: String          // arm64 or x86_64
        public let url: String
        public let size: Int
        public let sha256: String
        public init(arch: String, url: String, size: Int, sha256: String) { self.arch = arch; self.url = url; self.size = size; self.sha256 = sha256 }
    }

    public struct Manifest: Codable, Sendable, Hashable {
        public let product: String       // "Franger"
        public let channel: String       // "stable", "beta"
        public let version: String       // shown to people
        public let build: Int            // compared: strictly increasing
        public let published: Date
        public let expires: Date
        public let securityFix: Bool
        public let notes: String
        public let assets: [Asset]
        public init(product: String, channel: String, version: String, build: Int, published: Date, expires: Date,
                    securityFix: Bool, notes: String, assets: [Asset]) {
            self.product = product; self.channel = channel; self.version = version; self.build = build
            self.published = published; self.expires = expires; self.securityFix = securityFix; self.notes = notes; self.assets = assets
        }
    }

    /// What's published: the manifest's exact bytes and signatures over them.
    public struct Signed: Codable, Sendable {
        public struct Signature: Codable, Sendable { public let keyID: String; public let signature: Data }
        public let manifest: Data
        public let signatures: [Signature]
        public init(manifest: Data, signatures: [Signature]) { self.manifest = manifest; self.signatures = signatures }
    }

    public struct TrustedKey: Sendable, Hashable {
        public let id: String
        public let publicKey: Data       // raw Ed25519
        public init(id: String, publicKey: Data) { self.id = id; self.publicKey = publicKey }
    }

    public struct Policy: Sendable {
        public let product: String
        public let channel: String
        public let keys: [TrustedKey]
        public let threshold: Int
        public var maxValidity: TimeInterval = 30 * 86_400
        public var clockSkew: TimeInterval = 600
        public init(product: String = "Franger", channel: String, keys: [TrustedKey], threshold: Int) {
            self.product = product; self.channel = channel; self.keys = keys; self.threshold = threshold
        }
    }

    public enum Verdict: Sendable, Equatable {
        case update(Manifest)            // newer: may be downloaded
        case upToDate(Manifest)          // valid, nothing newer
    }

    public struct Refusal: Error, Sendable, Equatable, CustomStringConvertible {
        public let description: String
        init(_ d: String) { description = d }
    }

    /// Checks a published manifest. `installedBuild` is this app's build; `highestSeen` the newest manifest build
    /// accepted before (stored by the caller; see `SeenStore`).
    public static func verify(_ published: Data, policy: Policy, installedBuild: Int, highestSeen: Int, now: Date = Date()) throws -> Verdict {
        guard published.count <= 256 << 10 else { throw Refusal("The update information is too large.") }
        guard let signed = try? JSONDecoder().decode(Signed.self, from: published) else { throw Refusal("The update information isn't readable.") }
        guard policy.threshold >= 1, policy.threshold <= policy.keys.count else { throw Refusal("Franger's update keys are misconfigured.") }
        // Count distinct public keys, not ids: one key listed twice can't meet a threshold of two.
        var good = Set<Data>()
        for s in signed.signatures {
            guard let key = policy.keys.first(where: { $0.id == s.keyID }),
                  let pub = try? Curve25519.Signing.PublicKey(rawRepresentation: key.publicKey),
                  pub.isValidSignature(s.signature, for: domain + signed.manifest) else { continue }
            good.insert(key.publicKey)
        }
        guard good.count >= policy.threshold else {
            throw Refusal("The update information isn't signed by enough of Franger's keys (\(good.count) of \(policy.threshold)).")
        }
        let dec = JSONDecoder()
        dec.dateDecodingStrategy = .iso8601
        guard let m = try? dec.decode(Manifest.self, from: signed.manifest) else { throw Refusal("The update information isn't readable.") }
        guard m.product == policy.product, m.channel == policy.channel else { throw Refusal("The update information is for another product or channel.") }
        guard m.published <= now.addingTimeInterval(policy.clockSkew) else { throw Refusal("The update information is dated in the future.") }
        guard m.expires > now else { throw Refusal("The update information has expired; the server may be stale or replaying old data.") }
        guard m.expires.timeIntervalSince(m.published) <= policy.maxValidity else { throw Refusal("The update information claims too long a validity.") }
        guard m.build >= highestSeen else { throw Refusal("The update information is older than what Franger has already seen (possible rollback).") }
        guard m.assets.allSatisfy({ $0.url.hasPrefix("https://") && $0.size > 0 && $0.sha256.count == 64 }) else { throw Refusal("An update file entry is malformed.") }
        return m.build > installedBuild ? .update(m) : .upToDate(m)
    }

    /// Prefix for every signed manifest, so a signature can't be reused for another kind of message.
    static let domain = Data("franger-update-manifest-v1\n".utf8)

    /// The downloaded file must have exactly the listed size and SHA-256. Reads at most `size` + 1 bytes.
    public static func checkDownload(at path: String, asset: Asset) throws {
        guard let h = FileHandle(forReadingAtPath: path) else { throw Refusal("The download can't be read.") }
        defer { try? h.close() }
        var hasher = SHA256()
        var total = 0
        while true {
            let chunk = h.readData(ofLength: 1 << 20)
            if chunk.isEmpty { break }
            total += chunk.count
            guard total <= asset.size else { throw Refusal("The download is larger than listed.") }
            hasher.update(data: chunk)
        }
        guard total == asset.size else { throw Refusal("The download is smaller than listed.") }
        guard hasher.finalize().map({ String(format: "%02x", $0) }).joined() == asset.sha256.lowercased() else {
            throw Refusal("The download doesn't match its listed SHA-256.")
        }
    }

    /// The downloaded app's code signature must be valid and from Franger's Developer ID team (macOS checks the
    /// certificate chain to Apple). Used by the signed release; `requirement` is overridable for tests.
    public static func checkSignature(appAt path: String, teamID: String, requirement: String? = nil) throws {
        let text = requirement ?? "anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] and certificate leaf[field.1.2.840.113635.100.6.1.13] and certificate leaf[subject.OU] = \"\(teamID)\""
        var code: SecStaticCode?
        var req: SecRequirement?
        guard SecStaticCodeCreateWithPath(URL(fileURLWithPath: path) as CFURL, [], &code) == errSecSuccess, let code,
              SecRequirementCreateWithString(text as CFString, [], &req) == errSecSuccess, let req else {
            throw Refusal("The update can't be checked.")
        }
        let flags = SecCSFlags(rawValue: kSecCSCheckAllArchitectures | kSecCSCheckNestedCode | kSecCSStrictValidate)
        guard SecStaticCodeCheckValidity(code, flags, req) == errSecSuccess else {
            throw Refusal("The update isn't signed by Franger's developer.")
        }
    }

    /// Remembers the newest manifest build accepted (anti-freeze). A 600 file in Franger's data folder.
    public struct SeenStore: Sendable {
        public let path: String
        public init(path: String = HistoryStore.defaultDirectory + "/update-state.json") { self.path = path }
        public var highestSeen: Int {
            guard let d = SSHRemediation.readNoFollow(path, limit: 4096),
                  let v = try? JSONDecoder().decode([String: Int].self, from: Data(d)) else { return 0 }
            return v["highestSeenBuild"] ?? 0
        }
        public func record(_ build: Int) {
            guard build > highestSeen, let data = try? JSONEncoder().encode(["highestSeenBuild": build]) else { return }
            let dir = (path as NSString).deletingLastPathComponent
            try? FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            let temp = dir + "/.update-state-\(UUID().uuidString.prefix(8))"
            guard SSHRemediation.writeNew(temp, Array(data), mode: 0o600) else { return }
            if rename(temp, path) != 0 { unlink(temp) }
        }
    }

    /// For the release tooling: encodes and signs a manifest with the given keys.
    public static func sign(_ m: Manifest, with keys: [(id: String, key: Curve25519.Signing.PrivateKey)]) throws -> Data {
        let enc = JSONEncoder()
        enc.dateEncodingStrategy = .iso8601
        enc.outputFormatting = [.sortedKeys]
        let body = try enc.encode(m)
        let sigs = try keys.map { Signed.Signature(keyID: $0.id, signature: try $0.key.signature(for: domain + body)) }
        return try JSONEncoder().encode(Signed(manifest: body, signatures: sigs))
    }
}
