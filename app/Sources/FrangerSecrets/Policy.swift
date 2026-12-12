import Foundation

/// Which factors must approve opening one env file's key (PLAN §5.1, per project and environment).
///
/// Policies are enforced by **what the key is wrapped to**, not by a check a caller could skip:
/// a "YubiKey" file has no Touch ID wrap, so the Secure Enclave cannot open it, and "Touch ID and
/// YubiKey" wraps need a key derived from both. Changing a policy re-wraps the key, which needs the
/// factors the *current* policy demands, so a downgrade needs the stronger factors.
///
/// Every key is also wrapped to the recovery code (PLAN §5.4: explicit offline recovery, no hidden bypass).
/// `run` refuses the recovery code for anything stricter than Touch ID: it is for getting access back
/// (re-enrolling), not everyday launches. That refusal is software policy; the recovery code itself
/// can always decrypt, which is the point of having one.
public enum Requirement: String, Codable, Sendable, CaseIterable {
    case touchID = "touch-id"
    case yubiKey = "yubikey"
    case touchIDOrYubiKey = "touch-id-or-yubikey"
    case touchIDAndYubiKey = "touch-id-and-yubikey"
    /// Nothing but the recovery code opens it; `run` refuses it.
    case deny

    public var label: String {
        switch self {
        case .touchID: "Touch ID"
        case .yubiKey: "YubiKey"
        case .touchIDOrYubiKey: "Touch ID or YubiKey"
        case .touchIDAndYubiKey: "Touch ID and YubiKey"
        case .deny: "Locked (recovery code only)"
        }
    }

    public var needsYubiKey: Bool { self == .yubiKey || self == .touchIDAndYubiKey }

    /// Recipient groups that may open a key under this policy, recovery excluded. Each group needs all its
    /// members. Fails rather than silently weakening when a required factor isn't enrolled.
    func groups(_ recipients: [KeyStore.Recipient]) throws -> [[KeyStore.Recipient]] {
        let se = recipients.filter { $0.kind == .secureEnclave }
        let keys = recipients.filter { $0.kind == .fido2 }
        func need(_ list: [KeyStore.Recipient], _ what: String) throws -> [KeyStore.Recipient] {
            guard !list.isEmpty else { throw KeyStore.StoreError.requirementUnavailable("the “\(label)” policy needs \(what), and none is enrolled (frangerctl keys enroll-yubikey NAME)") }
            return list
        }
        switch self {
        case .touchID: return try need(se, "Touch ID").map { [$0] }
        case .yubiKey: return try need(keys, "a YubiKey").map { [$0] }
        case .touchIDOrYubiKey:
            guard !(se + keys).isEmpty else { throw KeyStore.StoreError.requirementUnavailable("no factor enrolled") }
            return (se + keys).map { [$0] }
        case .touchIDAndYubiKey:
            let s = try need(se, "Touch ID"), k = try need(keys, "a YubiKey")
            return s.flatMap { a in k.map { [a, $0] } }
        case .deny: return []
        }
    }

    /// A stricter default is suggested for files that look like production.
    public static func looksLikeProduction(_ fileName: String) -> Bool {
        let n = (fileName as NSString).lastPathComponent.lowercased()
        return n.hasPrefix(".env.prod") || n.hasPrefix(".env.live")
    }
}
