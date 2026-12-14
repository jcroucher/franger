import Darwin
import Foundation
import FrangerCore
import Security

/// Who is on the other end of an agent connection, from the kernel (LOCAL_PEERTOKEN: an audit token, so a reused
/// PID can't impersonate) and the code signature of that exact process. `verified` means macOS checked the
/// signature AND that it chains to Apple: Apple's own software (`anchor apple`) or an Apple-issued developer
/// certificate with a team (`anchor apple generic`). A self-signed or ad-hoc signature can claim any identifier,
/// so it never counts; otherwise the name is only what the process claims. A same-user process can still ask: the
/// policy decides what that means, and the approval prompt shows it.
public struct PeerIdentity: Sendable, Hashable {
    public let pid: Int32
    public let uid: uid_t
    public let path: String?
    public let signingID: String?
    public let teamID: String?
    public let isPlatform: Bool
    public let verified: Bool
    public let ancestry: [String]  // parent process names, nearest first
    /// The code directory hash of the exact binary (when signed at all, ad hoc included). Binds to one build.
    public var cdhash: String? = nil

    /// Who signed it and what it is, for policies and approval windows: "apple:<id>" or "<TEAM>:<id>". Nil unless verified.
    public var clientKey: String? {
        guard verified, let id = signingID else { return nil }
        if isPlatform { return "apple:" + id }
        return teamID.map { $0 + ":" + id }
    }

    /// For prompts and logs. File and process names are attacker-chosen: control characters and newlines are
    /// escaped and each part is capped, so a crafted name can't push the real text out of view.
    public var displayName: String {
        func c(_ s: String) -> String { SSHInventory.display(s, limit: 40) }
        let name = c(path.map { ($0 as NSString).lastPathComponent } ?? "process \(pid)")
        return ancestry.isEmpty ? name : name + " (from " + ancestry.prefix(3).map(c).joined(separator: " ← ") + ")"
    }

    /// The parent process (pid and start time), e.g. the shell a command was typed into. Session-scoped approvals
    /// bind to it, so another process can't reuse them. Nil when it can't be read.
    public var sessionAnchor: String? = nil

    public init(pid: Int32, uid: uid_t, path: String?, signingID: String?, teamID: String?, isPlatform: Bool, verified: Bool, ancestry: [String]) {
        self.pid = pid; self.uid = uid; self.path = path; self.signingID = signingID; self.teamID = teamID
        self.isPlatform = isPlatform; self.verified = verified; self.ancestry = ancestry
    }

    /// The peer of a connected UNIX socket. Nil if the kernel won't say (then the connection is refused).
    public static func of(socket fd: Int32) -> PeerIdentity? {
        var cred = xucred()
        var len = socklen_t(MemoryLayout<xucred>.size)
        guard getsockopt(fd, SOL_LOCAL, LOCAL_PEERCRED, &cred, &len) == 0, cred.cr_version == XUCRED_VERSION else { return nil }
        var token = audit_token_t()
        len = socklen_t(MemoryLayout<audit_token_t>.size)
        guard getsockopt(fd, SOL_LOCAL, LOCAL_PEERTOKEN, &token, &len) == 0 else { return nil }
        let pid = audit_token_to_pid(token)
        return describe(token: token, pid: pid, uid: cred.cr_uid)
    }

    static func describe(token: audit_token_t, pid: Int32, uid: uid_t) -> PeerIdentity {
        var path: String?
        var buf = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
        if proc_pidpath(pid, &buf, UInt32(buf.count)) > 0 { path = String(cString: buf) }

        var signingID: String?, teamID: String?, platform = false, verified = false, cdhash: String?
        var tokenCopy = token
        let tokenData = Data(bytes: &tokenCopy, count: MemoryLayout<audit_token_t>.size)
        var code: SecCode?
        if SecCodeCopyGuestWithAttributes(nil, [kSecGuestAttributeAudit: tokenData] as CFDictionary, [], &code) == errSecSuccess, let code {
            func satisfies(_ text: String) -> Bool {
                var req: SecRequirement?
                guard SecRequirementCreateWithString(text as CFString, [], &req) == errSecSuccess, let req else { return false }
                return SecCodeCheckValidity(code, [], req) == errSecSuccess
            }
            let apple = satisfies("anchor apple")
            let appleIssued = apple || satisfies("anchor apple generic")
            var staticCode: SecStaticCode?
            if SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess, let staticCode {
                var info: CFDictionary?
                if SecCodeCopySigningInformation(staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
                   let dict = info as? [String: Any] {
                    signingID = dict[kSecCodeInfoIdentifier as String] as? String
                    teamID = dict[kSecCodeInfoTeamIdentifier as String] as? String
                    platform = apple
                    cdhash = (dict[kSecCodeInfoUnique as String] as? Data).map { $0.map { String(format: "%02x", $0) }.joined() }
                    verified = apple || (appleIssued && teamID != nil)
                }
            }
        }
        var peer = PeerIdentity(pid: pid, uid: uid, path: path, signingID: signingID, teamID: teamID, isPlatform: platform,
                                verified: verified, ancestry: ancestry(of: pid))
        peer.cdhash = cdhash
        peer.sessionAnchor = anchor(ofParentOf: pid)
        return peer
    }

    static func anchor(ofParentOf pid: Int32) -> String? {
        var info = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.size)
        guard proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size) == size else { return nil }
        let parent = Int32(info.pbi_ppid)
        var p = proc_bsdinfo()
        guard parent > 1, proc_pidinfo(parent, PROC_PIDTBSDINFO, 0, &p, size) == size else { return nil }
        return "\(parent)@\(p.pbi_start_tvsec).\(p.pbi_start_tvusec)"
    }

    /// Parent process names, for context in the prompt and log (informational: parents can exit and PIDs be reused).
    static func ancestry(of pid: Int32) -> [String] {
        var names: [String] = []
        var current = pid
        for _ in 0..<5 {
            var info = proc_bsdinfo()
            guard proc_pidinfo(current, PROC_PIDTBSDINFO, 0, &info, Int32(MemoryLayout<proc_bsdinfo>.size)) == Int32(MemoryLayout<proc_bsdinfo>.size) else { break }
            let parent = Int32(info.pbi_ppid)
            guard parent > 1, parent != current else { break }
            var name = [CChar](repeating: 0, count: 256)
            proc_name(parent, &name, UInt32(name.count))
            let s = String(cString: name)
            if !s.isEmpty { names.append(s) }
            current = parent
        }
        return names
    }
}
