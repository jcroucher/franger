import CryptoKit
import Darwin
import Foundation

/// SSH change tracking, phase 3 of docs/ssh/plan.md. Each scan is compared with the last accepted state of the SSH
/// folder: keys added, removed or changed (a passphrase removed, a different key under the same name), permissions,
/// settings and authorized_keys. Changes stay as findings until the user accepts them; Franger's own fixes accept
/// just the files they changed. Only public facts are stored: fingerprints, modes, sizes and hashes of settings
/// files and public keys. Never a private key's content or a hash of it.
public enum SSHWatch {
    public struct State: Codable, Sendable, Equatable {
        public struct File: Codable, Sendable, Equatable {
            public var role: String          // private, public, certificate, config, authorized_keys
            public var fingerprint: String?
            public var protection: String?
            public var mode: Int
            public var ownerIsMe: Bool
            public var contentHash: String?  // settings and public files only
        }
        public var files: [String: File] = [:]          // by path
        public var authorizedKeys: [String] = []        // fingerprints (sorted)
        public var forwardAgentAll = false
        public var savedAt = Date()
    }

    public struct Change: Sendable, Hashable, Codable {
        public enum Kind: String, Sendable, Codable { case added, removed, modified }
        public let kind: Kind
        public let path: String
        public let displayPath: String
        public let title: String
        public let detail: String
        public let severity: Severity
    }

    // MARK: State

    public static func state(of r: SSHInventory.Report, home: String) -> State {
        var s = State()
        for key in r.keys {
            for f in key.files {
                let role = f.role == .privateKey ? "private" : f.role == .publicKey ? "public" : "certificate"
                s.files[f.facts.path] = .init(role: role, fingerprint: key.fingerprint, protection: f.role == .privateKey ? f.protection.rawValue : nil,
                                              mode: f.facts.mode, ownerIsMe: f.facts.ownerIsMe,
                                              contentHash: f.role == .privateKey ? nil : hash(f.facts.path))
            }
        }
        for path in configPaths(home: home) {
            guard let facts = SSHInventory.facts(path, home: home) else { continue }
            let authorized = (path as NSString).lastPathComponent.hasPrefix("authorized_keys")
            // A file that can't be read (a link, too big, no access) is recorded as such: never as empty.
            s.files[path] = .init(role: authorized ? "authorized_keys" : "config", fingerprint: nil, protection: nil, mode: facts.mode,
                                  ownerIsMe: facts.ownerIsMe, contentHash: hash(path) ?? unreadable)
        }
        s.authorizedKeys = Array(Set(configPaths(home: home).filter { ($0 as NSString).lastPathComponent.hasPrefix("authorized_keys") }
            .flatMap(authorizedKeyFingerprints))).sorted()
        s.forwardAgentAll = r.config.forwardAgentAll
        return s
    }

    static func configPaths(home: String) -> [String] {
        [home + "/.ssh/config", home + "/.ssh/authorized_keys", home + "/.ssh/authorized_keys2"]
    }

    static let unreadable = "unreadable"

    static func hash(_ path: String) -> String? {
        SSHRemediation.readNoFollow(path, limit: 4 << 20).map { SHA256.hash(data: $0).map { String(format: "%02x", $0) }.joined() }
    }

    /// The keys in an authorized_keys file: fingerprint, plus a short hash of its options (command=, from=, …) when it
    /// has any, so a key whose restrictions change is noticed too.
    static func authorizedKeyFingerprints(_ path: String) -> [String] {
        guard let data = SSHRemediation.readNoFollow(path, limit: 4 << 20) else { return [] }
        var out = Set<String>()
        for line in String(decoding: data, as: UTF8.self).split(whereSeparator: \.isNewline) {
            let fields = line.split(whereSeparator: { $0 == " " || $0 == "\t" }).map(String.init)
            for i in fields.indices where i + 1 < fields.count {
                if let pub = SSHInventory.parsePublicLine(fields[i] + " " + fields[i + 1]) {
                    let options = fields[..<i].joined(separator: " ")
                    let tag = options.isEmpty ? "" : " [options " + SHA256.hash(data: Data(options.utf8)).prefix(4).map { String(format: "%02x", $0) }.joined() + "]"
                    out.insert(SSHInventory.fingerprint(pub.blob) + tag)
                    break
                }
            }
        }
        return out.sorted()
    }

    // MARK: Compare

    public static func changes(from old: State, to new: State, home: String) -> [Change] {
        var out: [Change] = []
        func shown(_ p: String) -> String { SSHInventory.display(CredentialInventory.tilde(p, home: home), limit: 300) }
        for (path, f) in new.files where old.files[path] == nil {
            switch f.role {
            case "private":
                out.append(.init(kind: .added, path: path, displayPath: shown(path), title: "New SSH private key",
                                 detail: "Fingerprint \(f.fingerprint ?? "unknown"); \(f.protection ?? "?").",
                                 severity: f.protection == SSHInventory.Protection.unencrypted.rawValue ? .medium : .low))
            case "authorized_keys":
                out.append(.init(kind: .added, path: path, displayPath: shown(path), title: "authorized_keys file created",
                                 detail: "Keys in it can log in to this Mac over SSH (when Remote Login is on).", severity: .high))
            case "config":
                out.append(.init(kind: .added, path: path, displayPath: shown(path), title: "SSH settings file created", detail: "", severity: .low))
            default: break
            }
        }
        for (path, f) in old.files where new.files[path] == nil && f.role == "private" {
            out.append(.init(kind: .removed, path: path, displayPath: shown(path), title: "SSH private key removed",
                             detail: "Fingerprint \(f.fingerprint ?? "unknown"). Removing a key file doesn't remove it from servers.", severity: .info))
        }
        for (path, n) in new.files {
            guard let o = old.files[path] else { continue }
            if n.role == "private", o.fingerprint != nil, n.fingerprint != nil, o.fingerprint != n.fingerprint {
                out.append(.init(kind: .modified, path: path, displayPath: shown(path), title: "A different SSH key is now at this path",
                                 detail: "Was \(o.fingerprint!), now \(n.fingerprint!).", severity: .medium))
            } else if n.role == "private", o.protection == SSHInventory.Protection.encrypted.rawValue,
                      n.protection == SSHInventory.Protection.unencrypted.rawValue {
                out.append(.init(kind: .modified, path: path, displayPath: shown(path), title: "An SSH key's passphrase was removed",
                                 detail: "The file is now unencrypted.", severity: .high))
            } else if n.role == "authorized_keys", o.contentHash != n.contentHash {
                out.append(n.contentHash == unreadable
                    ? .init(kind: .modified, path: path, displayPath: shown(path), title: "authorized_keys can't be checked",
                            detail: "It's now a link, too large or unreadable, so Franger can't tell which keys may log in to this Mac.", severity: .high)
                    : .init(kind: .modified, path: path, displayPath: shown(path), title: "authorized_keys changed",
                            detail: "Keys or their restrictions (command=, from=…) changed.", severity: .medium))
            } else if n.role != "private", o.contentHash != n.contentHash, n.role != "authorized_keys" {
                out.append(.init(kind: .modified, path: path, displayPath: shown(path),
                                 title: n.role == "config" ? "SSH settings changed" : "SSH public key file changed",
                                 detail: n.role == "config" && new.forwardAgentAll && !old.forwardAgentAll
                                    ? "Agent forwarding is now on for every host." : "",
                                 severity: n.role == "config" && new.forwardAgentAll && !old.forwardAgentAll ? .high : .low))
            }
            let looser = n.mode & 0o077 & ~(o.mode & 0o077)
            if looser != 0 || (o.ownerIsMe && !n.ownerIsMe) {
                out.append(.init(kind: .modified, path: path, displayPath: shown(path), title: "SSH file permissions loosened",
                                 detail: "Mode \(String(o.mode, radix: 8)) → \(String(n.mode, radix: 8))" + (n.ownerIsMe ? "." : "; now owned by another user."),
                                 severity: n.role == "private" || n.role == "authorized_keys" ? .high : .medium))
            }
        }
        let oldKeys = Set(old.authorizedKeys.map { $0.components(separatedBy: " [").first ?? $0 })
        let added = Set(new.authorizedKeys.map { $0.components(separatedBy: " [").first ?? $0 }).subtracting(oldKeys)
        if !added.isEmpty {
            let path = home + "/.ssh/authorized_keys"
            out.append(.init(kind: .added, path: path, displayPath: shown(path), title: "New key allowed to log in to this Mac",
                             detail: "Added to authorized_keys: " + added.sorted().joined(separator: ", ") + ". Malware adds its own key here to keep a way in.",
                             severity: .high))
        }
        return out.sorted { ($0.severity, $1.displayPath) > ($1.severity, $0.displayPath) }
    }

    public static func findings(from changes: [Change], since: Date) -> [Finding] {
        changes.map { c in
            Finding(rule: "ssh.change." + c.kind.rawValue, title: c.title, severity: c.severity, confidence: .confirmed, category: .credentials,
                    asset: c.displayPath, evidence: (c.detail.isEmpty ? "" : c.detail + " ") + "Compared with the SSH folder as accepted on \(since.formatted(date: .abbreviated, time: .shortened)).",
                    why: "Changes to SSH keys and settings that you didn't make are a common sign of malware, either taking keys or keeping access.",
                    recommendation: "If you made this change, accept it (Credentials → SSH → Accept changes, or `frangerctl ssh changes --accept`). If not, check the file and treat its keys as exposed.",
                    limitations: "Compared at each scan, and when Franger notices a change in ~/.ssh. It records what changed, not which program changed it; the Live Monitor does that.",
                    path: c.path)
        }
    }

    // MARK: Store

    /// The accepted state, in Franger's data folder (mode 600).
    public struct Store: Sendable {
        public let path: String
        public init(directory: String = HistoryStore.defaultDirectory) { path = directory + "/ssh-baseline.json" }

        public func load() -> State? {
            guard let data = SSHRemediation.readNoFollow(path, limit: 8 << 20) else { return nil }
            let dec = JSONDecoder()
            dec.dateDecodingStrategy = .iso8601
            return try? dec.decode(State.self, from: Data(data))
        }

        public func save(_ s: State) {
            let enc = JSONEncoder()
            enc.dateEncodingStrategy = .iso8601
            enc.outputFormatting = .sortedKeys
            guard let data = try? enc.encode(s) else { return }
            let dir = (path as NSString).deletingLastPathComponent
            try? FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            let temp = path + ".tmp-\(UUID().uuidString.prefix(6))"
            guard SSHRemediation.writeNew(temp, Array(data), mode: 0o600) else { return }
            if rename(temp, path) != 0 { unlink(temp) }
        }

        /// Compares with the accepted state; the first time, accepts the current state and reports nothing.
        public func compare(_ r: SSHInventory.Report, home: String) -> (changes: [Change], since: Date) {
            let now = SSHWatch.state(of: r, home: home)
            guard let old = load() else { save(now); return ([], now.savedAt) }
            return (SSHWatch.changes(from: old, to: now, home: home), old.savedAt)
        }

        /// Accepts everything as it is now, or only the given paths.
        public func accept(_ r: SSHInventory.Report, home: String, paths: Set<String>? = nil) {
            let now = SSHWatch.state(of: r, home: home)
            guard let paths, var old = load() else { save(now); return }
            for p in paths { old.files[p] = now.files[p] }
            if paths.contains(where: { ($0 as NSString).lastPathComponent.hasPrefix("authorized_keys") }) { old.authorizedKeys = now.authorizedKeys }
            if paths.contains(home + "/.ssh/config") { old.forwardAgentAll = now.forwardAgentAll }
            save(old)
        }
    }
}
