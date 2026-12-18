import CryptoKit
import Foundation

/// Host keys the user's ssh already trusts, from ~/.ssh/known_hosts, looked up by name (plain and hashed entries).
/// Used to limit an agent key to particular servers without asking for fingerprints. Only what ssh itself would
/// accept is returned: @revoked lines are skipped, and so are @cert-authority lines (they trust CAs, not hosts).
public enum KnownHosts {
    public struct Entry: Sendable, Hashable {
        public let fingerprint: String
        public let keyType: String
        public let file: String
        public let line: Int
    }

    public static func files(home: String) -> [String] { [home + "/.ssh/known_hosts", home + "/.ssh/known_hosts2"] }

    /// Host keys recorded for `host` (optionally on a port other than 22).
    public static func lookup(_ host: String, port: Int = 22, home: String) -> [Entry] {
        let name = host.lowercased()
        let candidates = port == 22 ? [name] : ["[\(name)]:\(port)"]
        var out: [Entry] = []
        for file in files(home: home) {
            guard let data = SSHRemediation.readNoFollow(file, limit: 8 << 20) else { continue }
            for (i, raw) in String(decoding: data, as: UTF8.self).split(separator: "\n", omittingEmptySubsequences: false).enumerated() {
                let line = raw.trimmingCharacters(in: .whitespaces)
                guard !line.isEmpty, !line.hasPrefix("#"), !line.hasPrefix("@") else { continue }
                let fields = line.split(whereSeparator: { $0 == " " || $0 == "\t" }).map(String.init)
                guard fields.count >= 3, matches(fields[0], candidates),
                      let pub = SSHInventory.parsePublicLine(fields[1] + " " + fields[2]) else { continue }
                out.append(Entry(fingerprint: SSHInventory.fingerprint(pub.blob), keyType: fields[1], file: file, line: i + 1))
            }
        }
        return out
    }

    /// ssh's host-field rules: comma-separated patterns with * and ?, ! negates (a negated match excludes the
    /// line), and |1|salt|hash entries are HMAC-SHA1 of the name.
    static func matches(_ field: String, _ names: [String]) -> Bool {
        if field.hasPrefix("|1|") {
            let parts = field.split(separator: "|", omittingEmptySubsequences: true)
            guard parts.count == 3, let salt = Data(base64Encoded: String(parts[1])), let hash = Data(base64Encoded: String(parts[2])) else { return false }
            return names.contains { Data(HMAC<Insecure.SHA1>.authenticationCode(for: Data($0.utf8), using: SymmetricKey(data: salt))) == hash }
        }
        var matched = false
        for pattern in field.lowercased().split(separator: ",") {
            let negated = pattern.hasPrefix("!")
            let p = negated ? String(pattern.dropFirst()) : String(pattern)
            if names.contains(where: { fnmatch(p, $0, 0) == 0 }) {
                if negated { return false }
                matched = true
            }
        }
        return matched
    }
}

extension KnownHosts {
    /// Display hints only. A host key may be shared, and hashed names cannot be recovered.
    public static func names(for fingerprint: String, home: String) -> [String] {
        var names = Set<String>()
        for file in files(home: home) {
            guard let data = SSHRemediation.readNoFollow(file, limit: 8 << 20) else { continue }
            for line in String(decoding: data, as: UTF8.self).split(separator: "\n") {
                let fields = line.split(maxSplits: 3, whereSeparator: \.isWhitespace)
                guard fields.count >= 3, let first = fields[0].first, !"#@|".contains(first),
                      let pub = SSHInventory.parsePublicLine("\(fields[1]) \(fields[2])"),
                      SSHInventory.fingerprint(pub.blob) == fingerprint else { continue }
                for name in fields[0].split(separator: ",") where !name.contains(where: { "!*?|".contains($0) }) {
                    names.insert(SSHInventory.display(String(name), limit: 180))
                }
            }
        }
        return names.sorted()
    }
}
