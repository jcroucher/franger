import CryptoKit
import Foundation

/// Only explicitly ignored assignments get persistent fingerprints.
public struct EnvPair: Hashable, Codable, Sendable {
    public let name: String
    public let fingerprint: String

    public init(name: String, value: String) {
        self.name = name
        fingerprint = SHA256.hash(data: Data((name + "\0" + value).utf8))
            .map { String(format: "%02x", $0) }.joined()
    }
}

struct EnvPairFilter: Hashable, Codable, Sendable {
    let rules: Set<EnvPair>
    let filtered: PublicKeySummary
}

extension EnvFile {
    mutating func summary(excluding rules: Set<EnvPair>) -> PublicKeySummary? {
        guard !rules.isEmpty else {
            pairFilter = nil
            return publicKeys
        }
        if let pairFilter, pairFilter.rules == rules { return pairFilter.filtered }
        pairFilter = nil
        // Saved scans predate exact exclusions. Only revisit files containing a requested name.
        guard (path as NSString).resolvingSymlinksInPath == path,
              let (bytes, st) = EnvFileActions.readOwnRegular(path), EnvFileActions.unchanged(path, st),
              let text = String(bytes: bytes, encoding: .utf8),
              let modified, let current = try? FileManager.default.attributesOfItem(atPath: path)[.modificationDate] as? Date,
              current == modified else { return publicKeys }
        let original = EnvParser.summarise(text)
        guard original.names == variableNames, original.plaintext == (publicKeys?.plaintext ?? plaintextCount),
              original.likelySecretNames == (publicKeys?.likely ?? likelySecretNames) else { return publicKeys }
        if publicKeys == nil { publicKeys = PublicKeySummary(original) }
        let filtered = PublicKeySummary(EnvParser.summarise(text, excluding: rules))
        pairFilter = EnvPairFilter(rules: rules, filtered: filtered)
        return filtered
    }
}

extension PublicKeySummary {
    init(_ summary: EnvParser.Summary) {
        self.init(plaintext: summary.plaintext, likely: summary.likelySecretNames, matches: summary.publicKeys)
    }
}
