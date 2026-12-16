import Foundation

/// One inventoried thing in an audit area: a startup file, a permission grant, a browser extension.
/// Text comes from the Mac (names, paths, comments) and is shown verbatim, never as Markdown.
public struct AuditEntry: Identifiable, Sendable, Hashable, Codable {
    public var id: String
    public let title: String
    public let detail: String
    public let tag: String
    public let flags: [String] // reasons to look closer; empty means nothing stood out
    /// What history compares between scans, when the flags alone wouldn't show a change (e.g. which DNS servers).
    /// Redacted text only: it's saved.
    public let state: String?

    public init(id: String, title: String, detail: String, tag: String, flags: [String] = [], state: String? = nil) {
        self.id = id
        self.state = state
        self.title = title
        self.detail = detail
        self.tag = tag
        self.flags = flags
    }
}

/// An audit area from PLAN §5.4 (persistence, privacy permissions, browsers).
public struct AuditSection: Identifiable, Sendable, Codable {
    public enum Coverage: Sendable, Equatable, Codable {
        case complete
        case partial(String)     // checked, with a named gap
        case unavailable(String) // couldn't check at all: its findings' absence proves nothing
    }

    public var id: String { key }
    public let key: String       // finding rules in this area start with "<key>."
    public let title: String
    public let symbol: String
    public let summary: String
    public let entries: [AuditEntry]
    public let findings: [Finding]
    public let coverage: Coverage
    /// Parts of a checked area that couldn't be checked this time: finding rules, and prefixes of entry IDs.
    /// History must not treat their absence as "resolved" or "removed".
    public let uncheckedRules: Set<String>
    public let uncheckedEntryPrefixes: [String]

    public init(key: String, title: String, symbol: String, summary: String, entries: [AuditEntry],
                findings: [Finding], coverage: Coverage, uncheckedRules: Set<String> = [], uncheckedEntryPrefixes: [String] = []) {
        self.uncheckedRules = uncheckedRules
        self.uncheckedEntryPrefixes = uncheckedEntryPrefixes
        self.key = key
        self.title = title
        self.symbol = symbol
        self.summary = summary
        self.entries = entries
        self.findings = findings
        self.coverage = coverage
    }

    public var wasChecked: Bool {
        if case .unavailable = coverage { return false }
        return true
    }

    /// Whether this scan checked what a finding rule is about.
    /// A rule can be unchecked for one file only ("rule|path"), so one unreadable file can't hide findings about others.
    public func checked(rule: String, path: String? = nil) -> Bool {
        wasChecked && !uncheckedRules.contains(rule) && !(path.map { uncheckedRules.contains(rule + "|" + $0) } ?? false)
    }

    /// Whether this scan checked the part of the area an entry ID belongs to.
    public func checked(entry id: String) -> Bool { wasChecked && !uncheckedEntryPrefixes.contains { id.hasPrefix($0) } }
}
