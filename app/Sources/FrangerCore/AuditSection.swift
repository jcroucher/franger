import Foundation

/// One inventoried thing in an audit area: a startup file, a permission grant, a browser extension.
/// Text comes from the Mac (names, paths, comments) and is shown verbatim, never as Markdown.
public struct AuditEntry: Identifiable, Sendable, Hashable {
    public var id: String
    public let title: String
    public let detail: String
    public let tag: String
    public let flags: [String] // reasons to look closer; empty means nothing stood out

    public init(id: String, title: String, detail: String, tag: String, flags: [String] = []) {
        self.id = id
        self.title = title
        self.detail = detail
        self.tag = tag
        self.flags = flags
    }
}

/// An audit area from PLAN §5.4 (persistence, privacy permissions, browsers).
public struct AuditSection: Identifiable, Sendable {
    public enum Coverage: Sendable, Equatable {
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

    public init(key: String, title: String, symbol: String, summary: String, entries: [AuditEntry],
                findings: [Finding], coverage: Coverage) {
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
}
