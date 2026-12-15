import Foundation

/// The weekly exposure report (PLAN track D6): what changed in the last seven days, and the three things to fix
/// first. Built from the history database and the latest findings; holds names and counts only.
public struct ExposureReport: Sendable, Equatable {
    public let since: Date
    public let scans: Int                 // scans recorded in the period
    public let newFindings: [HistoryEvent]
    public let resolved: Int
    public let appeared: [HistoryEvent]   // launch items, listeners, settings and audit entries that appeared or changed
    public let fixFirst: [Finding]
    public let openFindings: Int

    public static let period: TimeInterval = 7 * 86_400

    /// `scans`: newest first, as HistoryStore.recentScans gives them. A baseline scan's events are left out: the
    /// first scan finds everything at once, which isn't news.
    public static func make(scans: [HistoryScan], findings: [Finding], now: Date = Date()) -> ExposureReport {
        let since = now.addingTimeInterval(-period)
        let recent = scans.filter { $0.startedAt >= since }
        let events = recent.filter { !$0.isBaseline }.flatMap(\.events)
        let isFinding: (HistoryEvent) -> Bool = { $0.subjectKind == "finding" }
        var seen = Set<String>()
        let newOnes = events.filter { isFinding($0) && ($0.kind == .new || $0.kind == .reopened) }
            .sorted { ($0.severity, $1.title) > ($1.severity, $0.title) }
            .filter { seen.insert($0.title + "|" + $0.detail).inserted }
        let resolved = Set(events.filter { isFinding($0) && $0.kind == .resolved }.map { $0.title + "|" + $0.detail }).count
        seen = []
        let appeared = events.filter { !isFinding($0) && ($0.kind == .added || $0.kind == .changed) }
            .sorted { ($0.severity, $1.title) > ($1.severity, $0.title) }
            .filter { seen.insert($0.subjectKind + "|" + $0.title).inserted }
        return ExposureReport(since: since, scans: recent.count, newFindings: newOnes, resolved: resolved, appeared: appeared,
                              fixFirst: fixFirst(findings), openFindings: findings.filter { $0.severity >= .low }.count)
    }

    /// The three findings to fix first: highest severity, then most certain, then the ones open longest.
    public static func fixFirst(_ findings: [Finding], count: Int = 3) -> [Finding] {
        func certainty(_ c: Confidence) -> Int { c == .confirmed ? 2 : c == .likely ? 1 : 0 }
        return Array(findings.filter { $0.severity >= .medium }.sorted {
            ($0.severity, certainty($0.confidence), $1.firstSeen) > ($1.severity, certainty($1.confidence), $0.firstSeen)
        }.prefix(count))
    }

    /// Plain text, for frangerctl and for copying. Stored names come from scanned files and settings: each is cleaned
    /// of control and direction characters before it's printed.
    public var text: String {
        func clean(_ s: String) -> String { DependencyScan.display(s, limit: 200) }
        var out = "Franger: the week since \(since.formatted(date: .abbreviated, time: .omitted))\n"
        out += "\(scans) scan\(scans == 1 ? "" : "s") · \(newFindings.count) new finding\(newFindings.count == 1 ? "" : "s") · \(resolved) resolved · \(openFindings) open\n"
        if !newFindings.isEmpty {
            out += "\nNew\n" + newFindings.prefix(10).map { "  [\($0.severity.label)] \(clean($0.title)) — \(clean($0.detail))" }.joined(separator: "\n") + "\n"
        }
        if !appeared.isEmpty {
            out += "\nAppeared or changed\n" + appeared.prefix(10).map { "  \(clean($0.title)) — \(clean($0.detail))" }.joined(separator: "\n") + "\n"
        }
        out += "\nFix first\n" + (fixFirst.isEmpty ? "  Nothing medium or above is open."
            : fixFirst.enumerated().map { "  \($0.offset + 1). [\($0.element.severity.label)] \(clean($0.element.title)) — \(clean($0.element.asset))" }.joined(separator: "\n")) + "\n"
        return out
    }
}
