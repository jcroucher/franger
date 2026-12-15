import Foundation
import Testing
@testable import FrangerCore

@Suite struct ExposureReportTests {
    let now = Date(timeIntervalSince1970: 1_800_000_000)
    func event(_ kind: HistoryEvent.Kind, _ subject: String, _ title: String, _ sev: Severity = .medium) -> HistoryEvent {
        HistoryEvent(id: Int64.random(in: 1...1_000_000), kind: kind, subjectKind: subject, title: title, detail: "d", severity: sev, changedAt: nil)
    }
    func finding(_ rule: String, _ sev: Severity, _ conf: Confidence, daysAgo: Double) -> Finding {
        Finding(rule: rule, title: rule, severity: sev, confidence: conf, category: .system, asset: "a", evidence: "", why: "", recommendation: "",
                firstSeen: now.addingTimeInterval(-daysAgo * 86_400))
    }

    @Test func summarisesTheWeek() {
        let scans = [
            HistoryScan(id: 4, startedAt: now.addingTimeInterval(-3600), isBaseline: false, openFindings: 3,
                        events: [event(.new, "finding", "Token in history", .high), event(.resolved, "finding", "Old key"),
                                 event(.added, "launch-item", "com.example.agent")]),
            HistoryScan(id: 3, startedAt: now.addingTimeInterval(-2 * 86_400), isBaseline: false, openFindings: 3,
                        events: [event(.new, "finding", "Token in history", .high), event(.changed, "audit", "Firewall")]),
            HistoryScan(id: 2, startedAt: now.addingTimeInterval(-6 * 86_400), isBaseline: true, openFindings: 9,
                        events: [event(.new, "finding", "Everything at first")]),                     // baseline: not news
            HistoryScan(id: 1, startedAt: now.addingTimeInterval(-9 * 86_400), isBaseline: false, openFindings: 1,
                        events: [event(.new, "finding", "Last month")]),                              // before the week
        ]
        let findings = [finding("low", .low, .confirmed, daysAgo: 1), finding("new-high", .high, .likely, daysAgo: 1),
                        finding("old-high", .high, .likely, daysAgo: 30), finding("crit", .critical, .possible, daysAgo: 2),
                        finding("sure-high", .high, .confirmed, daysAgo: 1)]
        let r = ExposureReport.make(scans: scans, findings: findings, now: now)
        #expect(r.scans == 3 && r.resolved == 1)
        #expect(r.newFindings.map(\.title) == ["Token in history"])                 // counted once
        #expect(r.appeared.map(\.title).sorted() == ["Firewall", "com.example.agent"])
        #expect(r.fixFirst.map(\.rule) == ["crit", "sure-high", "old-high"])         // severity, then certainty, then oldest
        #expect(r.text.contains("Fix first\n  1. [Critical] crit"))
        // Control characters from scanned names never reach the terminal.
        let hostile = ExposureReport.make(scans: [HistoryScan(id: 9, startedAt: now, isBaseline: false, openFindings: 0,
                                                              events: [event(.added, "launch-item", "evil\u{1b}[2J\u{202e}name")])], findings: [], now: now)
        #expect(!hostile.text.contains("\u{1b}") && !hostile.text.contains("\u{202e}"))
    }
}
