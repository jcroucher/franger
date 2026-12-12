import FrangerCore
import SwiftUI

/// Timeline of what changed between scans, read from the local history database (PLAN §4.6).
struct HistoryView: View {
    @Environment(AppModel.self) private var model
    @State private var showQuietScans = false

    var history: HistoryState { model.history }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                PageHeader(title: "History", subtitle: "What changed between scans. Stored only on this Mac.") {
                    Toggle("Show scans with no changes", isOn: $showQuietScans).toggleStyle(.checkbox)
                }
                if history.disabled {
                    ContentUnavailableView("History is off for this run", systemImage: "clock.badge.xmark",
                                           description: Text("Snapshot mode does not write to your history."))
                } else if let error = history.error {
                    Card(title: "History could not be saved", symbol: "exclamationmark.triangle") {
                        Text(verbatim: error).font(.callout.monospaced()).foregroundStyle(.secondary).textSelection(.enabled)
                        Text("Scans still work; their results just aren't kept.").font(.callout).foregroundStyle(.secondary)
                    }
                } else if history.scans.isEmpty {
                    ContentUnavailableView(model.isScanning ? "Scanning…" : "No scans recorded yet", systemImage: "clock",
                                           description: Text("Each scan is saved, and the next one shows what changed."))
                } else {
                    summary
                    if !history.activity.isEmpty { ActivityCard(items: history.activity) }
                    let shown = history.scans.filter { showQuietScans || $0.isBaseline || !$0.events.isEmpty }
                    if shown.isEmpty {
                        Text("No changes between recorded scans.").foregroundStyle(.secondary)
                    }
                    ForEach(shown) { ScanCard(scan: $0) }
                }
                Text("Kept for a year in ~/Library/Application Support/Franger, readable only by your account. It holds names, paths and states — never secret values.")
                    .font(.caption).foregroundStyle(.secondary)
            }
            .padding(28)
        }
    }

    var summary: some View {
        HStack(spacing: 28) {
            if let since = history.trackingSince {
                stat("Tracking since", since.formatted(date: .abbreviated, time: .shortened))
            }
            stat("Scans recorded", "\(history.scans.count)\(history.scans.count >= 100 ? "+" : "")")
            if let latest = history.scans.first { stat("Open findings", "\(latest.openFindings)") }
            if let o = history.lastOutcome, !o.isBaseline {
                stat("Last scan", "\(o.newFindings) new · \(o.resolvedFindings) resolved")
            }
            Spacer()
        }
    }

    func stat(_ label: String, _ value: String) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(label).font(.caption).foregroundStyle(.secondary)
            Text(value).font(.title3.weight(.medium)).monospacedDigit()
        }
    }
}

struct ScanCard: View {
    let scan: HistoryScan
    static let maxRows = 50

    var body: some View {
        Card {
            HStack {
                Text(scan.startedAt.formatted(date: .abbreviated, time: .shortened)).font(.headline)
                if scan.isBaseline { Tag(text: "Baseline", color: .accentColor) }
                Spacer()
                Text(scan.events.isEmpty ? "No changes" : "\(scan.events.count) change(s)")
                    .font(.callout).foregroundStyle(.secondary)
            }
            if scan.isBaseline && scan.events.isEmpty {
                Text("First recorded scan: \(scan.openFindings) open finding(s), plus settings, launch items and projects, saved as the starting point. Changes show from the next scan.")
                    .font(.callout).foregroundStyle(.secondary)
            }
            ForEach(scan.events.prefix(Self.maxRows)) { EventRow(event: $0) }
            if scan.events.count > Self.maxRows {
                Text("+\(scan.events.count - Self.maxRows) more").font(.caption).foregroundStyle(.secondary)
            }
        }
    }
}

struct EventRow: View {
    let event: HistoryEvent

    var look: (symbol: String, color: Color, verb: String) {
        switch event.kind {
        case .new: ("plus.circle.fill", .orange, "New")
        case .reopened: ("arrow.uturn.backward.circle.fill", .orange, "Back again")
        case .resolved: ("checkmark.circle.fill", .green, "Resolved")
        case .added: ("plus.square.fill", event.severity >= .medium ? .orange : .blue, "Appeared")
        case .removed: ("minus.square", .secondary, "Gone")
        case .changed: ("arrow.left.arrow.right.square.fill", event.severity >= .medium ? .orange : .blue, "Changed")
        }
    }

    var subject: String {
        switch event.subjectKind {
        case "finding": "Finding"
        case "launch-item": "Launch item"
        case "audit": "Setting"
        case "listener": "Network listener"
        case "project": "Project"
        default: event.subjectKind
        }
    }

    var body: some View {
        let l = look
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            Image(systemName: l.symbol).foregroundStyle(l.color).frame(width: 18)
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 6) {
                    Text(verbatim: event.title).fontWeight(.medium)
                    Tag(text: "\(l.verb) · \(subject)")
                }
                if !event.detail.isEmpty {
                    Text(verbatim: event.detail).font(.callout).foregroundStyle(.secondary).lineLimit(2).truncationMode(.middle)
                }
                if let changed = event.changedAt {
                    Text("File last modified \(changed.formatted(date: .abbreviated, time: .shortened))")
                        .font(.caption).foregroundStyle(.secondary)
                }
            }
            Spacer()
            if event.severity > .info && event.kind != .resolved && event.kind != .removed {
                SeverityBadge(severity: event.severity)
            }
        }
        .padding(.vertical, 2)
    }
}

/// Uses of protected secrets: runs, protections and refusals. Program names and counts only.
struct ActivityCard: View {
    let items: [ActivityItem]
    @State private var expanded = false

    var body: some View {
        Card(title: "Secret use", symbol: "key.horizontal") {
            ForEach(items.prefix(expanded ? 200 : 6)) { a in
                HStack(alignment: .firstTextBaseline, spacing: 10) {
                    Image(systemName: a.kind == .run ? "play.circle.fill" : a.kind == .protect ? "lock.circle.fill" : a.kind == .factors ? "key.fill" : "hand.raised.circle.fill")
                        .foregroundStyle(a.kind == .refused ? Color.red : a.kind == .protect ? .green : a.kind == .factors ? .orange : .blue).frame(width: 18)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(verbatim: a.detail).fontWeight(.medium).lineLimit(2)
                        Text(verbatim: (a.project as NSString).abbreviatingWithTildeInPath).font(.caption).foregroundStyle(.secondary)
                    }
                    Spacer()
                    Text(a.at.formatted(date: .abbreviated, time: .shortened)).font(.caption).foregroundStyle(.secondary)
                }
            }
            if items.count > 6 {
                Button(expanded ? "Show less" : "Show all \(items.count)") { expanded.toggle() }.buttonStyle(.link)
            }
        }
    }
}
