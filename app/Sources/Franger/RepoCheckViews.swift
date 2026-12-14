import AppKit
import FrangerCore
import SwiftUI

/// "Check a folder before opening it" (plan B1). Reads the folder only: nothing in it is run.
struct RepoCheckButton: View {
    @State private var picking = false
    @State private var checking = false
    @State private var report: RepoOpenCheck.Report?

    var body: some View {
        Button { picking = true } label: {
            Label(checking ? "Checking…" : "Check a Folder Before Opening…", systemImage: "hand.raised")
        }
        .buttonStyle(PillButtonStyle(colors: Section.projects.colors, compact: true))
        .disabled(checking)
        .help("Before you open a downloaded repo: see what in it would run code in your editor, AI agent, git or installer")
        .fileImporter(isPresented: $picking, allowedContentTypes: [.folder]) { r in
            guard case .success(let url) = r else { return }
            checking = true
            Task.detached(priority: .userInitiated) {
                let scoped = url.startAccessingSecurityScopedResource()
                defer { if scoped { url.stopAccessingSecurityScopedResource() } }
                let r = RepoOpenCheck.check(url.path)
                await MainActor.run { report = r; checking = false }
            }
        }
        .sheet(item: Binding(get: { report.map(ReportBox.init) }, set: { if $0 == nil { report = nil } })) { box in
            RepoCheckSheet(report: box.report)
        }
    }

    struct ReportBox: Identifiable {
        let report: RepoOpenCheck.Report
        var id: String { report.root }
    }
}

struct RepoCheckSheet: View {
    let report: RepoOpenCheck.Report
    @Environment(\.dismiss) private var dismiss
    @State private var showLow = false

    var color: Color { report.holdUp ? .red : report.needsReview ? .orange : .green }
    var symbol: String { report.holdUp ? "hand.raised.fill" : report.needsReview ? "exclamationmark.triangle.fill" : "checkmark.seal.fill" }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(alignment: .top, spacing: 14) {
                Image(systemName: symbol).font(.system(size: 34)).foregroundStyle(color)
                VStack(alignment: .leading, spacing: 4) {
                    Text(report.verdict).font(.title2.weight(.semibold))
                    Text(verbatim: (report.root as NSString).abbreviatingWithTildeInPath).foregroundStyle(.secondary)
                        .lineLimit(1).truncationMode(.middle)
                    Text(headline).font(.callout).fixedSize(horizontal: false, vertical: true)
                }
            }
            .padding(20)
            Divider()
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    let shown = report.items.filter { showLow || $0.severity >= .medium }
                    ForEach(RepoOpenCheck.Trigger.allCases, id: \.self) { t in
                        let items = shown.filter { $0.trigger == t }
                        if !items.isEmpty {
                            VStack(alignment: .leading, spacing: 8) {
                                Text(t.rawValue).font(.headline)
                                ForEach(Array(items.enumerated()), id: \.offset) { _, i in ItemRow(root: report.root, item: i) }
                            }
                        }
                    }
                    let lows = report.items.filter { $0.severity < .medium }.count
                    if lows > 0 {
                        Toggle("Show \(lows) usual things that are worth knowing", isOn: $showLow).toggleStyle(.checkbox)
                    }
                    Label("Franger read these files without running anything in the folder. It can't see what a program downloads later, and it can't tell whether you added something yourself."
                          + (report.truncated ? " The folder was too large to check completely." : ""),
                          systemImage: "info.circle")
                        .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }
                .padding(20)
            }
            Divider()
            HStack {
                Spacer()
                Button("Done") { dismiss() }.keyboardShortcut(.defaultAction)
            }
            .padding(16)
        }
        .frame(minWidth: 620, idealWidth: 700, minHeight: 420, idealHeight: 560)
    }

    var headline: String {
        let first = report.items.first { $0.severity >= .high }
        if let first { return "\(first.trigger.rawValue): \(first.location) — \(first.summary). Read it before you open the folder." }
        if report.needsReview { return "Nothing runs by itself, but some things are worth reading before you trust this folder." }
        return "No editor tasks, git hooks, agent hooks or install scripts that run on their own were found."
    }

    struct ItemRow: View {
        let root: String
        let item: RepoOpenCheck.Item
        var body: some View {
            HStack(alignment: .firstTextBaseline, spacing: 10) {
                Tag(text: item.severity.label)
                VStack(alignment: .leading, spacing: 3) {
                    Text(verbatim: item.summary).fontWeight(.medium).fixedSize(horizontal: false, vertical: true)
                    Text(verbatim: item.location).font(.caption.monospaced()).foregroundStyle(.secondary)
                    if let s = item.snippet {
                        Text(verbatim: s).font(.caption.monospaced()).textSelection(.enabled)
                            .padding(6).frame(maxWidth: .infinity, alignment: .leading)
                            .background(.quaternary.opacity(0.5), in: RoundedRectangle(cornerRadius: 6))
                    }
                }
                Spacer()
                if item.path != "." {
                    Button { NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: root + "/" + item.path)]) } label: {
                        Image(systemName: "magnifyingglass")
                    }
                    .buttonStyle(.borderless).help("Show in Finder (doesn't open it)")
                }
            }
        }
    }
}
