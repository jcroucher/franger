import FrangerCore
import SwiftUI

private extension VerticalAlignment {
    enum FindingTitle: AlignmentID {
        static func defaultValue(in context: ViewDimensions) -> CGFloat { context[VerticalAlignment.center] }
    }

    static let findingTitle = VerticalAlignment(FindingTitle.self)
}

struct FindingRow: View {
    let finding: Finding
    var body: some View {
        HStack(alignment: .findingTitle, spacing: 10) {
            SeverityBadge(severity: finding.severity).frame(width: 74, alignment: .leading)
            VStack(alignment: .leading, spacing: 2) {
                Text(finding.title).fontWeight(.medium)
                    .alignmentGuide(.findingTitle) { $0[VerticalAlignment.center] }
                Text(finding.asset).font(.callout).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
            }
            Spacer()
            Image(systemName: "chevron.right").font(.caption).foregroundStyle(.tertiary)
        }
        .padding(.vertical, 8)
        .contentShape(Rectangle())
    }
}

struct CheckAgainButton: View {
    @Environment(AppModel.self) private var model
    var project: String? = nil
    var file: String? = nil
    var area: String? = nil
    var onStart: () -> Void = {}

    var body: some View {
        Button {
            model.recheckLocal(project: project, file: file, area: area)
            onStart()
        } label: {
            Label(model.checkingLocal ? "Checking…" : "Check again",
                  systemImage: "arrow.clockwise")
        }
        .disabled(model.isScanning || model.checkingLocal || model.result == nil)
        .help(project.map { "Recheck only " + $0 } ?? file.map { "Recheck only " + $0 } ?? "Recheck credential files only.")
    }
}

struct FindingDetail: View {
    let finding: Finding
    @Environment(\.dismiss) private var dismiss
    @Environment(AppModel.self) private var model

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack(alignment: .top) {
                VStack(alignment: .leading, spacing: 6) {
                    HStack(spacing: 6) {
                        SeverityBadge(severity: finding.severity)
                        Tag(text: finding.category.rawValue)
                        Tag(text: "Confidence: \(finding.confidence.rawValue)")
                    }
                    Text(finding.title).font(.title2.weight(.semibold))
                    Text(finding.asset).foregroundStyle(.secondary).textSelection(.enabled)
                }
                Spacer()
            }
            // Evidence and limitations can contain scanned paths/names: always literal, never Markdown.
            field("Evidence", finding.evidence, mono: true, trusted: false)
            field("Why it matters", finding.why, trusted: true)
            field("What to do", finding.recommendation, trusted: true)
            if let l = finding.limitations { field("Limitations", l, trusted: false) }
            HStack {
                Text("First seen \(finding.firstSeen.formatted(date: .abbreviated, time: .shortened)) · rule \(finding.rule)")
                    .font(.caption).foregroundStyle(.tertiary)
                Spacer()
                let area = model.result?.auditSections.first { section in
                    section.findings.contains { $0.id == finding.id && $0.path == finding.path }
                }?.key
                if let path = finding.path, finding.rule.hasPrefix("credentials.") {
                    CheckAgainButton(file: path) { dismiss() }
                } else if let path = finding.path, let root = model.result?.projectRoot(containing: path),
                          finding.rule.hasPrefix("secrets.") || ["deps", "actions", "repo", "code"].contains(area ?? "") {
                    CheckAgainButton(project: root, area: area) { dismiss() }
                } else if let area {
                    AuditRefreshButton(key: area, onStart: { dismiss() })
                } else if finding.rule.hasPrefix("ssh.") {
                    Button("Check again") { model.refreshSSH(); dismiss() }.disabled(model.isScanning)
                } else if [.system, .network, .persistence].contains(finding.category) {
                    AuditRefreshButton(key: "system", onStart: { dismiss() })
                }
            }
            if let path = finding.path, finding.rule.hasPrefix("secrets.") {
                EnvFileActionsBar(path: path)
            }
            HStack {
                if let path = revealPath {
                    Button("Show in Finder") { model.reveal(path) }
                }
                Spacer()
                if let path = finding.path, ScanSettings.canIgnoreFile(of: finding) {
                    IgnoreMenu(path: path) { model.selectedFinding = nil; dismiss() }
                }
                if finding.rule == "credentials.shell-history", let path = finding.path, HistoryScrub.isHistoryFile(path) {
                    HistoryScrubButton(path: path)
                }
                FixButton(finding: finding)
                Button("Done") { dismiss() }.keyboardShortcut(.defaultAction)
            }
        }
        .padding(20)
    }

    var revealPath: String? { finding.path }

    /// `trusted` = Franger's own static wording (Markdown allowed for `code`). Anything derived from
    /// scanned content must pass `trusted: false` so links/formatting in filenames can't render.
    func field(_ label: String, _ text: String, mono: Bool = false, trusted: Bool) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(label).font(.subheadline.weight(.semibold)).foregroundStyle(.secondary)
            (trusted ? Text(LocalizedStringKey(text)) : Text(verbatim: text))
                .font(mono ? .callout.monospaced() : .body).textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
        }
    }
}

struct FindingsView: View {
    let title: String
    let categories: Set<FindingCategory>
    let subtitle: String
    @Environment(AppModel.self) private var model
    @State private var selected = Set<Finding>()
    @State private var review: BulkSecretAction?
    @State private var minimum: Severity = .info

    var items: [Finding] { model.findings.filter { categories.contains($0.category) && $0.severity >= minimum } }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            PageHeader(title: title, subtitle: subtitle) {
                Button { model.refreshSecretFiles() } label: {
                    Label("Check for deleted files", systemImage: "arrow.clockwise")
                }
                .labelStyle(.iconOnly)
                .help("Check for deleted files")
                .disabled(model.checkingSecretFiles || model.isScanning || model.checkingLocal)
                Picker("Show", selection: $minimum) {
                    Text("All").tag(Severity.info)
                    Text("Medium and above").tag(Severity.medium)
                    Text("High and above").tag(Severity.high)
                }
                .pickerStyle(.menu)
                .fixedSize()
            }
            if model.result == nil {
                ScanningPanel()
            } else if items.isEmpty {
                ScanProgressStrip()
                EmptyState(title: "No findings", symbol: "checkmark.shield",
                           description: model.roots.isEmpty ? "Choose project folders in Settings to scan for secrets." : "Nothing matched in the folders you chose.")
            } else {
                ScanProgressStrip()
                let eligible = Set(items.filter(ScanSettings.canIgnoreFile(of:)))
                let chosen = selected.intersection(eligible)
                HStack {
                    Toggle("Select all", isOn: Binding(
                        get: { !eligible.isEmpty && chosen == eligible },
                        set: { selected = $0 ? eligible : [] }
                    )).toggleStyle(.checkbox).disabled(eligible.isEmpty)
                    Text("\(chosen.count) selected").foregroundStyle(.secondary)
                    if !chosen.isEmpty { Button("Clear") { selected = [] }.buttonStyle(.link) }
                    Spacer()
                    ForEach(BulkSecretAction.allCases) { action in
                        Button(action.rawValue + "…") { review = action }
                            .disabled(chosen.isEmpty || model.isScanning || model.checkingLocal)
                    }
                }
                List(items, id: \.self) { f in
                    HStack(alignment: .findingTitle, spacing: 12) {
                        Toggle(f.asset, isOn: Binding(
                            get: { selected.contains(f) },
                            set: { if $0 { selected.insert(f) } else { selected.remove(f) } }
                        )).toggleStyle(.checkbox).labelsHidden().disabled(!eligible.contains(f))
                        Button { model.selectedFinding = f } label: { FindingRow(finding: f) }.buttonStyle(.plain)
                    }
                }
                .listStyle(.plain)
                .scrollContentBackground(.hidden)
                .padding(.vertical, 6)
                .glass()
            }
            if let hidden = model.result?.ignoredFindings.filter({ categories.contains($0.category) }), !hidden.isEmpty {
                HStack(spacing: 6) {
                    Label("\(hidden.count) more hidden by your settings (ignored files or checks turned off).", systemImage: "eye.slash")
                    Button("Settings") { model.section = .settings }.buttonStyle(.link)
                }
                .font(.caption).foregroundStyle(.secondary)
            }
            Label("Env files are checked by Franger; other project files by Gitleaks, which ships with Franger. Git history is a separate check: `frangerctl scan-history`.", systemImage: "info.circle")
                .font(.caption).foregroundStyle(.secondary)
            Spacer(minLength: 0)
        }
        .padding(.horizontal, 32).padding(.vertical, 28)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        .sheet(item: $review) { action in
            BulkSecretReview(action: action, findings: selected.intersection(items)) { selected = [] }
        }
        .onAppear { model.refreshSecretFiles() }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in
            model.refreshSecretFiles()
        }
        .onChange(of: minimum) { selected = [] }
        .onChange(of: items) { selected.formIntersection(items) }
        .sheet(item: Binding(get: { model.selectedFinding }, set: { model.selectedFinding = $0 })) { f in
            FindingDetail(finding: f).frame(width: 560).padding(4)
        }
    }
}

/// Removes the history entries holding secrets, after showing how many and asking.
struct HistoryScrubButton: View {
    @Environment(AppModel.self) private var model
    let path: String
    @State private var plan: HistoryScrub.Plan?
    @State private var outcome: HistoryScrub.Outcome?
    @State private var working = false

    var body: some View {
        Group {
            if let outcome {
                switch outcome {
                case .removed(let n): Label("Removed \(n) entr\(n == 1 ? "y" : "ies"). Now rotate those credentials.", systemImage: "checkmark.circle").foregroundStyle(.green)
                case .nothingToRemove: Text("Nothing left to remove.").foregroundStyle(.secondary)
                case .refused(let why): Text(verbatim: "Not changed: " + why).foregroundStyle(.orange)
                }
            } else {
                Button(working ? "Checking…" : "Remove These Entries…") {
                    working = true
                    Task {
                        let p = path
                        plan = await Task.detached { HistoryScrub.plan(path: p) }.value
                        working = false
                        if plan == nil { outcome = .refused("The file couldn't be read safely.") }
                    }
                }
                .disabled(working)
            }
        }
        .confirmationDialog(plan.map { "Remove \($0.entries) history entr\($0.entries == 1 ? "y" : "ies")?" } ?? "",
                            isPresented: Binding(get: { plan != nil && outcome == nil }, set: { if !$0 { plan = nil } })) {
            Button("Remove", role: .destructive) {
                let p = path
                Task {
                    outcome = await Task.detached { HistoryScrub.remove(path: p) }.value
                    plan = nil
                    if case .removed = outcome { model.recheckLocal(file: p) }
                }
            }
        } message: {
            if let plan {
                Text(verbatim: plan.kinds.joined(separator: ", ") + ". No copy is kept. Close your other terminal windows first: an open shell can write its history back when it exits.")
            }
        }
    }
}
