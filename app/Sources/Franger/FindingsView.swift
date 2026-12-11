import FrangerCore
import SwiftUI

struct FindingRow: View {
    let finding: Finding
    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            SeverityBadge(severity: finding.severity).frame(width: 74, alignment: .leading)
            VStack(alignment: .leading, spacing: 2) {
                Text(finding.title).fontWeight(.medium)
                Text(finding.asset).font(.callout).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
            }
            Spacer()
            Image(systemName: "chevron.right").font(.caption).foregroundStyle(.tertiary)
        }
        .padding(.vertical, 8)
        .contentShape(Rectangle())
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
            field("Evidence", finding.evidence, mono: true)
            field("Why it matters", finding.why)
            field("What to do", finding.recommendation)
            if let l = finding.limitations { field("Limitations", l) }
            Text("First seen \(finding.firstSeen.formatted(date: .abbreviated, time: .shortened)) · rule \(finding.rule)")
                .font(.caption).foregroundStyle(.tertiary)
            HStack {
                if let path = revealPath {
                    Button("Show in Finder") { model.reveal(path) }
                }
                Spacer()
                Button("Done") { dismiss() }.keyboardShortcut(.defaultAction)
            }
        }
        .padding(20)
    }

    var revealPath: String? { finding.path }

    func field(_ label: String, _ text: String, mono: Bool = false) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(label).font(.subheadline.weight(.semibold)).foregroundStyle(.secondary)
            Text(.init(text)).font(mono ? .callout.monospaced() : .body).textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
        }
    }
}

struct FindingsView: View {
    let title: String
    let categories: Set<FindingCategory>
    let subtitle: String
    @Environment(AppModel.self) private var model
    @State private var minimum: Severity = .info

    var items: [Finding] { model.findings.filter { categories.contains($0.category) && $0.severity >= minimum } }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            PageHeader(title: title, subtitle: subtitle) {
                Picker("Show", selection: $minimum) {
                    Text("All").tag(Severity.info)
                    Text("Medium and above").tag(Severity.medium)
                    Text("High and above").tag(Severity.high)
                }
                .pickerStyle(.menu)
                .fixedSize()
            }
            if items.isEmpty {
                ContentUnavailableView(model.result == nil ? "Scanning…" : "No findings",
                                       systemImage: model.result == nil ? "hourglass" : "checkmark.shield",
                                       description: Text(model.roots.isEmpty ? "Choose project folders in Settings to scan for secrets." : "Nothing matched in the folders you chose."))
            } else {
                List(items) { f in
                    Button { model.selectedFinding = f } label: { FindingRow(finding: f) }.buttonStyle(.plain)
                }
                .listStyle(.inset(alternatesRowBackgrounds: true))
                .clipShape(RoundedRectangle(cornerRadius: 10))
            }
            Label("Only .env-style files are inspected so far. Source code and git history scanning (Gitleaks) comes next.", systemImage: "info.circle")
                .font(.caption).foregroundStyle(.secondary)
        }
        .padding(28)
        .sheet(item: Binding(get: { model.selectedFinding }, set: { model.selectedFinding = $0 })) { f in
            FindingDetail(finding: f).frame(width: 560).padding(4)
        }
    }
}
