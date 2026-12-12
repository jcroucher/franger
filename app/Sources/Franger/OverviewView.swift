import FrangerCore
import SwiftUI

struct OverviewView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                PageHeader(title: "Overview", subtitle: "What is exposed on this Mac, and what to do about it.")
                if model.roots.isEmpty { OnboardingCard() }
                tiles
                attention
                coverage
            }
            .padding(28)
        }
    }

    // MARK: tiles

    var tiles: some View {
        let projects = model.result?.projects ?? []
        let envFiles = projects.flatMap(\.envFiles)
        let plaintext = envFiles.filter { $0.protection == .plaintext || $0.protection == .partial }.count
        let keysFiles = envFiles.filter { $0.kind == .dotenvxKeys }.count
        let checks = model.result?.auditChecks ?? []
        return Grid(horizontalSpacing: 14, verticalSpacing: 14) {
            GridRow {
                Tile(title: "Findings", symbol: "exclamationmark.shield", action: { model.section = .secrets }) {
                    HStack(alignment: .firstTextBaseline, spacing: 14) {
                        ForEach([Severity.critical, .high, .medium, .low], id: \.self) { s in
                            VStack(spacing: 2) {
                                Text("\(model.count(s))").font(.title.weight(.semibold).monospacedDigit())
                                    .foregroundStyle(model.count(s) > 0 ? s.color : .secondary)
                                Text(s.label).font(.caption).foregroundStyle(.secondary)
                            }
                        }
                    }
                }
                Tile(title: "Projects", symbol: "folder", action: { model.section = .projects }) {
                    BigNumber(value: projects.count, caption: "\(projects.filter(\.isProtected).count) protected")
                }
                Tile(title: "Plaintext env files", symbol: "doc.plaintext", action: { model.section = .projects }) {
                    BigNumber(value: plaintext, caption: keysFiles > 0 ? "\(keysFiles) .env.keys file(s)" : "of \(envFiles.count) env files",
                              tint: plaintext > 0 ? .orange : .green)
                }
                Tile(title: "System checks", symbol: "checklist", action: { model.section = .audit }) {
                    HStack(spacing: 16) {
                        ForEach([CheckStatus.pass, .warning, .fail, .unknown], id: \.self) { st in
                            let n = checks.filter { $0.status == st }.count
                            VStack(spacing: 2) {
                                Image(systemName: st.symbol).foregroundStyle(n > 0 ? st.color : .secondary.opacity(0.5))
                                Text("\(n)").font(.title3.weight(.semibold).monospacedDigit())
                            }
                            .help(st.label)
                        }
                    }
                }
            }
        }
    }

    // MARK: needs attention

    var attention: some View {
        let top = model.findings.filter { $0.severity >= .medium }.prefix(8)
        return Card(title: "Needs attention", symbol: "flag") {
            if model.result == nil {
                HStack { ProgressView().controlSize(.small); Text("Running first scan…").foregroundStyle(.secondary) }
            } else if top.isEmpty {
                Label("Nothing above low severity. Nice.", systemImage: "checkmark.seal")
                    .foregroundStyle(.green)
            } else {
                VStack(spacing: 0) {
                    ForEach(Array(top)) { f in
                        Button { model.selectedFinding = f } label: { FindingRow(finding: f) }
                            .buttonStyle(.plain)
                        if f.id != top.last?.id { Divider() }
                    }
                }
            }
        }
        .sheet(item: Binding(get: { model.selectedFinding }, set: { model.selectedFinding = $0 })) { f in
            FindingDetail(finding: f).frame(width: 560).padding(4)
        }
    }

    // MARK: coverage

    var coverage: some View {
        Card(title: "Coverage", symbol: "scope") {
            VStack(alignment: .leading, spacing: 8) {
                CoverageRow(state: .pass, text: "System settings audit — SIP, FileVault, Gatekeeper, firewall, sharing, updates")
                CoverageRow(state: .pass, text: "Launch agents and daemons inventory")
                CoverageRow(state: model.roots.isEmpty ? .unknown : .pass,
                            text: model.roots.isEmpty ? "Projects — no folders chosen yet" : "Projects and env files in \(model.roots.count) folder(s)")
                CoverageRow(state: .warning, text: "Listening ports — only your user's processes are visible without elevated access")
                CoverageRow(state: .unknown, text: "Secret scanning of source code and git history — Gitleaks integration pending")
                CoverageRow(state: model.monitor.snapshot.isRunning ? .pass : .unknown,
                            text: model.monitor.snapshot.isRunning ? "Live credential-access monitoring — running"
                                                                   : "Live credential-access monitoring — not running (see Live Monitor)")
            }
            Text("Franger is read-only in this version. It never prints, stores or sends secret values.")
                .font(.caption).foregroundStyle(.secondary).padding(.top, 4)
        }
    }
}

struct CoverageRow: View {
    let state: CheckStatus
    let text: String
    var body: some View {
        Label { Text(text) } icon: { Image(systemName: state.symbol).foregroundStyle(state.color) }
    }
}

struct Tile<Content: View>: View {
    let title: String
    let symbol: String
    var action: () -> Void
    @ViewBuilder var content: Content
    @State private var hover = false

    var body: some View {
        Button(action: action) {
            VStack(alignment: .leading, spacing: 12) {
                Label(title, systemImage: symbol).font(.subheadline.weight(.medium)).foregroundStyle(.secondary)
                content
                Spacer(minLength: 0)
            }
            .padding(16)
            .frame(maxWidth: .infinity, minHeight: 110, alignment: .topLeading)
            .background(.background.secondary, in: RoundedRectangle(cornerRadius: 12))
            .overlay(RoundedRectangle(cornerRadius: 12).strokeBorder(hover ? Color.accentColor.opacity(0.6) : Color(nsColor: .separatorColor).opacity(0.5)))
            .contentShape(RoundedRectangle(cornerRadius: 12))
        }
        .buttonStyle(.plain)
        .onHover { hover = $0 }
    }
}

struct BigNumber: View {
    let value: Int
    let caption: String
    var tint: Color = .primary
    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            Text("\(value)").font(.system(size: 34, weight: .semibold, design: .rounded).monospacedDigit()).foregroundStyle(tint)
            Text(caption).font(.caption).foregroundStyle(.secondary)
        }
    }
}

struct OnboardingCard: View {
    @Environment(AppModel.self) private var model
    @State private var picking = false

    var body: some View {
        Card {
            HStack(alignment: .top, spacing: 16) {
                Image(systemName: "folder.badge.plus").font(.system(size: 30)).foregroundStyle(.tint)
                VStack(alignment: .leading, spacing: 8) {
                    Text("Choose where you keep your code").font(.title3.weight(.semibold))
                    Text("Franger looks for projects and .env files only inside folders you choose. It reads variable names, never shows values, and changes nothing.")
                        .foregroundStyle(.secondary)
                    HStack {
                        if let s = model.suggestedRoot {
                            Button("Add \((s as NSString).abbreviatingWithTildeInPath)") { model.addRoots([URL(fileURLWithPath: s)]) }
                                .buttonStyle(.borderedProminent)
                        }
                        Button("Choose Folder…") { picking = true }
                    }
                    .padding(.top, 4)
                }
            }
        }
        .fileImporter(isPresented: $picking, allowedContentTypes: [.folder], allowsMultipleSelection: true) { r in
            if case .success(let urls) = r { model.addRoots(urls) }
        }
    }
}
