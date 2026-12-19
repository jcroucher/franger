import FrangerCore
import SwiftUI

struct ProjectsView: View {
    @Environment(AppModel.self) private var model

    /// During the first scan, the projects found so far (their checks fill in when the scan finishes).
    var projects: [Project] { model.result?.projects ?? model.scanProgress?.projects ?? [] }

    var body: some View {
        @Bindable var model = model
        if projects.isEmpty {
            VStack(alignment: .leading, spacing: 20) {
                PageHeader(title: "Projects", subtitle: "Development projects found in your chosen folders.") { RepoCheckButton() }
                if model.roots.isEmpty { OnboardingCard() } else if model.isScanning {
                    ScanningPanel()
                } else {
                    EmptyState(title: "No projects found", symbol: "folder",
                               description: "Franger looks for git repositories and manifests such as package.json or Gemfile.")
                }
                Spacer()
            }
            .padding(.horizontal, 32).padding(.vertical, 28)
        } else {
            VStack(alignment: .leading, spacing: 18) {
                PageHeader(title: "Projects", subtitle: "\(projects.count) projects · \(projects.flatMap(\.envFiles).count) env files in your chosen folders.") { RepoCheckButton() }
                ScanProgressStrip()
                HStack(alignment: .top, spacing: 16) {
                    List(projects, selection: $model.selectedProjectID) { p in
                        ProjectRow(project: p).tag(p.id).padding(.vertical, 3)
                    }
                    .listStyle(.sidebar)
                    .scrollContentBackground(.hidden)
                    .frame(width: 270)
                    .frame(maxHeight: .infinity)
                    .glass()

                    Group {
                        if let id = model.selectedProjectID, let p = projects.first(where: { $0.id == id }) {
                            ProjectDetail(project: p)
                        } else {
                            ContentUnavailableView("Select a project", systemImage: "folder",
                                                   description: Text("Pick one on the left to see its env files and what Franger found."))
                        }
                    }
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                    .glass()
                }
            }
            .padding(.horizontal, 32).padding(.vertical, 28)
        }
    }
}

struct ProjectStatus {
    let symbol: String
    let color: Color
    let text: String

    init(_ p: Project) {
        let hasKeys = p.envFiles.contains { $0.kind == .dotenvxKeys }
        let tracked = p.envFiles.contains { $0.kind == .environment && $0.plaintextCount > 0 && $0.trackedInGit == true }
        if tracked { (symbol, color, text) = ("exclamationmark.octagon.fill", .red, "Secrets committed to git") }
        else if p.codeScan?.secrets.isEmpty == false { (symbol, color, text) = ("exclamationmark.triangle.fill", .orange, "Secrets in code") }
        else if hasKeys { (symbol, color, text) = ("key.fill", .orange, "Plaintext .env.keys") }
        else if p.isProtected { (symbol, color, text) = ("lock.fill", .green, "Encrypted") }
        else if !p.plaintextEnvFiles.isEmpty { (symbol, color, text) = ("lock.open.fill", .orange, "Plaintext env files") }
        else { (symbol, color, text) = ("circle.dashed", .secondary, "No env secrets") }
    }
}

struct ProjectRow: View {
    let project: Project
    var body: some View {
        let st = ProjectStatus(project)
        HStack(spacing: 10) {
            Image(systemName: st.symbol).foregroundStyle(st.color).frame(width: 18)
            VStack(alignment: .leading, spacing: 2) {
                Text(project.name).fontWeight(.medium)
                Text(project.frameworks.isEmpty ? st.text : project.frameworks.joined(separator: " · "))
                    .font(.caption).foregroundStyle(.secondary).lineLimit(1)
            }
            Spacer()
            if !project.envFiles.isEmpty {
                Text("\(project.envFiles.count)").font(.caption.monospacedDigit()).foregroundStyle(.secondary)
                    .padding(.horizontal, 6).background(.quaternary, in: Capsule())
                    .help("\(project.envFiles.count) env file(s)")
            }
        }
        .padding(.vertical, 3)
    }
}

struct ProjectDetail: View {
    let project: Project
    @Environment(AppModel.self) private var model
    @State private var selectedFile: EnvFile.ID?
    @State private var showProtect = false

    var body: some View {
        let st = ProjectStatus(project)
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                VStack(alignment: .leading, spacing: 6) {
                    Text(project.name).font(.title.weight(.semibold))
                    Text(HomeDisplay.tilde(project.path)).foregroundStyle(.secondary).textSelection(.enabled)
                    FlowLayout(spacing: 6) {
                        Label(st.text, systemImage: st.symbol).foregroundStyle(st.color).font(.callout)
                        ForEach(project.frameworks, id: \.self) { Tag(text: $0, color: .accentColor) }
                        if project.isGitRepo { Tag(text: "git") }
                        let held = model.keysHeld(for: project)
                        if !held.isEmpty {
                            Tag(text: "Keys held by Franger: \(held.map(\.fileName).sorted().joined(separator: ", "))", color: .green)
                                .help("Run it with: frangerctl run --project … -- <command>")
                        }
                    }
                }
                FlowLayout(spacing: 8) {
                    CheckAgainButton(project: project.path)
                    Button("Show in Finder") { model.reveal(project.path) }
                        .buttonStyle(PillButtonStyle(colors: Section.projects.colors, prominent: false, compact: true))
                    Button("Protect Project…") { showProtect = true }
                        .buttonStyle(PillButtonStyle(colors: Section.policies.colors, compact: true))
                        .disabled(project.envFiles.isEmpty)
                        .help("Encrypt this project's env files with keys protected by Touch ID")
                }

                CodeScanCard(project: project)

                if project.envFiles.isEmpty {
                    Label("No env files found in this project.", systemImage: "doc").foregroundStyle(.secondary)
                } else {
                    Table(project.envFiles, selection: $selectedFile) {
                        TableColumn("File") { f in
                            HStack(spacing: 6) {
                                Label(f.relativePath, systemImage: f.kind == .dotenvxKeys ? "key" : "doc.text").lineLimit(1)
                                    .foregroundStyle(f.ignored ? .secondary : .primary)
                                if f.ignored { Text("ignored").font(.caption).foregroundStyle(.tertiary) }
                            }
                            .help(f.ignored ? "Ignored in Settings: no findings about this file" : "")
                        }
                        .width(min: 120, ideal: 180)
                        TableColumn("Kind") { f in Text(f.kind.rawValue).foregroundStyle(f.kind == .template ? .secondary : .primary) }
                            .width(86)
                        TableColumn("Protection") { f in ProtectionLabel(file: f) }.width(120)
                        TableColumn("Vars") { f in Text("\(f.variableNames.count)").monospacedDigit() }.width(40)
                        TableColumn("Git") { f in GitLabel(file: f) }.width(76)
                        TableColumn("Mode") { f in
                            Text(f.permissionString).monospaced().foregroundStyle(f.isGroupOrWorldReadable && f.kind != .template ? .orange : .secondary)
                        }
                        .width(40)
                    }
                    .scrollContentBackground(.hidden)
                    .frame(height: min(CGFloat(project.envFiles.count) * 26 + 34, 300))
                    .background(Color.black.opacity(0.18), in: RoundedRectangle(cornerRadius: 12))
                    .clipShape(RoundedRectangle(cornerRadius: 12))

                    if let id = selectedFile, let f = project.envFiles.first(where: { $0.id == id }) {
                        VariableNames(file: f)
                    } else {
                        Text("Select a file to see its variable names. Values are never shown.").font(.callout).foregroundStyle(.secondary)
                    }
                }
            }
            .padding(24)
        }
        .id(project.id)
        .onChange(of: project.id) { selectedFile = nil }
        .sheet(isPresented: $showProtect) { ProtectSheet(project: project) }
        .onReceive(NotificationCenter.default.publisher(for: .init("FrangerShowProtect"))) { _ in showProtect = true }
        .onReceive(NotificationCenter.default.publisher(for: .init("FrangerSelectFirstEnvFile"))) { _ in
            selectedFile = project.envFiles.first(where: { $0.kind == .environment && $0.plaintextCount > 0 })?.id ?? project.envFiles.first?.id
        }
    }
}

/// Gitleaks results for one project: file, rule and line only. Values are never available to the UI.
struct CodeScanCard: View {
    let project: Project
    @Environment(AppModel.self) private var model

    @State private var expanded = false
    @State private var pending: [CodeSecret] = []

    func ignore(_ matches: [CodeSecret]) {
        model.settings.ignoredCodeMatches[project.path, default: []].formUnion(matches)
    }

    var body: some View {
        Card(title: "Secrets in code", symbol: "doc.text.magnifyingglass") {
            if let scan = project.codeScan {
                switch scan.state {
                case .clean:
                    Label("No unignored matches in project files", systemImage: "checkmark.circle").foregroundStyle(.green)
                case .found:
                    Label("\(scan.secrets.count) secret-like value(s) in \(Set(scan.secrets.map(\.relativePath)).count) file(s)",
                          systemImage: "exclamationmark.triangle.fill").foregroundStyle(.orange)
                case .incomplete(let reason):
                    Label { Text(verbatim: "Incomplete: \(reason)") } icon: { Image(systemName: "exclamationmark.circle") }
                        .foregroundStyle(.orange)
                }
                if !scan.secrets.isEmpty {
                    Button("Ignore all \(scan.secrets.count) matches in this project…") { pending = scan.secrets }
                    LazyVStack(alignment: .leading, spacing: 8) {
                        ForEach(Array(scan.secrets.prefix(expanded ? scan.secrets.count : 12).enumerated()), id: \.offset) { _, match in
                            HStack {
                                VStack(alignment: .leading, spacing: 2) {
                                    Button { model.reveal(project.path + "/" + match.relativePath) } label: {
                                        Text(verbatim: match.relativePath + (match.line > 0 ? ":\(match.line)" : ""))
                                            .monospaced().lineLimit(1).truncationMode(.middle)
                                    }
                                    .buttonStyle(.link)
                                    .help("Show in Finder")
                                    Text(verbatim: match.rule + (match.keyName.map { " · " + $0 } ?? ""))
                                        .font(.caption).foregroundStyle(.secondary)
                                }
                                Spacer()
                                Menu("Ignore") {
                                    Button("Ignore this match") { ignore([match]) }
                                    Button("Ignore all current matches in this file…") {
                                        pending = scan.secrets.filter { $0.relativePath == match.relativePath }
                                    }
                                }.fixedSize()
                            }
                        }
                    }.font(.callout)
                    if scan.secrets.count > 12 {
                        Button(expanded ? "Show fewer" : "Show all \(scan.secrets.count) matches") { expanded.toggle() }
                    }
                }
                if let ignored = model.settings.ignoredCodeMatches[project.path], !ignored.isEmpty {
                    DisclosureGroup("Ignored matches (\(ignored.count))") {
                        Button("Restore all ignored matches") { model.settings.ignoredCodeMatches[project.path] = nil }
                        ForEach(ignored.sorted { ($0.relativePath, $0.line, $0.rule) < ($1.relativePath, $1.line, $1.rule) }, id: \.self) { match in
                            HStack {
                                Text(verbatim: "\(match.relativePath):\(match.line) · \(match.rule)")
                                    .font(.caption.monospaced()).lineLimit(2).truncationMode(.middle)
                                Spacer()
                                Button("Restore") {
                                    var remaining = ignored
                                    remaining.remove(match)
                                    model.settings.ignoredCodeMatches[project.path] = remaining.isEmpty ? nil : remaining
                                }
                            }
                        }
                    }
                }
                Text("Scanned with Gitleaks: current files only, not git history. Env files are checked separately. Values are never shown.")
                    .font(.caption).foregroundStyle(.secondary)
            } else {
                Label("Gitleaks is not installed, so only env files were checked.", systemImage: "minus.circle")
                    .foregroundStyle(.secondary)
                Text("Franger's bundled copy is missing or failed its check. See Trusted Components, or reinstall Franger.").font(.caption).foregroundStyle(.secondary)
            }
        }
        .alert("Ignore \(pending.count) matches in \(project.name)?", isPresented: Binding(
            get: { !pending.isEmpty }, set: { if !$0 { pending = [] } }
        ), presenting: pending) { matches in
            Button("Cancel", role: .cancel) {}
            Button("Ignore matches") { ignore(matches) }
        } message: { _ in
            Text("Franger remembers the file, line and rule. A replacement value at the same location can also be hidden. Restore matches here at any time.")
        }
    }
}

struct ProtectionLabel: View {
    let file: EnvFile
    var body: some View {
        switch file.protection {
        case .encrypted: Label("Encrypted", systemImage: "lock.fill").foregroundStyle(.green)
        case .partial: Label("\(file.plaintextCount) plaintext", systemImage: "lock.trianglebadge.exclamationmark").foregroundStyle(.orange)
        case .plaintext: Label("\(file.plaintextCount) plaintext", systemImage: "lock.open").foregroundStyle(.orange)
        case .empty: Text(file.excludedPairCount > 0 ? "Values ignored" : file.excludedPublicKeyCount > 0 ? "Public keys ignored" : "No values").foregroundStyle(.secondary)
        case .notApplicable:
            file.kind == .dotenvxKeys ? AnyView(Label("Private keys", systemImage: "key.fill").foregroundStyle(.red)) : AnyView(Text("—").foregroundStyle(.secondary))
        }
    }
}

struct GitLabel: View {
    let file: EnvFile
    var body: some View {
        if file.trackedInGit == true {
            Text("Committed").foregroundStyle(file.kind == .template ? Color.secondary : Color.red).fontWeight(file.kind == .template ? .regular : .semibold)
        } else if file.ignoredByGitignore == true {
            Text("Ignored").foregroundStyle(.secondary)
        } else if file.trackedInGit == false {
            Text("Untracked").foregroundStyle(.secondary)
        } else {
            Text("—").foregroundStyle(.tertiary)
        }
    }
}

struct VariableNames: View {
    let file: EnvFile
    var body: some View {
        Card(title: "Variables in \(file.relativePath)", symbol: "list.bullet") {
            if file.excludedPairCount > 0 { Text("Ignored pairs: \(file.excludedPairCount)").font(.callout).foregroundStyle(.secondary) }
            if file.excludedPublicKeyCount > 0 {
                Text("Ignored public keys: \(file.excludedPublicKeyCount)").font(.callout).foregroundStyle(.secondary)
            }
            if file.variableNames.isEmpty {
                Text("No variables").foregroundStyle(.secondary)
            } else {
                FlowLayout(spacing: 6) {
                    ForEach(file.variableNames, id: \.self) { name in
                        let risky = file.likelySecretNames.contains(name)
                        Text(name).font(.callout.monospaced())
                            .padding(.horizontal, 7).padding(.vertical, 3)
                            .background((risky ? Color.orange : Color.secondary).opacity(0.13), in: RoundedRectangle(cornerRadius: 5))
                            .help(risky ? "Credential-like name with a plaintext value" : "")
                    }
                }
            }
            Text("Names only. Orange marks credential-like names holding plaintext values. Values are never read out or shown.")
                .font(.caption).foregroundStyle(.secondary)
        }
    }
}

/// Simple wrapping layout for tags.
struct FlowLayout: Layout {
    var spacing: CGFloat = 6

    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        arrange(width: proposal.width ?? .infinity, subviews: subviews).size
    }

    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {
        let r = arrange(width: bounds.width, subviews: subviews)
        for (i, p) in r.points.enumerated() {
            subviews[i].place(at: CGPoint(x: bounds.minX + p.x, y: bounds.minY + p.y), proposal: .unspecified)
        }
    }

    func arrange(width: CGFloat, subviews: Subviews) -> (size: CGSize, points: [CGPoint]) {
        var x: CGFloat = 0, y: CGFloat = 0, rowH: CGFloat = 0, maxX: CGFloat = 0
        var pts: [CGPoint] = []
        for s in subviews {
            let sz = s.sizeThatFits(.unspecified)
            if x > 0 && x + sz.width > width { x = 0; y += rowH + spacing; rowH = 0 }
            pts.append(CGPoint(x: x, y: y))
            x += sz.width + spacing
            rowH = max(rowH, sz.height)
            maxX = max(maxX, x)
        }
        return (CGSize(width: maxX, height: y + rowH), pts)
    }
}
