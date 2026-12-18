import AppKit
import FrangerCore
import SwiftUI

struct OverviewView: View {
    @Environment(AppModel.self) private var model
    @State private var width: CGFloat = 0

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 22) {
                hero
                if model.roots.isEmpty { OnboardingCard() }
                modules
                attention
                if model.result != nil, !model.history.scans.isEmpty { WeekCard() }
                coverage
            }
            .padding(.horizontal, 32)
            .padding(.top, 28)
            .padding(.bottom, 32)
        }
        .scrollIndicators(.never)
        .onGeometryChange(for: CGFloat.self) { $0.size.width } action: { width = $0 }
    }

    var needsAttention: [Finding] { model.findings.filter { $0.severity >= .medium } }

    // MARK: hero

    var hero: some View {
        let projects = model.result?.projects ?? []
        let envFiles = projects.flatMap(\.envFiles).count
        let checks = model.result?.auditChecks.count ?? 0
        let n = needsAttention.count
        let firstScan = model.result == nil
        return HStack(spacing: 44) {
            ScanOrb(issues: firstScan ? nil : n, scanning: model.isScanning) { model.scan() }
            VStack(alignment: .leading, spacing: 10) {
                Text(model.isScanning ? "Checking your Mac…" : firstScan ? "Ready to check your Mac"
                     : n == 0 ? "Nothing needs your attention" : "\(n) thing\(n == 1 ? "" : "s") need\(n == 1 ? "s" : "") your attention")
                    .font(.system(size: 34, weight: .bold, design: .rounded))
                    .contentTransition(.numericText())
                if model.isScanning {
                    VStack(alignment: .leading, spacing: 8) {
                        if let when = model.restoredFrom {
                            Text("Showing the results from \(when.formatted(.relative(presentation: .named))) while it checks again.")
                                .font(.callout).foregroundStyle(.secondary)
                        }
                        Text((model.scanProgress?.step ?? "Starting the scan") + (model.scanProgress?.detail.map { " · " + $0 } ?? ""))
                            .font(.title3).foregroundStyle(.secondary)
                        ProgressView(value: model.scanProgress?.fraction ?? 0).progressViewStyle(.linear).frame(maxWidth: 420)
                    }
                } else {
                if let when = model.restoredFrom {
                    Text("Last full scan \(when, style: .relative) ago. Choose Scan Again to refresh all results.")
                        .font(.callout).foregroundStyle(.secondary)
                }
                Text(firstScan ? "Franger looks at your projects, their env files and this Mac's security settings. Values are never shown or stored."
                     : "Across \(projects.count) project\(projects.count == 1 ? "" : "s"), \(envFiles) env file\(envFiles == 1 ? "" : "s") and \(checks) system checks. Values are never shown or stored.")
                    .font(.title3).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                }
                HStack(spacing: 12) {
                    if n > 0 {
                        Button("Review Issues") {
                            model.section = needsAttention.contains { $0.category == .secrets } ? .secrets : .audit
                        }
                        .buttonStyle(PillButtonStyle(colors: Section.secrets.colors))
                    }
                    Button(model.isScanning ? "Scanning…" : "Scan Again") { model.scan() }
                        .buttonStyle(PillButtonStyle(colors: Section.overview.colors, prominent: n == 0))
                        .disabled(model.isScanning)
                }
                .padding(.top, 8)
            }
            Spacer(minLength: 0)
            if width > 1000 { // the illustration only when there is room for it beside the orb and text
                BrandImage(image: !firstScan && !model.isScanning && n == 0 ? Brand.heroProtected : Brand.heroScanning)
                    .frame(width: width > 1250 ? 280 : 220)
                    // The artwork's own edge is a rough dark halo: fade it into the backdrop.
                    .mask(RadialGradient(colors: [.black, .black, .clear], center: .center, startRadius: 0,
                                         endRadius: (width > 1250 ? 280 : 220) * 0.52))
                    .transition(.opacity.combined(with: .scale(scale: 0.95)))
                    .id(!firstScan && !model.isScanning && n == 0)
            }
        }
        .padding(.vertical, 18)
        .animation(.spring(duration: 0.4), value: n)
    }

    // MARK: modules

    var modules: some View {
        let projects = model.result?.projects ?? []
        let envFiles = projects.flatMap(\.envFiles)
        let plaintext = envFiles.filter { $0.protection == .plaintext || $0.protection == .partial }.count
        let secretIssues = model.findings.filter { $0.category == .secrets && $0.severity >= .medium }.count
        let checks = model.result?.auditChecks ?? []
        let passing = checks.filter { $0.status == .pass }.count
        let monitor = model.monitor.snapshot
        let pending = model.result == nil && model.isScanning // first scan: nothing counted yet
        return LazyVGrid(columns: [GridItem(.adaptive(minimum: 200), spacing: 16)], spacing: 16) {
            ModuleCard(section: .secrets, value: pending ? "–" : "\(secretIssues)",
                       caption: pending ? "Checking…" : plaintext == 0 ? "No plaintext env files" : "\(plaintext) plaintext env file\(plaintext == 1 ? "" : "s")",
                       good: secretIssues == 0) { model.section = .secrets }
            ModuleCard(section: .projects, value: pending ? "\(model.scanProgress?.projects?.count ?? 0)" : "\(projects.count)",
                       caption: pending ? "Found so far" : "\(projects.filter(\.isProtected).count) protected",
                       good: plaintext == 0 || projects.contains(where: \.isProtected)) { model.section = .projects }
            ModuleCard(section: .monitor, value: monitor.isRunning ? "On" : "Off",
                       caption: monitor.badgeCount > 0 ? "\(monitor.badgeCount) incident\(monitor.badgeCount == 1 ? "" : "s") today" : monitor.isRunning ? "Watching credentials" : "Not running",
                       good: monitor.isRunning && monitor.badgeCount == 0) { model.section = .monitor }
            ModuleCard(section: .audit, value: checks.isEmpty ? "–" : "\(passing)/\(checks.count)",
                       caption: checks.isEmpty ? (pending ? "Checking…" : "Not checked yet") : "\(checks.count - passing) need a look",
                       good: passing == checks.count) { model.section = .audit }
        }
    }

    // MARK: needs attention

    var attention: some View {
        let top = needsAttention.prefix(8)
        return Card(title: "Needs attention", symbol: "flag.fill") {
            if model.result == nil {
                HStack { ProgressView().controlSize(.small); Text("Running first scan…").foregroundStyle(.secondary) }
            } else if top.isEmpty {
                Label("Nothing above low severity. Nice.", systemImage: "checkmark.seal.fill")
                    .foregroundStyle(Section.monitor.tint)
            } else {
                VStack(spacing: 0) {
                    ForEach(Array(top)) { f in
                        Button { model.selectedFinding = f } label: { FindingRow(finding: f) }
                            .buttonStyle(.plain)
                        if f.id != top.last?.id { Divider().opacity(0.4) }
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
        let gitleaks = model.result?.secretScanner != nil
        return Card(title: "What Franger can see", symbol: "scope") {
            VStack(alignment: .leading, spacing: 8) {
                CoverageRow(state: .pass, text: "System settings: SIP, FileVault, Gatekeeper, firewall, sharing, updates")
                CoverageRow(state: .pass, text: "Launch agents and daemons")
                CoverageRow(state: model.roots.isEmpty ? .unknown : .pass,
                            text: model.roots.isEmpty ? "Projects: no folders chosen yet" : "Projects and env files in \(model.roots.count) folder\(model.roots.count == 1 ? "" : "s")")
                CoverageRow(state: model.result == nil ? .unknown : gitleaks ? .pass : .warning,
                            text: model.result == nil ? "Secrets in project files: checking…"
                                : gitleaks ? "Secrets in project files (Gitleaks, working tree; git history isn't scanned)"
                                           : "Secrets in project files: Gitleaks is missing or failed its check (see Trusted Components)")
                CoverageRow(state: model.hasFullDiskAccess ? .pass : .warning,
                            text: model.hasFullDiskAccess ? "Folders macOS protects: privacy permissions, Mail, Safari and others (Full Disk Access)"
                                                          : "Folders macOS protects: not readable until you give Franger Full Disk Access")
                if !model.hasFullDiskAccess {
                    Button("Open Full Disk Access settings") { NSWorkspace.shared.open(URL(string: FullDiskAccess.settingsURL)!) }
                        .buttonStyle(PillButtonStyle(colors: Section.overview.colors, compact: true))
                        .padding(.leading, 26)
                }
                CoverageRow(state: .warning, text: "Listening ports: only your own processes are visible without elevated access")
                CoverageRow(state: model.monitor.snapshot.isRunning ? .pass : .unknown,
                            text: model.monitor.snapshot.isRunning ? "Live credential-access monitoring: running"
                                                                   : "Live credential-access monitoring: not running (see Live Monitor)")
            }
            Text("Franger never shows, stores or sends secret values. It changes files only when you protect a project.")
                .font(.caption).foregroundStyle(.secondary).padding(.top, 4)
        }
    }
}

/// The big round button on the overview: the count of things to review, green when there are none, and a
/// spinning ring while a scan runs.
struct ScanOrb: View {
    let issues: Int?
    let scanning: Bool
    let action: () -> Void
    @State private var spin = false
    @State private var hover = false

    var colors: [Color] {
        if scanning || issues == nil { return Section.overview.colors }
        return issues == 0 ? Section.monitor.colors : Section.secrets.colors
    }

    var body: some View {
        Button(action: action) {
            ZStack {
                Circle().fill(colors[1].opacity(0.35)).frame(width: 230, height: 230).blur(radius: 40)
                Circle().stroke(Color.white.opacity(0.07), lineWidth: 10).frame(width: 196, height: 196)
                Circle()
                    .trim(from: 0, to: scanning ? 0.28 : 1)
                    .stroke(AngularGradient(colors: colors + [colors[0]], center: .center),
                            style: StrokeStyle(lineWidth: 10, lineCap: .round))
                    .frame(width: 196, height: 196)
                    .rotationEffect(.degrees(spin ? 360 : 0))
                    .animation(scanning ? .linear(duration: 1.1).repeatForever(autoreverses: false) : .spring(duration: 0.6), value: spin)
                Circle()
                    .fill(LinearGradient(colors: colors, startPoint: .topLeading, endPoint: .bottomTrailing))
                    .overlay(Circle().fill(LinearGradient(colors: [.white.opacity(0.35), .clear], startPoint: .top, endPoint: .center)).blendMode(.softLight))
                    .frame(width: 160, height: 160)
                    .shadow(color: colors[1].opacity(0.6), radius: 24, y: 10)
                VStack(spacing: 2) {
                    if scanning {
                        Image(systemName: "magnifyingglass").font(.system(size: 40, weight: .semibold))
                        Text("Scanning").font(.system(size: 14, weight: .semibold, design: .rounded))
                    } else if let issues {
                        if issues == 0 {
                            Image(systemName: "checkmark").font(.system(size: 52, weight: .bold))
                        } else {
                            Text("\(issues)").font(.system(size: 56, weight: .bold, design: .rounded)).contentTransition(.numericText())
                        }
                        Text(issues == 0 ? "All clear" : "to review").font(.system(size: 14, weight: .semibold, design: .rounded)).opacity(0.85)
                    } else {
                        Text("Scan").font(.system(size: 30, weight: .bold, design: .rounded))
                    }
                }
                .foregroundStyle(.white)
            }
            .frame(width: 230, height: 230)
            .scaleEffect(hover && !scanning ? 1.03 : 1)
            .contentShape(Circle())
        }
        .buttonStyle(.plain)
        .disabled(scanning)
        .onHover { hover = $0 }
        .animation(.spring(duration: 0.3), value: hover)
        .animation(.easeInOut(duration: 0.4), value: colors)
        .onChange(of: scanning, initial: true) { _, now in spin = now }
        .help(scanning ? "Scanning…" : "Scan again (⌘R)")
    }
}

struct ModuleCard: View {
    let section: Section
    let value: String
    let caption: String
    let good: Bool
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            VStack(alignment: .leading, spacing: 14) {
                HStack {
                    IconTile(symbol: section.symbol, colors: section.colors, size: 36)
                    Spacer()
                    Image(systemName: "chevron.right").font(.caption.weight(.bold)).foregroundStyle(.tertiary)
                }
                VStack(alignment: .leading, spacing: 2) {
                    Text(section.rawValue).font(.system(size: 13, weight: .medium)).foregroundStyle(.secondary)
                    Text(value).font(.system(size: 30, weight: .bold, design: .rounded)).monospacedDigit()
                        .contentTransition(.numericText())
                    HStack(spacing: 5) {
                        Circle().fill(good ? Section.monitor.tint : Section.secrets.tint).frame(width: 6, height: 6)
                        Text(caption).font(.caption).foregroundStyle(.secondary).lineLimit(1)
                    }
                }
            }
            .padding(18)
            .frame(maxWidth: .infinity, alignment: .leading)
            .glass()
            .contentShape(RoundedRectangle(cornerRadius: Theme.corner))
        }
        .buttonStyle(.plain)
        .hoverLift()
    }
}

struct CoverageRow: View {
    let state: CheckStatus
    let text: String
    var body: some View {
        Label { Text(text) } icon: { Image(systemName: state.symbol).foregroundStyle(state.color) }
    }
}

struct OnboardingCard: View {
    @Environment(AppModel.self) private var model
    @State private var picking = false

    var body: some View {
        Card {
            HStack(alignment: .top, spacing: 16) {
                IconTile(symbol: "folder.badge.plus", colors: Section.projects.colors, size: 44)
                VStack(alignment: .leading, spacing: 8) {
                    Text("Choose where you keep your code").font(.title3.weight(.semibold))
                    Text("Franger looks for projects and .env files only inside folders you choose. It reads variable names, never shows values, and changes nothing.")
                        .foregroundStyle(.secondary)
                    HStack {
                        if let s = model.suggestedRoot {
                            Button("Add \(HomeDisplay.tilde(s))") { model.addRoots([URL(fileURLWithPath: s)]) }
                                .buttonStyle(PillButtonStyle(colors: Section.projects.colors))
                        }
                        Button("Choose Folder…") { picking = true }
                            .buttonStyle(PillButtonStyle(colors: Section.projects.colors, prominent: false))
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

/// The weekly exposure report: what changed in the last seven days, and the three things to fix first.
struct WeekCard: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        let r = ExposureReport.make(scans: model.history.scans, findings: model.findings)
        Card(title: "This week", symbol: "calendar") {
            HStack(spacing: 24) {
                figure("\(r.newFindings.count)", "new")
                figure("\(r.resolved)", "resolved")
                figure("\(r.appeared.count)", "appeared or changed")
                figure("\(r.scans)", r.scans == 1 ? "scan" : "scans")
            }
            if !r.newFindings.isEmpty || !r.appeared.isEmpty {
                VStack(alignment: .leading, spacing: 4) {
                    ForEach((r.newFindings + r.appeared).prefix(5)) { e in
                        HStack(spacing: 8) {
                            SeverityBadge(severity: e.severity)
                            Text(verbatim: e.title).lineLimit(1)
                            Text(verbatim: e.detail).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                        }
                        .font(.callout)
                    }
                }
            }
            Text("Fix first").font(.subheadline.weight(.semibold)).foregroundStyle(.secondary).padding(.top, 4)
            if r.fixFirst.isEmpty {
                Label("Nothing medium or above is open.", systemImage: "checkmark.circle").foregroundStyle(.secondary)
            } else {
                ForEach(Array(r.fixFirst.enumerated()), id: \.element.id) { n, f in
                    Button { model.selectedFinding = f; model.section = f.category == .secrets ? .secrets : f.category == .credentials ? .credentials : .audit } label: {
                        HStack(spacing: 8) {
                            Text("\(n + 1).").monospacedDigit().foregroundStyle(.secondary)
                            SeverityBadge(severity: f.severity)
                            Text(verbatim: f.title).lineLimit(1)
                            Text(verbatim: f.asset).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                            Spacer(minLength: 0)
                        }
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                }
            }
            HStack {
                Spacer()
                Button("Copy Report") {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(r.text, forType: .string)
                }
                .controlSize(.small)
            }
        }
    }

    func figure(_ value: String, _ label: String) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(value).font(.title2.weight(.semibold)).monospacedDigit()
            Text(label).font(.caption).foregroundStyle(.secondary)
        }
    }
}
