import AppKit
import FrangerCore
import FrangerMonitor
import FrangerSecrets
import Observation
import SwiftUI

/// What the Live Monitor screen shows, read from the monitor database that `frangerctl monitor` writes.
/// The app never creates that database and never changes it; it polls it every few seconds.
struct MonitorSnapshot: Sendable {
    var available = false
    var health: MonitorHealth?
    var incidents: [Incident] = []
    var accesses: [SensitiveAccess] = []
    var baselineCount = 0
    var learningSince: Date?
    var exclusions: [MonitorStore.Exclusion] = []
    var error: String?

    nonisolated static func load() -> MonitorSnapshot {
        let env = ProcessInfo.processInfo.environment
        if env["FRANGER_SNAPSHOT_DIR"] != nil && env["FRANGER_DATA_DIR"] == nil { return MonitorSnapshot() }
        guard let store = MonitorStore(readOnlyDirectory: MonitorStore.defaultDirectory) else { return MonitorSnapshot() }
        var s = MonitorSnapshot(available: true)
        do {
            s.health = try store.health()
            s.incidents = try store.incidents(limit: 50)
            s.accesses = try store.recentAccesses(limit: 150)
            s.baselineCount = try store.baseline().count
            s.learningSince = try store.meta("learning_started").flatMap(Double.init).map { Date(timeIntervalSince1970: $0) }
            s.exclusions = try store.exclusions()
        } catch {
            s.error = "\(error)"
        }
        return s
    }

    /// Sidebar badge: medium and high incidents seen in the last day.
    var badgeCount: Int {
        let since = Date().addingTimeInterval(-86_400)
        return incidents.filter { $0.severity >= .medium && $0.lastSeen > since }.count
    }

    var isRunning: Bool { health.map { $0.state == .running && !$0.isStale() } ?? false }
}

@MainActor @Observable
final class MonitorModel {
    var snapshot = MonitorSnapshot()
    /// System Integrity Protection, checked once at launch (changing it needs a restart anyway).
    var sipEnabled: Bool?
    private var polling: Task<Void, Never>?

    /// Which of the three run modes is in effect right now (PLAN §7.1).
    var runMode: RunMode { RunMode.evaluate(health: snapshot.health, sipEnabled: sipEnabled) }

    /// Whether Franger's native client can run here: the signed release carries Apple's profile; a build from
    /// source needs SIP off (and `build-app.sh --developer-mode`).
    var nativeClientPossible: Bool {
        Bundle.main.url(forResource: "embedded", withExtension: "provisionprofile") != nil || sipEnabled == false
    }

    init() {
        Task { [weak self] in
            let sip = await Task.detached { SystemAudit.sipEnabled() }.value
            self?.sipEnabled = sip
        }
        polling = Task { [weak self] in
            while !Task.isCancelled {
                let s = await Task.detached { MonitorSnapshot.load() }.value
                self?.snapshot = s
                try? await Task.sleep(for: .seconds(3))
            }
        }
    }
}

struct LiveMonitorView: View {
    /// In the playground (sandbox) the monitor must write where this window reads, so the command carries the folder.
    var monitorCommand: String {
        let env = AppModel.sandboxDirectory.map { "FRANGER_DATA_DIR=\(shellQuoted($0)) " } ?? ""
        if model.monitor.nativeClientPossible {
            // Only the root-owned installed copy is ever run with sudo; the one in the app bundle is user-writable.
            let stream = Coverage.nativeCommand(frangerctl: env + shellQuotedPath(model.frangerctlPath))
            if NativeClientInstall.installed != nil { return stream }
            let built = (model.frangerctlPath as NSString).deletingLastPathComponent + "/franger-es"
            return NativeClientInstall.installCommand(from: built) + " && \\\n" + stream
        }
        return Coverage.command(frangerctl: env + shellQuotedPath(model.frangerctlPath))
    }

    @Environment(AppModel.self) private var model
    @State private var unexpectedOnly = true
    @State private var copied = false
    @State private var respondTo: Incident?
    @State private var ignoreError: String?
    @State private var confirmClear = false

    var snap: MonitorSnapshot { model.monitor.snapshot }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                PageHeader(title: "Live Monitor", subtitle: "Which programs open your credentials. Stored only on this Mac.") {
                    statusPill
                }
                statusCard
                coverageCard
                incidentsCard
                accessesCard
                Text("Franger records paths and program identities, never file contents or command lines. Accesses are kept for 30 days.")
                    .font(.caption).foregroundStyle(.secondary)
            }
            .padding(28)
        }
        // Developer screenshots (DevSnapshots) open the latest high alert's plan.
        .onReceive(NotificationCenter.default.publisher(for: .init("FrangerShowResponse"))) { _ in
            respondTo = snap.incidents.first { $0.severity == .high } ?? snap.incidents.first
        }
        .sheet(item: $respondTo) { incident in
            ResponseSheet(plan: IncidentResponse.plan(for: incident, all: snap.incidents)).frame(width: 640, height: 720)
        }
    }

    // MARK: status

    var statusPill: some View {
        let (text, color): (String, Color) = {
            guard let h = snap.health else { return ("Never run", .secondary) }
            if h.isStale() { return ("Stopped unexpectedly", .red) }
            switch h.state {
            case .running: return ("Running", .green)
            case .stopped: return (h.provider == "replay" ? "Replay finished" : "Stopped", .orange)
            case .failed: return ("Failed to start", .red)
            }
        }()
        return Label(text, systemImage: "circle.fill")
            .font(.callout.weight(.medium))
            .foregroundStyle(color)
            .padding(.horizontal, 10).padding(.vertical, 4)
            .background(color.opacity(0.12), in: Capsule())
    }

    var statusCard: some View {
        Card(title: "Monitoring", symbol: "waveform.path.ecg") {
            if let h = snap.health {
                HStack(spacing: 28) {
                    stat("Events read", h.lines.formatted())
                    stat("Rate", h.provider == "replay" ? "— (replay)" : "\(Int(h.eventsPerSecond).formatted())/s")
                    stat("Sensitive", h.sensitive.formatted())
                    stat("Dropped by macOS", h.dropped.formatted(), bad: h.dropped > 0)
                    stat("Last event", h.lastEventAt.map { $0.formatted(.relative(presentation: .named)) } ?? "—")
                    stat("Baseline", "\(snap.baselineCount) pairs")
                    Spacer()
                }
                if let since = snap.learningSince {
                    Text("Learning what's normal since \(since.formatted(date: .abbreviated, time: .shortened)). During learning (7 days by default) new programs are remembered quietly; after that, a program opening a kind of credential for the first time is reported.")
                        .font(.callout).foregroundStyle(.secondary)
                }
            }
            ModeLine(mode: model.monitor.runMode)
            if model.extensions.isBundled {
                ExtensionPanel(ext: model.extensions, health: snap.health)
            } else if !snap.isRunning {
                VStack(alignment: .leading, spacing: 8) {
                    Text(model.monitor.nativeClientPossible
                         ? (NativeClientInstall.installed != nil
                            ? "Start it from a terminal app that has Full Disk Access (System Settings › Privacy & Security). Franger's own Endpoint Security client runs with sudo from a root-owned folder and only reports events; the database stays yours."
                            : "Start it from a terminal app that has Full Disk Access (System Settings › Privacy & Security). The first part copies franger-es to a folder only root can change, so no other program can swap what sudo runs. Do this only with a Franger you built yourself.")
                         : "Start it from a terminal app that has Full Disk Access (System Settings › Privacy & Security). Only Apple's eslogger runs with sudo; Franger runs as you.")
                        .font(.callout)
                    HStack(alignment: .top) {
                        Text(verbatim: monitorCommand)
                            .font(.callout.monospaced()).textSelection(.enabled)
                            .padding(8).frame(maxWidth: .infinity, alignment: .leading)
                            .background(Color.black.opacity(0.25), in: RoundedRectangle(cornerRadius: 8))
                        Button(copied ? "Copied" : "Copy") {
                            NSPasteboard.general.clearContents()
                            NSPasteboard.general.setString(monitorCommand, forType: .string)
                            copied = true
                        }
                        .buttonStyle(PillButtonStyle(colors: Section.monitor.colors, compact: true))
                    }
                }
            }
            if let e = snap.error {
                Text(verbatim: e).font(.caption.monospaced()).foregroundStyle(.red)
            }
        }
    }

    func shellQuotedPath(_ p: String) -> String {
        p.allSatisfy { $0.isLetter || $0.isNumber || "/._-".contains($0) } ? p : "'" + p.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    var coverageCard: some View {
        let gaps = Coverage.gaps(snap.health)
        return Card(title: "What the monitor can see", symbol: "scope") {
            VStack(alignment: .leading, spacing: 8) {
                ForEach(gaps) { g in
                    Label {
                        Text(g.text).foregroundStyle(g.level == .info ? .secondary : .primary)
                    } icon: {
                        Image(systemName: g.level == .problem ? "xmark.octagon.fill" : g.level == .warning ? "exclamationmark.triangle.fill" : "info.circle")
                            .foregroundStyle(g.level == .problem ? .red : g.level == .warning ? .orange : .secondary)
                    }
                    .font(g.level == .info ? .callout : .body)
                }
            }
        }
    }

    // MARK: incidents

    /// Incidents not covered by an active exclusion (a program the user chose to ignore).
    var shownIncidents: [Incident] {
        snap.incidents.filter { !MonitorStore.hides(snap.exclusions, $0) }
    }

    /// Ignores the incident's program for each kind of credential it lists, for 30 days, through frangerctl (the one
    /// writer of the monitor's settings; the monitor reports each new exclusion). Not offered for techniques
    /// (keychain dumps and the like), Franger's data, decoys, programs that run whatever they're given (shells,
    /// script runtimes, Apple's general tools), or names with hidden characters.
    func ignoreAction(for inc: Incident) -> (() -> Void)? {
        let p = inc.process
        guard inc.behaviour == nil, !inc.accessorKey.hasPrefix("behaviour:"), !inc.accessorKey.isEmpty,
              IncidentResponse.visible(inc.accessorKey) == inc.accessorKey, !inc.categories.isEmpty,
              !inc.categories.contains(.frangerData), !inc.categories.contains(.canary),
              StealerRules.runtime(forExecutable: p.executablePath) == nil,
              !(p.signingID.map { TrustPolicy.generalPurposeTools.contains($0) || TrustPolicy.isInterpreter($0) } ?? false),
              !TrustPolicy.isCommandLineTool(p.executablePath) || p.teamID != nil else { return nil }
        let calls = inc.categories.map {
            ["monitor", "exclude", inc.accessorKey, "--days", "30", "--category", $0.rawValue, "--note", "Ignored from the Franger app: \(inc.title)"]
        }
        let tool = model.frangerctlPath
        return {
            Task {
                var failed: Int32 = 0
                for args in calls { let s = await Self.run(tool, args); if s != 0 { failed = s } }
                ignoreError = failed == 0 ? nil : "Couldn't add the exclusion (frangerctl exit \(failed))."
            }
        }
    }

    func clearAll() {
        let tool = model.frangerctlPath
        Task {
            let s = await Self.run(tool, ["monitor", "clear", "--from-app"])
            ignoreError = s == 0 ? nil : "Couldn't clear the alerts (frangerctl exit \(s))."
        }
    }

    @concurrent nonisolated static func run(_ tool: String, _ args: [String]) async -> Int32 {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: tool)
        p.arguments = args
        p.standardOutput = FileHandle.nullDevice
        p.standardError = FileHandle.nullDevice
        do { try p.run(); p.waitUntilExit(); return p.terminationStatus } catch { return -1 }
    }

    var incidentsCard: some View {
        Card(title: "Incidents", symbol: "exclamationmark.shield") {
            if !snap.incidents.isEmpty {
                HStack {
                    Spacer()
                    Button("Clear all…") { confirmClear = true }
                        .buttonStyle(.borderless)
                        .confirmationDialog("Clear all alerts?", isPresented: $confirmClear) {
                            Button("Clear alerts", role: .destructive, action: clearAll)
                        } message: {
                            Text("The list starts fresh, and new activity starts new alerts. Nothing is deleted: the alerts and the "
                                 + "access history are kept (`frangerctl monitor status --all`), and clearing is itself recorded as an alert.")
                        }
                }
            }
            if snap.incidents.isEmpty {
                Text(snap.health == nil ? "Nothing yet: the monitor hasn't run." : "Nothing unusual seen.").foregroundStyle(.secondary)
            } else {
                VStack(alignment: .leading, spacing: 0) {
                    ForEach(Array(shownIncidents.prefix(25).enumerated()), id: \.element.id) { i, inc in
                        if i > 0 { Divider().padding(.vertical, 10) }
                        IncidentRow(incident: inc, respond: { respondTo = inc }, ignore: ignoreAction(for: inc))
                    }
                }
            }
            if !snap.exclusions.isEmpty {
                let hidden = snap.incidents.count - shownIncidents.count
                Text("\(snap.exclusions.count) exclusion(s) active, each with an expiry. Excluded programs are still recorded, just not reported."
                     + (hidden > 0 ? " \(hidden) earlier alert(s) from them are hidden." : "") + " See them with `frangerctl monitor status`.")
                    .font(.caption).foregroundStyle(.secondary)
            }
            if let ignoreError { Text(ignoreError).font(.caption).foregroundStyle(.red) }
        }
    }

    var accessesCard: some View {
        let shown = snap.accesses.filter { !unexpectedOnly || !$0.trust.isExpected }.prefix(40)
        return Card(title: "Recent credential access", symbol: "doc.badge.ellipsis") {
            Toggle("Hide expected (indexers, security software, apps opening their own data)", isOn: $unexpectedOnly)
                .toggleStyle(.checkbox).font(.callout)
            if shown.isEmpty {
                Text("None recorded.").foregroundStyle(.secondary)
            } else {
                Grid(alignment: .leading, horizontalSpacing: 14, verticalSpacing: 6) {
                    GridRow {
                        ForEach(["When", "Asset", "Path", "Program", "Signed by"], id: \.self) {
                            Text($0).font(.caption.weight(.semibold)).foregroundStyle(.secondary)
                        }
                    }
                    ForEach(Array(shown)) { a in
                        GridRow {
                            Text(a.time.formatted(date: .omitted, time: .standard)).monospacedDigit()
                            Tag(text: a.category.label, color: a.category.isCredentialStore ? .orange : .blue)
                            Text(a.displayPath + (a.destination.map { " → " + PathDisplay.familiar($0) } ?? ""))
                                .lineLimit(1).truncationMode(.middle).help(a.path)
                            Text("\(a.process.displayName) (\(a.kind.rawValue))").lineLimit(1)
                            Text(a.trust.label ?? signer(a.process)).foregroundStyle(a.trust.isExpected ? Color.secondary : .primary).lineLimit(1)
                        }
                        .font(.callout)
                    }
                }
            }
        }
    }

    func stat(_ label: String, _ value: String, bad: Bool = false) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(label).font(.caption).foregroundStyle(.secondary)
            Text(value).font(.title3.weight(.medium)).foregroundStyle(bad ? .red : .primary)
        }
    }
}

func signer(_ p: ProcessIdentity) -> String {
    if p.platformBinary { return "Apple (part of macOS)" }
    if let t = p.teamID { return "Developer team \(t)" }
    return "Unsigned / ad-hoc"
}

struct IncidentRow: View {
    let incident: Incident
    var respond: (() -> Void)?
    var ignore: (() -> Void)?
    @State private var expanded = false
    @State private var confirmIgnore = false

    var body: some View {
        let p = incident.process
        VStack(alignment: .leading, spacing: 6) {
            HStack(alignment: .firstTextBaseline, spacing: 8) {
                Text(incident.severity.label.uppercased())
                    .font(.system(size: 10, weight: .bold, design: .rounded))
                    .padding(.horizontal, 6).padding(.vertical, 2)
                    .foregroundStyle(.white)
                    .background((incident.severity == .high ? Color.orange : incident.severity == .medium ? .yellow : .blue).gradient, in: Capsule())
                Text(incident.title).font(.headline)
                Spacer()
                if incident.count > 1 { Tag(text: "×\(incident.count)") }
                Text(incident.lastSeen.formatted(.relative(presentation: .named))).font(.caption).foregroundStyle(.secondary)
            }
            Text(incident.detail).font(.callout)
            HStack(spacing: 10) {
                if incident.severity >= .medium, let respond {
                    Button(action: respond) { Label("What to do", systemImage: "list.bullet.clipboard") }
                        .buttonStyle(PillButtonStyle(colors: Section.secrets.colors, compact: true))
                }
                if let ignore {
                    Button("Ignore this program…") { confirmIgnore = true }
                        .buttonStyle(.borderless)
                        .confirmationDialog("Ignore \(incident.process.signingID ?? incident.process.displayName) for 30 days?",
                                            isPresented: $confirmIgnore) {
                            Button("Ignore for 30 days", action: ignore)
                        } message: {
                            Text("Its access to " + incident.categories.map(\.label).joined(separator: ", ") + " is still recorded, but no "
                                 + "longer reported. Only do this for a program you know and expect to do this. "
                                 + (incident.accessorKey.hasPrefix("binary:")
                                    ? "It has no developer signature, so this covers only this exact build: a changed one is reported again."
                                    : "This covers every version signed by the same developer with the same ID."))
                        }
                }
            }
            DisclosureGroup(isExpanded: $expanded) {
                Grid(alignment: .leading, horizontalSpacing: 12, verticalSpacing: 4) {
                    row("Program", p.executablePath)
                    row("Signing ID", p.signingID ?? "none")
                    row("Signed by", signer(p) + (p.platformBinary || p.teamID != nil ? " — a signature says who built it, not that it's safe" : ""))
                    row("Process", "pid \(p.pid)" + (p.ppid.map { ", parent pid \($0)" } ?? ""))
                    if let r = incident.responsiblePath { row("Launched from", r) }
                    if let o = incident.origin {
                        row("Came from", [o.package, o.project.map { "in " + PathDisplay.familiar($0) }, "via \(o.runtime)"]
                            .compactMap { $0 }.joined(separator: " "))
                    }
                    row("Files", incident.paths.map { PathDisplay.familiar($0) }.joined(separator: "\n"))
                    row("First seen", incident.firstSeen.formatted(date: .abbreviated, time: .standard))
                    row("Exclude with", IncidentResponse.visible(incident.accessorKey) == incident.accessorKey
                        ? "frangerctl monitor exclude \(shellQuoted(incident.accessorKey)) --days 30"
                        : "Not offered: this program's name contains hidden characters (\(IncidentResponse.visible(incident.accessorKey))), itself a warning sign.")
                }
                .font(.callout)
                .padding(.top, 4)
            } label: {
                Text("Provenance").font(.callout).foregroundStyle(.secondary)
            }
        }
    }

    func row(_ k: String, _ v: String) -> some View {
        GridRow {
            Text(k).foregroundStyle(.secondary)
            Text(verbatim: v).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
        }
    }
}

/// Full mode: install and allow the extension, then the app runs the monitor in the background.
struct ExtensionPanel: View {
    let ext: ExtensionManager
    let health: MonitorHealth?

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            switch ext.state {
            case .notBundled:
                EmptyView()
            case .checking:
                Label("Checking Franger's extension…", systemImage: "hourglass").font(.callout)
            case .needsApplicationsFolder:
                step("Move Franger to your Applications folder, then open it from there. macOS only installs Franger's monitoring extension for apps in Applications.",
                     symbol: "folder")
            case .notInstalled:
                step("Franger watches which programs open your credentials with its Endpoint Security extension. It runs in the background, needs no Terminal or admin password, and only reports to you.",
                     symbol: "shield.lefthalf.filled")
                Button("Install the extension") { ext.install() }
                    .buttonStyle(PillButtonStyle(colors: Section.monitor.colors, compact: true))
            case .installing:
                Label("Asking macOS to install the extension…", systemImage: "hourglass").font(.callout)
            case .awaitingApproval:
                step("Allow it in System Settings › General › Login Items & Extensions › Endpoint Security Extensions, then come back here.",
                     symbol: "hand.raised")
                HStack {
                    Button("Open System Settings") { ext.openLoginItemsSettings() }
                        .buttonStyle(PillButtonStyle(colors: Section.monitor.colors, compact: true))
                    Button("Check again") { ext.refresh() }
                }
            case .active:
                Toggle("Monitor in the background while Franger runs", isOn: Binding(get: { ext.monitorEnabled }, set: { ext.monitorEnabled = $0 }))
                    .toggleStyle(.switch)
                if needsFullDiskAccess {
                    step("The extension needs Full Disk Access to see file access: System Settings › Privacy & Security › Full Disk Access › turn on Franger Endpoint Security. Monitoring starts by itself once it's on.",
                         symbol: "lock.shield")
                    Button("Open Full Disk Access settings") { ext.openFullDiskAccessSettings() }
                        .buttonStyle(PillButtonStyle(colors: Section.monitor.colors, compact: true))
                } else if let problem = ext.monitorProblem, !ext.monitorRunning, ext.monitorEnabled {
                    Text(verbatim: problem).font(.callout).foregroundStyle(.orange)
                }
            case .failed(let why):
                step(why, symbol: "exclamationmark.triangle")
                HStack {
                    Button("Try again") { ext.install() }
                        .buttonStyle(PillButtonStyle(colors: Section.monitor.colors, compact: true))
                    Button("Open System Settings") { ext.openLoginItemsSettings() }
                }
            }
        }
    }

    var needsFullDiskAccess: Bool {
        let text = (ext.monitorProblem ?? "") + " " + (health?.lastError ?? "")
        return text.contains("Full Disk Access") && !(health.map { $0.state == .running && !$0.isStale() } ?? false)
    }

    func step(_ text: String, symbol: String) -> some View {
        Label { Text(text).font(.callout) } icon: { Image(systemName: symbol) }
    }
}
