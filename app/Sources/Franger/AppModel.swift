import AppKit
import FrangerAgent
import FrangerCore
import FrangerSecrets
import Foundation
import Observation

enum Section: String, CaseIterable, Identifiable, Hashable {
    case overview = "Overview"
    case projects = "Projects"
    case secrets = "Secrets"
    case credentials = "Credentials"
    case monitor = "Live Monitor"
    case audit = "System Audit"
    case history = "History"
    case components = "Trusted Components"
    case policies = "Authentication & Policies"
    case settings = "Settings"

    var id: String { rawValue }

    /// Shorter name for the sidebar, where the full one doesn't fit.
    var sidebarTitle: String { self == .policies ? "Authentication" : rawValue }

    var symbol: String {
        switch self {
        case .overview: "shield.lefthalf.filled"
        case .projects: "folder"
        case .secrets: "key"
        case .credentials: "person.badge.key"
        case .monitor: "waveform.path.ecg"
        case .audit: "checklist"
        case .history: "clock.arrow.circlepath"
        case .components: "shippingbox"
        case .policies: "touchid"
        case .settings: "gearshape"
        }
    }

    static let groups: [(String, [Section])] = [
        ("Protect", [.overview, .projects, .secrets, .credentials]),
        ("Watch", [.monitor, .audit, .history]),
        ("Trust", [.components, .policies]),
        ("", [.settings]),
    ]
}

@MainActor @Observable
final class AppModel {
    var section: Section? = .overview
    var roots: [String] { didSet { Self.saveRoots(roots) } }

    /// Set when launched with FRANGER_DATA_DIR (scripts/playground.sh): every piece of state, project folders
    /// included, then lives in that folder, so playing never touches the real app's data or preferences.
    static let sandboxDirectory: String? = ProcessInfo.processInfo.environment["FRANGER_DATA_DIR"].flatMap { $0.isEmpty ? nil : $0 }
    static var sandboxRootsFile: String? { sandboxDirectory.map { $0 + "/project-roots.json" } }

    static func loadRoots() -> [String] {
        guard let file = sandboxRootsFile else { return UserDefaults.standard.stringArray(forKey: "projectRoots") ?? [] }
        return (try? JSONDecoder().decode([String].self, from: Data(contentsOf: URL(fileURLWithPath: file)))) ?? []
    }

    static func saveRoots(_ roots: [String]) {
        guard let file = sandboxRootsFile else { UserDefaults.standard.set(roots, forKey: "projectRoots"); return }
        try? FileManager.default.createDirectory(atPath: sandboxDirectory!, withIntermediateDirectories: true)
        try? JSONEncoder().encode(roots).write(to: URL(fileURLWithPath: file), options: .atomic)
    }
    var result: ScanResult?
    var isScanning = false
    /// The running scan's step and progress (nil when no scan is running).
    var scanProgress: ScanProgress?
    var selectedFinding: Finding?
    var selectedProjectID: String?
    var history = HistoryState()
    var heldKeys: [KeyStore.Entry] = [] // projects/files whose keys Franger holds
    let monitor = MonitorModel()        // live-monitor state, polled from the monitor database
    /// The Endpoint Security system extension and the background monitor (signed builds only).
    let extensions = ExtensionManager(frangerctl: AppModel.bundledFrangerctl ?? "frangerctl")

    /// Key entries store the realpath; discovery paths may differ in spelling (e.g. /tmp vs /private/tmp).
    func keysHeld(for project: Project) -> [KeyStore.Entry] {
        let real = Protector.realpath(project.path) ?? project.path
        return heldKeys.filter { $0.projectPath == real }
    }

    @ObservationIgnored private var sshLive: SSHLiveRefresh?
    @ObservationIgnored private var depsLive: DependencyLiveRefresh?
    /// Off by default: the only network use of the dependency check.
    var dailyVulnerabilityData: Bool = UserDefaults.standard.bool(forKey: DependencyLiveRefresh.dailyKey) {
        didSet { UserDefaults.standard.set(dailyVulnerabilityData, forKey: DependencyLiveRefresh.dailyKey) }
    }
    /// Off by default: asks npm and RubyGems about new and direct dependencies (names only), see PackageRegistry.
    var registryChecks: Bool = UserDefaults.standard.bool(forKey: "frangerRegistryChecks") {
        didSet {
            UserDefaults.standard.set(registryChecks, forKey: "frangerRegistryChecks")
            // Show the effect now, not at the next scan; the inventory baseline stays where it is.
            if registryChecks != oldValue { recheckDependencies(recordChanges: false) }
        }
    }
    /// A dependency re-check (lockfile change or a settings change) is running.
    var checkingDependencies = false
    /// A re-check asked for while one runs (true when it should record changes).
    var queuedRecheck: Bool?
    /// A full scan asked for while a dependency re-check runs; it starts when the re-check finishes.
    var scanQueued = false
    /// The registry client when registry checks are on and this run may write Franger's data folder.
    var registry: PackageRegistry? { registryChecks && DependencyInventory.enabled ? PackageRegistry() : nil }
    /// Franger's own SSH agent (off until the user turns it on).
    let agentHost = AgentHost()
    private static let keyNamesPreference = "sshKeyNames." + (sandboxDirectory ?? "default")
    private static let renamedPathsPreference = "renamedSSHPaths." + (sandboxDirectory ?? "default")
    var renamedSSHPaths = UserDefaults.standard.stringArray(forKey: AppModel.renamedPathsPreference) ?? [] {
        didSet { UserDefaults.standard.set(renamedSSHPaths, forKey: Self.renamedPathsPreference) }
    }
    var keyNames = UserDefaults.standard.dictionary(forKey: AppModel.keyNamesPreference) as? [String: String] ?? [:] {
        didSet { UserDefaults.standard.set(keyNames, forKey: Self.keyNamesPreference) }
    }

    func storedKeyID(_ key: SSHInventory.Key) -> String? {
        agentHost.keys.first { agentHost.provider.identity($0).fingerprint == key.fingerprint }?.id
    }

    func displayName(_ key: SSHInventory.Key) -> String {
        if let id = storedKeyID(key), let stored = agentHost.keys.first(where: { $0.id == id }) { return stored.name }
        return keyNames[key.id] ?? key.name
    }

    init() {
        roots = Self.loadRoots()
        // Full Disk Access is turned on in System Settings; check again whenever the user comes back.
        activation = NotificationCenter.default.addObserver(forName: NSApplication.didBecomeActiveNotification, object: nil, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated { self?.checkFullDiskAccess() }
        }
    }

    @ObservationIgnored private var activation: NSObjectProtocol?
    /// Without it, scans can't read the folders macOS protects (privacy permissions, Mail, Safari and others).
    var hasFullDiskAccess = FullDiskAccess.granted()

    func checkFullDiskAccess() {
        let now = FullDiskAccess.granted()
        // Newly granted: the sections it unlocks need a scan to show anything.
        if now, !hasFullDiskAccess, result != nil, !isScanning { scan() }
        hasFullDiskAccess = now
    }

    /// Checks to run and files to ignore (settings.json in Franger's data folder, shared with frangerctl).
    var settings = ScanSettings.load() {
        didSet {
            guard settings != oldValue else { return }
            do { try settings.save(); settingsError = nil } catch { settingsError = "Couldn't save the settings: \(error.localizedDescription)" }
            if let r = result { setResult(r) } // ignoring, or turning a check off, shows at once
            // Findings now hidden leave the open list (the weekly report reads it) without waiting for a scan.
            let hidden = result?.ignoredFindings.map(\.id) ?? []
            if !hidden.isEmpty, !history.disabled { Task.detached { try? HistoryStore().close(findingIDs: hidden) } }
        }
    }
    var settingsError: String?

    /// Every change to the shown scan goes through here, so the settings always apply.
    func setResult(_ r: ScanResult) {
        var r = r
        settings.apply(to: &r)
        result = r
    }

    /// A check turned on after the last scan needs a scan to show anything.
    func needsScan(for check: ScanSettings.Check) -> Bool {
        guard let r = result, settings.isOn(check) else { return false }
        if check == .shellHistory { return !r.checkedShellHistory }
        return check.sectionKey.map { key in !r.auditSections.contains { $0.key == key } } ?? false
    }

    var findings: [Finding] { result?.findings ?? [] }

    func count(_ severity: Severity) -> Int { findings.filter { $0.severity == severity }.count }

    /// When the results on screen were restored from the last saved scan (nil once a scan of this session finishes).
    var restoredFrom: Date?
    private var started = false

    /// Resume the saved scan and live watchers without crawling every project on launch.
    func startup() {
        guard !started else { return }
        started = true
        Task {
            let (saved, h) = await Task.detached(priority: .userInitiated) { HistoryState.restore() }.value
            // A manual scan may have started or completed while history was loading.
            guard result == nil, !isScanning else { return }
            guard let saved, saved.canResume(for: roots) else {
                scan()
                return
            }
            setResult(saved)
            history = h
            restoredFrom = saved.finishedAt
            startLiveUpdates(for: saved)
            if !SSHLiveRefresh.disabled { refreshSSH() }
            let entries = await Task.detached { KeyStore.heldEntries() }.value
            if restoredFrom != nil { heldKeys = entries }
        }
    }

    var checkingLocal = false
    var localCheckError: String?
    var credentialsChecked: Date?

    func editEnvFiles(_ edit: @escaping @Sendable () -> [String: EnvFileActions.Outcome]) async -> [String: EnvFileActions.Outcome] {
        guard let previous = result, !isScanning, !checkingLocal else { return [:] }
        checkingLocal = true
        defer {
            checkingLocal = false
            if scanQueued { scanQueued = false; scan() }
        }
        let (outcomes, refresh) = await Task.detached(priority: .userInitiated) {
            let outcomes = edit()
            return (outcomes, EnvFileRefresh(outcomes: outcomes, previous: previous))
        }.value
        if var current = result {
            refresh.apply(to: &current)
            setResult(current)
            if !refresh.failed.isEmpty { localCheckError = "Some cleaned files could not be rechecked. Check them again." }
            if !history.disabled, let snapshot = result {
                let date = Date()
                do {
                    try await Task.detached(priority: .utility) {
                        try HistoryStore().saveRefresh(snapshot, at: date)
                    }.value
                } catch { localCheckError = error.localizedDescription }
            }
        }
        return outcomes
    }

    func recheckLocal(project: String? = nil, file: String? = nil, area: String? = nil) {
        guard let previous = result, !isScanning, !checkingLocal else { return }
        checkingLocal = true
        let includeHistory = settings.isOn(.shellHistory)
        let registry = self.registry
        Task {
            defer {
                checkingLocal = false
                if scanQueued { scanQueued = false; scan() }
            }
            do {
                let update = try await Task.detached(priority: .userInitiated) {
                    if let project {
                        return try LocalRecheck.project(root: project, area: area, previous: previous, registry: registry)
                    }
                    return LocalRecheck.credentials(path: file, includeHistory: includeHistory)
                }.value
                guard var current = result, current.startedAt == previous.startedAt, !isScanning else { return }
                update.apply(to: &current)
                if file == nil, project == nil {
                    current.checkedShellHistory = includeHistory
                    credentialsChecked = Date()
                }
                setResult(current)
                if !history.disabled, let snapshot = result {
                    let date = Date()
                    try await Task.detached(priority: .utility) {
                        try HistoryStore().saveRefresh(snapshot, at: date)
                    }.value
                }
            } catch { localCheckError = error.localizedDescription }
        }
    }

    var refreshingAudits = Set<String>()
    var auditChecked = [String: Date]()
    @ObservationIgnored private var browserTimer: Timer?

    func refreshAudit(_ key: String, automatic: Bool = false) {
        guard let previous = result, !isScanning, !refreshingAudits.contains(key),
              key == "system" || previous.auditSections.contains(where: { $0.key == key }) else { return }
        refreshingAudits.insert(key)
        Task {
            defer { refreshingAudits.remove(key) }
            let update = await Task.detached(priority: .utility) {
                AuditRefresh.run(key, previous: previous)
            }.value
            guard let update, var current = result, current.startedAt == previous.startedAt, !isScanning else { return }
            auditChecked[key] = Date()
            if automatic, case let .section(section) = update,
               let old = current.auditSections.first(where: { $0.key == key }),
               old.entries == section.entries, old.summary == section.summary,
               old.findings.map(\.id) == section.findings.map(\.id) { return }
            update.apply(to: &current)
            setResult(current)
            if !history.disabled, let snapshot = result {
                let date = Date()
                do {
                    try await Task.detached(priority: .utility) {
                        try HistoryStore().saveRefresh(snapshot, at: date)
                    }.value
                } catch { history.error = error.localizedDescription }
            }
        }
    }

    private(set) var checkingSecretFiles = false

    func refreshSecretFiles() {
        guard let previous = result, !checkingSecretFiles, !checkingLocal, !isScanning else { return }
        checkingSecretFiles = true
        Task {
            defer { checkingSecretFiles = false }
            let missing = await Task.detached(priority: .utility) { DeletedSecretFiles(scan: previous) }.value
            guard !missing.isEmpty, !checkingLocal, !isScanning, var current = result,
                  previous.startedAt == current.startedAt, previous.projects == current.projects else { return }
            let before = Set((current.findings + current.ignoredFindings).map(\.id))
            missing.apply(to: &current)
            setResult(current)
            if !history.disabled, let snapshot = result {
                let closed = before.subtracting((snapshot.findings + snapshot.ignoredFindings).map(\.id))
                let date = Date()
                do {
                    try await Task.detached(priority: .utility) {
                        let store = try HistoryStore()
                        try store.saveRefresh(snapshot, at: date)
                        if !closed.isEmpty { try store.close(findingIDs: Array(closed), at: date) }
                    }.value
                } catch { history.error = error.localizedDescription }
            }
        }
    }

    private func startLiveUpdates(for scan: ScanResult) {
        refreshSecretFiles()
        credentialsChecked = nil
        auditChecked.removeAll()
        if browserTimer == nil, !SSHLiveRefresh.disabled {
            browserTimer = Timer.scheduledTimer(withTimeInterval: 60, repeats: true) { [weak self] _ in
                Task { @MainActor in
                    self?.refreshAudit("browser", automatic: true)
                    self?.refreshSecretFiles()
                }
            }
            if restoredFrom != nil { refreshAudit("browser", automatic: true) }
        }
        if sshLive == nil { sshLive = SSHLiveRefresh(model: self); sshLive?.start() }
        if depsLive == nil { depsLive = DependencyLiveRefresh(model: self) }
        depsLive?.watch(scan.roots)
    }

    func scan() {
        guard !isScanning else { return }
        // A dependency re-check has already moved the inventory baseline: let it finish and show its changes first.
        guard !checkingDependencies, !checkingLocal else { scanQueued = true; return }
        isScanning = true
        scanProgress = nil
        let roots = self.roots
        let paths = renamedSSHPaths
        let registry = self.registry
        let settings = self.settings
        let report: @Sendable (ScanProgress) -> Void = { p in
            Task { @MainActor [weak self] in
                // Updates come from several threads: keep only newer ones.
                guard let self, self.isScanning, p.sequence > (self.scanProgress?.sequence ?? 0) else { return }
                self.scanProgress = p
            }
        }
        Task {
            let (r, h) = await Task.detached(priority: .userInitiated) { () -> (ScanResult, HistoryState) in
                var r = Scanner.run(roots: roots, registry: registry, settings: settings, additionalKeyPaths: paths, progress: report)
                let h = HistoryState.record(&r)
                return (r, h)
            }.value
            self.setResult(r)
            self.history = h
            self.restoredFrom = nil
            self.heldKeys = await Task.detached { KeyStore.heldEntries() }.value
            self.isScanning = false
            self.scanProgress = nil
            startLiveUpdates(for: r)
        }
    }

    var isCheckingSSHAgents = false

    /// Asks every SSH agent for its keys, including ones that may show a prompt (1Password asks to be unlocked).
    /// Only ever started by the user; background scans skip those agents.
    func checkAllSSHAgents() {
        guard !isCheckingSSHAgents, result != nil else { return }
        isCheckingSSHAgents = true
        Task {
            let paths = renamedSSHPaths
            let report = await Task.detached(priority: .userInitiated) { SSHLiveRefresh.observe(SSHInventory.scan(agents: .all, additionalKeyPaths: paths)) }.value
            if var r = result {
                let firstSeen = Dictionary(r.findings.map { ($0.id, $0.firstSeen) }, uniquingKeysWith: { a, _ in a })
                r.ssh = report
                r.ignoredFindings = r.ignoredFindings.filter { !$0.rule.hasPrefix("ssh.") }
                r.findings = (r.findings.filter { !$0.rule.hasPrefix("ssh.") }
                    + SSHInventory.findings(from: report).map { f in firstSeen[f.id].map(f.withFirstSeen) ?? f })
                    .sorted { ($0.severity, $1.title) > ($1.severity, $0.title) }
                setResult(r)
            }
            isCheckingSSHAgents = false
        }
    }

    var isUpdatingVulnerabilityData = false
    var vulnerabilityDataStatus: String?

    /// Downloads OSV's databases for the ecosystems the projects use, then checks again. Runs when the user asks,
    /// or daily if they turned that on.
    func updateVulnerabilityData(thenFullScan: Bool = true) {
        guard !isUpdatingVulnerabilityData else { return }
        isUpdatingVulnerabilityData = true
        vulnerabilityDataStatus = "Downloading vulnerability data…"
        let projects = (result?.projects ?? []).map(\.path)
        Task {
            let outcomes = await Task.detached(priority: .userInitiated) { () -> [String: OSVDatabase.Outcome] in
                let ecosystems = Set(DependencyScan.lockfiles(in: projects).map(\.ecosystem)).sorted()
                return OSVDatabase().update(ecosystems)
            }.value
            let failed = outcomes.filter { if case .failed = $0.value { true } else { false } }.keys.sorted()
            vulnerabilityDataStatus = failed.isEmpty
                ? "Vulnerability data is up to date for " + outcomes.keys.sorted().joined(separator: ", ") + "."
                : "Couldn't download data for " + failed.joined(separator: ", ") + ". Check the connection and try again."
            isUpdatingVulnerabilityData = false
            if thenFullScan { scan() } else { recheckDependencies() }
        }
    }

    func addRoots(_ urls: [URL]) {
        for u in urls where !roots.contains(u.path) { roots.append(u.path) }
        scan()
    }

    func removeRoot(_ path: String) {
        roots.removeAll { $0 == path }
        scan()
    }

    var suggestedRoot: String? {
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        return ["Projects", "Developer", "Code", "src", "dev", "Sites"].map { home + "/" + $0 }
            .first { FileManager.default.fileExists(atPath: $0) && !roots.contains($0) }
    }

    /// frangerctl inside the app bundle when present, else the name for one on PATH.
    var frangerctlPath: String { Self.bundledFrangerctl ?? "frangerctl" }

    nonisolated static var bundledFrangerctl: String? {
        let bundled = Bundle.main.bundleURL.appendingPathComponent("Contents/MacOS/frangerctl").path
        return FileManager.default.isExecutableFile(atPath: bundled) ? bundled : nil
    }

    func reveal(_ path: String) {
        NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: path)])
    }
}

/// Results of saving a scan to the local history database, and the timeline read back from it.
struct HistoryState: Sendable {
    var scans: [HistoryScan] = []
    var trackingSince: Date?
    var lastOutcome: HistoryStore.Outcome?
    var activity: [ActivityItem] = []
    var error: String?
    var disabled = false

    /// Saves the scan, stamps each finding with when it was first seen, and reads the timeline back.
    /// Snapshot runs for screenshots never touch the real history unless given their own FRANGER_DATA_DIR.
    /// Compares the SSH folder with its accepted state and adds a finding per change (docs/ssh/plan.md phase 3).
    nonisolated static func applySSHChanges(_ r: inout ScanResult, _ ssh: SSHInventory.Report) {
        let (changes, since) = SSHWatch.Store().compare(ssh, home: CredentialInventory.defaultHome)
        r.sshChanges = changes
        r.sshChangesSince = since
        r.findings = (r.findings.filter { !$0.rule.hasPrefix("ssh.change.") } + SSHWatch.findings(from: changes, since: since))
            .sorted { ($0.severity, $1.title) > ($1.severity, $0.title) }
    }

    /// The last saved scan and the history timeline, for the launch screen. Nothing in snapshot runs.
    nonisolated static func restore() -> (ScanResult?, HistoryState) {
        let env = ProcessInfo.processInfo.environment
        if env["FRANGER_SNAPSHOT_DIR"] != nil && env["FRANGER_DATA_DIR"] == nil { return (nil, HistoryState(disabled: true)) }
        var h = HistoryState()
        do {
            let store = try HistoryStore()
            var saved = try store.lastScan()
            if let ssh = saved?.ssh { saved?.ssh = (try? store.observingSSH(ssh)) ?? ssh }
            h.scans = try store.recentScans()
            h.trackingSince = try store.trackingSince()
            h.activity = try store.recentActivity()
            return (saved, h)
        } catch {
            h.error = "\(error)"
            return (nil, h)
        }
    }

    nonisolated static func record(_ r: inout ScanResult) -> HistoryState {
        let env = ProcessInfo.processInfo.environment
        if env["FRANGER_SNAPSHOT_DIR"] != nil && env["FRANGER_DATA_DIR"] == nil { return HistoryState(disabled: true) }
        var h = HistoryState()
        if let ssh = r.ssh { applySSHChanges(&r, ssh) }
        do {
            let store = try HistoryStore()
            if let ssh = r.ssh { r.ssh = try store.observingSSH(ssh) }
            let outcome = try store.record(r)
            r.findings = r.findings.map { f in outcome.firstSeen[f.id].map(f.withFirstSeen) ?? f }
            try store.saveLastScan(r) // shown at once on the next launch
            h.lastOutcome = outcome
            h.scans = try store.recentScans()
            h.trackingSince = try store.trackingSince()
            h.activity = try store.recentActivity()
        } catch {
            h.error = "\(error)"
        }
        return h
    }
}
