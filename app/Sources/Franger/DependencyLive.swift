import CoreServices
import Foundation
import FrangerCore

/// Re-checks dependencies when a lockfile under the scanned folders changes (an install, a `git pull`, a merged
/// pull request), and, only if the user turned it on, refreshes the vulnerability data once a day. The check itself
/// is offline; only the daily refresh uses the network, and it sends ecosystem names only.
@MainActor
final class DependencyLiveRefresh {
    private var stream: FSEventStreamRef?
    private var watched: [String] = []
    private var timer: Timer?
    private var pending: Task<Void, Never>?
    private weak var model: AppModel?

    nonisolated static let dailyKey = "frangerDailyVulnerabilityData"
    nonisolated static let refreshAfter: TimeInterval = 24 * 3600

    init(model: AppModel) { self.model = model }

    func watch(_ roots: [String]) {
        guard !SSHLiveRefresh.disabled, roots != watched else { return }
        stop()
        watched = roots
        guard !roots.isEmpty else { return }
        var context = FSEventStreamContext(version: 0, info: Unmanaged.passUnretained(self).toOpaque(), retain: nil, release: nil, copyDescription: nil)
        let callback: FSEventStreamCallback = { _, info, count, paths, _, _ in
            guard let info else { return }
            let list = unsafeBitCast(paths, to: NSArray.self) as? [String] ?? []
            // Lockfiles only, and not ones inside dependency folders (an install rewrites thousands of files there).
            guard list.prefix(count).contains(where: { DependencyScan.isLockfile($0) && !$0.contains("/node_modules/") }) else { return }
            let me = Unmanaged<DependencyLiveRefresh>.fromOpaque(info).takeUnretainedValue()
            Task { @MainActor in me.changed() }
        }
        stream = FSEventStreamCreate(nil, callback, &context, roots as CFArray, FSEventStreamEventId(kFSEventStreamEventIdSinceNow), 2.0,
                                     FSEventStreamCreateFlags(kFSEventStreamCreateFlagFileEvents | kFSEventStreamCreateFlagUseCFTypes))
        if let stream {
            FSEventStreamSetDispatchQueue(stream, .main)
            FSEventStreamStart(stream)
        }
        if timer == nil {
            timer = Timer.scheduledTimer(withTimeInterval: 3600, repeats: true) { [weak self] _ in Task { @MainActor in self?.dailyRefreshIfDue() } }
        }
        dailyRefreshIfDue()
    }

    func stop() {
        if let stream { FSEventStreamStop(stream); FSEventStreamInvalidate(stream); FSEventStreamRelease(stream) }
        stream = nil
        watched = []
    }

    private func changed() {
        pending?.cancel()
        // Installs write the lockfile more than once: wait for it to settle.
        pending = Task { [weak self] in
            try? await Task.sleep(for: .seconds(5))
            guard !Task.isCancelled else { return }
            self?.model?.recheckDependencies()
        }
    }

    /// Off unless the user turned it on. Refreshes when the data the projects use is over a day old.
    private func dailyRefreshIfDue() {
        guard UserDefaults.standard.bool(forKey: Self.dailyKey), let model, !model.isUpdatingVulnerabilityData, !model.isScanning else { return }
        let projects = (model.result?.projects ?? []).map(\.path)
        Task {
            let due = await Task.detached(priority: .utility) { () -> Bool in
                let db = OSVDatabase()
                let ecosystems = Set(DependencyScan.lockfiles(in: projects).map(\.ecosystem))
                return ecosystems.contains { (db.age(of: $0) ?? .infinity) > Self.refreshAfter }
            }.value
            if due { model.updateVulnerabilityData(thenFullScan: false) }
        }
    }
}

extension AppModel {
    /// Runs only the dependency check again (OSV, sources, changes) and replaces its section and findings,
    /// without a full scan.
    ///
    /// `recordChanges` false (a settings change): compares nothing and keeps the inventory baseline where it is, so
    /// the changes already shown stay. Re-checks run one at a time; one asked for meanwhile runs afterwards.
    func recheckDependencies(recordChanges: Bool = true) {
        guard let projects = result?.projects.map(\.path), !isScanning else { return }
        guard !checkingDependencies else {
            queuedRecheck = (queuedRecheck ?? false) || recordChanges
            return
        }
        let tool = result?.dependencyScanner
        let registry = self.registry
        let previous = result?.dependencyRecord
        let inventory = recordChanges && DependencyInventory.enabled ? DependencyInventory() : nil
        checkingDependencies = true
        Task {
            let (_, section, record) = await Task.detached(priority: .utility) {
                DependencyInventory.check(projects: projects, tool: tool, inventory: inventory, registry: registry, previous: previous)
            }.value
            checkingDependencies = false
            defer {
                if scanQueued {
                    scanQueued = false
                    queuedRecheck = nil // the scan checks dependencies too
                    scan()
                } else if let again = queuedRecheck {
                    queuedRecheck = nil
                    recheckDependencies(recordChanges: again)
                }
            }
            guard var r = result, !isScanning else { return }
            r.dependencyRecord = record
            let firstSeen = Dictionary(r.findings.map { ($0.id, $0.firstSeen) }, uniquingKeysWith: { a, _ in a })
            let old = Set(r.auditSections.first { $0.key == "deps" }?.findings.map(\.id) ?? [])
            r.auditSections = r.auditSections.filter { $0.key != "deps" } + [section]
            r.ignoredFindings = r.ignoredFindings.filter { !old.contains($0.id) }
            r.findings = (r.findings.filter { !old.contains($0.id) } + section.findings.map { f in firstSeen[f.id].map(f.withFirstSeen) ?? f })
                .sorted { ($0.severity, $1.title) > ($1.severity, $0.title) }
            setResult(r)
        }
    }
}
