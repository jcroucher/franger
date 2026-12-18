import CoreServices
import FrangerCore
import Foundation

/// Keeps the SSH section current between full scans (docs/ssh/plan.md phase 3): FSEvents on ~/.ssh, and a slow
/// timer for agent state. Each refresh re-reads SSH keys, agents and settings only, and compares with the accepted
/// state. FSEvents says that something changed, not who read or changed it; the Live Monitor covers that.
@MainActor
final class SSHLiveRefresh {
    private var stream: FSEventStreamRef?
    private var timer: Timer?
    private var pending: Task<Void, Never>?
    private weak var model: AppModel?

    init(model: AppModel) { self.model = model }

    func start() {
        guard stream == nil, !SSHLiveRefresh.disabled else { return }
        let dir = CredentialInventory.defaultHome + "/.ssh"
        var context = FSEventStreamContext(version: 0, info: Unmanaged.passUnretained(self).toOpaque(), retain: nil, release: nil, copyDescription: nil)
        let callback: FSEventStreamCallback = { _, info, _, _, _, _ in
            guard let info else { return }
            let me = Unmanaged<SSHLiveRefresh>.fromOpaque(info).takeUnretainedValue()
            Task { @MainActor in me.changed() }
        }
        stream = FSEventStreamCreate(nil, callback, &context, [dir] as CFArray, FSEventStreamEventId(kFSEventStreamEventIdSinceNow), 1.0,
                                     FSEventStreamCreateFlags(kFSEventStreamCreateFlagFileEvents | kFSEventStreamCreateFlagNoDefer))
        if let stream {
            FSEventStreamSetDispatchQueue(stream, .main)
            FSEventStreamStart(stream)
        }
        timer = Timer.scheduledTimer(withTimeInterval: 300, repeats: true) { [weak self] _ in Task { @MainActor in self?.changed() } }
    }

    /// Snapshot runs without their own data folder must not write a baseline into the real one.
    nonisolated static var disabled: Bool {
        let env = ProcessInfo.processInfo.environment
        return env["FRANGER_SNAPSHOT_DIR"] != nil && env["FRANGER_DATA_DIR"] == nil
    }

    nonisolated static func observe(_ report: SSHInventory.Report) -> SSHInventory.Report {
        guard !disabled else { return report }
        return (try? HistoryStore().observingSSH(report)) ?? report
    }

    private func changed() {
        pending?.cancel()
        pending = Task { [weak self] in
            try? await Task.sleep(for: .seconds(2))
            guard !Task.isCancelled else { return }
            self?.model?.refreshSSH()
        }
    }
}

extension AppModel {
    /// Re-reads SSH keys, agents, settings and the credential inventory, without a full scan or a history record.
    func refreshSSH() {
        guard result != nil, !isScanning else { return }
        Task {
            let history = settings.isOn(.shellHistory)
            let paths = renamedSSHPaths
            let (report, credentials) = await Task.detached(priority: .utility) {
                (SSHLiveRefresh.observe(SSHInventory.scan(additionalKeyPaths: paths)), CredentialInventory.scan(home: CredentialInventory.defaultHome, includeHistory: history))
            }.value
            guard var r = result, !isScanning, paths == renamedSSHPaths else { return }
            let firstSeen = Dictionary(r.findings.map { ($0.id, $0.firstSeen) }, uniquingKeysWith: { a, _ in a })
            r.ssh = report
            r.credentials = credentials
            r.ignoredFindings = r.ignoredFindings.filter { !$0.rule.hasPrefix("ssh.") && ($0.category != .credentials || $0.rule.hasPrefix("canaries.")) }
            r.checkedShellHistory = history
            r.findings = r.findings.filter { !$0.rule.hasPrefix("ssh.") && ($0.category != .credentials || $0.rule.hasPrefix("canaries.")) }
                + (CredentialInventory.findings(from: credentials) + SSHInventory.findings(from: report)).map { f in firstSeen[f.id].map(f.withFirstSeen) ?? f }
            if !SSHLiveRefresh.disabled { HistoryState.applySSHChanges(&r, report) }
            r.findings = r.findings.map { f in firstSeen[f.id].map(f.withFirstSeen) ?? f }.sorted { ($0.severity, $1.title) > ($1.severity, $0.title) }
            setResult(r)
        }
    }

    /// Accepts the SSH folder as it is now: changes stop being reported.
    func acceptSSHChanges() {
        guard let ssh = result?.ssh, !SSHLiveRefresh.disabled else { return }
        SSHWatch.Store().accept(ssh, home: CredentialInventory.defaultHome)
        refreshSSH()
    }
}
