import AppKit
import FrangerAgent
import FrangerCore
import Observation

/// Runs Franger's SSH agent inside the app, when the user turns it on. Approvals are dropped when the screen
/// locks or sleeps, the Mac sleeps or the user switches away; lockdown refuses every signature until resumed.
@MainActor @Observable
final class AgentHost {
    static let enabledKey = "frangerAgentEnabled"

    let provider = SecureEnclaveProvider()
    let policies = PolicyStore()
    let log = SigningLog()
    private(set) var keys: [SecureEnclaveProvider.StoredKey] = []
    private(set) var recent: [SigningLog.Entry] = []
    private(set) var isRunning = false
    private(set) var isLockedDown = false
    private(set) var error: String?
    @ObservationIgnored private var server: AgentServer?
    @ObservationIgnored private var agent: SigningAgent?
    @ObservationIgnored private var observers: [(NotificationCenter, NSObjectProtocol)] = []

    var enabled: Bool {
        get { UserDefaults.standard.bool(forKey: Self.enabledKey) }
        set {
            UserDefaults.standard.set(newValue, forKey: Self.enabledKey)
            newValue ? start() : stop()
        }
    }

    var socketPath: String { AgentServer.defaultSocketPath }

    init() {
        refresh()
        let env = ProcessInfo.processInfo.environment
        let snapshotRun = env["FRANGER_SNAPSHOT_DIR"] != nil && env["FRANGER_DATA_DIR"] == nil
        if enabled, !snapshotRun { start() }
    }

    func start() {
        guard server == nil else { return }
        let agent = SigningAgent(providers: [provider], policies: policies, approver: LocalAuthApprover(), log: log)
        let server = AgentServer(socketPath: socketPath, agent: agent)
        do {
            try server.start()
            self.agent = agent
            self.server = server
            isRunning = true
            error = nil
            watch()
        } catch {
            self.error = "\(error)"
            isRunning = false
        }
    }

    func stop() {
        server?.stop()
        server = nil
        agent = nil
        isRunning = false
        for (center, o) in observers { center.removeObserver(o) }
        observers = []
    }

    func lockdown() { agent?.lockdown(); isLockedDown = true; refresh() }
    func resume() { agent?.unlock(); isLockedDown = false }
    func revokeApprovals() { agent?.revokeApprovals() }

    func refresh() {
        keys = provider.stored()
        recent = Array(log.entries(limit: 20).reversed())
    }

    func setPolicy(_ p: KeyPolicy, for id: String) {
        policies.set(p, for: id)
        agent?.revokeApprovals()
    }

    private func watch() {
        let ws = NSWorkspace.shared.notificationCenter
        for name in [NSWorkspace.willSleepNotification, NSWorkspace.screensDidSleepNotification, NSWorkspace.sessionDidResignActiveNotification] {
            observers.append((ws, ws.addObserver(forName: name, object: nil, queue: .main) { [weak self] _ in
                MainActor.assumeIsolated { self?.revokeApprovals() }
            }))
        }
        let dn = DistributedNotificationCenter.default()
        observers.append((dn, dn.addObserver(forName: .init("com.apple.screenIsLocked"), object: nil, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated { self?.revokeApprovals() }
        }))
    }
}
