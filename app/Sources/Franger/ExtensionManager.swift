import AppKit
import FrangerMonitor
import Foundation
import Observation
import SystemExtensions

/// Installs Franger's Endpoint Security system extension (full mode) and runs the monitor that reads from it.
///
/// Only the Developer ID build carries the extension (build-app.sh --sign). macOS installs it only for an app in
/// /Applications, and asks the user to allow it once in System Settings. The monitor itself is
/// `frangerctl monitor --native`, started by the app while the extension is active; it runs as the user and keeps
/// the database, and stops when the app quits.
@MainActor @Observable
final class ExtensionManager: NSObject {
    enum State: Equatable {
        case notBundled            // a build without the extension (ad hoc, or from source)
        case checking
        case needsApplicationsFolder
        case notInstalled
        case installing
        case awaitingApproval
        case active
        case failed(String)
    }

    private(set) var state: State = .notBundled
    /// Whether the app keeps the monitor running in the background while the extension is active.
    var monitorEnabled: Bool = UserDefaults.standard.object(forKey: ExtensionManager.monitorKey) as? Bool ?? true {
        didSet {
            UserDefaults.standard.set(monitorEnabled, forKey: Self.monitorKey)
            updateMonitor()
        }
    }
    private(set) var monitorRunning = false
    /// The monitor's last message on stderr, when it stopped unexpectedly.
    private(set) var monitorProblem: String?

    nonisolated static let monitorKey = "frangerBackgroundMonitor"
    nonisolated static let extensionPath = "Contents/Library/SystemExtensions/\(ExtensionLink.extensionID).systemextension"

    @ObservationIgnored private var process: Process?
    @ObservationIgnored private var restartDelay: Double = 5
    @ObservationIgnored private var startedAt = Date()
    @ObservationIgnored private var stopping = false
    @ObservationIgnored private let frangerctl: String

    var isBundled: Bool { FileManager.default.fileExists(atPath: Bundle.main.bundleURL.appendingPathComponent(Self.extensionPath).path) }
    var inApplications: Bool { Bundle.main.bundlePath.hasPrefix("/Applications/") }

    init(frangerctl: String) {
        self.frangerctl = frangerctl
        super.init()
        guard isBundled else { return }
        guard inApplications else { state = .needsApplicationsFolder; return }
        refresh()
    }

    /// Asks macOS whether the extension is installed and allowed.
    func refresh() {
        guard isBundled, inApplications else { return }
        state = .checking
        let r = OSSystemExtensionRequest.propertiesRequest(forExtensionWithIdentifier: ExtensionLink.extensionID, queue: .main)
        r.delegate = self
        OSSystemExtensionManager.shared.submitRequest(r)
    }

    /// Installs (or updates) the extension. macOS shows its own prompt the first time.
    func install() {
        guard isBundled else { return }
        guard inApplications else { state = .needsApplicationsFolder; return }
        state = .installing
        let r = OSSystemExtensionRequest.activationRequest(forExtensionWithIdentifier: ExtensionLink.extensionID, queue: .main)
        r.delegate = self
        OSSystemExtensionManager.shared.submitRequest(r)
    }

    func openLoginItemsSettings() {
        NSWorkspace.shared.open(URL(string: "x-apple.systempreferences:com.apple.LoginItems-Settings.extension")!)
    }

    func openFullDiskAccessSettings() {
        NSWorkspace.shared.open(URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles")!)
    }

    fileprivate func set(_ s: State) {
        state = s
        updateMonitor()
    }

    // MARK: the monitor process

    private func updateMonitor() {
        let want = state == .active && monitorEnabled
        if want, process == nil { startMonitor() }
        if !want, process != nil { stopMonitor() }
    }

    private func startMonitor() {
        guard frangerctl.hasPrefix("/") else { monitorProblem = "frangerctl isn't in the app."; return }
        let p = Process()
        p.executableURL = URL(fileURLWithPath: frangerctl)
        p.arguments = ["monitor", "--native", "--quiet", "--exit-with-parent"]
        p.standardInput = FileHandle.nullDevice
        p.standardOutput = FileHandle.nullDevice // incidents go to the database, which Live Monitor reads
        let err = Pipe()
        p.standardError = err
        let tail = StderrTail()
        err.fileHandleForReading.readabilityHandler = { h in tail.append(h.availableData) }
        p.terminationHandler = { [weak self] proc in
            err.fileHandleForReading.readabilityHandler = nil
            let message = tail.last
            let status = proc.terminationStatus
            Task { @MainActor in self?.monitorExited(status: status, message: message) }
        }
        do {
            try p.run()
            process = p
            startedAt = Date()
            monitorRunning = true
            monitorProblem = nil
        } catch {
            monitorProblem = "Couldn't start the monitor: \(error.localizedDescription)"
        }
    }

    private func monitorExited(status: Int32, message: String?) {
        process = nil
        monitorRunning = false
        if stopping { stopping = false; return }
        monitorProblem = message ?? "The monitor stopped (exit \(status))."
        // Restart, backing off while it keeps failing (for example until Full Disk Access is given).
        if Date().timeIntervalSince(startedAt) > 120 { restartDelay = 5 }
        let delay = restartDelay
        restartDelay = min(restartDelay * 2, 120)
        Task { @MainActor [weak self] in
            try? await Task.sleep(for: .seconds(delay))
            self?.updateMonitor()
        }
    }

    func stopMonitor() {
        guard let p = process else { return }
        stopping = true
        p.terminate() // SIGTERM: frangerctl records a clean stop
    }
}

/// The last line a child wrote on stderr (bounded).
private final class StderrTail: @unchecked Sendable {
    private let lock = NSLock()
    private var buffer = ""

    func append(_ d: Data) {
        lock.lock(); defer { lock.unlock() }
        buffer = String((buffer + String(decoding: d, as: UTF8.self)).suffix(4000))
    }

    var last: String? {
        lock.lock(); defer { lock.unlock() }
        return buffer.split(separator: "\n").last.map { String($0).replacingOccurrences(of: "frangerctl: ", with: "") }
    }
}

extension ExtensionManager: OSSystemExtensionRequestDelegate {
    nonisolated func request(_ request: OSSystemExtensionRequest, actionForReplacingExtension existing: OSSystemExtensionProperties,
                             withExtension ext: OSSystemExtensionProperties) -> OSSystemExtensionRequest.ReplacementAction {
        .replace
    }

    nonisolated func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {
        MainActor.assumeIsolated { set(.awaitingApproval) }
    }

    nonisolated func request(_ request: OSSystemExtensionRequest, didFinishWithResult result: OSSystemExtensionRequest.Result) {
        MainActor.assumeIsolated {
            // .willCompleteAfterReboot is rare for an Endpoint Security extension; say so rather than guess.
            set(result == .completed ? .active : .failed("macOS will finish installing the extension after a restart."))
        }
    }

    nonisolated func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) {
        let message = Self.explain(error)
        MainActor.assumeIsolated { set(.failed(message)) }
    }

    nonisolated func request(_ request: OSSystemExtensionRequest, foundProperties properties: [OSSystemExtensionProperties]) {
        let ours = Bundle.main.bundleURL.appendingPathComponent(Self.extensionPath)
        let bundled = Bundle(url: ours)?.object(forInfoDictionaryKey: "CFBundleVersion") as? String
        let live = properties.filter { !$0.isUninstalling }
        let enabledVersion = live.first { $0.isEnabled }?.bundleVersion
        let awaiting = live.contains { $0.isAwaitingUserApproval }
        MainActor.assumeIsolated {
            if let enabledVersion {
                // Allowed already. A different build (an update, or an older one left behind) is replaced, which
                // doesn't ask again.
                if let bundled, enabledVersion != bundled { install() } else { set(.active) }
            } else if awaiting {
                set(.awaitingApproval)
            } else {
                set(.notInstalled)
            }
        }
    }

    nonisolated static func explain(_ error: Error) -> String {
        let e = error as NSError
        guard e.domain == OSSystemExtensionErrorDomain, let code = OSSystemExtensionError.Code(rawValue: e.code) else {
            return e.localizedDescription
        }
        switch code {
        case .unsupportedParentBundleLocation: return "Move Franger to your Applications folder and open it from there."
        case .requestCanceled: return "The request was cancelled."
        case .authorizationRequired: return "macOS needs your approval: System Settings › General › Login Items & Extensions."
        case .codeSignatureInvalid, .validationFailed:
            return "macOS rejected the extension. It must be signed with CCFuse's Developer ID and notarised by Apple (build-app.sh --notarize)."
        case .extensionNotFound: return "This copy of Franger doesn't contain the extension."
        default: return e.localizedDescription
        }
    }
}
