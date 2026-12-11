import AppKit
import FrangerCore
import Foundation
import Observation

enum Section: String, CaseIterable, Identifiable, Hashable {
    case overview = "Overview"
    case projects = "Projects"
    case secrets = "Secrets"
    case monitor = "Live Monitor"
    case audit = "System Audit"
    case history = "History"
    case components = "Trusted Components"
    case policies = "Authentication & Policies"
    case settings = "Settings"

    var id: String { rawValue }

    var symbol: String {
        switch self {
        case .overview: "shield.lefthalf.filled"
        case .projects: "folder"
        case .secrets: "key"
        case .monitor: "waveform.path.ecg"
        case .audit: "checklist"
        case .history: "clock.arrow.circlepath"
        case .components: "shippingbox"
        case .policies: "touchid"
        case .settings: "gearshape"
        }
    }

    static let groups: [(String, [Section])] = [
        ("Protect", [.overview, .projects, .secrets]),
        ("Watch", [.monitor, .audit, .history]),
        ("Trust", [.components, .policies]),
        ("", [.settings]),
    ]
}

@MainActor @Observable
final class AppModel {
    var section: Section? = .overview
    var roots: [String] { didSet { UserDefaults.standard.set(roots, forKey: "projectRoots") } }
    var result: ScanResult?
    var isScanning = false
    var selectedFinding: Finding?
    var selectedProjectID: String?

    init() {
        roots = UserDefaults.standard.stringArray(forKey: "projectRoots") ?? []
    }

    var findings: [Finding] { result?.findings ?? [] }

    func count(_ severity: Severity) -> Int { findings.filter { $0.severity == severity }.count }

    func scan() {
        guard !isScanning else { return }
        isScanning = true
        let roots = self.roots
        Task {
            let r = await Task.detached(priority: .userInitiated) { Scanner.run(roots: roots) }.value
            self.result = r
            self.isScanning = false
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

    func reveal(_ path: String) {
        NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: path)])
    }
}
