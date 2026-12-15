import AppKit
import FrangerCore
import SwiftUI

/// Developer aid: FRANGER_SNAPSHOT_DIR=/some/dir renders each section of the window to PNG, then quits.
/// The app captures its own window, so no Screen Recording permission is needed.
@MainActor
enum DevSnapshots {
    static func runIfRequested(model: AppModel) async {
        guard let dir = ProcessInfo.processInfo.environment["FRANGER_SNAPSHOT_DIR"] else { return }
        try? await Task.sleep(for: .seconds(1))
        while model.isScanning || model.result == nil { try? await Task.sleep(for: .milliseconds(200)) }
        mainWindow()?.setContentSize(NSSize(width: 1240, height: 820))
        // The menu bar panel, rendered offscreen (opening it would need a click on the status item).
        let panel = ImageRenderer(content: MenuBarPanel().environment(model).preferredColorScheme(.dark)
            .background(Color(white: 0.16)))
        panel.scale = 2
        if let image = panel.nsImage, let tiff = image.tiffRepresentation, let rep = NSBitmapImageRep(data: tiff) {
            try? rep.representation(using: .png, properties: [:])?.write(to: URL(fileURLWithPath: dir).appendingPathComponent("0-menubar.png"))
        }
        // The settings cards below the fold, rendered offscreen the same way.
        let cards = ImageRenderer(content: VStack(spacing: 20) { ChecksCard(); IgnoredFilesCard() }.environment(model).frame(width: 760)
            .padding(20).preferredColorScheme(.dark).background(Color(white: 0.16)))
        cards.scale = 2
        if let image = cards.nsImage, let tiff = image.tiffRepresentation, let rep = NSBitmapImageRep(data: tiff) {
            try? rep.representation(using: .png, properties: [:])?.write(to: URL(fileURLWithPath: dir).appendingPathComponent("8b-settings-checks.png"))
        }
        // The SSH fix sheet for the first passphrase finding, rendered offscreen the same way.
        if let ssh = model.result?.ssh, let f = model.findings.first(where: { $0.rule == "credentials.ssh-no-passphrase" }) {
            let plans = SSHRemediation.plans(for: f, report: ssh)
            if !plans.isEmpty {
                let sheet = ImageRenderer(content: RemediationSheet(plans: plans).environment(model).frame(width: 620)
                    .preferredColorScheme(.dark).background(Color(white: 0.16)))
                sheet.scale = 2
                if let image = sheet.nsImage, let tiff = image.tiffRepresentation, let rep = NSBitmapImageRep(data: tiff) {
                    try? rep.representation(using: .png, properties: [:])?.write(to: URL(fileURLWithPath: dir).appendingPathComponent("0b-ssh-fix.png"))
                }
            }
        }
        let projectID = model.result?.projects.first(where: { !$0.envFiles.isEmpty })?.id
        let shots: [(String, Section, () -> Void)] = [
            ("1-overview", .overview, {}),
            ("2-projects", .projects, { model.selectedProjectID = projectID }),
            ("2b-projects-file", .projects, { NotificationCenter.default.post(name: .init("FrangerSelectFirstEnvFile"), object: nil) }),
            ("3-secrets", .secrets, {}),
            ("3b-credentials", .credentials, {}),
            ("3c-credentials-ssh", .credentials, { NotificationCenter.default.post(name: .init("FrangerScrollToSSH"), object: nil) }),
            ("4-audit", .audit, {}),
            ("4b-audit-areas", .audit, { NotificationCenter.default.post(name: .init("FrangerScrollToAuditAreas"), object: nil) }),
            ("4c-audit-deps", .audit, { NotificationCenter.default.post(name: .init("FrangerScrollToAuditAreas"), object: "deps") }),
            ("5-monitor", .monitor, {}),
            ("5b-history", .history, {}),
            ("6-components", .components, {}),
            ("7-policies", .policies, {}),
            ("8-settings", .settings, {}),
        ]
        for (name, section, prepare) in shots {
            model.section = section
            prepare()
            try? await Task.sleep(for: .milliseconds(900))
            capture(to: URL(fileURLWithPath: dir).appendingPathComponent(name + ".png"))
        }
        // A scan in progress: first with no results yet (the first scan), then over earlier results.
        let finished = model.result
        let found = finished?.projects ?? []
        model.isScanning = true
        model.scanProgress = ScanProgress(step: "Checking code patterns", detail: "2 of \(found.count) projects: " + (found.dropFirst(2).first?.name ?? ""),
                                          fraction: 0.82, projects: found, sequence: 1)
        model.result = nil
        for (name, section) in [("11a-scanning-overview", Section.overview), ("11b-scanning-projects", .projects),
                                ("11c-scanning-secrets", .secrets), ("11d-scanning-credentials", .credentials)] {
            model.section = section
            try? await Task.sleep(for: .milliseconds(700))
            capture(to: URL(fileURLWithPath: dir).appendingPathComponent(name + ".png"))
        }
        model.result = finished
        model.section = .credentials
        try? await Task.sleep(for: .milliseconds(700))
        capture(to: URL(fileURLWithPath: dir).appendingPathComponent("11e-rescanning-credentials.png"))
        model.isScanning = false
        model.scanProgress = nil
        if ProcessInfo.processInfo.environment["FRANGER_DATA_DIR"] != nil { // only with a throwaway key store
            model.section = .projects
            model.selectedProjectID = projectID
            try? await Task.sleep(for: .milliseconds(600))
            NotificationCenter.default.post(name: .init("FrangerShowProtect"), object: nil)
            try? await Task.sleep(for: .milliseconds(1500))
            if let sheet = NSApp.windows.first(where: { $0.isSheet && $0.isVisible }) {
                capture(sheet, to: URL(fileURLWithPath: dir).appendingPathComponent("10-protect.png"))
                NSApp.mainWindow?.endSheet(sheet)
                try? await Task.sleep(for: .milliseconds(400))
            }
        }
        if !model.monitor.snapshot.incidents.isEmpty {
            model.section = .monitor
            try? await Task.sleep(for: .milliseconds(600))
            NotificationCenter.default.post(name: .init("FrangerShowResponse"), object: nil)
            try? await Task.sleep(for: .milliseconds(1200))
            if let sheet = NSApp.windows.first(where: { $0.isSheet && $0.isVisible }) {
                capture(sheet, to: URL(fileURLWithPath: dir).appendingPathComponent("5c-respond.png"))
                NSApp.mainWindow?.endSheet(sheet)
                try? await Task.sleep(for: .milliseconds(400))
            }
        }
        if let first = model.findings.first {
            model.section = .secrets
            model.selectedFinding = first
            try? await Task.sleep(for: .milliseconds(900))
            if let sheet = NSApp.windows.first(where: { $0.isSheet && $0.isVisible }) {
                capture(sheet, to: URL(fileURLWithPath: dir).appendingPathComponent("9-finding.png"))
            }
        }
        NSApp.terminate(nil)
        exit(0) // terminate can be held up by an open sheet; this is a developer run, so leave regardless
    }

    /// The main window, not the menu bar's status item window.
    static func mainWindow() -> NSWindow? {
        NSApp.windows.filter { $0.isVisible && !$0.isSheet }.max { $0.frame.width * $0.frame.height < $1.frame.width * $1.frame.height }
    }

    static func capture(_ window: NSWindow? = nil, to url: URL) {
        guard let w = window ?? mainWindow(),
              let view = w.contentView?.superview ?? w.contentView,
              let rep = view.bitmapImageRepForCachingDisplay(in: view.bounds) else { return }
        view.cacheDisplay(in: view.bounds, to: rep)
        try? rep.representation(using: .png, properties: [:])?.write(to: url)
    }
}
