import AppKit
import SwiftUI

final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        // Lets `swift run Franger` behave like a normal app as well as the bundled build.
        NSApp.setActivationPolicy(.regular)
        NSApp.activate()
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }
}

@main
struct FrangerApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) var delegate
    @State private var model = AppModel()

    var body: some Scene {
        WindowGroup("Franger") {
            RootView()
                .environment(model)
                .frame(minWidth: 1040, minHeight: 680)
                .task { model.scan() }
        }
        .windowToolbarStyle(.unified)
        .commands {
            CommandGroup(after: .newItem) {
                Button("Rescan") { model.scan() }.keyboardShortcut("r")
            }
        }
    }
}

struct RootView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        @Bindable var model = model
        NavigationSplitView {
            List(selection: $model.section) {
                ForEach(Section.groups, id: \.0) { title, items in
                    SwiftUI.Section(title) {
                        ForEach(items) { s in
                            Label(s.rawValue, systemImage: s.symbol)
                                .badge(badge(for: s))
                                .tag(s)
                        }
                    }
                }
            }
            .navigationSplitViewColumnWidth(min: 210, ideal: 230)
            .safeAreaInset(edge: .bottom) { ScanStatusFooter() }
        } detail: {
            switch model.section ?? .overview {
            case .overview: OverviewView()
            case .projects: ProjectsView()
            case .secrets: FindingsView(title: "Secrets", categories: [.secrets],
                                        subtitle: "Plaintext secrets and key files found in your projects.")
            case .monitor: LiveMonitorView()
            case .audit: SystemAuditView()
            case .history: HistoryView()
            case .components: ComponentsView()
            case .policies: PoliciesView()
            case .settings: SettingsView()
            }
        }
        .navigationSubtitle(AppModel.sandboxDirectory.map { "Sandbox · \($0)" } ?? "")
        .task { await DevSnapshots.runIfRequested(model: model) }
        .toolbar {
            ToolbarItem {
                Button { model.scan() } label: { Label("Rescan", systemImage: "arrow.clockwise") }
                    .disabled(model.isScanning)
                    .help("Run a read-only scan again (⌘R)")
            }
        }
    }

    func badge(for s: Section) -> Int {
        switch s {
        case .secrets: model.findings.filter { $0.category == .secrets && $0.severity >= .medium }.count
        case .audit: model.findings.filter { $0.category != .secrets && $0.severity >= .medium }.count
        case .monitor: model.monitor.snapshot.badgeCount
        default: 0
        }
    }
}

struct ScanStatusFooter: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        HStack(spacing: 8) {
            if model.isScanning {
                ProgressView().controlSize(.small)
                Text("Scanning…")
            } else if let done = model.result?.finishedAt {
                Image(systemName: "checkmark.circle").foregroundStyle(.secondary)
                Text("Scanned \(done, format: .relative(presentation: .named))")
            } else {
                Text("Not scanned yet")
            }
            Spacer()
        }
        .font(.caption)
        .foregroundStyle(.secondary)
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
    }
}
