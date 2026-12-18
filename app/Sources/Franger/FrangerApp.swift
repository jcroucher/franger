import AppKit
import SwiftUI

final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        // A menu bar app: no Dock icon. Info.plist says so for the bundled build (LSUIElement); this covers `swift run`.
        NSApp.setActivationPolicy(.accessory)
        NSApp.activate()
    }

    /// Closing the window leaves Franger in the menu bar.
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { false }
}

@main
struct FrangerApp: App {
    static let mainWindowID = "main"
    @NSApplicationDelegateAdaptor(AppDelegate.self) var delegate
    @State private var model: AppModel

    init() {
        DefaultsMigration.run() // before anything reads its settings
        _model = State(initialValue: AppModel())
    }

    var body: some Scene {
        Window("Franger", id: Self.mainWindowID) {
            RootView()
                .environment(model)
                .frame(minWidth: 1080, minHeight: 700)
                .preferredColorScheme(.dark)
                .task { model.startup() }
                .alert("Couldn’t complete the check", isPresented: Binding(
                    get: { model.localCheckError != nil }, set: { if !$0 { model.localCheckError = nil } }
                )) { Button("OK") {} } message: { Text(verbatim: model.localCheckError ?? "") }
        }
        .windowStyle(.hiddenTitleBar)
        .windowBackgroundDragBehavior(.enabled)
        .commands {
            CommandGroup(after: .newItem) {
                Button("Rescan") { model.scan() }.keyboardShortcut("r")
            }
        }

        MenuBarExtra {
            MenuBarPanel().environment(model)
        } label: {
            MenuBarIcon().environment(model)
        }
        .menuBarExtraStyle(.window)
    }
}

struct RootView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        let section = model.section ?? .overview
        ZStack {
            Backdrop(section: section)
            HStack(spacing: 0) {
                Sidebar(badge: badge(for:))
                Rectangle().fill(Color.white.opacity(0.06)).frame(width: 1).ignoresSafeArea()
                ZStack {
                    detail(section)
                        .id(section)
                        .transition(.asymmetric(insertion: .opacity.combined(with: .offset(y: 8)), removal: .opacity))
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .animation(.easeOut(duration: 0.25), value: section)
                .environment(\.currentSection, section)
                .tint(section.tint)
            }
        }
        .task { await DevSnapshots.runIfRequested(model: model) }
    }

    @ViewBuilder func detail(_ section: Section) -> some View {
        switch section {
        case .overview: OverviewView()
        case .projects: ProjectsView()
        case .secrets: FindingsView(title: "Secrets", categories: [.secrets],
                                    subtitle: "Plaintext secrets and key files found in your projects.")
        case .credentials: CredentialsView()
        case .monitor: LiveMonitorView()
        case .audit: SystemAuditView()
        case .history: HistoryView()
        case .components: ComponentsView()
        case .policies: PoliciesView()
        case .settings: SettingsView()
        }
    }

    func badge(for s: Section) -> Int {
        switch s {
        case .secrets: model.findings.filter { $0.category == .secrets && $0.severity >= .medium }.count
        case .credentials: model.findings.filter { $0.category == .credentials && $0.severity >= .medium }.count
        case .audit: model.findings.filter { ![.secrets, .credentials].contains($0.category) && $0.severity >= .medium }.count
        case .monitor: model.monitor.snapshot.badgeCount
        default: 0
        }
    }
}

struct Sidebar: View {
    @Environment(AppModel.self) private var model
    let badge: (Section) -> Int

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 10) {
                BrandImage(image: Brand.appIcon).frame(width: 38, height: 38)
                    .shadow(color: Section.overview.colors[1].opacity(0.4), radius: 6, y: 2)
                VStack(alignment: .leading, spacing: 0) {
                    Text("Franger").font(.system(size: 17, weight: .bold, design: .rounded))
                    Text(AppModel.sandboxDirectory == nil ? "Developer security" : "Sandbox")
                        .font(.caption2.weight(.medium))
                        .foregroundStyle(AppModel.sandboxDirectory == nil ? Color.secondary : Color.orange)
                }
            }
            .padding(.horizontal, 18)
            .padding(.top, 46) // clear of the window buttons
            .padding(.bottom, 18)
            .help(AppModel.sandboxDirectory.map { "Sandbox data: \($0)" } ?? "")

            ScrollView {
                VStack(alignment: .leading, spacing: 2) {
                    ForEach(Section.groups, id: \.0) { title, items in
                        if !title.isEmpty {
                            Text(title.uppercased()).font(.system(size: 10, weight: .semibold)).kerning(0.8)
                                .foregroundStyle(.tertiary)
                                .padding(.horizontal, 12).padding(.top, 14).padding(.bottom, 4)
                        } else {
                            Spacer().frame(height: 14)
                        }
                        ForEach(items) { s in SidebarRow(section: s, selected: model.section == s, badge: badge(s)) { model.section = s } }
                    }
                }
                .padding(.horizontal, 10)
            }
            .scrollIndicators(.never)

            ScanStatusFooter()
        }
        .frame(width: 236)
        .background(Color.black.opacity(0.22).ignoresSafeArea())
    }
}

struct SidebarRow: View {
    let section: Section
    let selected: Bool
    let badge: Int
    let action: () -> Void
    @State private var hover = false

    var body: some View {
        Button(action: action) {
            HStack(spacing: 10) {
                IconTile(symbol: section.symbol, colors: section.colors, size: 24)
                Text(section.sidebarTitle).font(.system(size: 13, weight: selected ? .semibold : .regular))
                    .foregroundStyle(selected ? .primary : .secondary)
                    .lineLimit(1)
                Spacer(minLength: 4)
                if badge > 0 {
                    Text("\(badge)").font(.system(size: 11, weight: .bold, design: .rounded)).monospacedDigit()
                        .padding(.horizontal, 7).padding(.vertical, 2)
                        .background(Capsule().fill(LinearGradient(colors: Section.secrets.colors, startPoint: .leading, endPoint: .trailing)))
                        .foregroundStyle(.white)
                }
            }
            .padding(.horizontal, 8).padding(.vertical, 6)
            .background {
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .fill(Color.white.opacity(selected ? 0.12 : hover ? 0.05 : 0))
                if selected {
                    RoundedRectangle(cornerRadius: 10, style: .continuous).strokeBorder(Color.white.opacity(0.08))
                }
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .onHover { hover = $0 }
        .animation(.easeOut(duration: 0.15), value: hover)
    }
}

struct ScanStatusFooter: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        HStack(spacing: 8) {
            if model.isScanning {
                VStack(alignment: .leading, spacing: 4) {
                    Text(model.scanProgress?.step ?? "Scanning…").lineLimit(1).truncationMode(.tail)
                    ProgressView(value: model.scanProgress?.fraction ?? 0).progressViewStyle(.linear).controlSize(.small)
                }
            } else if model.checkingLocal {
                ProgressView().controlSize(.small)
                Text("Checking selection…")
            } else if let done = model.result?.finishedAt {
                Image(systemName: "checkmark.circle.fill").foregroundStyle(Section.monitor.tint)
                Text("Scanned \(done, format: .relative(presentation: .named))")
            } else {
                Text("Not scanned yet")
            }
            Spacer()
            Button { model.scan() } label: { Image(systemName: "arrow.clockwise") }
                .buttonStyle(.plain)
                .keyboardShortcut("r")
                .disabled(model.isScanning)
                .help("Scan again (⌘R)")
        }
        .font(.caption)
        .foregroundStyle(.secondary)
        .padding(.horizontal, 18)
        .padding(.vertical, 14)
    }
}
