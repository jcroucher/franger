import AppKit
import FrangerCore
import FrangerMonitor
import SwiftUI

/// Franger lives in the menu bar (no Dock icon): the icon shows whether anything needs attention, and the panel
/// gives the latest scan, the live monitor and a way back to the main window.
struct MenuBarIcon: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        icon
            .accessibilityLabel(model.needsAttention ? "Franger: needs attention" : "Franger")
            // The window may never open (Franger can start in the menu bar), so the first scan starts here.
            .task { if model.result == nil { model.scan() } }
    }

    private var icon: Image {
        if let art = model.needsAttention ? Brand.menuBarAlert : Brand.menuBar { return Image(nsImage: art) }
        return Image(systemName: model.needsAttention ? "exclamationmark.shield.fill" : "shield.lefthalf.filled")
    }
}

struct MenuBarPanel: View {
    @Environment(AppModel.self) private var model
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 10) {
                BrandImage(image: Brand.appIcon).frame(width: 28, height: 28)
                VStack(alignment: .leading, spacing: 0) {
                    Text("Franger").font(.headline)
                    Text(statusLine).font(.caption).foregroundStyle(.secondary)
                }
                Spacer()
                if model.isScanning { ProgressView().controlSize(.small) }
            }

            Divider()

            row("Critical and high findings", count: model.count(.critical) + model.count(.high),
                symbol: "exclamationmark.triangle.fill", tint: .red, section: .overview)
            row("Medium findings", count: model.count(.medium), symbol: "exclamationmark.circle", tint: .orange, section: .overview)
            row(monitorLabel, count: model.monitor.snapshot.badgeCount, symbol: "waveform.path.ecg",
                tint: model.monitor.snapshot.isRunning ? .green : .secondary, section: .monitor)

            Divider()

            HStack {
                Button("Open Franger") { open(nil) }.keyboardShortcut(.defaultAction).buttonStyle(PanelButtonStyle(prominent: true))
                Button("Scan Now") { model.scan() }.disabled(model.isScanning).buttonStyle(PanelButtonStyle())
                Spacer()
                Button("Quit") { NSApp.terminate(nil) }.keyboardShortcut("q").buttonStyle(PanelButtonStyle())
            }
        }
        .padding(14)
        .frame(width: 300)
    }

    var statusLine: String {
        if model.isScanning { return "Scanning…" }
        guard let done = model.result?.finishedAt else { return "Not scanned yet" }
        return "Scanned " + done.formatted(.relative(presentation: .named))
    }

    var monitorLabel: String {
        let s = model.monitor.snapshot
        if !s.available { return "Live Monitor: not set up" }
        return s.isRunning ? "Live Monitor: alerts today" : "Live Monitor: stopped"
    }

    func row(_ title: String, count: Int, symbol: String, tint: Color, section: Section) -> some View {
        Button { open(section) } label: {
            HStack {
                Image(systemName: symbol).foregroundStyle(tint).frame(width: 18)
                Text(title)
                Spacer()
                Text("\(count)").monospacedDigit().fontWeight(count > 0 ? .bold : .regular)
                    .foregroundStyle(count > 0 ? .primary : .secondary)
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }

    func open(_ section: Section?) {
        if let section { model.section = section }
        openWindow(id: FrangerApp.mainWindowID)
        NSApp.activate()
    }
}

extension AppModel {
    /// Something a person should look at: a critical or high finding, or a medium or high monitor alert today.
    var needsAttention: Bool {
        count(.critical) + count(.high) > 0 || monitor.snapshot.badgeCount > 0
    }
}

/// Drawn in SwiftUI rather than AppKit, so it looks the same in the panel and in rendered snapshots.
struct PanelButtonStyle: ButtonStyle {
    var prominent = false
    @Environment(\.isEnabled) private var isEnabled

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.system(size: 12, weight: prominent ? .semibold : .regular))
            .padding(.horizontal, 10).padding(.vertical, 5)
            .background(RoundedRectangle(cornerRadius: 6, style: .continuous)
                .fill(prominent ? Color.accentColor.opacity(configuration.isPressed ? 0.7 : 1)
                                : Color.white.opacity(configuration.isPressed ? 0.2 : 0.1)))
            .foregroundStyle(prominent ? Color.white : Color.primary)
            .opacity(isEnabled ? 1 : 0.4)
            .contentShape(Rectangle())
    }
}
