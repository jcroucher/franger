import FrangerCore
import IOKit
import LocalAuthentication
import SwiftUI

struct LiveMonitorView: View {
    var body: some View {
        PlannedModuleView(
            section: .monitor, milestone: "M4",
            summary: "See which process opens your SSH keys, cloud credentials, browser password stores and .env files — and flag the unusual ones.",
            points: [
                "Prototype proven in M0: Apple's eslogger caught every simulated credential read, with no dropped events at ~8,800 events/s.",
                "Needs a small privileged helper with its own Full Disk Access, installed through macOS's supported mechanism.",
                "Allowlists by code signature, never by path — Spotlight, your antivirus and each app's own store access are expected.",
                "Notifications only. Blocking needs Apple's Endpoint Security entitlement (M6).",
            ],
            footnote: "A file being opened doesn't prove a secret was stolen. Franger will say what it saw, not more.")
    }
}

struct HistoryView: View {
    var body: some View {
        PlannedModuleView(
            section: .history, milestone: "M4",
            summary: "Snapshots of your security settings, launch items and protected projects, so you can see what changed and when.",
            points: [
                "Daily or weekly local summaries.",
                "Separates 'first noticed' from 'actually changed'.",
                "Expiring suppressions so ignored findings come back for review.",
            ])
    }
}

struct ComponentsView: View {
    struct Component: Identifiable {
        var id: String { name }
        let name, version, licence, role, status: String
        let statusColor: Color
    }

    let components: [Component] = [
        .init(name: "Gitleaks", version: "8.30.1", licence: "MIT", role: "Secret detection in code and git history",
              status: "Used if installed (Homebrew) · not bundled yet", statusColor: .orange),
        .init(name: "Dotenvx file format", version: "v2 format", licence: "BSD-3-Clause",
              role: "Encrypted .env files — implemented natively, upstream CLI not used", status: "Planned (M2)", statusColor: .purple),
        .init(name: "libfido2 (Yubico)", version: "1.17.0", licence: "BSD-2-Clause", role: "YubiKey FIDO2 hmac-secret",
              status: "M0 spike only", statusColor: .purple),
        .init(name: "eslogger (Apple)", version: "macOS 27", licence: "System binary", role: "Credential-access monitoring prototype",
              status: "M0 spike only", statusColor: .purple),
    ]

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                PageHeader(title: "Trusted Components", subtitle: "Every third-party part Franger uses, where it came from, and whether it has been reviewed.")
                Card {
                    Grid(alignment: .leading, horizontalSpacing: 18, verticalSpacing: 10) {
                        GridRow {
                            Text("Component"); Text("Version"); Text("Licence"); Text("Role"); Text("Status")
                        }
                        .font(.caption.weight(.semibold)).foregroundStyle(.secondary)
                        Divider().gridCellUnsizedAxes(.horizontal)
                        ForEach(components) { c in
                            GridRow {
                                Text(c.name).fontWeight(.medium)
                                Text(c.version).monospaced().foregroundStyle(.secondary)
                                Text(c.licence)
                                Text(c.role).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                                Tag(text: c.status, color: c.statusColor)
                            }
                        }
                    }
                }
                Text("This version bundles no third-party code. It uses macOS tools, plus Gitleaks if you have installed it with Homebrew; Franger runs it with a fixed config and redaction on, and never runs git in your projects. Nothing is downloaded or updated at runtime.")
                    .font(.callout).foregroundStyle(.secondary)
            }
            .padding(28)
        }
    }
}

struct PoliciesView: View {
    @State private var touchID: (Bool, String) = (false, "Checking…")
    @State private var yubiKeys: [String] = []

    let policies: [(String, String, String)] = [
        ("View redacted findings", "No extra prompt", "Touch ID"),
        ("Encrypt or migrate a project", "Confirmation", "Touch ID or YubiKey"),
        ("Launch with development secrets", "Project-scoped approval", "YubiKey per launch or session"),
        ("Launch with production secrets", "Fresh strong approval", "YubiKey with PIN"),
        ("Reveal or export a secret", "Fresh strong approval", "YubiKey required, or disabled"),
        ("Change policy or enrol a key", "Existing strong factor", "Existing YubiKey + PIN"),
        ("Disable monitoring or protection", "Fresh strong approval", "YubiKey required"),
    ]

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                PageHeader(title: "Authentication & Policies", subtitle: "Hardware-backed approval for sensitive actions.") {
                    Tag(text: "Enforcement · M3", color: .purple)
                }
                HStack(alignment: .top, spacing: 14) {
                    Card(title: "Touch ID", symbol: "touchid") {
                        Label(touchID.1, systemImage: touchID.0 ? "checkmark.circle.fill" : "xmark.circle")
                            .foregroundStyle(touchID.0 ? .green : .secondary)
                        Text("Project keys can be sealed by the Secure Enclave so they only unlock after a fingerprint match — verified in M0.")
                            .font(.callout).foregroundStyle(.secondary)
                    }
                    Card(title: "Security keys", symbol: "key.horizontal") {
                        if yubiKeys.isEmpty {
                            Label("No YubiKey connected", systemImage: "xmark.circle").foregroundStyle(.secondary)
                        } else {
                            ForEach(yubiKeys, id: \.self) { Label($0, systemImage: "checkmark.circle.fill").foregroundStyle(.green) }
                        }
                        Text("Enrolment works like creating an SSH key: one touch, nothing stored on the key (FIDO2 hmac-secret).")
                            .font(.callout).foregroundStyle(.secondary)
                        Button("Enrol Security Key…") {}.disabled(true).help("Arrives in M3")
                    }
                }
                Card(title: "Proposed default policies", symbol: "list.bullet.rectangle") {
                    Grid(alignment: .leading, horizontalSpacing: 18, verticalSpacing: 8) {
                        GridRow { Text("Action"); Text("Default"); Text("Stronger option") }
                            .font(.caption.weight(.semibold)).foregroundStyle(.secondary)
                        ForEach(policies, id: \.0) { p in
                            GridRow {
                                Text(p.0)
                                Text(p.1).foregroundStyle(.secondary)
                                Text(p.2).foregroundStyle(.secondary)
                            }
                        }
                    }
                    Text("Proposals from the plan, not yet enforced. Production secrets will never silently fall back to a weaker factor.")
                        .font(.caption).foregroundStyle(.secondary)
                }
            }
            .padding(28)
        }
        .task { refresh() }
    }

    func refresh() {
        let ctx = LAContext()
        var err: NSError?
        if ctx.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &err) {
            touchID = (true, ctx.biometryType == .touchID ? "Touch ID available" : "Biometrics available")
        } else {
            touchID = (false, err?.localizedDescription ?? "Not available")
        }
        yubiKeys = UsbDevices.yubiKeys()
    }
}

/// Detects connected YubiKeys by USB vendor ID (presence only — never used as proof of authorisation, PLAN §5.2).
enum UsbDevices {
    static func yubiKeys() -> [String] {
        guard let match = IOServiceMatching("IOUSBHostDevice") as NSMutableDictionary? else { return [] }
        match[kIOPropertyMatchKey] = ["idVendor": 0x1050] // a bare idVendor key doesn't match IOUSBHostDevice
        var iter: io_iterator_t = 0
        guard IOServiceGetMatchingServices(kIOMainPortDefault, match, &iter) == KERN_SUCCESS else { return [] }
        defer { IOObjectRelease(iter) }
        var names: [String] = []
        while case let svc = IOIteratorNext(iter), svc != 0 {
            let name = IORegistryEntryCreateCFProperty(svc, "USB Product Name" as CFString, kCFAllocatorDefault, 0)?
                .takeRetainedValue() as? String
            names.append(name ?? "YubiKey")
            IOObjectRelease(svc)
        }
        return names
    }
}

struct SettingsView: View {
    @Environment(AppModel.self) private var model
    @State private var picking = false

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                PageHeader(title: "Settings")
                Card(title: "Project folders", symbol: "folder") {
                    Text("Franger only looks inside these folders for projects and env files. It doesn't follow symlinks out of them.")
                        .foregroundStyle(.secondary)
                    if model.roots.isEmpty {
                        Text("No folders yet.").foregroundStyle(.tertiary)
                    }
                    ForEach(model.roots, id: \.self) { root in
                        HStack {
                            Image(systemName: "folder.fill").foregroundStyle(.tint)
                            Text((root as NSString).abbreviatingWithTildeInPath)
                            Spacer()
                            Button { model.removeRoot(root) } label: { Image(systemName: "minus.circle") }
                                .buttonStyle(.borderless).help("Stop scanning this folder")
                        }
                        .padding(.vertical, 2)
                    }
                    Button("Add Folder…") { picking = true }
                }
                Card(title: "Privacy", symbol: "hand.raised") {
                    Label("Everything stays on this Mac. Franger makes no network connections.", systemImage: "wifi.slash")
                    Label("Secret values are never displayed, logged or stored — only names, locations and counts.", systemImage: "eye.slash")
                    Label("This version is read-only: it changes no files or settings.", systemImage: "doc.badge.ellipsis")
                }
            }
            .padding(28)
        }
        .fileImporter(isPresented: $picking, allowedContentTypes: [.folder], allowsMultipleSelection: true) { r in
            if case .success(let urls) = r { model.addRoots(urls) }
        }
    }
}
