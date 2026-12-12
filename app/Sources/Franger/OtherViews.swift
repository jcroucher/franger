import FrangerCore
import IOKit
import LocalAuthentication
import FrangerSecrets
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
    @Environment(AppModel.self) private var model
    @State private var touchID: (Bool, String) = (false, "Checking…")
    @State private var yubiKeys: [String] = []
    @State private var recipients: [KeyStore.Recipient] = []

    /// What is enforced today, and how (M3). Kept honest: software-only checks are labelled as such.
    let enforcement: [(String, String, String)] = [
        ("Launch with a project's secrets", "Per env file: Touch ID, YubiKey, either, or both", "Key wrapped only to the allowed factors"),
        ("Touch ID and YubiKey", "Both needed together", "One unwrapping key derived from both"),
        ("Lock an env file", "Nothing but the recovery code opens it", "Other wraps deleted; run refuses it"),
        ("Change a policy", "Factors of the current policy", "Re-wrapping needs the key opened first"),
        ("Enrol or revoke a YubiKey", "An existing factor", "Opens the store key; recipient list is authenticated"),
        ("Recovery code at launch", "Refused unless the policy is Touch ID", "Software check (the code can always decrypt)"),
    ]

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                PageHeader(title: "Authentication & Policies", subtitle: "Hardware-backed approval for opening project secrets.") {
                    Tag(text: "Enforced · M3", color: .green)
                }
                HStack(alignment: .top, spacing: 14) {
                    Card(title: "Touch ID", symbol: "touchid") {
                        Label(touchID.1, systemImage: touchID.0 ? "checkmark.circle.fill" : "xmark.circle")
                            .foregroundStyle(touchID.0 ? .green : .secondary)
                        if let se = recipients.first(where: { $0.kind == .secureEnclave }) {
                            Label("Enrolled · Secure Enclave key \(se.id.prefix(8))", systemImage: "lock.shield").foregroundStyle(.secondary)
                        } else {
                            Text("Not set up yet: protect a project to create the Secure Enclave key.").font(.callout).foregroundStyle(.secondary)
                        }
                    }
                    Card(title: "Security keys", symbol: "key.horizontal") {
                        let keys = recipients.filter { $0.kind == .fido2 }
                        if keys.isEmpty {
                            Label("None enrolled", systemImage: "xmark.circle").foregroundStyle(.secondary)
                        }
                        ForEach(keys) { r in
                            Label("\(r.label) · id \(r.id.prefix(8))", systemImage: "checkmark.circle.fill").foregroundStyle(.green)
                        }
                        Text(yubiKeys.isEmpty ? "No YubiKey connected." : "Connected: \(yubiKeys.joined(separator: ", ")) (presence alone never approves anything).")
                            .font(.caption).foregroundStyle(.secondary)
                        Text("Enrol in Terminal (Touch ID, then two touches; nothing is stored on the key):").font(.callout).foregroundStyle(.secondary)
                        CommandText("\(shellQuoted(model.frangerctlPath)) keys enroll-yubikey primary")
                    }
                }
                Card(title: "Protected env files", symbol: "lock.doc") {
                    if model.heldKeys.isEmpty {
                        Text("Franger doesn't hold any keys yet.").foregroundStyle(.secondary)
                    } else {
                        Grid(alignment: .leading, horizontalSpacing: 18, verticalSpacing: 8) {
                            GridRow { Text("Project"); Text("File"); Text("Who may open it") }
                                .font(.caption.weight(.semibold)).foregroundStyle(.secondary)
                            ForEach(model.heldKeys) { e in
                                GridRow {
                                    Text((e.projectPath as NSString).lastPathComponent).help(e.projectPath)
                                    Text(e.fileName).font(.body.monospaced())
                                    Label(e.effectiveRequirement.label, systemImage: icon(e.effectiveRequirement))
                                        .foregroundStyle(e.effectiveRequirement == .deny ? .red : e.effectiveRequirement.needsYubiKey ? .green : .primary)
                                }
                            }
                        }
                        Text("Change with: frangerctl keys policy PROJECT --require touch-id | yubikey | touch-id-or-yubikey | touch-id-and-yubikey | deny")
                            .font(.caption).foregroundStyle(.secondary).textSelection(.enabled)
                    }
                }
                Card(title: "How it is enforced", symbol: "checklist") {
                    Grid(alignment: .leading, horizontalSpacing: 18, verticalSpacing: 8) {
                        GridRow { Text("Action"); Text("Requires"); Text("Mechanism") }
                            .font(.caption.weight(.semibold)).foregroundStyle(.secondary)
                        ForEach(enforcement, id: \.0) { p in
                            GridRow {
                                Text(p.0)
                                Text(p.1).foregroundStyle(.secondary)
                                Text(p.2).foregroundStyle(.secondary)
                            }
                        }
                    }
                    Text("Policies are enforced by what each key is wrapped to, so a policy can't be skipped by calling frangerctl or reading Franger's files directly. Not yet: per-session approval (needs the background broker, which needs a signed build), and approval for revealing secrets or turning monitoring off.")
                        .font(.caption).foregroundStyle(.secondary)
                }
            }
            .padding(28)
        }
        .task { refresh() }
    }

    func icon(_ r: Requirement) -> String {
        switch r {
        case .touchID: "touchid"
        case .yubiKey: "key.horizontal.fill"
        case .touchIDOrYubiKey: "person.badge.key"
        case .touchIDAndYubiKey: "lock.shield.fill"
        case .deny: "lock.slash"
        }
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
        recipients = KeyStore.enrolledRecipients()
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
