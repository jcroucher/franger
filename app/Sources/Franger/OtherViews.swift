import FrangerCore
import IOKit
import LocalAuthentication
import FrangerSecrets
import SwiftUI

struct ComponentsView: View {
    struct Row: Identifiable {
        var id: String { name }
        let name, version, licence, role, source, status: String
        let statusColor: Color
    }

    static let roles = [
        "Gitleaks": "Finds secrets in your project files",
        "libfido2 (Yubico)": "Talks to YubiKeys (FIDO2 hmac-secret)",
        "libcbor": "Data encoding used by libfido2",
        "OpenSSL libcrypto": "Cryptography used by libfido2",
    ]

    @State private var rows: [Row] = []
    @State private var checking = false

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                PageHeader(title: "Trusted Components", subtitle: "Every third-party part Franger uses, where it came from, and whether it checks out.") {
                    Button { Task { await refresh() } } label: { Label("Check Again", systemImage: "checkmark.shield") }
                        .buttonStyle(PillButtonStyle(colors: Section.components.colors, compact: true))
                        .disabled(checking)
                }
                Card {
                    Grid(alignment: .leading, horizontalSpacing: 18, verticalSpacing: 10) {
                        GridRow {
                            Text("Component"); Text("Version"); Text("Licence"); Text("Role"); Text("Status")
                        }
                        .font(.caption.weight(.semibold)).foregroundStyle(.secondary)
                        Divider().gridCellUnsizedAxes(.horizontal)
                        ForEach(rows) { c in
                            GridRow {
                                Text(c.name).fontWeight(.medium)
                                Text(c.version).monospaced().foregroundStyle(.secondary)
                                Text(c.licence)
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(c.role).fixedSize(horizontal: false, vertical: true)
                                    Text(c.source).font(.caption).foregroundStyle(.tertiary).fixedSize(horizontal: false, vertical: true)
                                }
                                Tag(text: c.status, color: c.statusColor)
                            }
                        }
                    }
                }
                Text("Everything Franger needs ships inside the app, so there's nothing to install. Each bundled file is checked against the fingerprint (SHA-256) recorded when the app was built, and a file that doesn't match is never run. Nothing is downloaded or updated while Franger runs: new versions only arrive with a new Franger. Licence texts are in Franger.app/Contents/Resources/Licenses.")
                    .font(.callout).foregroundStyle(.secondary)
            }
            .padding(28)
        }
        .task { await refresh() }
    }

    private func refresh() async {
        checking = true
        rows = await Task.detached { Self.currentRows() }.value
        checking = false
    }

    nonisolated static func currentRows() -> [Row] {
        var out: [Row] = []
        let bundled = BundledComponents.manifest()
        for c in bundled {
            let state = BundledComponents.check(c)
            let (status, colour): (String, Color) = switch state {
            case .verified: ("Bundled · verified", .green)
            case .modified: ("Changed since build · not used", .red)
            case .missing: ("Missing from the app", .red)
            }
            // Homebrew's revision suffix (1.17.0_2) isn't part of the upstream version.
            let version = c.version.split(separator: "_").first.map(String.init) ?? c.version
            out.append(Row(name: c.name, version: version, licence: c.licence, role: roles[c.name] ?? "", source: c.source,
                           status: status, statusColor: colour))
        }
        // Running outside a built app (swift run): say where Gitleaks comes from instead.
        if !bundled.contains(where: { $0.name == "Gitleaks" }) {
            let tool = SecretScan.locate()
            out.insert(Row(name: "Gitleaks", version: tool?.version ?? "—", licence: "MIT", role: roles["Gitleaks"]!,
                           source: tool.map { "Found at \($0.path)" } ?? "Not bundled in this build",
                           status: tool == nil ? "Not available · build the app" : "Using Homebrew copy",
                           statusColor: tool == nil ? .red : .orange), at: 0)
        }
        out.append(Row(name: "Dotenvx file format", version: "v2", licence: "BSD-3-Clause",
                       role: "Encrypted .env files", source: "Implemented in Franger; the dotenvx tool isn't used",
                       status: "Built in", statusColor: .green))
        let eslogger = FileManager.default.isExecutableFile(atPath: "/usr/bin/eslogger")
        out.append(Row(name: "eslogger (Apple)", version: { let v = ProcessInfo.processInfo.operatingSystemVersion
                           return "macOS \(v.majorVersion).\(v.minorVersion)" }(),
                       licence: "Part of macOS", role: "Sees which apps open your credentials (Live Monitor)",
                       source: "/usr/bin/eslogger",
                       status: eslogger ? "Part of macOS · starts with admin approval" : "Not found on this Mac",
                       statusColor: eslogger ? .green : .red))
        return out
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

/// Detects connected YubiKeys by USB vendor ID (presence only — never used as proof of authorisation, PLAN §6).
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
                            Text(HomeDisplay.tilde(root))
                            Spacer()
                            Button { model.removeRoot(root) } label: { Image(systemName: "minus.circle") }
                                .buttonStyle(.borderless).help("Stop scanning this folder")
                        }
                        .padding(.vertical, 2)
                    }
                    Button("Add Folder…") { picking = true }
                        .buttonStyle(PillButtonStyle(colors: Section.projects.colors, compact: true))
                }
                ChecksCard()
                IgnoredEnvPairsCard()
                PublicKeyPatternsCard()
                IgnoredFilesCard()
                RunModeCard()
                Card(title: "Privacy", symbol: "hand.raised") {
                    Label("Everything stays on this Mac. Franger makes no network connections.", systemImage: "wifi.slash")
                    Label("Secret values are never displayed, logged or stored — only names, locations and counts.", systemImage: "eye.slash")
                    Label("Files change only when you protect a project, and only after you confirm with Touch ID.", systemImage: "doc.badge.ellipsis")
                }
                Card {
                    HStack(spacing: 18) {
                        BrandImage(image: Brand.appIcon).frame(width: 72, height: 72)
                        VStack(alignment: .leading, spacing: 6) {
                            BrandImage(image: Brand.lockup).frame(height: 34)
                            Text("Version \(Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "dev") · open source · keeps your secrets on this Mac")
                                .font(.callout).foregroundStyle(.secondary)
                        }
                    }
                }
            }
            .padding(28)
        }
        .fileImporter(isPresented: $picking, allowedContentTypes: [.folder], allowsMultipleSelection: true) { r in
            if case .success(let urls) = r { model.addRoots(urls) }
        }
    }
}
