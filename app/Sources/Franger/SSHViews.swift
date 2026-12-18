import FrangerAgent
import FrangerCore
import SwiftUI

struct SSHKeyActivity {
    let created: Date?
    let firstSeen: Date?
    let signature: SigningLog.Entry?
    let inferred: Bool

    init(created: Date?, scanned: Date?, usage: SigningLog.Usage?, inferred: Bool = false) {
        self.created = created
        firstSeen = [created, scanned, usage?.firstRequest].compactMap { $0 }.min()
        signature = usage?.lastSignature
        self.inferred = inferred
    }

    var summary: String {
        guard let signature else { return "No usage observed by Franger" }
        return "Last signature " + signature.time.formatted(.relative(presentation: .named))
            + " · " + SSHInventory.display(signature.client, limit: 80)
    }
}

/// SSH part of the Credentials page (docs/ssh/plan.md §3, phase 1): keys, agents and settings, each property shown
/// on its own. A key with a passphrase can still be loaded and usable, so there's no single "locked" badge.
struct SSHSection: View {
    @Environment(AppModel.self) private var model
    let report: SSHInventory.Report
    @State private var selectedKey: SSHInventory.Key?
    @State private var filter = SigningLog.UsageFilter.all
    @State private var usage: [String: SigningLog.Usage] = [:]

    func activity(_ key: SSHInventory.Key) -> SSHKeyActivity {
        let fp = key.fingerprint ?? ""
        let host = model.agentHost
        let created = host.keys.first { host.provider.identity($0).fingerprint == fp }?.created
        return SSHKeyActivity(created: created, scanned: report.firstSeenByFingerprint?[fp],
                              usage: usage[fp], inferred: key.fingerprintEvidence == .inferred)
    }

    var filteredKeys: [SSHInventory.Key] {
        report.keys.filter { key in
            let info = activity(key)
            return filter.includes(firstSeen: info.firstSeen, lastUse: info.signature?.time)
        }
    }

    var body: some View {
        if let changes = model.result?.sshChanges, !changes.isEmpty {
            SSHChangesCard(changes: changes, since: model.result?.sshChangesSince)
        }
        let rotations = SSHRotation.Store().all().filter { $0.finished == nil }
        if !rotations.isEmpty { RotationsCard(rotations: rotations) }
        Card(title: "SSH keys", symbol: "key.horizontal") {
            let visible = filteredKeys
            HStack {
                Picker("Usage", selection: $filter) {
                    ForEach(SigningLog.UsageFilter.allCases, id: \.self) { option in
                        Text(option.rawValue).tag(option)
                    }
                }.fixedSize()
                Spacer()
                Text("\(visible.count) of \(report.keys.count) keys").foregroundStyle(.secondary)
                FindKeyCopiesButton()
            }
            Text("Only successful signatures logged by Franger’s SSH agent count. Other use can go unseen. Time filters require a key first seen at least that long ago.")
                .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            if report.keys.isEmpty {
                Text("No SSH keys found in ~/.ssh, in the files your SSH settings name, or in a running agent.")
                    .font(.callout).foregroundStyle(.secondary)
            } else if visible.isEmpty {
                Text("No keys match this usage filter.").foregroundStyle(.secondary)
            } else {
                VStack(spacing: 0) {
                    ForEach(Array(visible.enumerated()), id: \.element.id) { index, key in
                        if index > 0 { Divider().opacity(0.5) }
                        Button { selectedKey = key } label: {
                            SSHKeyRow(key: key, activity: activity(key), agents: report.agents, findings: findings(for: key).count)
                        }
                        .buttonStyle(.plain)
                    }
                }
            }
        }
        .task(id: report.scannedAt) {
            guard !SSHLiveRefresh.disabled else { return }
            let log = model.agentHost.log
            let latest = await Task.detached(priority: .utility) { log.usage() }.value
            if !Task.isCancelled { usage = latest }
        }
        Card(title: "SSH agents", symbol: "person.badge.key") { agents }
        FrangerAgentCard(usage: usage)
        Card(title: "SSH settings", symbol: "slider.horizontal.3") { settings }
            .sheet(item: $selectedKey) { key in
                SSHKeyDetail(key: key, activity: activity(key), agents: report.agents, findings: findings(for: key)).frame(width: 660).padding(4)
            }
    }

    /// Findings about the key's files, from both the SSH inventory and the credential inventory.
    func findings(for key: SSHInventory.Key) -> [Finding] {
        let paths = Set(key.files.map(\.facts.path) + key.certificates.map(\.path))
        return model.findings.filter { $0.path.map(paths.contains) ?? false }
    }

    @ViewBuilder var agents: some View {
        if report.agents.isEmpty {
            Text("No SSH agent found. Franger looks at SSH_AUTH_SOCK, the IdentityAgent sockets your settings name, Secretive, 1Password and Franger's own agent.")
                .font(.callout).foregroundStyle(.secondary)
        } else {
            VStack(alignment: .leading, spacing: 10) {
                ForEach(report.agents) { agent in
                    HStack(alignment: .firstTextBaseline, spacing: 12) {
                        Tag(text: agentStateLabel(agent), color: agentColor(agent)).frame(width: 128, alignment: .leading)
                        VStack(alignment: .leading, spacing: 3) {
                            HStack(spacing: 6) {
                                Text(verbatim: agent.name).fontWeight(.medium)
                                Text(verbatim: agent.displayPath).font(.callout.monospaced()).foregroundStyle(.secondary)
                                    .lineLimit(1).truncationMode(.middle)
                            }
                            Text(verbatim: agentDetail(agent)).font(.callout).foregroundStyle(.secondary)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                        Spacer(minLength: 8)
                        if case .notQueried = agent.state {
                            Button(model.isCheckingSSHAgents ? "Checking…" : "Check now") { model.checkAllSSHAgents() }
                                .disabled(model.isCheckingSSHAgents)
                        }
                    }
                }
            }
        }
    }

    func agentStateLabel(_ a: SSHInventory.Agent) -> String {
        switch a.state {
        case .listed(let n): "\(n) key\(n == 1 ? "" : "s") loaded"
        case .notQueried: "Not checked"
        case .unavailable: "Unavailable"
        }
    }

    func agentColor(_ a: SSHInventory.Agent) -> Color {
        switch a.state {
        case .listed(let n): n == 0 ? Section.monitor.tint : .orange
        case .notQueried: .yellow
        case .unavailable: .secondary
        }
    }

    func agentDetail(_ a: SSHInventory.Agent) -> String {
        let source = "Found through " + a.sources.map { $0 == "installed" ? "its usual location" : $0 }.joined(separator: " and ") + "."
        switch a.state {
        case .listed(let n):
            return source + (n == 0 ? "" : " Any program running as you can ask it to sign. Whether a key asks for confirmation or expires isn't reported by the agent.")
        case .notQueried(let why), .unavailable(let why):
            return source + " " + why
        }
    }

    @ViewBuilder var settings: some View {
        let c = report.config
        VStack(alignment: .leading, spacing: 6) {
            setting("Settings read", c.files.isEmpty ? "No SSH config files" : c.files.joined(separator: ", "))
            setting("Agent forwarding", c.forwardAgentAll ? "Every server" : c.forwardAgentHosts.isEmpty ? "Off" : c.forwardAgentHosts.joined(separator: "; "),
                    warn: c.forwardAgentAll)
            setting("Only configured keys", c.identitiesOnlyAll
                    ? "Yes: ssh offers each server only the keys set for it"
                    : "No: ssh offers every loaded key and default key to every server")
            if !c.useKeychain.isEmpty { setting("Passphrases in Keychain", c.useKeychain.joined(separator: "; ")) }
            if !c.addKeysToAgent.isEmpty { setting("Add keys to agent", c.addKeysToAgent.joined(separator: "; ")) }
            if !c.connectionSharing.isEmpty { setting("Connection sharing", c.connectionSharing.joined(separator: "; ")) }
            if !c.proxyJumps.isEmpty { setting("Jump hosts", c.proxyJumps.joined(separator: "; ")) }
            if c.matchBlocks > 0 { setting("Match blocks", "\(c.matchBlocks), not evaluated (Franger never runs Match exec)") }
            ForEach(c.unresolved, id: \.self) { setting("Not resolved", $0) }
            ForEach(c.problems + report.problems, id: \.self) { setting("Note", $0) }
        }
    }

    func setting(_ name: String, _ value: String, warn: Bool = false) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 12) {
            Text(name).font(.callout).foregroundStyle(.secondary).frame(width: 160, alignment: .leading)
            Text(verbatim: value).font(.callout).foregroundStyle(warn ? Color.red : .primary)
                .fixedSize(horizontal: false, vertical: true)
        }
    }
}

extension SSHInventory.Key {
    var storageColor: Color {
        switch storage {
        case .securityKey, .secureEnclave: Section.monitor.tint
        case .softwareFile: protection == .unencrypted ? .red : protection == .unknown ? .yellow : Section.monitor.tint
        case .passwordManager: Section.monitor.tint
        case .agentOnly: .orange
        case .publicOnly: .secondary
        }
    }

    var statusLabel: String {
        switch storage {
        case .softwareFile: protection.rawValue
        default: storage.rawValue
        }
    }

    var sizeLabel: String { algorithm + (bits.map { " \($0)" } ?? "") }

    func agentSummary(_ agents: [SSHInventory.Agent]) -> String {
        let loaded = agents.filter { self.agents[$0.id] == .loaded }.map(\.name)
        if !loaded.isEmpty { return "Loaded in " + loaded.joined(separator: ", ") }
        if agents.contains(where: { self.agents[$0.id] == .unknown }) { return "Agents: not all checked" }
        return agents.isEmpty ? "No agent found" : "Not loaded"
    }

    var hostSummary: String? {
        var parts = hosts
        if isDefaultIdentity { parts.insert("offered to every server", at: 0) }
        return parts.isEmpty ? nil : "Used for: " + parts.prefix(4).joined(separator: ", ") + (parts.count > 4 ? ", …" : "")
    }
}

struct SSHKeyRow: View {
    @Environment(AppModel.self) private var model
    let key: SSHInventory.Key
    let activity: SSHKeyActivity
    let agents: [SSHInventory.Agent]
    let findings: Int

    var body: some View {
        HStack(spacing: 12) {
            VStack(alignment: .leading, spacing: 5) {
                HStack(alignment: .firstTextBaseline, spacing: 8) {
                    Text(verbatim: model.displayName(key)).font(.headline)
                        .lineLimit(1).truncationMode(.middle)
                    Text(verbatim: key.sizeLabel).font(.callout).foregroundStyle(.secondary).fixedSize()
                    Spacer(minLength: 0)
                    Tag(text: key.statusLabel, color: key.storageColor).fixedSize()
                    if findings > 0 {
                        Tag(text: "\(findings) finding\(findings == 1 ? "" : "s")", color: .orange).fixedSize()
                    }
                }
                Text(verbatim: key.fingerprint ?? "Fingerprint needs the passphrase")
                    .font(.caption.monospaced()).foregroundStyle(.secondary)
                    .lineLimit(1).truncationMode(.middle)
                ForEach(key.applicationUses ?? [], id: \.path) { use in
                    Label(use.label + (use.endpoint.map { " · " + $0 } ?? ""), systemImage: "app")
                        .font(.caption.weight(.medium)).foregroundStyle(.secondary)
                }
                Text(verbatim: activity.summary).font(.caption).foregroundStyle(.secondary)
                Text(verbatim: details).font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            Image(systemName: "chevron.right").font(.caption).foregroundStyle(.tertiary)
        }
        .padding(.vertical, 13)
        .contentShape(Rectangle())
    }

    var details: String {
        var parts: [String] = []
        if let f = key.privateFiles.first { parts.append("\(f.facts.displayPath) (mode \(String(f.facts.mode, radix: 8)))") }
        else if key.storage != .softwareFile { parts.append(key.storage.rawValue) }
        parts.append(key.agentSummary(agents))
        if let h = key.hostSummary { parts.append(h) }
        return parts.joined(separator: " · ")
    }
}

struct SSHKeyDetail: View {
    let key: SSHInventory.Key
    let activity: SSHKeyActivity
    let agents: [SSHInventory.Agent]
    let findings: [Finding]
    @Environment(\.dismiss) private var dismiss
    @State private var agentFix: [SSHRemediation.Plan]?
    @State private var rotating = false
    @Environment(AppModel.self) private var model
    @State private var renaming = false
    @State private var pendingTrash: [SSHInventory.KeyFile]?
    @State private var trashError: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(alignment: .firstTextBaseline) {
                Text(verbatim: model.displayName(key)).font(.title2.weight(.semibold)).lineLimit(1)
                Text(verbatim: key.sizeLabel).foregroundStyle(.secondary).fixedSize()
                Spacer()
                Button("Rename…") { renaming = true }
                Button("Done") { dismiss() }.keyboardShortcut(.defaultAction)
            }
            Divider()
            ScrollView {
                VStack(alignment: .leading, spacing: 10) {
                    row("Fingerprint", (key.fingerprint ?? "Unknown: the key file doesn't include it, and there's no .pub file")
                        + (key.fingerprintEvidence == .inferred ? " (from the .pub file next to it)" : ""), mono: key.fingerprint != nil)
                    ForEach(key.applicationUses ?? [], id: \.path) { use in
                        VStack(alignment: .leading, spacing: 5) {
                            Label(use.label, systemImage: "app").font(.headline)
                            Text(verbatim: use.purpose + (use.endpoint.map { " · " + $0 } ?? ""))
                            Text(verbatim: HomeDisplay.tilde(use.path)).font(.caption.monospaced())
                            Text(use.configured ? "Identified from the key path and SSH settings. This key may also work on other hosts."
                                 : "This is a standard key location. Franger couldn’t confirm the app is using it.")
                                .font(.caption).foregroundStyle(.secondary)
                            Label(use.warning, systemImage: "exclamationmark.triangle").foregroundStyle(.orange)
                        }
                        .font(.callout).fixedSize(horizontal: false, vertical: true)
                        .padding(12).frame(maxWidth: .infinity, alignment: .leading).glass(corner: 10)
                    }
                    Divider()
                    Text("Access").font(.headline)
                    row("Storage", key.storage.rawValue + (key.storageEvidence == .inferred ? " (judged by the agent that holds it)" : ""))
                    row("On disk", key.protection == .notApplicable ? "No private key file" : key.protection.rawValue)
                    ForEach(agents) { agent in
                        row(agent.name, presence(key.agents[agent.id] ?? .unknown))
                    }
                    row("Hosts", key.hostSummary.map { String($0.dropFirst("Used for: ".count)) + " (from your SSH settings; Franger can't see which servers accept the key)" }
                        ?? "None configured")
                    Divider()
                    Text("Activity").font(.headline)
                    SSHActivityRows(activity: activity)
                    if !key.files.isEmpty {
                        Divider()
                        HStack {
                            Text("Key files").font(.headline)
                            Spacer()
                            FindKeyCopiesButton(key: key)
                        }
                    } else {
                        FindKeyCopiesButton(key: key)
                    }
                    ForEach(key.files, id: \.facts.path) { f in
                        HStack(alignment: .firstTextBaseline) {
                            row(f.role.rawValue, "\(f.facts.displayPath) · \(f.format) · mode \(String(f.facts.mode, radix: 8))"
                                + (f.facts.ownerIsMe ? "" : " · owned by another user") + (f.facts.isSymlink ? " · symlink" : "")
                                + (f.facts.hasACL ? " · has an ACL" : "") + (f.facts.links > 1 ? " · \(f.facts.links) hard links" : ""), mono: false)
                            Spacer(minLength: 4)
                            Button(role: .destructive) { pendingTrash = [f] } label: {
                                Label("Delete…", systemImage: "trash")
                            }
                            .disabled(!f.facts.ownerIsMe || f.facts.isSymlink || model.isScanning || model.isCheckingSSHAgents)
                            .help("Move this file to Trash. Linked files and files owned by others must be managed in Finder.")
                        }
                        if let created = f.facts.created { row("File created", sshDate(created)) }
                        if let modified = f.facts.modified { row("Last modified", sshDate(modified)) }
                    }
                    if key.files.count > 1 {
                        Button(role: .destructive) { pendingTrash = key.files } label: {
                            Label("Delete All…", systemImage: "trash")
                        }
                        .disabled(model.isScanning || model.isCheckingSSHAgents || key.files.contains { !$0.facts.ownerIsMe || $0.facts.isSymlink })
                        .help("Move all listed files for this key to Trash together.")
                    }
                    if !key.files.isEmpty {
                        Text("File dates describe this copy. Copying or restoring a key can change them.")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                    ForEach(key.certificates, id: \.path) { c in
                        row("Certificate", "\(c.keyID) for \(c.principals.isEmpty ? "any principal" : c.principals.joined(separator: ", ")); "
                            + (c.validBefore.map { "valid until \($0.formatted(date: .abbreviated, time: .shortened))" } ?? "never expires"))
                    }
                    Divider()
                    if key.storage == .softwareFile || key.storage == .securityKey, !key.privateFiles.isEmpty {
                        Button("Replace This Key…") { rotating = true }
                            .help("Create a new key, add it where this one is used, then retire this one.")
                    }
                    let loadedIn = agents.filter { key.agents[$0.id] == .loaded }
                    if !loadedIn.isEmpty {
                        ForEach(loadedIn) { agent in
                            HStack(spacing: 8) {
                                Button("Remove from \(agent.name)…") { agentFix = SSHRemediation.agentPlans(for: key, agent: agent).filter { !$0.needsLifetime } }
                                if agent.kind != .secretive, agent.kind != .onePassword, !key.privateFiles.isEmpty {
                                    Button("Reload with a time limit…") { agentFix = SSHRemediation.agentPlans(for: key, agent: agent).filter(\.needsLifetime) }
                                }
                            }
                        }
                        .padding(.top, 4)
                    }
                    if key.storage == .softwareFile, key.protection == .encrypted, key.isLoaded {
                        Label("This key has a passphrase but is loaded in an agent, so it can be used now without it.", systemImage: "info.circle")
                            .font(.callout).foregroundStyle(.orange).padding(.top, 4)
                    }
                    if !findings.isEmpty {
                        Text("Findings").font(.headline).padding(.top, 8)
                        ForEach(findings) { f in
                            VStack(alignment: .leading, spacing: 4) {
                                HStack { Tag(text: f.severity.label, color: f.severity.color); Text(verbatim: f.title).fontWeight(.medium) }
                                Text(verbatim: f.why).font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                                Text(.init(f.recommendation)).font(.callout).fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
                                HStack { Spacer(); FixButton(finding: f) }
                            }
                            .padding(10).frame(maxWidth: .infinity, alignment: .leading).glass(corner: 10)
                        }
                    }
                    Text("Franger reads public parts only: it never decrypts the key. Each fix shows the exact change first, runs with your own rights, and is checked afterwards.")
                        .font(.caption).foregroundStyle(.secondary).padding(.top, 8).fixedSize(horizontal: false, vertical: true)
                }
            }
            .frame(maxHeight: 520)
        }
        .padding(20)
        .sheet(isPresented: Binding(get: { agentFix?.isEmpty == false }, set: { if !$0 { agentFix = nil } })) {
            if let agentFix { RemediationSheet(plans: agentFix).frame(width: 620) }
        }
        .alert((pendingTrash?.count ?? 0) > 1 ? "Move all listed key files to Trash?" : "Move this file to Trash?", isPresented: Binding(
            get: { pendingTrash != nil }, set: { if !$0 { pendingTrash = nil } }
        ), presenting: pendingTrash) { files in
            Button("Cancel", role: .cancel) {}
            Button(files.count > 1 ? "Move All to Trash" : "Move to Trash", role: .destructive) {
                do {
                    try SSHInventory.trashKeyFiles(files)
                    let removed = Set(files.map { $0.facts.path })
                    model.renamedSSHPaths.removeAll { removed.contains($0) }
                    model.refreshSSH()
                    dismiss()
                } catch {
                    model.refreshSSH()
                    trashError = error.localizedDescription
                }
            }
        } message: { files in
            let warning = files.contains { $0.role == .privateKey }
                ? "You may lose access to servers. Make sure you have another way to sign in before emptying Trash.\n\n" : ""
            let appWarning = (key.applicationUses ?? []).filter { use in
                files.contains { $0.facts.path == use.path || $0.facts.path == use.path + ".pub" }
            }.map { $0.warning + "\n\n" }.joined()
            let list = files.map { "\($0.role.rawValue) · \($0.facts.path)" }.joined(separator: "\n")
            Text(verbatim: "\(list)\n\n\(appWarning)\(warning)Loaded keys and remote authorisations are unchanged.")
        }
        .alert("Couldn’t complete the move to Trash", isPresented: Binding(
            get: { trashError != nil }, set: { if !$0 { trashError = nil } }
        )) { Button("OK") {} } message: { Text(verbatim: trashError ?? "") }
        .sheet(isPresented: $renaming) {
            RenameSSHKeySheet(key: key, storedID: model.storedKeyID(key), current: model.displayName(key)) {
                dismiss()
            }
        }
        .sheet(isPresented: $rotating) { RotationWizard(oldKey: key).frame(width: 680) }
    }

    func presence(_ p: SSHInventory.AgentPresence) -> String {
        switch p {
        case .loaded: "Loaded: usable now. Confirmation and expiry aren't reported."
        case .notLoaded: "Not loaded"
        case .unknown: "Unknown: this agent wasn't checked"
        }
    }

    func row(_ name: String, _ value: String, mono: Bool = false) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 12) {
            Text(name).font(.callout).foregroundStyle(.secondary).frame(width: 140, alignment: .leading)
            Text(verbatim: value).font(mono ? .callout.monospaced() : .callout).textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
        }
    }
}

private func sshDate(_ date: Date) -> String {
    date.formatted(date: .abbreviated, time: .shortened) + " (" + date.formatted(.relative(presentation: .named)) + ")"
}

struct SSHActivityRows: View {
    let activity: SSHKeyActivity
    @State private var aliases: [String] = []

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            if let created = activity.created { field("Key created", sshDate(created)) }
            field("First seen by Franger", activity.firstSeen.map(sshDate) ?? "Unknown")
            field("Last observed use", activity.signature.map { sshDate($0.time) } ?? "No usage observed")
            if let entry = activity.signature {
                field("Last used by", SSHInventory.display(entry.client, limit: 150) + (entry.clientVerified ? "" : " (unverified)"))
                field("Purpose", SSHInventory.display(entry.purpose, limit: 120))
                if let fingerprint = entry.destination {
                    field("Destination key", fingerprint)
                    if !aliases.isEmpty { field("Known host names", aliases.prefix(6).joined(separator: ", ")) }
                } else { field("Last destination", "Not recorded for this signature") }
            }
            Text("Usage covers successful signatures by Franger’s agent. A signature doesn’t confirm a login. Other agents and direct SSH use may leave no record here.")
                .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            if activity.inferred {
                Text("Activity uses the fingerprint inferred from the neighbouring public key.").font(.caption).foregroundStyle(.orange)
            }
        }
        .task(id: activity.signature?.destination) {
            aliases = []
            guard let fp = activity.signature?.destination else { return }
            let names = await Task.detached { KnownHosts.names(for: fp, home: CredentialInventory.defaultHome) }.value
            if !Task.isCancelled { aliases = names }
        }
    }

    private func field(_ title: String, _ value: String) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 12) {
            Text(title).font(.callout).foregroundStyle(.secondary).frame(width: 140, alignment: .leading)
            Text(verbatim: value).font(.callout).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
        }
    }
}

struct RenameSSHKeySheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    let key: SSHInventory.Key?
    let storedID: String?
    let current: String
    let completed: () -> Void
    @State private var name = ""
    @State private var displayOnly = false
    private var hasFiles: Bool { storedID == nil && key?.files.isEmpty == false }
    private var renameFiles: Bool { hasFiles && !displayOnly }
    private var folder: String {
        guard let file = key?.files.first else { return "" }
        return (file.facts.path as NSString).deletingLastPathComponent
    }
    private var baseName: String {
        guard renameFiles, let file = key?.files.first else { return current }
        let filename = (file.facts.path as NSString).lastPathComponent
        switch file.role {
        case .privateKey: return filename
        case .publicKey: return String(filename.dropLast(".pub".count))
        case .certificate: return String(filename.dropLast("-cert.pub".count))
        }
    }
    @State private var error: String?

    private var clean: String { SSHInventory.display(name, limit: 80).trimmingCharacters(in: .whitespacesAndNewlines) }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Rename SSH key").font(.title2.bold())
            if hasFiles {
                Text(verbatim: HomeDisplay.tilde(folder)).font(.callout.monospaced()).textSelection(.enabled)
                ForEach(key?.applicationUses ?? [], id: \.path) { use in
                    Label(use.warning + " Choose display name only to keep the existing paths.", systemImage: "exclamationmark.triangle")
                        .foregroundStyle(.orange).font(.callout)
                }
                Toggle("Change display name only", isOn: $displayOnly)
                    .onChange(of: displayOnly) { error = nil }
            }
            TextField(renameFiles ? "New base name without .pub" : "New name", text: $name)
                .onChange(of: name) { error = nil }
            if renameFiles, let key {
                Text("All matching key files are renamed together. The fingerprint and key comments stay unchanged.")
                    .font(.callout).foregroundStyle(.secondary)
                if let plan = try? SSHInventory.KeyRename(key: key, name: clean) {
                    ForEach(plan.moves, id: \.from) { move in
                        Text(verbatim: move.from + " → " + move.to).font(.callout.monospaced())
                    }
                }
                Label("SSH settings and scripts keep their old paths. Update references after renaming. Changing a default key name can affect automatic sign-in.", systemImage: "exclamationmark.triangle")
                    .foregroundStyle(.orange).font(.callout)
                if !key.hosts.isEmpty { Text(verbatim: "Configured hosts: " + key.hosts.joined(separator: ", ")) }
            } else {
                Text(storedID == nil ? "This changes the name shown in Franger."
                    : "This changes the Secure Enclave key’s name and its public key comment when copied. The fingerprint and policy stay unchanged.")
                    .font(.callout).foregroundStyle(.secondary)
            }
            if let error { Text(verbatim: error).foregroundStyle(.red) }
            HStack {
                if let key, model.keyNames[key.id] != nil, storedID == nil, !renameFiles {
                    Button("Reset name") { model.keyNames[key.id] = nil; dismiss() }
                }
                Spacer()
                Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction)
                Button(renameFiles ? "Rename files" : "Rename", action: save)
                    .keyboardShortcut(.defaultAction)
                    .disabled(clean.isEmpty || clean != name || clean == baseName
                              || (renameFiles && (model.isScanning || model.isCheckingSSHAgents)))
            }
        }
        .fixedSize(horizontal: false, vertical: true)
        .padding(22).frame(width: 480)
        .onAppear {
            displayOnly = hasFiles && key?.applicationUses?.isEmpty == false
            name = baseName
        }
    }

    private func save() {
        do {
            if let storedID {
                try model.agentHost.provider.rename(storedID, to: clean)
                model.agentHost.refresh()
            } else if let key {
                var id = key.id
                if renameFiles {
                    let plan = try SSHInventory.KeyRename(key: key, name: clean)
                    try plan.perform()
                    if plan.directory != CredentialInventory.defaultHome + "/.ssh" {
                        var paths = Set(model.renamedSSHPaths)
                        for move in plan.moves {
                            paths.remove(plan.directory + "/" + move.from)
                            paths.insert(plan.directory + "/" + move.to)
                        }
                        model.renamedSSHPaths = paths.sorted()
                    }
                    if key.fingerprint == nil {
                        model.keyNames[id] = nil
                        id = "file:" + plan.directory + "/" + plan.moves[0].to
                    }
                }
                model.keyNames[id] = clean
            }
            dismiss()
            if renameFiles || storedID != nil {
                model.refreshSSH()
                completed()
            }
        } catch { self.error = (error as? LocalizedError)?.errorDescription ?? String(describing: error) }
    }
}
