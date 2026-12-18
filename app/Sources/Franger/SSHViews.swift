import FrangerCore
import SwiftUI

/// SSH part of the Credentials page (docs/ssh/plan.md §3, phase 1): keys, agents and settings, each property shown
/// on its own. A key with a passphrase can still be loaded and usable, so there's no single "locked" badge.
struct SSHSection: View {
    @Environment(AppModel.self) private var model
    let report: SSHInventory.Report
    @State private var selectedKey: SSHInventory.Key?

    var body: some View {
        if let changes = model.result?.sshChanges, !changes.isEmpty {
            SSHChangesCard(changes: changes, since: model.result?.sshChangesSince)
        }
        let rotations = SSHRotation.Store().all().filter { $0.finished == nil }
        if !rotations.isEmpty { RotationsCard(rotations: rotations) }
        Card(title: "SSH keys", symbol: "key.horizontal") {
            if report.keys.isEmpty {
                Text("No SSH keys found in ~/.ssh, in the files your SSH settings name, or in a running agent.")
                    .font(.callout).foregroundStyle(.secondary)
            } else {
                VStack(spacing: 0) {
                    ForEach(Array(report.keys.enumerated()), id: \.element.id) { index, key in
                        if index > 0 { Divider().opacity(0.5) }
                        Button { selectedKey = key } label: {
                            SSHKeyRow(key: key, agents: report.agents, findings: findings(for: key).count)
                        }
                        .buttonStyle(.plain)
                    }
                }
            }
        }
        Card(title: "SSH agents", symbol: "person.badge.key") { agents }
        FrangerAgentCard()
        Card(title: "SSH settings", symbol: "slider.horizontal.3") { settings }
            .sheet(item: $selectedKey) { key in
                SSHKeyDetail(key: key, agents: report.agents, findings: findings(for: key)).frame(width: 600).padding(4)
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
    let key: SSHInventory.Key
    let agents: [SSHInventory.Agent]
    let findings: Int

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 12) {
            Tag(text: key.statusLabel, color: key.storageColor).frame(width: 128, alignment: .leading)
            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 6) {
                    Text(verbatim: key.name).fontWeight(.medium).lineLimit(1)
                    Text(verbatim: key.sizeLabel).font(.callout).foregroundStyle(.secondary)
                    Text(verbatim: key.fingerprint ?? "fingerprint needs the passphrase").font(.caption.monospaced()).foregroundStyle(.tertiary)
                        .lineLimit(1).truncationMode(.middle)
                }
                Text(verbatim: details).font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 8)
            if findings > 0 { Tag(text: "\(findings) finding\(findings == 1 ? "" : "s")", color: .orange) }
            Image(systemName: "chevron.right").font(.caption).foregroundStyle(.tertiary)
        }
        .padding(.vertical, 9)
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
    let agents: [SSHInventory.Agent]
    let findings: [Finding]
    @Environment(\.dismiss) private var dismiss
    @State private var agentFix: [SSHRemediation.Plan]?
    @State private var rotating = false
    @Environment(AppModel.self) private var model
    @State private var pendingTrash: SSHInventory.KeyFile?
    @State private var trashError: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(alignment: .firstTextBaseline) {
                Text(verbatim: key.name).font(.title2.weight(.semibold)).lineLimit(1)
                Text(verbatim: key.sizeLabel).foregroundStyle(.secondary)
                Spacer()
                Button("Done") { dismiss() }.keyboardShortcut(.defaultAction)
            }
            ScrollView {
                VStack(alignment: .leading, spacing: 8) {
                    row("Fingerprint", (key.fingerprint ?? "Unknown: the key file doesn't include it, and there's no .pub file")
                        + (key.fingerprintEvidence == .inferred ? " (from the .pub file next to it)" : ""), mono: key.fingerprint != nil)
                    row("Storage", key.storage.rawValue + (key.storageEvidence == .inferred ? " (judged by the agent that holds it)" : ""))
                    row("On disk", key.protection == .notApplicable ? "No private key file" : key.protection.rawValue)
                    ForEach(agents) { agent in
                        row(agent.name, presence(key.agents[agent.id] ?? .unknown))
                    }
                    row("Hosts", key.hostSummary.map { String($0.dropFirst("Used for: ".count)) + " (from your SSH settings; Franger can't see which servers accept the key)" }
                        ?? "None configured")
                    ForEach(key.files, id: \.facts.path) { f in
                        HStack(alignment: .firstTextBaseline) {
                            row(f.role.rawValue, "\(f.facts.displayPath) · \(f.format) · mode \(String(f.facts.mode, radix: 8))"
                                + (f.facts.ownerIsMe ? "" : " · owned by another user") + (f.facts.isSymlink ? " · symlink" : "")
                                + (f.facts.hasACL ? " · has an ACL" : "") + (f.facts.links > 1 ? " · \(f.facts.links) hard links" : ""), mono: false)
                            Spacer(minLength: 4)
                            Button(role: .destructive) { pendingTrash = f } label: {
                                Label("Delete…", systemImage: "trash")
                            }
                            .disabled(!f.facts.ownerIsMe || f.facts.isSymlink || model.isScanning || model.isCheckingSSHAgents)
                            .help("Move this file to Trash. Linked files and files owned by others must be managed in Finder.")
                        }
                    }
                    ForEach(key.certificates, id: \.path) { c in
                        row("Certificate", "\(c.keyID) for \(c.principals.isEmpty ? "any principal" : c.principals.joined(separator: ", ")); "
                            + (c.validBefore.map { "valid until \($0.formatted(date: .abbreviated, time: .shortened))" } ?? "never expires"))
                    }
                    if key.storage == .softwareFile || key.storage == .securityKey, !key.privateFiles.isEmpty {
                        Button("Replace This Key…") { rotating = true }
                            .help("Create a new key, add it where this one is used, then retire this one.")
                    }
                    let loadedIn = agents.filter { key.agents[$0.id] == .loaded }
                    if !loadedIn.isEmpty {
                        HStack(spacing: 8) {
                            ForEach(loadedIn) { agent in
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
        .alert("Move this file to Trash?", isPresented: Binding(
            get: { pendingTrash != nil }, set: { if !$0 { pendingTrash = nil } }
        ), presenting: pendingTrash) { file in
            Button("Cancel", role: .cancel) {}
            Button("Move to Trash", role: .destructive) {
                do {
                    try SSHInventory.trashKeyFile(file)
                    model.refreshSSH()
                    dismiss()
                } catch {
                    trashError = error.localizedDescription
                }
            }
        } message: { file in
            let warning = file.role == .privateKey
                ? "You may lose access to servers. Make sure you have another way to sign in before emptying Trash.\n\n" : ""
            Text(verbatim: "\(file.role.rawValue)\n\(file.facts.path)\n\n\(warning)Only this file will move. Other files, loaded keys and access on remote servers are unchanged.")
        }
        .alert("Couldn’t move file to Trash", isPresented: Binding(
            get: { trashError != nil }, set: { if !$0 { trashError = nil } }
        )) { Button("OK") {} } message: { Text(verbatim: trashError ?? "") }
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
