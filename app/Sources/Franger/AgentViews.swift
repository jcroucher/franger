import AppKit
import FrangerAgent
import FrangerCore
import SwiftUI

/// Franger's own SSH agent: Secure Enclave keys, their policies, routing hosts to it, lockdown and recent requests.
struct FrangerAgentCard: View {
    let usage: [String: SigningLog.Usage]
    @Environment(AppModel.self) private var model
    @State private var creating = false
    @State private var editing: SecureEnclaveProvider.StoredKey?
    @State private var deleting: SecureEnclaveProvider.StoredKey?
    @State private var routing = false

    var body: some View {
        let host = model.agentHost
        Card(title: "Franger SSH agent", symbol: "lock.shield") {
            VStack(alignment: .leading, spacing: 12) {
                Text("SSH keys made in this Mac's Secure Enclave. They can't be copied off the Mac, and each use goes through the key's policy, approved with Touch ID or your password. Other agents and key files keep working as before.")
                    .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                HStack {
                    Toggle("Run the agent", isOn: Binding(get: { host.enabled }, set: { host.enabled = $0 }))
                        .toggleStyle(.switch)
                    Spacer()
                    if host.isRunning || host.isLockedDown {
                        if host.isLockedDown {
                            Tag(text: "Locked down", color: .red)
                            Button("Resume") { host.resume() }
                        } else {
                            Tag(text: "Running", color: Section.monitor.tint)
                            Button("Lock Down") { host.lockdown() }
                                .help("Refuse every signature from Franger's agent until you resume.")
                        }
                    }
                }
                if let e = host.error { Text(e).font(.callout).foregroundStyle(.red) }
                if !SecureEnclaveProvider.isAvailable {
                    Text("This Mac has no Secure Enclave, so Franger can't make agent keys here.").font(.callout).foregroundStyle(.orange)
                }

                if host.keys.isEmpty {
                    Text("No keys yet.").font(.callout).foregroundStyle(.secondary)
                } else {
                    VStack(spacing: 0) {
                        ForEach(Array(host.keys.enumerated()), id: \.element.id) { i, k in
                            if i > 0 { Divider().opacity(0.5) }
                            AgentKeyRow(usage: usage[host.provider.identity(k).fingerprint], key: k, policy: host.policies.policy(for: k.id), identity: host.provider.identity(k),
                                        edit: { editing = k }, delete: { deleting = k })
                        }
                    }
                }
                HStack {
                    Button("New Secure Enclave Key…") { creating = true }.disabled(!SecureEnclaveProvider.isAvailable)
                    Button("Use for Hosts…") { routing = true }.disabled(host.keys.isEmpty)
                    Spacer()
                }

                if !host.recent.isEmpty {
                    Divider()
                    Text("Recent requests").font(.subheadline.weight(.semibold))
                    ForEach(Array(host.recent.prefix(6).enumerated()), id: \.offset) { _, e in
                        HStack(alignment: .firstTextBaseline) {
                            Tag(text: e.decision, color: e.decision.hasPrefix("approved") ? Section.monitor.tint : .red).frame(width: 150, alignment: .leading)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(verbatim: "\(e.client)\(e.clientVerified ? "" : " (unverified)") — \(e.purpose)").font(.callout)
                                Text(verbatim: e.time.formatted(date: .abbreviated, time: .standard) + (e.destination.map { " · server \($0)" } ?? "")
                                     + (e.forwarded ? " · forwarded" : "") + (e.reason.isEmpty ? "" : " · \(e.reason)"))
                                    .font(.caption).foregroundStyle(.secondary)
                            }
                        }
                    }
                }
            }
        }
        .sheet(isPresented: $creating) { NewAgentKeySheet().frame(width: 520) }
        .sheet(item: $editing) { k in AgentPolicySheet(key: k).frame(width: 560) }
        .sheet(isPresented: $routing) { UseAgentSheet().frame(width: 620) }
        .confirmationDialog("Delete \(deleting?.name ?? "")?", isPresented: Binding(get: { deleting != nil }, set: { if !$0 { deleting = nil } })) {
            Button("Delete Key", role: .destructive) {
                if let k = deleting { try? host.provider.delete(k.id); host.refresh() }
                deleting = nil
            }
        } message: {
            Text("The key exists only in this Mac's Secure Enclave, so deleting it destroys it. Servers and Git hosts that trust only this key will stop accepting you. Remove it from them, or make sure you have another way in.")
        }
        .onAppear { host.refresh() }
    }
}

struct AgentKeyRow: View {
    @State private var renaming = false
    let usage: SigningLog.Usage?
    let key: SecureEnclaveProvider.StoredKey
    let policy: KeyPolicy
    let identity: AgentIdentity
    let edit: () -> Void
    let delete: () -> Void

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            VStack(alignment: .leading, spacing: 3) {
                Text(verbatim: key.name).fontWeight(.medium)
                Text(verbatim: identity.fingerprint).font(.caption.monospaced()).foregroundStyle(.secondary).textSelection(.enabled)
                Text(policySummary).font(.caption).foregroundStyle(.secondary)
                let activity = SSHKeyActivity(created: key.created, scanned: nil, usage: usage)
                DisclosureGroup {
                    SSHActivityRows(activity: activity).padding(.vertical, 6)
                } label: {
                    Text(verbatim: "Created " + key.created.formatted(date: .abbreviated, time: .omitted) + " · " + activity.summary)
                        .font(.caption).foregroundStyle(.secondary)
                }
            }
            Spacer()
            Button("Copy Public Key") {
                NSPasteboard.general.clearContents()
                NSPasteboard.general.setString(SSHEncoding.publicLine(identity.blob, comment: key.name), forType: .string)
            }
            Button("Rename…") { renaming = true }
                .sheet(isPresented: $renaming) {
                    RenameSSHKeySheet(key: nil, storedID: key.id, current: key.name) {}
                }
            Button("Policy…", action: edit)
            Button(role: .destructive, action: delete) { Image(systemName: "trash") }.help("Delete this key")
        }
        .padding(.vertical, 8)
    }

    var policySummary: String {
        var parts: [String] = []
        if key.protection == .touchIDEveryUse { parts.append("Touch ID every use (Secure Enclave)") }
        else {
            switch policy.approval {
            case .everyUse: parts.append("approve every use")
            case .window(let s): parts.append("approve once per \(s / 60) min")
            case .none: parts.append("no approval (automation)")
            }
        }
        parts.append(policy.allowForwarded ? "forwarding allowed" : "no forwarding")
        if !policy.allowedHostKeys.isEmpty { parts.append("\(policy.allowedHostKeys.count) server key\(policy.allowedHostKeys.count == 1 ? "" : "s") only") }
        if !policy.allowedClients.isEmpty { parts.append("\(policy.allowedClients.count) program\(policy.allowedClients.count == 1 ? "" : "s") only") }
        return parts.joined(separator: " · ")
    }
}

struct NewAgentKeySheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var name = "franger-" + Date().formatted(.iso8601.year().month().day())
    @State private var protection = SecureEnclaveProvider.Protection.touchIDEveryUse
    @State private var preset = 0
    @State private var error: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("New Secure Enclave key").font(.title3.weight(.semibold))
            TextField("Name", text: $name)
            Picker("Protection", selection: $protection) {
                ForEach(SecureEnclaveProvider.Protection.allCases, id: \.self) { Text($0.rawValue).tag($0) }
            }
            .pickerStyle(.radioGroup)
            Text(protection == .touchIDEveryUse
                 ? "The Secure Enclave itself asks for Touch ID or your password for every signature. Nothing can skip it, but you'll be asked for every connection and every signed commit."
                 : "Franger asks with Touch ID or your password, and can remember an approval for a while. Until Franger is a signed release, the key's handle is kept in a file in Franger's folder, and a program running as you that reads it could sign on this Mac without asking (it can't copy the key off the Mac). Prefer Touch ID every use. This setting can't be changed later; make a new key instead.")
                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            if protection == .frangerApproval {
                Picker("Starting policy", selection: $preset) {
                    ForEach(Array(KeyPolicy.presets.enumerated()), id: \.offset) { i, p in Text(p.0).tag(i) }
                }
            }
            Text("Keep a second way in: another key (a YubiKey, or a key on another device) added to the same servers. If this Mac is lost or replaced, this key is gone.")
                .font(.callout).foregroundStyle(.orange).fixedSize(horizontal: false, vertical: true)
            if let error { Text(error).foregroundStyle(.red).font(.callout) }
            HStack {
                Spacer()
                Button("Cancel") { dismiss() }
                Button("Create Key") {
                    do {
                        let k = try model.agentHost.provider.create(name: name, protection: protection)
                        if protection == .frangerApproval { model.agentHost.setPolicy(KeyPolicy.presets[preset].1, for: k.id) }
                        model.agentHost.refresh()
                        dismiss()
                    } catch { self.error = "\(error)" }
                }
                .keyboardShortcut(.defaultAction)
            }
        }
        .padding(20)
    }
}

struct AgentPolicySheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    let key: SecureEnclaveProvider.StoredKey
    @State private var approval = 0          // 0 every use, 1: 15 min, 2: 1 h, 3: none
    @State private var forwarding = false
    @State private var hostNames = ""
    @State private var hostKeys: [String] = []
    @State private var clients = ""
    @State private var lookup: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Policy for \(key.name)").font(.title3.weight(.semibold))
            if key.protection == .touchIDEveryUse {
                Text("This key asks for Touch ID or your password at every use, in the Secure Enclave itself.").font(.callout).foregroundStyle(.secondary)
            } else {
                Picker("Approval", selection: $approval) {
                    Text("Every use").tag(0)
                    Text("Once, then for 15 minutes").tag(1)
                    Text("Once, then for 1 hour").tag(2)
                    Text("Never ask (automation only)").tag(3)
                }
                if approval == 3 {
                    Text("Any program running as you could sign with this key while the Mac is unlocked. Limit it to particular programs and servers below.")
                        .font(.callout).foregroundStyle(.orange).fixedSize(horizontal: false, vertical: true)
                }
            }
            Toggle("Allow use through a forwarded agent (ssh -A)", isOn: $forwarding)
            Text("A forwarded agent lets the server you're on, and anyone controlling it, ask for signatures. Leave this off unless you need it.")
                .font(.caption).foregroundStyle(.secondary)
            VStack(alignment: .leading, spacing: 6) {
                Text("Only for these servers (optional)").font(.subheadline.weight(.semibold))
                HStack {
                    TextField("host names from your known_hosts, separated by spaces", text: $hostNames)
                    Button("Look Up") { resolve() }
                }
                if let lookup { Text(lookup).font(.caption).foregroundStyle(.secondary) }
                ForEach(hostKeys, id: \.self) { Text(verbatim: $0).font(.caption.monospaced()) }
                Text("Franger compares the server key ssh verified for the connection. Requests that don't say which server they're for are refused.")
                    .font(.caption).foregroundStyle(.secondary)
            }
            VStack(alignment: .leading, spacing: 6) {
                Text("Only for these programs (optional)").font(.subheadline.weight(.semibold))
                TextField("apple:com.apple.ssh  TEAMID:com.example.tool  team:TEAMID", text: $clients)
                Text("Programs are identified by their code signature, which must come from Apple or an Apple-registered developer. The log shows the identity of each program that asked.")
                    .font(.caption).foregroundStyle(.secondary)
            }
            HStack {
                Spacer()
                Button("Cancel") { dismiss() }
                Button("Save") { save(); dismiss() }.keyboardShortcut(.defaultAction)
            }
        }
        .padding(20)
        .onAppear(perform: load)
    }

    func load() {
        let p = model.agentHost.policies.policy(for: key.id)
        approval = switch p.approval { case .everyUse: 0; case .window(let s): s <= 900 ? 1 : 2; case .none: 3 }
        forwarding = p.allowForwarded
        hostKeys = p.allowedHostKeys
        clients = p.allowedClients.joined(separator: " ")
    }

    func resolve() {
        var found: [String] = []
        var missing: [String] = []
        for name in hostNames.split(separator: " ").map(String.init) {
            let entries = KnownHosts.lookup(name, home: NSHomeDirectory())
            if entries.isEmpty { missing.append(name) }
            found += entries.map(\.fingerprint)
        }
        hostKeys = Array(Set(hostKeys + found)).sorted()
        lookup = missing.isEmpty ? "Found \(found.count) server key\(found.count == 1 ? "" : "s")."
            : "Not in known_hosts: \(missing.joined(separator: ", ")). Connect once with ssh to record the server's key, then look it up again."
    }

    func save() {
        var p = KeyPolicy()
        if key.protection == .frangerApproval {
            p.approval = switch approval { case 1: .window(seconds: 900); case 2: .window(seconds: 3600); case 3: .none; default: .everyUse }
        } else {
            p.approval = .none  // the Enclave asks every time; Franger doesn't ask twice
        }
        p.allowForwarded = forwarding
        p.allowedHostKeys = hostKeys
        p.allowedClients = clients.split(whereSeparator: { $0 == " " || $0 == "," }).map(String.init)
        model.agentHost.setPolicy(p, for: key.id)
        model.agentHost.refresh()
    }
}

struct UseAgentSheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var hosts = ""
    @State private var plans: [SSHRemediation.Plan]?
    @State private var invalid = false

    var body: some View {
        if let plans {
            RemediationSheet(plans: plans)
        } else {
            VStack(alignment: .leading, spacing: 12) {
                Text("Use Franger's agent for…").font(.title3.weight(.semibold))
                TextField("github.com  *.prod.example.com", text: $hosts)
                Text("Franger adds a block at the top of ~/.ssh/config naming these hosts, and shows you the exact change first. Add each key's public key at those hosts before connecting.")
                    .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                if invalid { Text("Use host names or patterns (letters, digits, . - _ * ?), and check ~/.ssh/config is a file of yours.").font(.callout).foregroundStyle(.red) }
                HStack {
                    Spacer()
                    Button("Cancel") { dismiss() }
                    Button("Preview") {
                        let p = SSHRemediation.useAgentPlan(hosts: hosts.split(separator: " ").map(String.init), socket: model.agentHost.socketPath,
                                                            agentName: "Franger's SSH agent")
                        if let p { plans = [p] } else { invalid = true }
                    }
                    .keyboardShortcut(.defaultAction)
                }
            }
            .padding(20)
        }
    }
}
