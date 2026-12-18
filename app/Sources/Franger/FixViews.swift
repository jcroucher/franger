import FrangerCore
import SwiftUI

extension SSHRemediation {
    /// Rules with a guided fix (the others say what to do in their recommendation).
    static let fixableRules: Set<String> = ["credentials.ssh-no-passphrase", "ssh.key-permissions", "ssh.config-permissions", "ssh.dir-permissions",
                                            "ssh.forward-agent-all", "ssh.forward-agent-hosts", "ssh.use-keychain", "ssh.agent-constraints-unknown"]
}

extension AppModel {
    /// Fresh evidence first (docs/ssh/plan.md §6.1 step 2): the plans come from a new read of the files and agents.
    func fixPlans(for finding: Finding) async -> [SSHRemediation.Plan] {
        await Task.detached(priority: .userInitiated) {
            SSHRemediation.plans(for: finding, report: SSHInventory.scan())
        }.value
    }

    func runFix(_ plan: SSHRemediation.Plan, passphrase: [UInt8]?, lifetime: Int?) async -> SSHRemediation.Outcome {
        await Task.detached(priority: .userInitiated) {
            SSHRemediation.run(plan, passphrase: passphrase, lifetime: lifetime)
        }.value
    }
}

/// "Fix…" for a finding that has a guided fix. Shows nothing for findings Franger can only advise on.
struct FixButton: View {
    @Environment(AppModel.self) private var model
    let finding: Finding
    @State private var plans: [SSHRemediation.Plan]?
    @State private var loading = false
    @State private var unavailable = false

    var body: some View {
        if SSHRemediation.fixableRules.contains(finding.rule) {
            Button(loading ? "Checking…" : unavailable ? "No fix available now" : "Fix…") {
                loading = true
                Task {
                    let found = await model.fixPlans(for: finding)
                    loading = false
                    if found.isEmpty { unavailable = true } else { plans = found }
                }
            }
            .disabled(loading || unavailable)
            .help(unavailable ? "Franger looked again and found nothing it can safely change for this (it may be fixed already, or the file is a link or not yours)." : "")
            .sheet(isPresented: Binding(get: { plans != nil }, set: { if !$0 { plans = nil } })) {
                if let plans { RemediationSheet(plans: plans).frame(width: 620) }
            }
        }
    }
}

/// Review → run → verified result, for one fix (plan §6.1). Shows the exact change before anything happens.
struct RemediationSheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    let plans: [SSHRemediation.Plan]
    @State private var index = 0
    @State private var followUp: SSHRemediation.Plan?
    @State private var newPassphrase = ""
    @State private var repeatPassphrase = ""
    @State private var passphrase = ""
    @State private var lifetime = 3600
    @State private var running = false
    @State private var outcome: SSHRemediation.Outcome?

    var plan: SSHRemediation.Plan { followUp ?? plans[min(index, plans.count - 1)] }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text(verbatim: plan.title).font(.title2.weight(.semibold))
            if let outcome { result(outcome) } else { review }
        }
        .padding(22)
        .interactiveDismissDisabled(running)
    }

    // MARK: Review

    @ViewBuilder var review: some View {
        if plans.count > 1, followUp == nil {
            Picker("Change", selection: $index) {
                ForEach(plans.indices, id: \.self) { Text(verbatim: plans[$0].title).tag($0) }
            }
        }
        Text(verbatim: plan.summary).fixedSize(horizontal: false, vertical: true)
        VStack(alignment: .leading, spacing: 4) {
            Text("Exact change").font(.caption.weight(.semibold)).foregroundStyle(.secondary)
            Text(verbatim: plan.change).font(.callout.monospaced()).textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading).padding(10)
                .background(.black.opacity(0.25), in: RoundedRectangle(cornerRadius: 8))
        }
        if let fp = plan.fingerprint {
            Label { Text(verbatim: "Public key \(plan.fingerprintChanges ? "changes" : "stays the same"): \(fp)") } icon: { Image(systemName: "key") }
                .font(.callout).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
        }
        VStack(alignment: .leading, spacing: 4) {
            ForEach(plan.impact, id: \.self) { line in
                Label { Text(.init(line)).fixedSize(horizontal: false, vertical: true) } icon: { Image(systemName: "info.circle") }
                    .font(.callout).foregroundStyle(.secondary)
            }
        }
        inputs
        HStack {
            if running { ProgressView().controlSize(.small); Text("Working…").foregroundStyle(.secondary) }
            Spacer()
            Button("Cancel") { clearSecrets(); dismiss() }.keyboardShortcut(.cancelAction).disabled(running)
            Button(actionTitle) { apply() }.keyboardShortcut(.defaultAction).disabled(running || !ready)
        }
    }

    @ViewBuilder var inputs: some View {
        if plan.needsNewPassphrase {
            VStack(alignment: .leading, spacing: 6) {
                SecureField("New passphrase", text: $newPassphrase)
                SecureField("Repeat passphrase", text: $repeatPassphrase)
                Text(passphraseHint).font(.caption).foregroundStyle(passphraseProblem ? .orange : .secondary)
            }
            .textFieldStyle(.roundedBorder)
        }
        if plan.needsPassphrase {
            SecureField("The key's passphrase", text: $passphrase).textFieldStyle(.roundedBorder)
        }
        if plan.needsLifetime {
            Picker("Forget the key after", selection: $lifetime) {
                ForEach(SSHRemediation.lifetimes, id: \.1) { Text($0.0).tag($0.1) }
            }
            .frame(maxWidth: 320)
        }
    }

    var passphraseProblem: Bool {
        (!newPassphrase.isEmpty && newPassphrase.utf8.count < SSHRemediation.minimumPassphraseLength)
            || (!repeatPassphrase.isEmpty && repeatPassphrase != newPassphrase)
    }

    var passphraseHint: String {
        if !repeatPassphrase.isEmpty && repeatPassphrase != newPassphrase { return "The two don't match." }
        return "At least \(SSHRemediation.minimumPassphraseLength) characters. A few unrelated words are easier to type than symbols. Franger types it into ssh-keygen's prompt and doesn't keep it; if you want it saved, add it to the Keychain yourself afterwards."
    }

    var ready: Bool {
        if plan.needsNewPassphrase { return newPassphrase.utf8.count >= SSHRemediation.minimumPassphraseLength && newPassphrase == repeatPassphrase }
        if plan.needsPassphrase { return !passphrase.isEmpty }
        return true
    }

    var actionTitle: String {
        switch plan.kind {
        case .addPassphrase: "Add Passphrase"
        case .restrictMode: "Change Permissions"
        case .unload: "Remove from Agent"
        case .reload: "Reload"
        case .setConfig: "Edit Setting"
        case .insertConfig: "Add Settings"
        }
    }

    func apply() {
        running = true
        let secret: [UInt8]? = plan.needsNewPassphrase ? Array(newPassphrase.utf8) : plan.needsPassphrase ? Array(passphrase.utf8) : nil
        let plan = self.plan, lifetime = plan.needsLifetime ? self.lifetime : nil
        Task {
            let out = await model.runFix(plan, passphrase: secret, lifetime: lifetime)
            clearSecrets()
            running = false
            outcome = out
        }
    }

    func clearSecrets() { newPassphrase = ""; repeatPassphrase = ""; passphrase = "" }

    // MARK: Result

    @ViewBuilder func result(_ o: SSHRemediation.Outcome) -> some View {
        let (symbol, color): (String, Color) = switch o.status {
        case .verified: ("checkmark.seal.fill", Section.monitor.tint)
        case .partial: ("exclamationmark.triangle.fill", .orange)
        case .failed: ("xmark.octagon.fill", .red)
        case .unknown: ("questionmark.diamond.fill", .yellow)
        }
        Label { Text(verbatim: "\(o.status.rawValue). \(o.message)").fontWeight(.medium) } icon: { Image(systemName: symbol).foregroundStyle(color) }
            .fixedSize(horizontal: false, vertical: true)
        if !o.checks.isEmpty {
            VStack(alignment: .leading, spacing: 4) {
                Text("What Franger checked afterwards").font(.caption.weight(.semibold)).foregroundStyle(.secondary)
                ForEach(o.checks, id: \.self) { Text(verbatim: "• " + $0).font(.callout).fixedSize(horizontal: false, vertical: true) }
            }
        }
        if !o.followUps.isEmpty {
            VStack(alignment: .leading, spacing: 6) {
                Text("Next").font(.caption.weight(.semibold)).foregroundStyle(.secondary)
                ForEach(o.followUps) { next in
                    Button { followUp = next; outcome = nil } label: { Text(verbatim: next.title + "…") }
                }
            }
        }
        HStack {
            Spacer()
            Button("Done") { model.refreshSSH(); dismiss() }.keyboardShortcut(.defaultAction)
        }
    }
}
