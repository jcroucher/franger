import FrangerCore
import FrangerSecrets
import LocalAuthentication
import SwiftUI

/// Protect Project: set up keys if needed, preview, then encrypt after Touch ID (PLAN §5.3 steps 1–8).
/// Nothing changes until "Encrypt" is clicked and Touch ID succeeds. Values are never displayed.
struct ProtectSheet: View {
    let project: Project
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss

    enum Stage {
        case loading
        case setup                       // key store not created yet
        case recovery(String)            // show the recovery code once
        case preview(Protector.Plan)
        case working
        case done([Protector.FileResult])
        case failed(String)
    }

    @State private var stage: Stage = .loading
    @State private var savedCode = false
    @State private var removeKeysFiles = true

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack(spacing: 14) {
                IconTile(symbol: "lock.shield.fill", colors: Section.policies.colors, size: 42)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Protect \(project.name)").font(.system(size: 22, weight: .bold, design: .rounded))
                    Text(verbatim: HomeDisplay.tilde(project.path)).foregroundStyle(.secondary)
                }
            }
            Divider()
            content
            Spacer(minLength: 0)
        }
        .padding(24)
        .frame(width: 620, height: 520)
        .background {
            ZStack {
                Theme.base
                RadialGradient(colors: [Section.policies.colors[1].opacity(0.35), .clear], center: .topTrailing, startRadius: 0, endRadius: 520)
            }
        }
        .task { load() }
    }

    @ViewBuilder var content: some View {
        switch stage {
        case .loading, .working:
            ProgressView(stageIsWorking ? "Encrypting… confirm with Touch ID" : "Checking the project…")
                .frame(maxWidth: .infinity, maxHeight: .infinity)
        case .setup:
            setupView
        case .recovery(let code):
            recoveryView(code)
        case .preview(let plan):
            previewView(plan)
        case .done(let results):
            doneView(results)
        case .failed(let message):
            Label { Text(verbatim: message) } icon: { Image(systemName: "xmark.octagon.fill").foregroundStyle(.red) }
            HStack { Spacer(); Button("Close") { dismiss() }.keyboardShortcut(.cancelAction) }
        }
    }

    var stageIsWorking: Bool { if case .working = stage { true } else { false } }

    var setupView: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("First, set up key protection on this Mac").font(.headline)
            Label("A key is created in the Secure Enclave. It never leaves the chip, and each use needs Touch ID.", systemImage: "touchid")
            Label("You get a one-time recovery code, for a new Mac or if Touch ID changes. Franger doesn't keep a copy.", systemImage: "key.viewfinder")
            Label("Project keys are stored wrapped to both, never in .env.keys or the dotenvx keychain entry.", systemImage: "lock.doc")
            Spacer()
            HStack {
                Spacer()
                Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Create Keys") { createKeys() }.buttonStyle(PillButtonStyle(colors: Section.policies.colors, compact: true)).keyboardShortcut(.defaultAction)
            }
        }
    }

    func recoveryView(_ code: String) -> some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Your recovery code").font(.headline)
            Text(verbatim: code)
                .font(.system(.title2, design: .monospaced).weight(.medium))
                .textSelection(.enabled)
                .padding(14)
                .frame(maxWidth: .infinity)
                .background(.quaternary, in: RoundedRectangle(cornerRadius: 8))
            Text("Write it down and keep it offline. It unlocks every protected project if Touch ID can't, and anyone holding it can decrypt them. It won't be shown again.")
                .foregroundStyle(.secondary)
            Toggle("I've written down the recovery code", isOn: $savedCode)
            Spacer()
            HStack {
                Spacer()
                Button("Continue") { load() }.disabled(!savedCode).buttonStyle(PillButtonStyle(colors: Section.policies.colors, compact: true)).keyboardShortcut(.defaultAction)
            }
        }
    }

    func previewView(_ plan: Protector.Plan) -> some View {
        VStack(alignment: .leading, spacing: 12) {
            if plan.files.isEmpty {
                Text("No env files at the top of this project. Nested files can be protected with frangerctl protect --file.")
                    .foregroundStyle(.secondary)
            }
            ScrollView {
                VStack(alignment: .leading, spacing: 10) {
                    ForEach(plan.files, id: \.relativePath) { f in
                        VStack(alignment: .leading, spacing: 4) {
                            HStack {
                                Text(verbatim: f.relativePath).font(.body.monospaced().weight(.medium))
                                Spacer()
                                Text(summary(f)).foregroundStyle(.secondary).font(.callout)
                            }
                            if !f.keysToEncrypt.isEmpty {
                                Text(verbatim: f.keysToEncrypt.joined(separator: ", ")).font(.caption.monospaced()).foregroundStyle(.secondary)
                            }
                            ForEach(f.blockers, id: \.self) { b in
                                Label { Text(verbatim: b) } icon: { Image(systemName: "xmark.circle.fill").foregroundStyle(.red) }.font(.callout)
                            }
                            ForEach(f.warnings, id: \.self) { w in
                                Label { Text(verbatim: w.description) } icon: { Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.orange) }
                                    .font(.callout)
                            }
                        }
                        .padding(10)
                        .background(.background.secondary, in: RoundedRectangle(cornerRadius: 8))
                    }
                }
            }
            if !plan.compatibility.isEmpty {
                VStack(alignment: .leading, spacing: 4) {
                    Text("Check these before relying on frangerctl run").font(.callout.weight(.semibold))
                    ForEach(plan.compatibility, id: \.self) { n in
                        Label { Text(verbatim: n.description) } icon: { Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.orange) }
                            .font(.callout)
                    }
                }
            }
            if !plan.keysFiles.isEmpty {
                Toggle("Delete .env.keys once its keys are held by Franger", isOn: $removeKeysFiles)
                    .help("While .env.keys exists, anyone who can read it can decrypt without Touch ID.")
            }
            Text("Values are encrypted in place; comments and order stay. Plaintext copies may remain in backups, snapshots and git history — rotate anything that was committed.")
                .font(.caption).foregroundStyle(.secondary)
            HStack {
                if !plan.blockers.isEmpty { Text("Fix the items marked ✕ first.").foregroundStyle(.red).font(.callout) }
                Spacer()
                Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Encrypt with Touch ID") { apply(plan) }.buttonStyle(PillButtonStyle(colors: Section.policies.colors, compact: true))
                    .keyboardShortcut(.defaultAction)
                    .disabled(!plan.blockers.isEmpty || !plan.files.contains { $0.needsChange || $0.keySource != .franger })
            }
        }
    }

    func doneView(_ results: [Protector.FileResult]) -> some View {
        VStack(alignment: .leading, spacing: 12) {
            Label("Protected", systemImage: "checkmark.seal.fill").font(.headline).foregroundStyle(.green)
            ForEach(results, id: \.relativePath) { r in
                Text(verbatim: "\(r.relativePath): \(r.encryptedKeys.count) value(s) encrypted" + (r.importedFromKeysFile ? " · key imported from .env.keys" : ""))
            }
            Text("Run the project with its secrets:").padding(.top, 6)
            Text(verbatim: "\(shellQuoted(model.frangerctlPath)) run --project \(shellQuoted(project.path)) -- <command>")
                .font(.callout.monospaced()).textSelection(.enabled)
                .padding(10).frame(maxWidth: .infinity, alignment: .leading)
                .background(.quaternary, in: RoundedRectangle(cornerRadius: 6))
            Spacer()
            HStack {
                Spacer()
                Button("Done") {
                    dismiss()
                    model.recheckLocal(project: project.path)
                    Task { model.heldKeys = await Task.detached { KeyStore.heldEntries() }.value }
                }
                .buttonStyle(PillButtonStyle(colors: Section.policies.colors, compact: true))
                .keyboardShortcut(.defaultAction)
            }
        }
    }

    func summary(_ f: Protector.FilePlan) -> String {
        var parts: [String] = []
        if !f.keysToEncrypt.isEmpty { parts.append("\(f.keysToEncrypt.count) to encrypt") }
        if !f.alreadyEncrypted.isEmpty { parts.append("\(f.alreadyEncrypted.count) encrypted") }
        switch f.keySource {
        case .new: parts.append("new key")
        case .franger: parts.append(f.needsChange ? "key held" : "already protected")
        case .keysFile: parts.append("key from .env.keys")
        case .missing: parts.append("key missing")
        }
        return parts.joined(separator: " · ")
    }

    // MARK: - Actions (crypto and file work off the main thread)

    func load() {
        stage = .loading
        let path = project.path
        Task {
            let next: Stage = await Task.detached {
                do {
                    let store = try KeyStore()
                    guard store.isInitialised else { return .setup }
                    return .preview(try Protector.plan(project: path, store: store))
                } catch { return .failed("\(error)") }
            }.value
            stage = next
        }
    }

    func createKeys() {
        Task {
            stage = await Task.detached {
                do { return .recovery(try KeyStore().initialise()) } catch { return .failed("\(error)") }
            }.value
        }
    }

    func apply(_ plan: Protector.Plan) {
        stage = .working
        let remove = removeKeysFiles
        let name = project.name
        Task {
            stage = await Task.detached {
                do {
                    let context = LAContext()
                    context.localizedReason = "encrypt the env files in \(name)"
                    let store = try KeyStore()
                    let results = try Protector.apply(plan, store: store, factor: .secureEnclave(context), removeKeysFiles: remove)
                    try? HistoryStore().recordActivity(kind: .protect, project: plan.projectPath,
                        detail: results.map { "\($0.relativePath): \($0.encryptedKeys.count) value(s) encrypted" }.joined(separator: "; ") + " · Touch ID (app)")
                    return .done(results)
                } catch { return .failed("\(error)") }
            }.value
        }
    }
}
