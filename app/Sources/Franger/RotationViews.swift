import AppKit
import FrangerCore
import SwiftUI

/// Changes to ~/.ssh since the accepted state (docs/ssh/plan.md phase 3).
struct SSHChangesCard: View {
    @Environment(AppModel.self) private var model
    let changes: [SSHWatch.Change]
    let since: Date?

    var body: some View {
        Card(title: "SSH changes", symbol: "clock.badge.exclamationmark") {
            VStack(alignment: .leading, spacing: 8) {
                ForEach(changes, id: \.self) { c in
                    HStack(alignment: .firstTextBaseline, spacing: 12) {
                        Tag(text: c.severity.label, color: c.severity.color).frame(width: 80, alignment: .leading)
                        VStack(alignment: .leading, spacing: 2) {
                            HStack(spacing: 6) {
                                Text(verbatim: c.title).fontWeight(.medium)
                                Text(verbatim: c.displayPath).font(.callout.monospaced()).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                            }
                            if !c.detail.isEmpty { Text(verbatim: c.detail).font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true) }
                        }
                    }
                }
                HStack {
                    Text("Compared with your SSH folder as accepted" + (since.map { " on " + $0.formatted(date: .abbreviated, time: .shortened) } ?? "") + ". Accept the changes you made; anything you didn't make is worth checking.")
                        .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                    Spacer()
                    Button("Accept Changes") { model.acceptSSHChanges() }
                }
            }
        }
    }
}

/// Key replacements in progress, from the rotation store.
struct RotationsCard: View {
    let rotations: [SSHRotation.Rotation]
    @State private var open: SSHRotation.Rotation?

    var body: some View {
        Card(title: "Key replacements", symbol: "arrow.triangle.2.circlepath") {
            VStack(alignment: .leading, spacing: 8) {
                ForEach(rotations) { r in
                    Button { open = r } label: {
                        HStack {
                            Tag(text: r.finished == nil ? "\(r.remaining.count) to do" : "Done", color: r.finished == nil ? .orange : Section.monitor.tint)
                                .frame(width: 100, alignment: .leading)
                            Text(verbatim: (r.oldPath as NSString).lastPathComponent + " → " + (r.newPath as NSString).lastPathComponent).fontWeight(.medium)
                            Text("started " + r.started.formatted(date: .abbreviated, time: .omitted)).font(.callout).foregroundStyle(.secondary)
                            Spacer()
                            Image(systemName: "chevron.right").font(.caption).foregroundStyle(.tertiary)
                        }
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                }
            }
        }
        .sheet(item: $open) { r in RotationWizard(oldKey: nil, rotation: r).frame(width: 680) }
    }
}

/// The rotation wizard (plan §6.5): create → add at each destination → test → remove the old key there → retire.
struct RotationWizard: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    let oldKey: SSHInventory.Key?
    @State var rotation: SSHRotation.Rotation?

    @State private var type: SSHRotation.KeyType = .ed25519
    @State private var passphrase = ""
    @State private var repeatPassphrase = ""
    @State private var pin = ""
    @State private var working: String?
    @State private var error: String?
    @State private var newDestination = ""
    @State private var testPassphrase = ""
    @State private var settingsFix: [SSHRemediation.Plan]?
    @State private var confirmRetire = false

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text(verbatim: rotation.map { "Replace " + ($0.oldPath as NSString).lastPathComponent } ?? "Replace " + (oldKey?.name ?? "key"))
                .font(.title2.weight(.semibold))
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    if let r = rotation { progress(r) } else { create }
                    if let error { Label { Text(verbatim: error) } icon: { Image(systemName: "xmark.octagon.fill").foregroundStyle(.red) }.font(.callout) }
                }
            }
            .frame(maxHeight: 560)
            HStack {
                if let working { ProgressView().controlSize(.small); Text(verbatim: working).foregroundStyle(.secondary) }
                Spacer()
                Button("Close") { model.scan(); dismiss() }.keyboardShortcut(.cancelAction).disabled(working != nil)
            }
        }
        .padding(22)
        .sheet(isPresented: Binding(get: { settingsFix != nil }, set: { if !$0 { settingsFix = nil } })) {
            if let settingsFix { RemediationSheet(plans: settingsFix).frame(width: 620) }
        }
    }

    // MARK: Create

    @ViewBuilder var create: some View {
        Text("Franger creates a new key next to the old one. The old key keeps working until you remove it from each place, so nothing breaks while you switch over. If the old key may have been copied, do this now and remove it everywhere.")
            .fixedSize(horizontal: false, vertical: true)
        Picker("New key", selection: $type) {
            ForEach(SSHRotation.KeyType.allCases, id: \.self) { Text($0.label).tag($0) }
        }
        .frame(maxWidth: 460)
        if type.isSecurityKey {
            Text("Plug in your security key. You'll need to touch it, and enter its PIN if it has one. The key file Franger saves is only a handle: it's useless without the device. Set up a second security key as a spare, because a lost device can't be restored.")
                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            SecureField("Security key PIN (if it has one)", text: $pin).textFieldStyle(.roundedBorder).frame(maxWidth: 320)
        } else {
            SecureField("Passphrase for the new key", text: $passphrase).textFieldStyle(.roundedBorder)
            SecureField("Repeat passphrase", text: $repeatPassphrase).textFieldStyle(.roundedBorder)
            Text("At least \(SSHRemediation.minimumPassphraseLength) characters.").font(.caption).foregroundStyle(.secondary)
        }
        if let old = oldKey {
            Text(verbatim: "New file: " + CredentialInventory.tildePath(SSHRotation.suggestedPath(replacing: old.privateFiles.first?.facts.path ?? CredentialInventory.defaultHome + "/.ssh/id", type: type)))
                .font(.callout.monospaced()).foregroundStyle(.secondary)
        }
        HStack {
            Spacer()
            Button("Create New Key") { createKey() }.keyboardShortcut(.defaultAction).disabled(!canCreate || working != nil)
        }
    }

    var canCreate: Bool {
        oldKey?.privateFiles.first != nil
            && (type.isSecurityKey || (passphrase.utf8.count >= SSHRemediation.minimumPassphraseLength && passphrase == repeatPassphrase))
    }

    func createKey() {
        guard let old = oldKey, let oldPath = old.privateFiles.first?.facts.path else { return }
        let type = self.type, secret = Array(passphrase.utf8), pinBytes = pin.isEmpty ? nil : Array(pin.utf8)
        let path = SSHRotation.suggestedPath(replacing: oldPath, type: type)
        working = type.isSecurityKey ? "Touch your security key…" : "Creating the key…"
        error = nil
        Task {
            let result = await Task.detached(priority: .userInitiated) {
                SSHRotation.create(type: type, path: path, comment: NSUserName() + "@franger-" + Date().formatted(.iso8601.year().month().day()),
                                   passphrase: secret, pin: pinBytes)
            }.value
            passphrase = ""; repeatPassphrase = ""; pin = ""
            working = nil
            switch result {
            case .success(let created):
                let r = SSHRotation.start(old: old, created: created, type: type)
                SSHRotation.Store().save(r)
                rotation = r
            case .failure(let e): error = e.description
            }
        }
    }

    // MARK: Progress

    @ViewBuilder func progress(_ r: SSHRotation.Rotation) -> some View {
        step(1, "New key created", done: true) {
            Text(verbatim: r.newFingerprint).font(.callout.monospaced()).textSelection(.enabled)
            HStack(alignment: .top) {
                Text(verbatim: r.newPublicKey).font(.caption.monospaced()).textSelection(.enabled).lineLimit(3).truncationMode(.middle)
                Spacer()
                Button("Copy Public Key") {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(r.newPublicKey, forType: .string)
                }
            }
        }
        step(2, "Add it where the old key is used, test it, then remove the old key there", done: r.remaining.isEmpty) {
            Text("Franger lists the places your SSH settings name. It can't see every server or Git host that trusts the old key, so add any others.")
                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            if !r.type.isSecurityKey {
                SecureField("New key's passphrase (only for tests)", text: $testPassphrase).textFieldStyle(.roundedBorder).frame(maxWidth: 360)
            }
            ForEach(r.destinations) { d in destinationRow(d, r) }
            HStack {
                TextField("Add a place: host alias, user@host, or e.g. GitHub", text: $newDestination).textFieldStyle(.roundedBorder)
                Button("Add") {
                    let name = SSHInventory.display(newDestination, limit: 120)
                    guard !name.isEmpty, !r.destinations.contains(where: { $0.name == name }) else { return }
                    update { $0.destinations.append(.init(name: name, source: "added by you")) }
                    newDestination = ""
                }
            }
        }
        let plans = SSHRotation.settingsPlans(for: r)
        step(3, "Point your SSH settings at the new key", done: plans.isEmpty) {
            if plans.isEmpty {
                Text("No settings name the old key by path.").font(.callout).foregroundStyle(.secondary)
            } else {
                Button("Review \(plans.count) setting change\(plans.count == 1 ? "" : "s")…") { settingsFix = plans }
            }
        }
        step(4, "Retire the old key", done: r.retiredTo != nil) {
            if let to = r.retiredTo {
                Text(verbatim: "Moved to " + CredentialInventory.tildePath(to) + ". It isn't erased: delete that folder when you're sure you don't need it.")
                    .font(.callout).foregroundStyle(.secondary)
            } else {
                Text("Moves the old key and its .pub into a retired folder in ~/.ssh, so ssh stops using it. Remove it from any agent first (open the key in Credentials). Servers that still list the old key keep accepting it.")
                    .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                Button("Retire Old Key…") { confirmRetire = true }
                    .confirmationDialog("Retire the old key?", isPresented: $confirmRetire) {
                        Button("Move to Retired Folder", role: .destructive) { retire() }
                    } message: {
                        Text(r.remaining.isEmpty ? "Every listed place has been handled." : "\(r.remaining.count) place(s) still use the old key. They'll stop working from this Mac.")
                    }
            }
        }
    }

    @ViewBuilder func step(_ n: Int, _ title: String, done: Bool, @ViewBuilder content: () -> some View) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Label { Text(title).font(.headline) } icon: {
                Image(systemName: done ? "checkmark.circle.fill" : "\(n).circle").foregroundStyle(done ? Section.monitor.tint : .secondary)
            }
            content()
        }
        .padding(12).frame(maxWidth: .infinity, alignment: .leading).glass(corner: 10)
    }

    @ViewBuilder func destinationRow(_ d: SSHRotation.Destination, _ r: SSHRotation.Rotation) -> some View {
        let how = SSHRotation.registration(for: d, rotation: r)
        VStack(alignment: .leading, spacing: 4) {
            HStack {
                Tag(text: d.status.rawValue, color: d.status == .oldRemoved ? Section.monitor.tint : d.status == .testFailed ? .red : d.status == .pending ? .secondary : .orange)
                    .frame(width: 120, alignment: .leading)
                Text(verbatim: d.name).fontWeight(.medium)
                Text(verbatim: d.source).font(.caption).foregroundStyle(.tertiary)
                Spacer()
                Menu("Update") {
                    Button("New key added there") { set(d, .registered) }
                    if canTest(d) { Button("Test the new key there") { test(d, r) } }
                    Button("Old key removed there") { set(d, .oldRemoved) }
                    Button("Skip (not used there)") { set(d, .skipped) }
                }
                .fixedSize()
            }
            Text(verbatim: how.text).font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            if let cmd = how.command { Text(verbatim: cmd).font(.caption.monospaced()).textSelection(.enabled) }
            if let link = how.link.flatMap(URL.init(string:)) { Link("Open the page", destination: link).font(.callout) }
            if !d.note.isEmpty { Text(verbatim: d.note).font(.caption).foregroundStyle(.secondary) }
        }
        .padding(.vertical, 4)
    }

    func canTest(_ d: SSHRotation.Destination) -> Bool { d.source != "default key" && !d.name.contains(" ") }

    func set(_ d: SSHRotation.Destination, _ status: SSHRotation.Destination.Status, note: String = "") {
        update { r in
            guard let i = r.destinations.firstIndex(of: d) else { return }
            r.destinations[i].status = status
            r.destinations[i].note = note
            r.destinations[i].updated = Date()
        }
    }

    func update(_ change: (inout SSHRotation.Rotation) -> Void) {
        guard var r = rotation else { return }
        change(&r)
        if r.remaining.isEmpty && r.retiredTo != nil && r.finished == nil { r.finished = Date() }
        SSHRotation.Store().save(r)
        rotation = r
    }

    func test(_ d: SSHRotation.Destination, _ r: SSHRotation.Rotation) {
        let secret = testPassphrase.isEmpty ? nil : Array(testPassphrase.utf8)
        working = "Connecting to \(d.name)…"
        Task {
            let result = await Task.detached(priority: .userInitiated) {
                SSHRotation.test(host: d.name, keyPath: r.newPath, fingerprint: r.newFingerprint, passphrase: secret)
            }.value
            working = nil
            set(d, result.ok ? .tested : .testFailed, note: result.message)
        }
    }

    func retire() {
        guard var r = rotation else { return }
        switch SSHRotation.retire(&r) {
        case .success: SSHRotation.Store().save(r); rotation = r; error = nil
        case .failure(let e): error = e.description
        }
    }
}

