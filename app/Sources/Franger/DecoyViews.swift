import FrangerCore
import SwiftUI

/// Decoy credentials (plan D1): plant or remove the three decoys, and see whether each is still in place.
/// The monitor raises a high alert when any program other than Franger, Spotlight or backup software opens one.
struct DecoyCard: View {
    @State private var entries: [Canaries.Entry] = []
    @State private var confirm: Action?
    @State private var message: String?

    enum Action: Identifiable {
        case plant(Canaries.Kind), remove(Canaries.Entry)
        var id: String {
            switch self {
            case .plant(let k): "plant:" + k.rawValue
            case .remove(let e): "remove:" + e.path
            }
        }
    }

    /// Screenshot runs without a throwaway data folder must never write into the real home.
    var canChange: Bool {
        let env = ProcessInfo.processInfo.environment
        return !(env["FRANGER_SNAPSHOT_DIR"] != nil && env["FRANGER_DATA_DIR"] == nil)
    }

    var body: some View {
        Card(title: "Decoy credentials", symbol: "bell.badge") {
            Text("A decoy looks like a real key or password file, but nothing you use ever opens it. If a program does, it's almost certainly hunting for credentials, and the monitor raises a high alert. The contents are made up and can't be used anywhere.")
                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            ForEach(Canaries.Kind.allCases, id: \.self) { kind in
                let entry = entries.first { $0.kind == kind }
                HStack(alignment: .firstTextBaseline, spacing: 10) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(kind.title).font(.body.weight(.medium))
                        Text(familiar(entry?.path ?? CredentialInventory.defaultHome + "/" + kind.defaultRelativePath))
                            .font(.caption.monospaced()).foregroundStyle(.secondary).textSelection(.enabled)
                    }
                    Spacer()
                    if let entry {
                        let s = Canaries.status(entry)
                        Tag(text: s.label, color: s == .inPlace ? Section.monitor.tint : Section.secrets.tint)
                        Button("Remove") { confirm = .remove(entry) }.disabled(!canChange)
                    } else {
                        Button("Plant") { confirm = .plant(kind) }.disabled(!canChange)
                    }
                }
            }
            if let message {
                Text(message).font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
        }
        .onAppear(perform: reload)
        .confirmationDialog(confirmTitle, isPresented: Binding(get: { confirm != nil }, set: { if !$0 { confirm = nil } }),
                            presenting: confirm) { action in
            switch action {
            case .plant(let k): Button("Plant \(k.title.lowercased())") { plant(k) }
            case .remove(let e): Button("Remove", role: .destructive) { remove(e) }
            }
        } message: { action in
            switch action {
            case .plant(let k):
                Text("Franger writes a new file at \(familiar(CredentialInventory.defaultHome + "/" + k.defaultRelativePath)) with made-up contents. It never overwrites a file. \(k.explanation)")
            case .remove(let e):
                Text("Franger deletes \(familiar(e.path)) only if it still holds exactly what Franger wrote; otherwise it's left alone.")
            }
        }
    }

    var confirmTitle: String {
        switch confirm {
        case .plant(let k): "Plant a \(k.title.lowercased())?"
        case .remove: "Remove this decoy?"
        case nil: ""
        }
    }

    func familiar(_ p: String) -> String {
        let h = CredentialInventory.defaultHome
        return p.hasPrefix(h + "/") ? "~" + p.dropFirst(h.count) : p
    }

    func reload() { entries = Canaries.load() }

    func plant(_ k: Canaries.Kind) {
        do {
            let e = try Canaries.plant(k, home: CredentialInventory.defaultHome)
            message = "Planted \(familiar(e.path)). If the monitor is running, restart it so it watches the new decoy."
        } catch { message = "\(error)" }
        reload()
    }

    func remove(_ e: Canaries.Entry) {
        do {
            switch try Canaries.remove(e) {
            case .removed: message = "Removed \(familiar(e.path))."
            case .alreadyGone: message = "\(familiar(e.path)) was already gone."
            case .keptChanged: message = "\(familiar(e.path)) had changed since Franger planted it, so it was left in place."
            }
        } catch { message = "\(error)" }
        reload()
    }
}
