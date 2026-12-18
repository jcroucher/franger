import FrangerCore
import SwiftUI

struct FindKeyCopiesButton: View {
    var key: SSHInventory.Key? = nil
    @State private var showing = false

    var body: some View {
        Button("Find Copies…", systemImage: "doc.on.doc") { showing = true }
            .sheet(isPresented: $showing) { SSHCopySearch(key: key) }
    }
}

private struct SSHCopySearch: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    let key: SSHInventory.Key?
    @State private var folders: [URL] = []
    @State private var selected = Set<URL>()
    @State private var picking = false
    @State private var worker: Task<SSHKeyCopies.Report, Never>?
    @State private var report: SSHKeyCopies.Report?
    @State private var problem: String?
    @State private var progress = 0
    @State private var runID = UUID()

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                Text(key == nil ? "Duplicate private keys" : "Find private key copies").font(.title2.bold())
                Spacer()
                Button("Done") { dismiss() }.keyboardShortcut(.cancelAction)
            }
            if let key {
                Text(verbatim: model.displayName(key) + " · " + (key.fingerprint ?? "Exact file matches only"))
                    .font(.callout).textSelection(.enabled)
            }
            Text("Checks local file headers and compares OpenSSH public fingerprints or exact PEM file contents. No passphrases, uploads or changes to files.")
                .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            ScrollView {
                VStack(alignment: .leading, spacing: 8) {
                    ForEach(folders, id: \.self) { url in
                        Toggle(isOn: Binding(get: { selected.contains(url) }, set: { enabled in
                            if enabled { selected.insert(url) } else { selected.remove(url) }
                            report = nil
                        })) {
                            Text(verbatim: HomeDisplay.tilde(url.path)).lineLimit(1).truncationMode(.middle)
                        }
                    }
                }.frame(maxWidth: .infinity, alignment: .leading)
            }.frame(height: 118).disabled(worker != nil)
            HStack {
                Button("Add Folder…") { picking = true }.disabled(worker != nil)
                Spacer()
                if worker != nil {
                    ProgressView().controlSize(.small)
                    Text("Checking… \(progress) entries").font(.callout).monospacedDigit()
                    Button("Stop") { stop() }
                } else {
                    Button(report == nil ? "Find Copies" : "Check Again", action: start)
                        .disabled(selected.isEmpty).keyboardShortcut(.defaultAction)
                }
            }
            if let problem { Text(verbatim: problem).foregroundStyle(.orange) }
            if let report { results(report) }
            Text("Checks standalone key files up to 64 KB. Skips links, online-only files, archives, app bundles and common build, dependency and version-control folders. A match doesn’t establish who has access.")
                .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
        }
        .padding(22).frame(width: 640)
        .onAppear {
            guard folders.isEmpty else { return }
            let home = CredentialInventory.defaultHome
            let paths = [".ssh", "Downloads", "Desktop", "Documents"].map { home + "/" + $0 } + model.roots
            add(paths.map { URL(fileURLWithPath: $0, isDirectory: true) })
        }
        .onDisappear { stop() }
        .fileImporter(isPresented: $picking, allowedContentTypes: [.folder], allowsMultipleSelection: true) { result in
            switch result {
            case .success(let urls): add(urls)
            case .failure(let error): problem = error.localizedDescription
            }
        }
    }

    func add(_ urls: [URL]) {
        for url in urls where !folders.contains(url) { folders.append(url); selected.insert(url) }
        report = nil
    }

    func stop() {
        runID = UUID()
        worker?.cancel()
        worker = nil
    }

    func start() {
        let decoys: Set<String>
        do { decoys = Set(try Canaries.loadChecked().map(\.path)) }
        catch { problem = String(describing: error); return }
        let urls = folders.filter(selected.contains)
        let id = UUID()
        runID = id
        progress = 0
        report = nil
        problem = nil
        let update: @Sendable (Int) -> Void = { count in
            Task { @MainActor in if runID == id { progress = count } }
        }
        let task = Task.detached(priority: .utility) { [key] in
            let scoped = urls.filter { $0.startAccessingSecurityScopedResource() }
            defer { for url in scoped { url.stopAccessingSecurityScopedResource() } }
            return SSHKeyCopies.scan(roots: urls.map(\.path), key: key, excluding: decoys, progress: update)
        }
        worker = task
        Task {
            let result = await task.value
            guard runID == id else { return }
            worker = nil
            report = result
        }
    }

    @ViewBuilder func results(_ result: SSHKeyCopies.Report) -> some View {
        Divider()
        Text("\(result.checked) file headers checked · \(result.skipped) entries skipped").font(.callout).foregroundStyle(.secondary)
        if result.limited || result.inaccessible > 0 {
            Text("Partial search. \(result.inaccessible) files or folders couldn’t be read." + (result.limited ? " Entry limit reached. Try fewer folders." : ""))
                .foregroundStyle(.orange)
        }
        if result.groups.isEmpty {
            Text("No duplicates found in the files checked.").font(.headline)
        } else {
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 12) {
                    ForEach(result.groups) { group in
                        VStack(alignment: .leading, spacing: 7) {
                            HStack {
                                Text(group.copies.count == 1 ? "1 matching file" : "\(group.copies.count) matching files").font(.headline)
                                if group.exposed { Tag(text: "Review protection", color: .orange) }
                            }
                            Text(verbatim: group.fingerprint ?? "Identical PEM contents").font(.caption.monospaced()).textSelection(.enabled)
                            ForEach(group.copies) { copy in
                                HStack {
                                    VStack(alignment: .leading) {
                                        Text(verbatim: HomeDisplay.tilde(copy.path)).textSelection(.enabled)
                                        Text((copy.hardware ? "Hardware key reference" : copy.protection.rawValue) + " · mode " + String(copy.mode, radix: 8))
                                            .font(.caption).foregroundStyle(copy.exposed ? Color.orange : Color.secondary)
                                    }
                                    Spacer()
                                    Button("Show in Finder") { model.reveal(copy.path) }.controlSize(.small)
                                }
                            }
                        }.padding(12).glass(corner: 10)
                    }
                }
            }.frame(height: 210)
        }
    }
}
