import FrangerCore
import SwiftUI

/// Optional checks, on by default. Off means the check doesn't run at all.
struct ChecksCard: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        Card(title: "Checks", symbol: "switch.2") {
            Text("Turn off checks you don't want. A check that's off doesn't run, and its findings are hidden.")
                .foregroundStyle(.secondary)
            ForEach(ScanSettings.Check.allCases) { check in
                HStack(alignment: .center, spacing: 12) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(check.title).fontWeight(.medium)
                        Text(check.detail).font(.caption).foregroundStyle(.secondary)
                    }
                    Spacer()
                    if model.needsScan(for: check) {
                        Button("Scan Now") { model.scan() }.controlSize(.small).disabled(model.isScanning)
                            .help("This check was off during the last scan")
                    }
                    Toggle(check.title, isOn: Binding(
                        get: { model.settings.isOn(check) },
                        set: { on in
                            if on { model.settings.disabledChecks.remove(check) } else { model.settings.disabledChecks.insert(check) }
                        }))
                    .toggleStyle(.switch).controlSize(.small).labelsHidden()
                }
                .padding(.vertical, 3)
            }
            if let e = model.settingsError { Label(e, systemImage: "exclamationmark.triangle").foregroundStyle(.orange) }
        }
    }
}

/// Files the user has decided are fine: by name in every project (".env.test") or one file at a time.
struct IgnoredFilesCard: View {
    @Environment(AppModel.self) private var model
    @State private var pattern = ""
    @State private var problem: String?

    var body: some View {
        Card(title: "Ignored files", symbol: "eye.slash") {
            Text("Files you've decided are fine, such as a .env.test with end-to-end test values. Franger still lists them, but raises no findings about them.")
                .foregroundStyle(.secondary)
            HStack {
                TextField("File name, such as .env.test or *.e2e.env", text: $pattern)
                    .textFieldStyle(.roundedBorder).frame(maxWidth: 320)
                    .onSubmit(add)
                Button("Ignore in Every Project", action: add).disabled(pattern.trimmingCharacters(in: .whitespaces).isEmpty)
            }
            if let problem { Text(problem).font(.caption).foregroundStyle(.orange) }
            if model.settings.ignoredFileNames.isEmpty && model.settings.ignoredFiles.isEmpty {
                Text("Nothing ignored. To ignore one file, open its finding and choose Ignore.").font(.callout).foregroundStyle(.tertiary)
            }
            ForEach(model.settings.ignoredFileNames, id: \.self) { p in
                row(symbol: "doc.on.doc", text: p, note: "every project") { model.settings.ignoredFileNames.removeAll { $0 == p } }
            }
            ForEach(model.settings.ignoredFiles, id: \.self) { f in
                row(symbol: "doc", text: HomeDisplay.tilde(f), note: FileManager.default.fileExists(atPath: f) ? nil : "no longer there") {
                    model.settings.ignoredFiles.removeAll { $0 == f }
                }
            }
            if let hidden = model.result?.ignoredFindings, !hidden.isEmpty {
                Text("\(hidden.count) finding\(hidden.count == 1 ? "" : "s") hidden by these settings.").font(.caption).foregroundStyle(.secondary)
            }
        }
    }

    func add() {
        problem = ScanSettings.problem(withPattern: pattern)
        guard problem == nil else { return }
        model.settings.addPattern(pattern)
        pattern = ""
    }

    func row(symbol: String, text: String, note: String?, remove: @escaping () -> Void) -> some View {
        HStack {
            Image(systemName: symbol).foregroundStyle(.tint)
            Text(verbatim: text).monospaced().lineLimit(1).truncationMode(.middle)
            if let note { Text(note).font(.caption).foregroundStyle(.secondary) }
            Spacer()
            Button(action: remove) { Image(systemName: "minus.circle") }.buttonStyle(.borderless).help("Stop ignoring")
        }
        .padding(.vertical, 2)
    }
}

/// On a finding about a file: ignore that file, or every file with its name.
struct IgnoreMenu: View {
    @Environment(AppModel.self) private var model
    let path: String
    var done: () -> Void

    var name: String { (path as NSString).lastPathComponent }

    var body: some View {
        Menu("Ignore") {
            Button("Ignore This File") { model.settings.addFile(path); done() }
            if ScanSettings.problem(withPattern: ScanSettings.literalPattern(name)) == nil {
                // The file's own name, matched as written: a name holding * or [ mustn't widen into a wildcard.
                Button("Ignore Every \u{201C}\(name)\u{201D} File") { model.settings.addPattern(ScanSettings.literalPattern(name)); done() }
            }
            Divider()
            Button("Manage Public Key Patterns…") { model.section = .settings; done() }
            Button("Manage Ignored Files…") { model.section = .settings; done() }
        }
        .fixedSize()
        .help("Hide findings about this file. You can undo it in Settings.")
    }
}

struct PublicKeyPatternsCard: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        Card(title: "Public key patterns", symbol: "key") {
            Text("Choose which public keys to ignore in project .env files. Each pattern checks the variable name and the entire value. Other values in the same file are still checked.")
                .foregroundStyle(.secondary)
            ForEach(PublicKeyPattern.allCases, id: \.self) { pattern in
                HStack(spacing: 12) {
                    VStack(alignment: .leading, spacing: 3) {
                        Text(pattern.title).fontWeight(.medium)
                        Text(pattern.detail).font(.callout)
                            .foregroundStyle(pattern == .googleMaps ? Color.orange : Color.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    Spacer()
                    if let url = URL(string: pattern.documentation) {
                        Link("Guidance", destination: url).font(.caption)
                    }
                    Toggle("Ignore", isOn: Binding(
                        get: { model.settings.ignoredPublicKeys.contains(pattern) },
                        set: { enabled in
                            if enabled { model.settings.ignoredPublicKeys.insert(pattern) }
                            else { model.settings.ignoredPublicKeys.remove(pattern) }
                        }
                    )).toggleStyle(.switch).accessibilityLabel("Ignore " + pattern.title)
                }
            }
            Text("For results saved before this feature, use Check again on the affected project once.")
                .font(.caption).foregroundStyle(.secondary)
        }
    }
}

struct IgnoredEnvPairsCard: View {
    @Environment(AppModel.self) private var model
    @State private var name = ""
    @State private var value = ""

    var body: some View {
        Card(title: "Ignored environment pairs", symbol: "equal.circle") {
            Text("Ignore an exact variable name and value in every project’s env files. Enter the value without surrounding quotes or use Ignore pair in Preview. Only the name and a value fingerprint are saved.")
                .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            HStack {
                TextField("Name (e.g. NGROK_URL)", text: $name)
                SecureField("Exact value", text: $value)
                Button("Ignore everywhere") {
                    model.settings.ignoredEnvPairs.insert(EnvPair(name: name, value: value))
                    name = ""
                    value = ""
                }
                .disabled(value.isEmpty || name.wholeMatch(of: #/[A-Za-z_][A-Za-z0-9_.-]*/#) == nil)
            }.textFieldStyle(.roundedBorder)
            ForEach(model.settings.ignoredEnvPairs.sorted { ($0.name, $0.fingerprint) < ($1.name, $1.fingerprint) }, id: \.self) { pair in
                HStack {
                    Text(verbatim: pair.name).monospaced()
                    Text("Fingerprint \(pair.fingerprint.prefix(12))").font(.caption.monospaced()).foregroundStyle(.secondary)
                    Spacer()
                    Button("Restore") { model.settings.ignoredEnvPairs.remove(pair) }
                }
            }
        }
    }
}
