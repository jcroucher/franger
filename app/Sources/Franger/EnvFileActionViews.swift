import AppKit
import FrangerCore
import SwiftUI

/// Preview, clean and delete for an env file finding. Shown only for an env file the last scan found in a project.
struct EnvFileActionsBar: View {
    @Environment(AppModel.self) private var model
    let path: String

    @State private var previewing = false
    @State private var confirmClean: Int?        // plaintext values the clean would remove
    @State private var confirmTrash = false
    @State private var showUntrack = false
    @State private var outcome: EnvFileActions.Outcome?
    @State private var working = false

    var located: (project: Project, file: EnvFile)? {
        for p in model.result?.projects ?? [] { if let f = p.envFiles.first(where: { $0.path == path }) { return (p, f) } }
        return nil
    }

    var body: some View {
        if let (project, file) = located {
            VStack(alignment: .leading, spacing: 8) {
                HStack(spacing: 10) {
                    Button("Preview") { previewing = true }
                        .help("Lists the file's names and what kind of value each has. Values are never shown.")
                    if file.kind == .environment {
                        Menu("Clean") {
                            Button("Remove the Plaintext Values…") { prepareClean() }
                            if file.ignoredByGitignore != true {
                                Button("Add to .gitignore") { run { EnvFileActions.addToGitignore(relativePath: file.relativePath, projectRoot: project.path) } }
                            }
                            if file.trackedInGit == true {
                                Button("Stop Tracking in Git…") { showUntrack = true }
                            }
                        }
                        .fixedSize()
                        Button("Move to Trash…", role: .destructive) { confirmTrash = true }
                    }
                    if working { ProgressView().controlSize(.small) }
                }
                .disabled(working || outcome == .trashed || model.isScanning || model.checkingLocal)
                if let outcome { OutcomeText(outcome: outcome, tracked: file.trackedInGit == true) }
            }
            .sheet(isPresented: $previewing) { EnvPreviewSheet(path: path, displayName: "\(project.name)/\(file.relativePath)") }
            .confirmationDialog("Remove \(confirmClean ?? 0) plaintext value\(confirmClean == 1 ? "" : "s") from \(file.relativePath)?",
                                isPresented: Binding(get: { confirmClean != nil }, set: { if !$0 { confirmClean = nil } })) {
                Button("Remove Values", role: .destructive) { run { EnvFileActions.clean(path: path) } }
            } message: {
                Text("Each becomes NAME= with no value; names, encrypted values and placeholders stay. The original goes to the Trash, so you can still copy the values from it into a password manager or encrypt them. Empty the Trash afterwards. Whatever uses this file will need the values from somewhere else.")
            }
            .confirmationDialog("Move \(file.relativePath) to the Trash?", isPresented: $confirmTrash) {
                Button("Move to Trash", role: .destructive) { run { EnvFileActions.trash(path: path) } }
            } message: {
                Text(file.trackedInGit == true
                     ? "It stays in git's history and in every clone: commit the deletion, and rotate every secret in it. The values stay in the Trash until it's emptied."
                     : "The values stay in the Trash until it's emptied.")
            }
            .alert("Stop tracking this file in Git?", isPresented: $showUntrack) {
                Button("Cancel", role: .cancel) {}
                Button("Stop Tracking", role: .destructive) {
                    let relative = file.relativePath
                    let root = project.path
                    run { EnvFileActions.untrack(relativePath: relative, projectRoot: root) }
                }
            } message: {
                Text(verbatim: HomeDisplay.tilde(path) + "\n\nFranger will stage removal from Git and keep the local file. Review and commit the change yourself. Earlier commits still contain the file.")
            }
        }
    }

    func prepareClean() {
        let p = path
        working = true
        Task {
            let n = await Task.detached { EnvFileActions.plaintextCount(path: p) }.value
            working = false
            switch n {
            case nil: outcome = .refused("The file couldn't be read safely: it's missing, a link, larger than 1 MB, or not yours.")
            case 0?: outcome = .nothingToDo("There are no plaintext values left in this file.")
            case let n?: confirmClean = n
            }
        }
    }

    func run(_ action: @escaping @Sendable () -> EnvFileActions.Outcome) {
        working = true
        Task {
            let file = path
            let results = await model.editEnvFiles { [file: action()] }
            working = false
            outcome = results[file] ?? .refused("Another check started. Try again.")
            if outcome == .addedToGitignore, let root = model.result?.projectRoot(containing: file) {
                model.recheckLocal(project: root)
            }
        }
    }
}

private struct OutcomeText: View {
    let outcome: EnvFileActions.Outcome
    let tracked: Bool
    var body: some View {
        switch outcome {
        case .cleaned(let n):
            Label("Removed \(n) value\(n == 1 ? "" : "s"). The original is in the Trash." + (tracked ? " Commit the change and rotate the secrets: they're still in git's history." : ""),
                  systemImage: "checkmark.circle").foregroundStyle(.green)
        case .trashed:
            Label("Moved to the Trash." + (tracked ? " Commit the deletion and rotate the secrets: they're still in git's history." : ""),
                  systemImage: "checkmark.circle").foregroundStyle(.green)
        case .untracked:
            Label("Removal staged. The file is still on disk. Check .gitignore, commit the change and rotate exposed secrets.", systemImage: "checkmark.circle").foregroundStyle(.green)
        case .addedToGitignore:
            Label("Added to .gitignore." + (tracked ? " Git still tracks it until you stop tracking it (Clean menu)." : ""),
                  systemImage: "checkmark.circle").foregroundStyle(.green)
        case .nothingToDo(let why): Text(verbatim: why).foregroundStyle(.secondary)
        case .refused(let why): Text(verbatim: "Not changed: " + why).foregroundStyle(.orange)
        }
    }
}

/// The file's shape: names and value kinds, line by line. Comments and unrecognised lines are hidden too.
struct EnvPreviewSheet: View {
    let path: String
    let displayName: String
    @Environment(\.dismiss) private var dismiss
    @Environment(AppModel.self) private var model
    @State private var lines: Result<[EnvFileActions.Line], EnvFileActions.RefusedError>?

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(verbatim: displayName).font(.title3.weight(.semibold))
            Text("Values are never shown. Open the file in TextEdit to see them.").font(.callout).foregroundStyle(.secondary)
            switch lines {
            case nil: ProgressView().frame(maxWidth: .infinity, minHeight: 200)
            case .failure(let e)?: Text(verbatim: e.message).foregroundStyle(.orange).frame(minHeight: 120)
            case .success(let lines)?:
                Table(lines) {
                    TableColumn("Line") { l in
                        Text(verbatim: l.first == l.last ? "\(l.first)" : "\(l.first)–\(l.last)").monospacedDigit().foregroundStyle(.secondary)
                    }.width(56)
                    TableColumn("Name") { l in
                        switch l.kind {
                        case .variable(let name, _, let commented):
                            Text(verbatim: (commented ? "# " : "") + name).font(.body.monospaced())
                                .foregroundStyle(commented ? .secondary : .primary)
                        case .comment: Text("comment").italic().foregroundStyle(.tertiary)
                        case .unrecognised: Text("not a NAME=value line").italic().foregroundStyle(.tertiary)
                        case .blank: Text("")
                        }
                    }
                    TableColumn("Value") { l in
                        if case .variable(_, let value, _) = l.kind {
                            HStack(spacing: 6) {
                                Text(verbatim: value.description).foregroundStyle(value.isPlaintext ? .orange : .secondary)
                                if l.likelySecret { Tag(text: "credential-like name") }
                            }
                        }
                    }
                    TableColumn("All projects") { line in
                        if let pair = line.pair {
                            let ignored = model.settings.ignoredEnvPairs.contains(pair)
                            Button(ignored ? "Restore pair" : "Ignore pair") {
                                if ignored { model.settings.ignoredEnvPairs.remove(pair) }
                                else { model.settings.ignoredEnvPairs.insert(pair) }
                            }
                            .buttonStyle(.borderless)
                            .help("Match this exact name and value in every project. Manage pairs in Settings.")
                        }
                    }.width(106)
                }
                .frame(minHeight: 280)
            }
            HStack {
                // Always TextEdit, never the file's default app: names like `.env.command` count as env files, and
                // the default app for those would run them.
                Button("Open in TextEdit") {
                    if let editor = NSWorkspace.shared.urlForApplication(withBundleIdentifier: "com.apple.TextEdit") {
                        NSWorkspace.shared.open([URL(fileURLWithPath: path)], withApplicationAt: editor,
                                                configuration: NSWorkspace.OpenConfiguration())
                    }
                }
                .help("Opens the file, values included, in TextEdit.")
                Spacer()
                Button("Done") { dismiss() }.keyboardShortcut(.defaultAction)
            }
        }
        .padding(20)
        .frame(width: 720, height: 460)
        .task {
            let p = path
            lines = await Task.detached { EnvFileActions.preview(path: p) }.value
        }
    }
}
