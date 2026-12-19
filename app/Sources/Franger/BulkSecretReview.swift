import FrangerCore
import SwiftUI

enum BulkSecretAction: String, CaseIterable, Identifiable {
    case ignore = "Ignore", clean = "Clean", delete = "Delete"
    var id: Self { self }

    var explanation: String {
        switch self {
        case .ignore: "Hide all eligible findings for these files, including future matches. Undo in Settings → Ignored files."
        case .clean: "Clear every plaintext value in these env files, including commented values and ordinary settings. Originals go to Trash."
        case .delete: "Move these entire env files to Trash. This can break projects that depend on them."
        }
    }
}

struct BulkSecretReview: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    let action: BulkSecretAction
    let findings: Set<Finding>
    let completed: () -> Void
    @State private var paths: [String] = []
    @State private var plans: [String: EnvFileActions.Review] = [:]
    @State private var skipped = 0
    @State private var busy = true
    @State private var finished = false
    @State private var problems: [String: String] = [:]

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("\(action.rawValue) · \(paths.count) files").font(.title2.bold())
            if finished {
                Text("\(paths.count - problems.count) completed · \(problems.count) failed")
            } else {
                Text(action.explanation)
                if action != .ignore {
                    Text("Git history stays unchanged. Rotate any exposed secrets.").foregroundStyle(.orange)
                }
            }
            if skipped > 0 {
                Text("\(skipped) rows skipped. Only accessible, unlinked environment files qualify. Clean also requires plaintext values.")
                    .foregroundStyle(.secondary)
            }
            List(paths, id: \.self) { path in
                VStack(alignment: .leading) {
                    Text(verbatim: HomeDisplay.tilde(path)).font(.callout.monospaced()).textSelection(.enabled)
                    if let problem = problems[path] {
                        Text(verbatim: problem).foregroundStyle(.orange)
                    } else if action == .clean, let plan = plans[path] {
                        Text("\(plan.count) plaintext values").foregroundStyle(.secondary)
                    }
                }
            }.frame(height: 280)
            HStack {
                if busy { ProgressView().controlSize(.small) }
                Spacer()
                Button(finished ? "Done" : "Cancel") { dismiss() }.disabled(busy && !plans.isEmpty)
                if !finished {
                    Button(action == .delete ? "Move to Trash" : action.rawValue,
                           role: action == .ignore ? nil : .destructive) { run() }
                        .disabled(busy || paths.isEmpty || model.isScanning || model.checkingLocal)
                }
            }
        }
        .padding(22).frame(width: 580)
        .interactiveDismissDisabled(busy)
        .task {
            let files = Set(findings.compactMap(\.path))
            if action == .ignore {
                paths = files.sorted()
            } else {
                let env = Set((model.result?.projects ?? []).flatMap(\.envFiles).filter { $0.kind == .environment }.map(\.path))
                let cleaning = action == .clean
                plans = await Task.detached {
                    var ready: [String: EnvFileActions.Review] = [:]
                    for path in files.intersection(env) {
                        if let plan = EnvFileActions.Review(path: path), !cleaning || plan.count > 0 { ready[path] = plan }
                    }
                    return ready
                }.value
                paths = plans.keys.sorted()
                skipped = findings.filter { plans[$0.path ?? ""] == nil }.count
            }
            busy = false
        }
    }

    private func run() {
        if action == .ignore {
            var settings = model.settings
            for path in paths { settings.addFile(path) }
            model.settings = settings
            completed()
            dismiss()
            return
        }
        busy = true
        let batch = plans
        let cleaning = action == .clean
        Task {
            let outcomes = await model.editEnvFiles {
                batch.mapValues { $0.perform(cleaning: cleaning) }
            }
            for path in paths {
                switch outcomes[path] {
                case .refused(let reason), .nothingToDo(let reason): problems[path] = reason
                case nil: problems[path] = "Another check started. Try again."
                default: break
                }
            }
            completed()
            finished = true
            busy = false
        }
    }
}
