import Foundation
import FrangerCore

let actionsUsage = "  frangerctl check-actions REPO ...    GitHub Actions workflows: pull request code run with secrets, script injection, unpinned actions, token permissions"

/// frangerctl check-actions REPO ... — exit 3 if anything is high or critical, 1 if medium, 0 otherwise.
func runActionsCommand(_ args: [String]) -> Int32 {
    guard !args.isEmpty, !args.contains(where: { $0.hasPrefix("-") }) else {
        FileHandle.standardError.write(Data("usage:\n\(actionsUsage)\n".utf8))
        return 2
    }
    var status: Int32 = 0
    for repo in args {
        let r = ActionsCheck.check(repo)
        guard r.workflows > 0 || !r.skipped.isEmpty else { print("\(repo): no GitHub Actions workflows\n"); continue }
        print("\(repo): \(r.workflows) workflow(s)" + (r.skipped.isEmpty ? "" : ", couldn't read: " + r.skipped.joined(separator: ", ")))
        if r.items.isEmpty { print("  nothing risky found") }
        for (file, items) in Dictionary(grouping: r.items, by: \.file).sorted(by: { $0.key < $1.key }) {
            print("  \(file)")
            for i in items.sorted(by: { ($0.severity, $1.line) > ($1.severity, $0.line) }) {
                print("    [\(i.severity.label)] line \(i.line): \(i.summary)")
                if let s = i.snippet { print("        \(s)") }
            }
        }
        print("")
        let worst = r.items.map(\.severity).max()
        status = max(status, worst.map { $0 >= .high ? 3 : $0 >= .medium ? 1 : 0 } ?? 0)
    }
    return status
}
