import Foundation
import FrangerCore

let repoCheckUsage = "  frangerctl check-repo FOLDER ...   before you open a downloaded repo: what in it runs code on open, on git use or on install (runs nothing)"

/// frangerctl check-repo FOLDER ... — exit 3 if any folder says hold up, 1 if something needs a look, 0 otherwise.
func runRepoCheckCommand(_ args: [String]) -> Int32 {
    guard !args.isEmpty, !args.contains(where: { $0.hasPrefix("-") }) else {
        FileHandle.standardError.write(Data("usage:\n\(repoCheckUsage)\n".utf8))
        return 2
    }
    var status: Int32 = 0
    for folder in args {
        var isDir: ObjCBool = false
        guard FileManager.default.fileExists(atPath: folder, isDirectory: &isDir), isDir.boolValue else {
            FileHandle.standardError.write(Data("not a folder: \(folder)\n".utf8))
            status = max(status, 2)
            continue
        }
        let r = RepoOpenCheck.check(folder)
        print("\(r.root): \(r.verdict.uppercased())" + (r.truncated ? " (folder too large to check completely)" : ""))
        for trigger in RepoOpenCheck.Trigger.allCases {
            let items = r.items.filter { $0.trigger == trigger }
            guard !items.isEmpty else { continue }
            print("  \(trigger.rawValue):")
            for i in items {
                print("    [\(i.severity.label)] \(i.location): \(i.summary)")
                if let s = i.snippet { print("        \(s)") }
            }
        }
        print("")
        status = max(status, r.holdUp ? 3 : r.needsReview ? 1 : 0)
    }
    return status
}
