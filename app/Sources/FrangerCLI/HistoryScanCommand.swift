import Foundation
import FrangerCore

let historyScanUsage = "  frangerctl scan-history REPO ...     secrets in a repository's git history, including ones since deleted (git runs sandboxed, no network)"

/// frangerctl scan-history REPO ... — exit 1 if anything was found, 3 if a scan was incomplete, 0 if clean.
func runHistoryScanCommand(_ args: [String]) -> Int32 {
    guard !args.isEmpty, !args.contains(where: { $0.hasPrefix("-") }) else {
        FileHandle.standardError.write(Data("usage:\n\(historyScanUsage)\n".utf8))
        return 2
    }
    guard let tool = SecretScan.locate() else {
        FileHandle.standardError.write(Data("Gitleaks wasn't found. Install it with `brew install gitleaks`, or use the app, which bundles it.\n".utf8))
        return 2
    }
    guard let git = SecretHistoryScan.locateGit() else {
        FileHandle.standardError.write(Data("Apple's git wasn't found. Install the Command Line Tools with `xcode-select --install`.\n".utf8))
        return 2
    }
    var status: Int32 = 0
    for repo in args {
        let name = (repo as NSString).lastPathComponent
        let history = SecretHistoryScan.scan(project: repo, tool: tool, git: git)
        let present = SecretHistoryScan.stillInFiles(history, project: repo, tool: tool)
        let findings = SecretHistoryScan.findings(project: repo, name: name, scan: history, stillPresent: present)
        switch history.state {
        case .incomplete(let why):
            print("\(repo): INCOMPLETE: \(why)")
            status = max(status, 3)
        case .clean, .found:
            let past = findings.filter { $0.rule == "secrets.history" }
            if past.isEmpty {
                let still = history.secrets.count
                print("\(repo): nothing only in history" + (still > 0 ? " (\(still) match(es) are still in the current files: see `frangerctl scan`)" : ""))
            } else {
                print("\(repo): \(past.count) file(s) with secret-like values " + (present == nil ? "in history (couldn't check which are still in the current files)" : "in history that a scan of the current files doesn't find"))
                for f in past { print("  \(f.asset)\n    \(f.evidence)") }
                print("  Treat these as exposed: rotate them. Removing them from history doesn't reach existing clones.")
                status = max(status, 1)
            }
        }
    }
    return status
}
