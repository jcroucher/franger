import Foundation
import FrangerCore

/// frangerctl credentials [--home DIR]   credential inventory of a home folder (PLAN §5.2). Never prints values.
/// frangerctl credentials scrub-history FILE [--yes]   removes history entries holding tokens or passwords.
func runCredentialsCommand(_ args: [String]) -> Int32 {
    if args.first == "scrub-history" { return scrubHistory(Array(args.dropFirst())) }
    var home = CredentialInventory.defaultHome
    if let i = args.firstIndex(of: "--home"), i + 1 < args.count { home = args[i + 1] }
    let items = CredentialInventory.scan(home: home)
    if items.isEmpty { print("No credential files found in \(home)."); return 0 }
    let order: [CredentialItem.State] = [.plaintext, .temporary, .unknown, .helper, .passphrase, .hardware, .clean]
    for state in order {
        let group = items.filter { $0.state == state }
        guard !group.isEmpty else { continue }
        print("\(state.rawValue) (\(group.count))")
        for item in group {
            let sev = state.isExposed ? "[\(item.severity.label)] " : ""
            print("  \(sev)\(item.tool) — \(item.displayPath)\n      \(item.detail)")
        }
    }
    let exposed = items.filter(\.state.isExposed).count
    print("\n\(exposed) of \(items.count) location(s) hold credentials in plain text.")
    return 0
}

func scrubHistory(_ args: [String]) -> Int32 {
    guard let raw = args.first(where: { !$0.hasPrefix("--") }) else {
        print("usage: frangerctl credentials scrub-history FILE [--yes]   (e.g. ~/.zsh_history)"); return 2
    }
    let path = raw.hasPrefix("~/") ? CredentialInventory.defaultHome + raw.dropFirst(1) : raw
    guard HistoryScrub.isHistoryFile(path) else {
        print("Only shell and REPL history files in your home folder: " + CredentialInventory.historyFiles.map { "~/" + $0 }.joined(separator: ", "))
        return 2
    }
    guard let plan = HistoryScrub.plan(path: path) else { print("Couldn't read \(raw) safely (missing, a link, too large or not yours)."); return 1 }
    if let problem = plan.problem { print("Not changed: " + problem); return 1 }
    guard plan.entries > 0 else { print("Nothing to remove: no tokens or passwords recognised in \(raw)."); return 0 }
    print("\(plan.entries) entr\(plan.entries == 1 ? "y holds" : "ies hold") secrets (\(plan.kinds.joined(separator: ", "))), starting on line"
          + (plan.lines.count == 1 ? " " : "s ") + plan.lines.prefix(12).map(String.init).joined(separator: ", ") + (plan.lines.count > 12 ? ", …" : "") + ".")
    guard args.contains("--yes") else {
        print("Run again with --yes to remove them. No copy is kept. Close other terminal windows first: an open shell can write its history back.")
        return 0
    }
    switch HistoryScrub.remove(path: path) {
    case .removed(let n):
        print("Removed \(n) entr\(n == 1 ? "y" : "ies"). Rotate those credentials too: anything that read the file earlier may have them.")
        return 0
    case .nothingToRemove: print("Nothing to remove."); return 0
    case .refused(let why): print("Not changed: " + why); return 1
    }
}
