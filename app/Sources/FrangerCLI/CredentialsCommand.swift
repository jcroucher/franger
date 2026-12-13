import Foundation
import FrangerCore

/// frangerctl credentials [--home DIR]   credential inventory of a home folder (PLAN §5.2). Never prints values.
func runCredentialsCommand(_ args: [String]) -> Int32 {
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
