import Foundation
import FrangerCore
import FrangerMonitor

let canaryUsage = """
  frangerctl canary list                          decoy credentials Franger planted, and whether each is still in place
  frangerctl canary plant KIND [--at PATH] --yes  plant a decoy (KIND: ssh-key, aws, dotenv); the monitor alerts when anything opens it
  frangerctl canary remove PATH|all --yes         delete decoys that still hold exactly what Franger wrote
"""

/// frangerctl canary … The home folder is FRANGER_INVENTORY_HOME when set (tests), else yours.
func runCanaryCommand(_ args: [String]) -> Int32 {
    func usage() -> Int32 { FileHandle.standardError.write(Data("usage:\n\(canaryUsage)\n".utf8)); return 2 }
    func fail(_ m: String) -> Int32 { FileHandle.standardError.write(Data("frangerctl canary: \(m)\n".utf8)); return 1 }
    let home = CredentialInventory.defaultHome
    let yes = args.contains("--yes")
    let rest = args.filter { $0 != "--yes" }
    switch rest.first {
    case "list" where rest.count == 1:
        let entries = Canaries.load()
        if entries.isEmpty { print("No decoys planted. Plant one with: frangerctl canary plant ssh-key --yes"); return 0 }
        for e in entries {
            print("\(Canaries.status(e).label.padding(toLength: 15, withPad: " ", startingAt: 0)) \(e.kind.title): \(e.path)")
        }
        print("\nThe monitor alerts when any program other than Franger, Spotlight or backup software opens one (`frangerctl monitor`).")
        return entries.contains { Canaries.status($0) != .inPlace } ? 1 : 0
    case "plant":
        guard rest.count == 2 || (rest.count == 4 && rest[2] == "--at"), let kind = Canaries.Kind(rawValue: rest[1]) else { return usage() }
        let path = rest.count == 4 ? rest[3] : nil
        let target = path ?? home + "/" + kind.defaultRelativePath
        // franger-es (running as root) pre-filters with the built-in rules and never reads the decoy list, so a
        // decoy must sit where those rules already look: ~/.ssh, ~/.aws, ~/.kube, any .env file and the like.
        guard RuleSet.defaults(home: PathDisplay.canonical(home), frangerData: nil).isInteresting(PathDisplay.canonical(target)) else {
            return fail("the monitor doesn't look at \(target). Put the decoy in ~/.ssh, ~/.aws, ~/.kube or ~/.azure, or name it .env.")
        }
        guard yes else {
            print("This writes a new file at \(target) holding made-up credentials (it never overwrites anything).\n\(kind.explanation)\nRun again with --yes to plant it.")
            return 2
        }
        do {
            let e = try Canaries.plant(kind, home: home, path: path)
            print("Planted \(e.kind.title.lowercased()) at \(e.path).\nRestart the monitor if it's running, so it watches the new decoy.")
            return 0
        } catch { return fail("\(error)") }
    case "remove" where rest.count == 2:
        let entries = Canaries.load()
        let chosen = rest[1] == "all" ? entries : entries.filter { $0.path == rest[1] }
        guard !chosen.isEmpty else { return fail("no decoy planted at \(rest[1]) (see `frangerctl canary list`)") }
        guard yes else { print("This deletes \(chosen.count) decoy file\(chosen.count == 1 ? "" : "s"). Run again with --yes."); return 2 }
        var status: Int32 = 0
        for e in chosen {
            do {
                switch try Canaries.remove(e) {
                case .removed: print("Removed \(e.path).")
                case .alreadyGone: print("\(e.path) was already gone; forgotten.")
                case .keptChanged: print("\(e.path) has changed since Franger planted it, so it was left in place and forgotten."); status = 1
                }
            } catch { print("\(error)"); status = 1 }
        }
        return status
    default:
        return usage()
    }
}
