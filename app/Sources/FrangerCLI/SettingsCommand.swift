import Foundation
import FrangerCore

let settingsUsage = """
  frangerctl settings                        show checks and ignored files
  frangerctl settings check NAME on|off      turn a check on or off (names: \(ScanSettings.Check.allCases.map(\.rawValue).joined(separator: ", ")))
  frangerctl settings ignore NAME            ignore files with this name in every project (e.g. .env.test, *.e2e.env)
  frangerctl settings ignore --file PATH     ignore one file
  frangerctl settings unignore NAME|PATH     stop ignoring it
"""

/// Reads and changes the settings the app uses (settings.json in Franger's data folder; FRANGER_DATA_DIR overrides it).
func runSettingsCommand(_ args: [String]) -> Int32 {
    var s = ScanSettings.load()
    func save() -> Int32 {
        do { try s.save(); return 0 } catch { print("Couldn't save the settings: \(error)"); return 1 }
    }
    switch args.first {
    case nil:
        print("Checks")
        for c in ScanSettings.Check.allCases { print("  \(s.isOn(c) ? "on " : "off") \(c.rawValue) — \(c.title)") }
        print("\nIgnored file names" + (s.ignoredFileNames.isEmpty ? ": none" : ""))
        for p in s.ignoredFileNames { print("  \(p)") }
        print("\nIgnored files" + (s.ignoredFiles.isEmpty ? ": none" : ""))
        for f in s.ignoredFiles { print("  \(CredentialInventory.tildePath(f))") }
        return 0
    case "check":
        guard args.count == 3, let c = ScanSettings.Check(rawValue: args[1]), ["on", "off"].contains(args[2]) else {
            print(settingsUsage); return 2
        }
        if args[2] == "on" { s.disabledChecks.remove(c) } else { s.disabledChecks.insert(c) }
        return save()
    case "ignore":
        if args.count == 3, args[1] == "--file" {
            let path = (NSString(string: args[2]).expandingTildeInPath as NSString).standardizingPath
            let full = path.hasPrefix("/") ? path : FileManager.default.currentDirectoryPath + "/" + path
            s.addFile((full as NSString).standardizingPath)
            return save()
        }
        guard args.count == 2 else { print(settingsUsage); return 2 }
        if let problem = ScanSettings.problem(withPattern: args[1]) { print(problem); return 2 }
        s.addPattern(args[1])
        return save()
    case "unignore":
        guard args.count == 2 else { print(settingsUsage); return 2 }
        let path = (NSString(string: args[1]).expandingTildeInPath as NSString).standardizingPath
        let before = s.ignoredFileNames.count + s.ignoredFiles.count
        s.ignoredFileNames.removeAll { $0 == args[1] }
        s.ignoredFiles.removeAll { $0 == path }
        if s.ignoredFileNames.count + s.ignoredFiles.count == before { print("Not ignored: \(args[1])"); return 1 }
        return save()
    default:
        print(settingsUsage); return 2
    }
}
