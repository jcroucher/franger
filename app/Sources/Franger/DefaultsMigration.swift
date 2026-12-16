import Foundation

/// Franger's bundle ID changed from dev.franger.app to com.shincro.franger (Dec 2026), which moves its preferences
/// to a new domain. Copies anything the new domain doesn't have yet, once: project folders, opt-in network settings,
/// and the SSH agent's on/off and lockdown state (a lockdown must survive the rename).
enum DefaultsMigration {
    static let oldDomain = "dev.franger.app"
    static let doneKey = "frangerMigratedFromDevFrangerApp"

    static func run(defaults: UserDefaults = .standard) {
        // Only the installed app: not `swift run` (no bundle ID) or sandboxed and snapshot runs, which must leave the
        // real preferences alone.
        let env = ProcessInfo.processInfo.environment
        guard let id = Bundle.main.bundleIdentifier, id != oldDomain, env["FRANGER_DATA_DIR"] == nil, env["FRANGER_SNAPSHOT_DIR"] == nil,
              !defaults.bool(forKey: doneKey) else { return }
        for (key, value) in defaults.persistentDomain(forName: oldDomain) ?? [:] where defaults.object(forKey: key) == nil {
            defaults.set(value, forKey: key)
        }
        defaults.set(true, forKey: doneKey)
    }
}
