import Foundation
import FrangerCore
import FrangerMonitor

/// Feeds the user's ignored files to the live monitor, and reports every change to what Franger ignores or checks.
/// The last settings it saw are kept beside them (settings-seen.json), so a change made while the monitor wasn't
/// running is reported when it next starts. That record is only as safe as the user's account: a program running as
/// the user could rewrite both files while the monitor is stopped (while it runs, a write to Franger's data folder by
/// anything other than Franger is itself an alert). A missing or damaged record reports the full current list.
final class MonitorSettingsWatch {
    let directory: String
    var seen: ScanSettings
    var lastCheck = Date.distantPast

    init(directory: String) { self.directory = directory; seen = ScanSettings() }

    var seenFile: String { directory + "/settings-seen.json" }

    static func ignores(_ s: ScanSettings) -> MonitorIgnores {
        // Only the folder is resolved (so /tmp matches /private/tmp as events report it); the file's own name is kept,
        // so a symlink at an ignored path can't point the ignore at another file.
        MonitorIgnores(names: s.ignoredFileNames, paths: s.ignoredFiles.map { path in
            let parent = (path as NSString).deletingLastPathComponent
            return PathDisplay.canonical(parent) + "/" + (path as NSString).lastPathComponent
        })
    }

    /// At start: the ignores to use, and the changes since the monitor last ran (none the first time).
    func start() -> (MonitorIgnores, [String]) {
        let now = ScanSettings.load(directory: directory)
        var changes: [String] = []
        if let data = try? Data(contentsOf: URL(fileURLWithPath: seenFile)), let old = try? JSONDecoder().decode(ScanSettings.self, from: data) {
            changes = now.changes(from: old)
            if !changes.isEmpty { changes.insert("Changed while the monitor wasn't running", at: 0) }
        } else {
            // No record to compare with (first run, or it was deleted or damaged, which could be a way to hide a
            // change): report everything that differs from the defaults, so nothing is ignored unseen.
            changes = now.changes(from: ScanSettings())
            if !changes.isEmpty { changes.insert("No record of the settings the monitor last saw, so listing all of them", at: 0) }
        }
        record(now)
        return (Self.ignores(now), changes)
    }

    /// Every few seconds: new ignores and what changed, or nil when nothing did.
    func poll(at date: Date = Date()) -> (MonitorIgnores, [String])? {
        guard date.timeIntervalSince(lastCheck) >= 5 else { return nil }
        lastCheck = date
        let now = ScanSettings.load(directory: directory)
        guard now != seen else { return nil }
        let changes = now.changes(from: seen)
        record(now)
        return (Self.ignores(now), changes)
    }

    func record(_ s: ScanSettings) {
        seen = s
        guard let data = try? JSONEncoder().encode(s) else { return }
        try? data.write(to: URL(fileURLWithPath: seenFile), options: .atomic)
        try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: seenFile)
    }
}
