import Foundation

public struct LaunchItem: Identifiable, Sendable, Hashable, Codable {
    public enum Scope: String, Sendable, Codable { case userAgent = "User agent", systemAgent = "System agent", daemon = "System daemon" }
    public var id: String { plistPath }
    public let plistPath: String
    public let scope: Scope
    public let label: String
    public let program: String?
    public let programExists: Bool
    public let runAtLoad: Bool
    public let keepAlive: Bool
    public let modified: Date?

    /// Heuristics for locations malware favours; not proof of anything.
    public var suspiciousReasons: [String] {
        var r: [String] = []
        guard let program else { return ["no program specified"] }
        if !programExists { r.append("program does not exist") }
        for prefix in ["/tmp/", "/private/tmp/", "/var/tmp/", "/Users/Shared/"] where program.hasPrefix(prefix) {
            r.append("runs from \(prefix)")
        }
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        let devToolDirs = [".local", ".cargo", ".rustup", ".nvm", ".asdf", ".rbenv", ".pyenv", ".bun", ".deno", ".volta",
                           ".orbstack", ".docker", ".sdkman", ".jenv", ".goenv", ".nodenv", ".linuxbrew"]
        let isDevTool = devToolDirs.contains { program.hasPrefix(home + "/" + $0 + "/") }
        if !isDevTool, program.split(separator: "/").contains(where: { $0.hasPrefix(".") && $0 != "." && $0 != ".." }) {
            r.append("runs from a hidden directory")
        }
        if ["/bin/sh", "/bin/bash", "/bin/zsh", "/usr/bin/python3", "/usr/bin/osascript", "/usr/bin/curl"].contains(program) {
            r.append("runs an interpreter or downloader directly")
        }
        return r
    }
}

/// Inventory of launchd persistence locations (PLAN §5.4). Read-only.
public enum Persistence {
    public static func launchItems() -> [LaunchItem] {
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        let dirs: [(String, LaunchItem.Scope)] = [
            (home + "/Library/LaunchAgents", .userAgent),
            ("/Library/LaunchAgents", .systemAgent),
            ("/Library/LaunchDaemons", .daemon),
        ]
        var items: [LaunchItem] = []
        let fm = FileManager.default
        for (dir, scope) in dirs {
            guard let names = try? fm.contentsOfDirectory(atPath: dir) else { continue }
            for name in names where name.hasSuffix(".plist") {
                let path = dir + "/" + name
                let plist = NSDictionary(contentsOfFile: path) as? [String: Any] ?? [:]
                let args = plist["ProgramArguments"] as? [String]
                let program = (plist["Program"] as? String) ?? args?.first
                var keepAlive = false
                if let k = plist["KeepAlive"] as? Bool { keepAlive = k } else if plist["KeepAlive"] is [String: Any] { keepAlive = true }
                items.append(LaunchItem(
                    plistPath: path, scope: scope, label: plist["Label"] as? String ?? name,
                    program: program, programExists: program.map { fm.fileExists(atPath: $0) } ?? false,
                    runAtLoad: plist["RunAtLoad"] as? Bool ?? false, keepAlive: keepAlive,
                    modified: (try? fm.attributesOfItem(atPath: path))?[.modificationDate] as? Date))
            }
        }
        return items.sorted { $0.label.localizedCaseInsensitiveCompare($1.label) == .orderedAscending }
    }

    public static func findings(from items: [LaunchItem]) -> [Finding] {
        items.compactMap { item in
            let reasons = item.suspiciousReasons
            guard !reasons.isEmpty else { return nil }
            let onlyMissing = reasons == ["program does not exist"]
            return Finding(
                rule: onlyMissing ? "persistence.orphaned" : "persistence.unusual-location",
                title: onlyMissing ? "Launch item points to a missing program" : "Launch item runs from an unusual location",
                severity: onlyMissing ? .low : .medium, confidence: .possible, category: .persistence,
                // The label plus where it is: the same label can be installed in more than one folder (Google's
                // updater is in both the user's and the system's LaunchAgents), and the finding id comes from the asset.
                asset: "\(item.label) (\(item.scope.rawValue))", evidence: "\(item.scope.rawValue) \(item.plistPath) → \(item.program ?? "–"): \(reasons.joined(separator: ", "))",
                why: onlyMissing ? "Leftovers from uninstalled apps are harmless but clutter; a missing target could later be replaced."
                    : "Malware commonly persists through launch agents that run scripts from temporary or hidden locations.",
                recommendation: onlyMissing ? "Remove the plist if you no longer use the app." : "Check what installed this item. Remove it if you don't recognise it.", path: item.plistPath)
        }
    }
}
