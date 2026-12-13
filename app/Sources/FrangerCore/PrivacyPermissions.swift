import Foundation
import CoreServices
import SQLite3

/// Privacy permission grants from macOS's TCC databases (PLAN §5.4). Reading them needs Full Disk Access;
/// without it the area is reported as unchecked, never as "no grants".
public enum PrivacyPermissions {
    public struct Grant: Sendable, Hashable {
        public let service: String
        public let client: String     // bundle ID, or an absolute path when isPath
        public let isPath: Bool
        public let allowed: Bool
        public let modified: Date?
        public let systemWide: Bool
    }

    /// Services worth reviewing, with plain names.
    public static let services: [String: String] = [
        "kTCCServiceSystemPolicyAllFiles": "Full Disk Access",
        "kTCCServiceAccessibility": "Accessibility",
        "kTCCServiceScreenCapture": "Screen Recording",
        "kTCCServiceListenEvent": "Input Monitoring",
        "kTCCServicePostEvent": "Control the keyboard and mouse",
        "kTCCServiceAppleEvents": "Automation",
        "kTCCServiceDeveloperTool": "Developer Tools",
        "kTCCServiceEndpointSecurityClient": "Endpoint Security",
        "kTCCServiceSystemPolicyDesktopFolder": "Desktop folder",
        "kTCCServiceSystemPolicyDocumentsFolder": "Documents folder",
        "kTCCServiceSystemPolicyDownloadsFolder": "Downloads folder",
    ]

    /// Apps whose permissions pass to everything started inside them, package install scripts included.
    public static let terminals: Set<String> = [
        "com.apple.Terminal", "com.googlecode.iterm2", "dev.warp.Warp-Stable", "com.mitchellh.ghostty", "net.kovidgoyal.kitty",
        "org.alacritty", "io.alacritty", "com.github.wez.wezterm", "co.zeit.hyper", "com.microsoft.VSCode",
        "com.microsoft.VSCodeInsiders", "com.todesktop.230313mzl4w4u92", "com.exafunction.windsurf", "dev.zed.Zed",
        "com.jetbrains.intellij", "com.jetbrains.WebStorm", "com.jetbrains.pycharm", "com.jetbrains.goland",
        "com.jetbrains.rubymine", "com.jetbrains.PhpStorm", "com.sublimetext.4", "com.panic.Nova", "com.anthropic.claudefordesktop",
    ]

    public static let userDatabase = "/Library/Application Support/com.apple.TCC/TCC.db"

    public enum ReadError: Error, Equatable { case unreadable }

    /// Reads grants from one TCC.db. Opened read-only and immutable, so the live database is never locked.
    public static func read(database path: String, systemWide: Bool) -> Result<[Grant], ReadError> {
        // The file itself must not be a link (a parent like /var may be: SQLITE_OPEN_NOFOLLOW would refuse those).
        guard let info = CredentialInventory.lstatInfo(path), info.isRegular else { return .failure(.unreadable) }
        var db: OpaquePointer?
        let uri = "file:" + (path.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? path) + "?mode=ro&immutable=1"
        guard sqlite3_open_v2(uri, &db, SQLITE_OPEN_READONLY | SQLITE_OPEN_URI, nil) == SQLITE_OK, let db else {
            sqlite3_close(db)
            return .failure(.unreadable)
        }
        defer { sqlite3_close(db) }
        var stmt: OpaquePointer?
        let sql = "SELECT service, client, client_type, auth_value, last_modified FROM access"
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let stmt else { return .failure(.unreadable) }
        defer { sqlite3_finalize(stmt) }
        var grants: [Grant] = []
        while sqlite3_step(stmt) == SQLITE_ROW {
            guard let s = sqlite3_column_text(stmt, 0), let c = sqlite3_column_text(stmt, 1) else { continue }
            let modified = sqlite3_column_type(stmt, 4) == SQLITE_NULL ? nil
                : Date(timeIntervalSince1970: TimeInterval(sqlite3_column_int64(stmt, 4)))
            grants.append(Grant(service: String(cString: s), client: String(cString: c), isPath: sqlite3_column_int(stmt, 2) == 1,
                                allowed: sqlite3_column_int(stmt, 3) == 2, modified: modified, systemWide: systemWide))
        }
        return .success(grants)
    }

    public static func run(home: String = CredentialInventory.defaultHome,
                           systemDatabase: String = userDatabase) -> AuditSection {
        let user = read(database: home + userDatabase, systemWide: false)
        let system = read(database: systemDatabase, systemWide: true)
        guard case let .success(userGrants) = user else {
            return AuditSection(key: "tcc", title: "Privacy permissions", symbol: "hand.raised",
                                summary: "Not checked.", entries: [], findings: [],
                                coverage: .unavailable("Reading privacy permissions needs Full Disk Access. Give it to Franger in System Settings › Privacy & Security › Full Disk Access, then scan again."))
        }
        let systemGrants = (try? system.get()) ?? []
        return section(grants: userGrants + systemGrants, systemReadable: (try? system.get()) != nil, home: home)
    }

    static func section(grants all: [Grant], systemReadable: Bool, home: String) -> AuditSection {
        let grants = all.filter { $0.allowed && services[$0.service] != nil }
        var entries: [AuditEntry] = [], findings: [Finding] = []
        let byClient = Dictionary(grouping: grants, by: \.client)
        for (client, list) in byClient.sorted(by: { $0.key < $1.key }) {
            let names = Array(Set(list.compactMap { services[$0.service] })).sorted()
            var flags: [String] = []
            let isTerminal = terminals.contains(client)
            let isApple = client.hasPrefix("com.apple.") && !isTerminal
            if list.first?.isPath == true {
                if isUserWritable(client, home: home) { flags.append("granted to a program in a folder you can write to") }
                if !FileManager.default.fileExists(atPath: client) { flags.append("program no longer exists") }
            }
            if isTerminal && names.contains("Full Disk Access") { flags.append("everything run in it gets Full Disk Access") }
            if isApple && flags.isEmpty { continue } // Apple's own grants are expected
            let newest = list.compactMap(\.modified).max()
            entries.append(AuditEntry(id: "tcc." + client, title: displayName(client),
                                      detail: names.joined(separator: ", ") + (newest.map { " · granted " + $0.formatted(date: .abbreviated, time: .omitted) } ?? ""),
                                      tag: isTerminal ? "Terminal" : list.first?.isPath == true ? "Program" : "App", flags: flags))

            if isTerminal && names.contains("Full Disk Access") {
                findings.append(Finding(rule: "tcc.terminal-full-disk", title: "A terminal has Full Disk Access",
                                        severity: .medium, confidence: .confirmed, category: .system, asset: displayName(client),
                                        evidence: "\(client) has Full Disk Access",
                                        why: "Everything you start in this terminal inherits the permission, including `npm install` and its install scripts. A malicious package could then read Mail, Messages, Safari data and other protected files.",
                                        recommendation: "Remove it in System Settings › Privacy & Security › Full Disk Access unless you need it. Give the permission to the specific tool that needs it instead, and run installs with `frangerctl install`."))
            }
            if list.first?.isPath == true, isUserWritable(client, home: home) {
                findings.append(Finding(rule: "tcc.writable-program", title: "Permission granted to a program anyone running as you can replace",
                                        severity: names.contains("Full Disk Access") || names.contains("Accessibility") ? .high : .medium,
                                        confidence: .likely, category: .system, asset: client,
                                        evidence: names.joined(separator: ", "),
                                        why: "macOS ties some grants to a file path. Malware that overwrites this file inherits the permission.",
                                        recommendation: "Remove the grant in System Settings › Privacy & Security, or move the program to a folder only admins can change."))
            }
        }
        let summary = entries.count == 1 ? "1 app or program with sensitive permissions, apart from Apple's own."
            : "\(entries.count) apps and programs with sensitive permissions, apart from Apple's own."
        return AuditSection(key: "tcc", title: "Privacy permissions", symbol: "hand.raised", summary: summary,
                            entries: entries, findings: findings,
                            coverage: systemReadable ? .complete
                                : .partial("Only your own permissions could be read; system-wide grants need Full Disk Access."))
    }

    static func isUserWritable(_ path: String, home: String) -> Bool {
        path.hasPrefix(home + "/") || ["/tmp/", "/private/tmp/", "/var/tmp/", "/Users/Shared/", "/opt/homebrew/", "/usr/local/"].contains { path.hasPrefix($0) }
    }

    static func displayName(_ client: String) -> String {
        if client.hasPrefix("/") { return (client as NSString).lastPathComponent }
        if let url = NSWorkspaceLookup.appURL(client) {
            return url.deletingPathExtension().lastPathComponent
        }
        return client
    }
}

/// Finds an app by bundle ID through Launch Services, without importing AppKit into the core.
enum NSWorkspaceLookup {
    static func appURL(_ bundleID: String) -> URL? {
        guard let urls = LSCopyApplicationURLsForBundleIdentifier(bundleID as CFString, nil)?.takeRetainedValue() as? [URL] else { return nil }
        return urls.first
    }
}
