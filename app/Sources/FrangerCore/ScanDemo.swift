import Foundation

/// Made-up Mac-level results for README and documentation screenshots. Only on when FRANGER_DEMO=1 *and*
/// FRANGER_INVENTORY_HOME points at a synthetic home, so a screenshot run never shows the real Mac's settings,
/// listening programs or launch agents. Everything home-based already follows FRANGER_INVENTORY_HOME.
enum ScanDemo {
    /// Only screenshot builds (scripts/build-app.sh --screenshots) contain demo mode. In every other build the
    /// environment can't swap real audit results for made-up ones.
    static var isOn: Bool {
        #if FRANGER_SCREENSHOTS
        let env = ProcessInfo.processInfo.environment
        return env["FRANGER_DEMO"] == "1" && !(env["FRANGER_INVENTORY_HOME"] ?? "").isEmpty
        #else
        return false
        #endif
    }

    /// The real checks' wording, with demo states: firewall off, stealth mode off, everything else fine.
    static func auditChecks() -> [AuditCheck] {
        SystemAudit.run().map { c in
            let (status, evidence): (CheckStatus, String) = switch c.key {
            case "firewall": (.fail, "Firewall is disabled. (State = 0)")
            case "stealth": (.warning, "Firewall stealth mode is off")
            case "ssh": (.pass, "Remote Login: Off")
            case "screensharing": (.pass, "Screen Sharing is off")
            case "filevault": (.pass, "FileVault is On.")
            case "sip": (.pass, "System Integrity Protection status: enabled.")
            case "gatekeeper": (.pass, "assessments enabled")
            default: (.pass, "On")
            }
            return AuditCheck(key: c.key, title: c.title, status: status, evidence: evidence, why: c.why,
                              recommendation: c.recommendation, severityIfFailing: c.severityIfFailing)
        }
    }

    static let listeners: [ListeningService] = [
        ListeningService(pid: 4102, command: "node", address: "*", port: 3000),
        ListeningService(pid: 811, command: "postgres", address: "127.0.0.1", port: 5432),
        ListeningService(pid: 812, command: "redis-server", address: "*", port: 6379),
        ListeningService(pid: 530, command: "ControlCenter", address: "*", port: 7000),
    ]

    static func launchItems(home: String) -> [LaunchItem] {
        let day: TimeInterval = 86_400
        return [
            LaunchItem(plistPath: home + "/Library/LaunchAgents/com.apple.update.helper.plist", scope: .userAgent,
                       label: "com.apple.update.helper", program: home + "/.local/share/.helper/update", programExists: true,
                       runAtLoad: true, keepAlive: true, modified: Date().addingTimeInterval(-2 * day)),
            LaunchItem(plistPath: home + "/Library/LaunchAgents/homebrew.mxcl.postgresql@17.plist", scope: .userAgent,
                       label: "homebrew.mxcl.postgresql@17", program: "/opt/homebrew/opt/postgresql@17/bin/postgres", programExists: true,
                       runAtLoad: true, keepAlive: true, modified: Date().addingTimeInterval(-90 * day)),
            LaunchItem(plistPath: "/Library/LaunchDaemons/com.docker.vmnetd.plist", scope: .daemon, label: "com.docker.vmnetd",
                       program: "/Library/PrivilegedHelperTools/com.docker.vmnetd", programExists: true, runAtLoad: true,
                       keepAlive: true, modified: Date().addingTimeInterval(-200 * day)),
        ]
    }
}

/// Paths shown with "~" for the home folder. In a screenshot run (FRANGER_DEMO=1 with FRANGER_INVENTORY_HOME), the
/// synthetic home is the one shown as "~", so documentation never shows the real home folder or account name.
public enum HomeDisplay {
    public static var home: String { ScanDemo.isOn ? CredentialInventory.defaultHome : NSHomeDirectory() }

    public static func tilde(_ path: String) -> String {
        // /tmp and /var are links into /private, so the same folder can arrive spelled either way.
        func plain(_ s: String) -> String {
            for prefix in ["/private/tmp/", "/private/var/", "/private/etc/"] where s.hasPrefix(prefix) { return String(s.dropFirst(8)) }
            return s
        }
        let h = plain(home), p = plain(path)
        if p == h { return "~" }
        if p.hasPrefix(h + "/") { return "~" + p.dropFirst(h.count) }
        return path
    }
}
