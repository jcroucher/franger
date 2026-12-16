import Foundation

public enum CheckStatus: String, Sendable, Codable {
    case pass, warning, fail, unknown
}

public struct AuditCheck: Identifiable, Sendable, Codable {
    public var id: String { key }
    public let key: String
    public let title: String
    public let status: CheckStatus
    public let evidence: String
    public let why: String
    public let recommendation: String
    public let severityIfFailing: Severity
}

/// Read-only native checks (PLAN §5.4). Unknown is never reported as safe.
public enum SystemAudit {
    public static func run() -> [AuditCheck] {
        [sip(), fileVault(), gatekeeper(), firewall(), stealthMode(), remoteLogin(), screenSharing(),
         securityUpdates(), macOSUpdates()]
    }

    /// SIP on (true), off (false) or unknown (nil). Run modes depend on it (PLAN §7.1).
    public static func sipEnabled() -> Bool? {
        switch sip().status {
        case .pass: true
        case .fail: false
        default: nil
        }
    }

    static func sip() -> AuditCheck {
        let r = Subprocess.run("/usr/bin/csrutil", ["status"])
        let s: CheckStatus = r.stdout.contains("status: enabled") ? .pass
            : r.stdout.contains("disabled") ? .fail : .unknown
        return AuditCheck(key: "sip", title: "System Integrity Protection", status: s,
                          evidence: firstLine(r), why: "SIP stops even root from modifying system files and protected processes.",
                          recommendation: "Re-enable SIP from macOS Recovery: `csrutil enable`.", severityIfFailing: .critical)
    }

    static func fileVault() -> AuditCheck {
        let r = Subprocess.run("/usr/bin/fdesetup", ["status"])
        let s: CheckStatus = r.stdout.contains("FileVault is On") ? .pass
            : r.stdout.contains("FileVault is Off") ? .fail : .unknown
        return AuditCheck(key: "filevault", title: "FileVault disk encryption", status: s, evidence: firstLine(r),
                          why: "Without FileVault, anyone with physical access to the Mac can read every file, including credentials.",
                          recommendation: "Turn on FileVault in System Settings › Privacy & Security.", severityIfFailing: .high)
    }

    static func gatekeeper() -> AuditCheck {
        let r = Subprocess.run("/usr/sbin/spctl", ["--status"])
        let s: CheckStatus = r.stdout.contains("assessments enabled") ? .pass
            : r.stdout.contains("assessments disabled") ? .fail : .unknown
        return AuditCheck(key: "gatekeeper", title: "Gatekeeper", status: s, evidence: firstLine(r),
                          why: "Gatekeeper checks that downloaded apps are signed and notarised before they first run.",
                          recommendation: "Run `sudo spctl --global-enable`.", severityIfFailing: .high)
    }

    static let socketfilterfw = "/usr/libexec/ApplicationFirewall/socketfilterfw"

    static func firewall() -> AuditCheck {
        let r = Subprocess.run(socketfilterfw, ["--getglobalstate"])
        let s: CheckStatus = r.stdout.contains("enabled") ? .pass : r.stdout.contains("disabled") ? .warning : .unknown
        return AuditCheck(key: "firewall", title: "Application firewall", status: s, evidence: firstLine(r),
                          why: "With the firewall off, any service listening on all interfaces — including development databases — is reachable from the local network.",
                          recommendation: "Turn on the firewall in System Settings › Network › Firewall.", severityIfFailing: .medium)
    }

    static func stealthMode() -> AuditCheck {
        let r = Subprocess.run(socketfilterfw, ["--getstealthmode"])
        let s: CheckStatus = r.stdout.contains(" on") ? .pass : r.stdout.contains(" off") ? .warning : .unknown
        return AuditCheck(key: "stealth", title: "Firewall stealth mode", status: s, evidence: firstLine(r),
                          why: "Stealth mode stops the Mac answering probes such as ping, making it less visible on shared networks.",
                          recommendation: "Enable stealth mode in the firewall options.", severityIfFailing: .low)
    }

    /// `launchctl print-disabled system` lists `"label" => enabled|disabled` (older: true/false = disabled).
    static func launchdServiceEnabled(_ label: String) -> (Bool?, String) {
        let r = Subprocess.run("/bin/launchctl", ["print-disabled", "system"])
        guard let line = r.stdout.split(separator: "\n").first(where: { $0.contains("\"\(label)\"") }) else {
            return (false, "\(label) not listed (default: off)")
        }
        let t = line.trimmingCharacters(in: .whitespaces)
        if t.hasSuffix("enabled") || t.hasSuffix("false") { return (true, t) }
        if t.hasSuffix("disabled") || t.hasSuffix("true") { return (false, t) }
        return (nil, t)
    }

    static func remoteLogin() -> AuditCheck {
        let (on, ev) = launchdServiceEnabled("com.openssh.sshd")
        return AuditCheck(key: "ssh", title: "Remote Login (SSH server)", status: on == nil ? .unknown : on! ? .warning : .pass,
                          evidence: ev, why: "An SSH server accepts logins from the network. Fine if you use it deliberately; otherwise it is attack surface.",
                          recommendation: "If you don't SSH into this Mac, turn off Remote Login in System Settings › General › Sharing.",
                          severityIfFailing: .low)
    }

    static func screenSharing() -> AuditCheck {
        let (on, ev) = launchdServiceEnabled("com.apple.screensharing")
        return AuditCheck(key: "screensharing", title: "Screen Sharing", status: on == nil ? .unknown : on! ? .warning : .pass,
                          evidence: ev, why: "Screen Sharing lets others on the network view and control this Mac.",
                          recommendation: "Turn off Screen Sharing in System Settings › General › Sharing unless you need it.",
                          severityIfFailing: .medium)
    }

    static func softwareUpdatePrefs() -> [String: Any] {
        NSDictionary(contentsOfFile: "/Library/Preferences/com.apple.SoftwareUpdate.plist") as? [String: Any] ?? [:]
    }

    static func securityUpdates() -> AuditCheck {
        let p = softwareUpdatePrefs()
        let critical = p["CriticalUpdateInstall"] as? Bool, config = p["ConfigDataInstall"] as? Bool
        let s: CheckStatus = (critical == false || config == false) ? .fail
            : (critical == true && config == true) ? .pass : .unknown
        return AuditCheck(key: "secupdates", title: "Automatic security responses & system files", status: s,
                          evidence: "CriticalUpdateInstall=\(critical.map(String.init) ?? "unset") ConfigDataInstall=\(config.map(String.init) ?? "unset")",
                          why: "These install XProtect malware definitions and Rapid Security Responses without waiting for a full OS update.",
                          recommendation: "Enable 'Install Security Responses and system files' in System Settings › General › Software Update › Automatic Updates.",
                          severityIfFailing: .high)
    }

    static func macOSUpdates() -> AuditCheck {
        let p = softwareUpdatePrefs()
        let auto = p["AutomaticallyInstallMacOSUpdates"] as? Bool
        let s: CheckStatus = auto == true ? .pass : auto == false ? .warning : .unknown
        return AuditCheck(key: "osupdates", title: "Automatic macOS updates", status: s,
                          evidence: "AutomaticallyInstallMacOSUpdates=\(auto.map(String.init) ?? "unset") · running \(ProcessInfo.processInfo.operatingSystemVersionString)",
                          why: "Most macOS compromises use vulnerabilities that already have patches.",
                          recommendation: "Enable automatic macOS updates, or install updates promptly.", severityIfFailing: .low)
    }

    static func firstLine(_ r: CommandResult) -> String {
        if r.timedOut { return "timed out" }
        let t = (r.stdout.isEmpty ? r.stderr : r.stdout).split(separator: "\n").first.map(String.init) ?? ""
        return t.isEmpty ? "no output (exit \(r.status))" : t
    }

    public static func findings(from checks: [AuditCheck]) -> [Finding] {
        checks.filter { $0.status == .fail || $0.status == .warning }.map { c in
            Finding(rule: "audit.\(c.key)", title: "\(c.title) is not in the recommended state",
                    severity: c.status == .fail ? c.severityIfFailing : min(c.severityIfFailing, .medium),
                    confidence: .confirmed, category: .system, asset: c.title, evidence: c.evidence, why: c.why,
                    recommendation: c.recommendation)
        }
    }
}
