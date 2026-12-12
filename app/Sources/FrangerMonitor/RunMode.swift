import Foundation

/// How Franger is running on this Mac (PLAN §7.1). Decided from what is actually working, not from settings:
/// the native Endpoint Security client has to be running for either of the first two modes.
public enum RunMode: String, Sendable, Codable, CaseIterable {
    /// Signed release with Apple's Endpoint Security entitlement; SIP on.
    case full
    /// Franger's Endpoint Security client running without Apple's entitlement, which macOS only allows with SIP off.
    case developer
    /// No native client: everything that doesn't need Endpoint Security, plus eslogger monitoring started by hand.
    case reduced

    public var title: String {
        switch self {
        case .full: "Full protection"
        case .developer: "Developer mode"
        case .reduced: "Reduced mode"
        }
    }

    public var summary: String {
        switch self {
        case .full:
            "Franger's Endpoint Security extension is running with Apple's approval. Monitoring runs in the background and can block access."
        case .developer:
            "Franger's own Endpoint Security client is running because System Integrity Protection is off. Everything works, but SIP being off makes this Mac easier for malware with admin access to take over. Best on a test Mac or virtual machine."
        case .reduced:
            "Franger's native monitor isn't running. Scanning, encryption and approvals work fully; monitoring uses Apple's eslogger when you start it, and can warn but not block."
        }
    }

    /// Works out the mode from the latest monitor health and the SIP state (nil = unknown).
    public static func evaluate(health: MonitorHealth?, sipEnabled: Bool?, now: Date = Date()) -> RunMode {
        guard let h = health, h.isNative, h.state == .running, !h.isStale(now: now) else { return .reduced }
        return sipEnabled == false ? .developer : .full
    }

    /// What each mode needs, for the "how to get more" text.
    public var requirements: [String] {
        switch self {
        case .full:
            ["The signed Franger release (CCFuse Developer ID) with Apple's Endpoint Security entitlement.",
             "Allow the extension in System Settings › General › Login Items & Extensions, and give it Full Disk Access."]
        case .developer:
            ["A Franger build from source (`scripts/build-app.sh`).",
             "System Integrity Protection turned off from macOS Recovery (`csrutil disable`). Use a test Mac or a virtual machine.",
             "Install franger-es into a root-owned folder once, then start it from a terminal with Full Disk Access (the Live Monitor page shows both commands; docs/run-modes.md)."]
        case .reduced:
            ["Nothing to install. For monitoring: run the eslogger command from a terminal with Full Disk Access, with your admin password."]
        }
    }
}

/// One feature and what it does in each mode. Kept as data so the app, CLI and docs say the same thing.
public struct ModeFeature: Sendable, Identifiable {
    public enum Level: Int, Sendable, Comparable {
        case unavailable, partial, full
        public static func < (a: Self, b: Self) -> Bool { a.rawValue < b.rawValue }
    }
    public struct Support: Sendable {
        public let level: Level
        public let text: String
    }

    public var id: String { name }
    public let name: String
    public let milestone: String?    // not built yet: the milestone that brings it
    let full: Support
    let developer: Support
    let reduced: Support

    public func support(in mode: RunMode) -> Support {
        switch mode {
        case .full: full
        case .developer: developer
        case .reduced: reduced
        }
    }

    static func same(_ name: String, _ text: String, milestone: String? = nil) -> ModeFeature {
        let s = Support(level: .full, text: text)
        return ModeFeature(name: name, milestone: milestone, full: s, developer: s, reduced: s)
    }

    static func native(_ name: String, native: String, reduced: Support, milestone: String? = nil) -> ModeFeature {
        let s = Support(level: .full, text: native)
        return ModeFeature(name: name, milestone: milestone, full: s, developer: s, reduced: reduced)
    }

    public static let all: [ModeFeature] = [
        same("Scans and system audit", "Projects, env files, secrets, system settings"),
        same("Encrypted env files", "Touch ID and YubiKey policies, launcher"),
        same("Credential inventory and safe installs", "Plaintext credentials found; installs sandboxed", milestone: "M4.5"),
        native("Credential monitoring",
               native: "Always on, in the background",
               reduced: .init(level: .partial, text: "eslogger, started by you from Terminal with your admin password")),
        native("Infostealer behaviour (fake password dialogs, Keychain dumping)",
               native: "Blocked, and you're told",
               reduced: .init(level: .partial, text: "Warns after it happens"), milestone: "M4.5 / M6"),
        native("Protected files and folders",
               native: "Encrypted; only apps you approve can open them",
               reduced: .init(level: .partial, text: "Encrypted while locked; any app can read them while unlocked"), milestone: "M7"),
        native("Credential firewall (browser, Keychain, SSH, cloud)",
               native: "Unapproved apps are denied",
               reduced: .init(level: .partial, text: "Warns only, via monitoring"), milestone: "M8"),
    ]
}
