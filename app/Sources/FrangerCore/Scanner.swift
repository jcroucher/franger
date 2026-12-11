import Foundation

public struct ScanResult: Sendable {
    public var startedAt = Date()
    public var finishedAt: Date?
    public var auditChecks: [AuditCheck] = []
    public var listeners: [ListeningService] = []
    public var launchItems: [LaunchItem] = []
    public var projects: [Project] = []
    public var findings: [Finding] = []

    public init() {}
}

/// Runs the read-only M1 scan: system audit, network listeners, persistence, projects and env files.
public enum Scanner {
    public static func run(roots: [String]) -> ScanResult {
        var r = ScanResult()
        r.auditChecks = SystemAudit.run()
        r.listeners = Network.listeners()
        r.launchItems = Persistence.launchItems()
        r.projects = ProjectDiscovery.discover(roots: roots)
        let firewallOn: Bool? = r.auditChecks.first { $0.key == "firewall" }.map { $0.status == .pass }
        r.findings = (SystemAudit.findings(from: r.auditChecks)
            + Network.findings(from: r.listeners, firewallOn: firewallOn)
            + Persistence.findings(from: r.launchItems)
            + ProjectDiscovery.findings(from: r.projects))
            .sorted { ($0.severity, $1.title) > ($1.severity, $0.title) }
        r.finishedAt = Date()
        return r
    }
}
