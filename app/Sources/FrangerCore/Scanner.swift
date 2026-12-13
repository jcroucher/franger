import Foundation

public struct ScanResult: Sendable {
    public var startedAt = Date()
    public var roots: [String] = [] // resolved folders that were scanned for projects
    public var finishedAt: Date?
    public var auditChecks: [AuditCheck] = []
    public var listeners: [ListeningService] = []
    public var launchItems: [LaunchItem] = []
    public var credentials: [CredentialItem] = []
    public var projects: [Project] = []
    public var findings: [Finding] = []
    public var secretScanner: SecretScan.Tool?

    public init() {}
}

/// Runs the read-only scan: system audit, network listeners, persistence, credentials, projects and env files.
public enum Scanner {
    public static func run(roots: [String]) -> ScanResult {
        var r = ScanResult()
        r.roots = roots.map { ($0 as NSString).resolvingSymlinksInPath }
        r.auditChecks = SystemAudit.run()
        r.listeners = Network.listeners()
        r.launchItems = Persistence.launchItems()
        r.credentials = CredentialInventory.scan(home: CredentialInventory.defaultHome)
        r.projects = ProjectDiscovery.discover(roots: roots)
        r.secretScanner = SecretScan.locate()
        if let tool = r.secretScanner {
            let scans = SecretScan.scan(projects: r.projects.map(\.path), tool: tool)
            for i in r.projects.indices { r.projects[i].codeScan = scans[r.projects[i].path] }
        }
        let firewallOn: Bool? = r.auditChecks.first { $0.key == "firewall" }.map { $0.status == .pass }
        r.findings = (SystemAudit.findings(from: r.auditChecks)
            + Network.findings(from: r.listeners, firewallOn: firewallOn)
            + Persistence.findings(from: r.launchItems)
            + CredentialInventory.findings(from: r.credentials)
            + ProjectDiscovery.findings(from: r.projects)
            + SecretScan.findings(from: r.projects, toolAvailable: r.secretScanner != nil))
            .sorted { ($0.severity, $1.title) > ($1.severity, $0.title) }
        r.finishedAt = Date()
        return r
    }
}
