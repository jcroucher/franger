import Foundation

public struct ScanResult: Sendable {
    public var startedAt = Date()
    public var roots: [String] = [] // resolved folders that were scanned for projects
    public var finishedAt: Date?
    public var auditChecks: [AuditCheck] = []
    public var listeners: [ListeningService] = []
    public var launchItems: [LaunchItem] = []
    public var credentials: [CredentialItem] = []
    public var ssh: SSHInventory.Report?
    public var sshChanges: [SSHWatch.Change] = []   // since the accepted state (filled where history is recorded)
    public var sshChangesSince: Date?
    public var auditSections: [AuditSection] = [] // persistence, privacy permissions, browsers (PLAN §5.4)
    public var projects: [Project] = []
    public var findings: [Finding] = []
    public var secretScanner: SecretScan.Tool?
    public var dependencyScanner: DependencyScan.Tool?
    public var codeScanner: CodePatternScan.Tool?

    public init() {}
}

/// Runs the read-only scan: system audit, network listeners, persistence, credentials, projects and env files.
public enum Scanner {
    /// `registry`: the opt-in registry lookups for new and direct dependencies (PackageRegistry); nil keeps the scan offline.
    public static func run(roots: [String], registry: PackageRegistry? = nil) -> ScanResult {
        var r = ScanResult()
        r.roots = roots.map { ($0 as NSString).resolvingSymlinksInPath }
        let demo = ScanDemo.isOn // screenshots: made-up Mac-level results, never the real Mac's
        r.auditChecks = demo ? ScanDemo.auditChecks() : SystemAudit.run()
        r.listeners = demo ? ScanDemo.listeners : Network.listeners()
        r.launchItems = demo ? ScanDemo.launchItems(home: CredentialInventory.defaultHome) : Persistence.launchItems()
        r.credentials = CredentialInventory.scan(home: CredentialInventory.defaultHome)
        r.ssh = SSHInventory.scan()
        let remoteLogin = r.auditChecks.first { $0.key == "ssh" }.flatMap { $0.status == .unknown ? nil : $0.status == .warning }
        r.auditSections = [StartupAudit.run(remoteLoginOn: remoteLogin), PrivacyPermissions.run(), BrowserExtensions.run()]
        r.projects = ProjectDiscovery.discover(roots: roots)
        r.secretScanner = SecretScan.locate()
        if let tool = r.secretScanner {
            let scans = SecretScan.scan(projects: r.projects.map(\.path), tool: tool)
            for i in r.projects.indices { r.projects[i].codeScan = scans[r.projects[i].path] }
        }
        // Offline: uses the vulnerability data already downloaded, and never downloads it here. Only the opt-in
        // registry lookups use the network.
        r.dependencyScanner = DependencyScan.locate()
        r.auditSections.append(DependencyInventory.check(projects: r.projects.map(\.path), tool: r.dependencyScanner, registry: registry).1)
        r.auditSections.append(RepoOpenCheck.section(projects: r.projects.map(\.path)))
        r.auditSections.append(ActionsCheck.section(projects: r.projects.map(\.path)))
        r.codeScanner = CodePatternScan.locate()
        r.auditSections.append(CodePatternScan.section(projects: r.projects.map(\.path), tool: r.codeScanner))
        r.auditSections.append(Canaries.section())
        let firewallOn: Bool? = r.auditChecks.first { $0.key == "firewall" }.map { $0.status == .pass }
        r.findings = (SystemAudit.findings(from: r.auditChecks)
            + Network.findings(from: r.listeners, firewallOn: firewallOn)
            + Persistence.findings(from: r.launchItems)
            + CredentialInventory.findings(from: r.credentials)
            + (r.ssh.map { SSHInventory.findings(from: $0) } ?? [])
            + r.auditSections.flatMap(\.findings)
            + ProjectDiscovery.findings(from: r.projects)
            + SecretScan.findings(from: r.projects, toolAvailable: r.secretScanner != nil))
            .sorted { ($0.severity, $1.title) > ($1.severity, $0.title) }
        r.finishedAt = Date()
        return r
    }
}
