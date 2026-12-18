import Foundation

public struct ScanResult: Sendable, Codable {
    public var startedAt = Date()
    public var roots: [String] = [] // resolved folders that were scanned for projects
    public var finishedAt: Date?

    /// Relaunching alone does not invalidate a completed scan, even after an app update.
    public func canResume(for folders: [String]) -> Bool {
        finishedAt != nil && Set(roots) == Set(folders.map { ($0 as NSString).resolvingSymlinksInPath })
    }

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
    /// Findings the user's settings hide (an ignored file, or a check turned off), kept so a settings change can
    /// bring them back without a new scan.
    public var ignoredFindings: [Finding] = []
    /// Sections of checks turned off since the scan ran.
    public var hiddenSections: [AuditSection] = []
    /// Rules of checks that are off: their earlier findings aren't resolved, just no longer followed.
    public var turnedOffRulePrefixes: [String] = []
    /// Section keys of checks that are off (whether or not they ran).
    public var turnedOffSectionKinds: Set<String> {
        Set(ScanSettings.Check.allCases.compactMap { c in
            c.sectionKey.flatMap { key in turnedOffRulePrefixes.contains(key + ".") ? key : nil }
        })
    }
    /// Files the settings ignore (from this scan's findings).
    public var ignoredPaths: Set<String> = []
    /// Whether shell history was read this scan.
    public var checkedShellHistory = true
    public var secretScanner: SecretScan.Tool?
    public var dependencyScanner: DependencyScan.Tool?
    public var codeScanner: CodePatternScan.Tool?
    /// The dependency changes this scan found, so a later re-check can keep showing them.
    public var dependencyRecord: DependencyInventory.Record?

    public init() {}
}

/// Where a running scan is, for the app to show while it waits: the step, how far through it, and the projects
/// found so far (shown before their checks finish).
public struct ScanProgress: Sendable {
    public var step: String
    public var detail: String?
    public var fraction: Double          // 0...1 across the whole scan
    public var projects: [Project]?      // nil until discovery has found some
    public var sequence: Int             // increasing: updates can arrive out of order

    public init(step: String, detail: String? = nil, fraction: Double, projects: [Project]? = nil, sequence: Int) {
        self.step = step; self.detail = detail; self.fraction = fraction; self.projects = projects; self.sequence = sequence
    }
}

/// Runs the read-only scan: system audit, network listeners, persistence, credentials, projects and env files.
public enum Scanner {
    /// Steps in order, for the progress fraction. Project steps advance within their share as projects finish.
    static let steps = ["Checking security settings", "Checking network services", "Checking startup items", "Looking for stored credentials",
                        "Checking SSH keys", "Checking permissions, extensions, git, network and agent settings", "Finding projects", "Looking for secrets in projects",
                        "Checking dependencies", "Checking what runs when projects open", "Checking GitHub Actions",
                        "Checking code patterns", "Checking decoy credentials"]

    final class Reporter: @unchecked Sendable {
        let send: @Sendable (ScanProgress) -> Void
        let lock = NSLock()
        var sequence = 0
        var projects: [Project]?
        init(_ send: @escaping @Sendable (ScanProgress) -> Void) { self.send = send }
        func step(_ name: String, within: Double = 0, detail: String? = nil, projects found: [Project]? = nil) {
            lock.lock()
            if let found { projects = found }
            sequence += 1
            let index = Double(Scanner.steps.firstIndex(of: name) ?? 0)
            let p = ScanProgress(step: name, detail: detail, fraction: min(1, (index + min(max(within, 0), 1)) / Double(Scanner.steps.count)),
                                 projects: projects, sequence: sequence)
            lock.unlock()
            send(p)
        }
    }

    /// `registry`: the opt-in registry lookups for new and direct dependencies (PackageRegistry); nil keeps the scan offline.
    /// `progress` is called from the scanning thread (and, during the secret scan, from its worker threads).
    /// `settings`: checks turned off don't run; ignored files are left out of findings (ScanSettings.apply).
    public static func run(roots: [String], registry: PackageRegistry? = nil, settings: ScanSettings = ScanSettings(),
                           additionalKeyPaths: [String] = [], progress: @escaping @Sendable (ScanProgress) -> Void = { _ in }) -> ScanResult {
        let report = Reporter(progress)
        var r = ScanResult()
        r.roots = roots.map { ($0 as NSString).resolvingSymlinksInPath }
        let demo = ScanDemo.isOn // screenshots: made-up Mac-level results, never the real Mac's
        report.step(steps[0])
        r.auditChecks = demo ? ScanDemo.auditChecks() : SystemAudit.run()
        report.step(steps[1])
        r.listeners = demo ? ScanDemo.listeners : Network.listeners()
        report.step(steps[2])
        r.launchItems = demo ? ScanDemo.launchItems(home: CredentialInventory.defaultHome) : Persistence.launchItems()
        report.step(steps[3])
        r.checkedShellHistory = settings.isOn(.shellHistory)
        r.credentials = CredentialInventory.scan(home: CredentialInventory.defaultHome, includeHistory: r.checkedShellHistory)
        report.step(steps[4])
        r.ssh = SSHInventory.scan(additionalKeyPaths: additionalKeyPaths)
        report.step(steps[5])
        let remoteLogin = r.auditChecks.first { $0.key == "ssh" }.flatMap { $0.status == .unknown ? nil : $0.status == .warning }
        r.auditSections = [StartupAudit.run(remoteLoginOn: remoteLogin), PrivacyPermissions.run()]
        if settings.isOn(.browserExtensions) { r.auditSections.append(BrowserExtensions.run()) }
        if settings.isOn(.gitSettings) { r.auditSections.append(GitConfigAudit.run()) }
        if settings.isOn(.networkTrust) { r.auditSections.append(NetworkAdminAudit.run()) }
        if settings.isOn(.agentSettings) { r.auditSections.append(AgentConfigAudit.run()) }
        report.step(steps[6])
        r.projects = ProjectDiscovery.discover(roots: roots) { found in
            report.step(steps[6], detail: "\(found.count) found so far", projects: found)
        }
        let paths = r.projects.map(\.path)
        let total = paths.count
        @Sendable func ofTotal(_ done: Int) -> String { "\(done) of \(CredentialInventory.plural(total, "project"))" }
        report.step(steps[7], detail: ofTotal(0), projects: r.projects)
        r.secretScanner = SecretScan.locate()
        if let tool = r.secretScanner {
            let scans = SecretScan.scan(projects: paths, tool: tool) { done in
                report.step(steps[7], within: Double(done) / Double(max(total, 1)), detail: ofTotal(done))
            }
            for i in r.projects.indices { r.projects[i].codeScan = scans[r.projects[i].path] }
        }
        // Offline: uses the vulnerability data already downloaded, and never downloads it here. Only the opt-in
        // registry lookups use the network.
        report.step(steps[8], detail: registry == nil ? nil : "including registry checks", projects: r.projects)
        r.dependencyScanner = DependencyScan.locate()
        let deps = DependencyInventory.check(projects: paths, tool: r.dependencyScanner, registry: registry)
        r.auditSections.append(deps.1)
        r.dependencyRecord = deps.2
        report.step(steps[9])
        r.auditSections.append(RepoOpenCheck.section(projects: paths))
        report.step(steps[10])
        if settings.isOn(.githubActions) { r.auditSections.append(ActionsCheck.section(projects: paths)) }
        if settings.isOn(.codePatterns) {
            r.codeScanner = CodePatternScan.locate()
            report.step(steps[11], detail: r.codeScanner == nil ? nil : ofTotal(0))
            r.auditSections.append(CodePatternScan.section(projects: paths, tool: r.codeScanner) { done in
                report.step(steps[11], within: Double(done) / Double(max(total, 1)),
                            detail: ofTotal(done) + (done < total ? ": " + (paths[done] as NSString).lastPathComponent : ""))
            })
        }
        report.step(steps[12])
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
        settings.apply(to: &r)
        r.finishedAt = Date()
        return r
    }
}

/// A partial check replaces only the data it collected. It never advances the full scan date.
public enum AuditRefresh: Sendable {
    case section(AuditSection)
    case system([AuditCheck], [ListeningService], [LaunchItem])

    public static func run(_ key: String, previous: ScanResult) -> Self? {
        switch key {
        case "system":
            let demo = ScanDemo.isOn
            return .system(demo ? ScanDemo.auditChecks() : SystemAudit.run(),
                           demo ? ScanDemo.listeners : Network.listeners(),
                           demo ? ScanDemo.launchItems(home: CredentialInventory.defaultHome) : Persistence.launchItems())
        case "startup":
            let remote = previous.auditChecks.first { $0.key == "ssh" }.flatMap { $0.status == .unknown ? nil : $0.status == .warning }
            return .section(StartupAudit.run(remoteLoginOn: remote))
        case "tcc": return .section(PrivacyPermissions.run())
        case "browser": return .section(BrowserExtensions.run())
        case "gitconfig": return .section(GitConfigAudit.run())
        case "netadmin": return .section(NetworkAdminAudit.run())
        case "agents": return .section(AgentConfigAudit.run())
        case "canaries": return .section(Canaries.section())
        case "repo": return .section(RepoOpenCheck.section(projects: previous.projects.map(\.path)))
        case "actions": return .section(ActionsCheck.section(projects: previous.projects.map(\.path)))
        case "code": return .section(CodePatternScan.section(projects: previous.projects.map(\.path), tool: CodePatternScan.locate()))
        default: return nil
        }
    }

    public func apply(to result: inout ScanResult) {
        let fresh: [Finding]
        let replaced: (Finding) -> Bool
        switch self {
        case let .section(section):
            guard let i = result.auditSections.firstIndex(where: { $0.key == section.key }) else { return }
            let old = Set(result.auditSections[i].findings.map(\.id))
            result.auditSections[i] = section
            fresh = section.findings
            replaced = { old.contains($0.id) }
        case let .system(checks, listeners, items):
            result.auditChecks = checks
            result.listeners = listeners
            result.launchItems = items
            let firewall = checks.first { $0.key == "firewall" }.map { $0.status == .pass }
            fresh = SystemAudit.findings(from: checks) + Network.findings(from: listeners, firewallOn: firewall)
                + Persistence.findings(from: items)
            replaced = { $0.rule.hasPrefix("audit.") || $0.rule.hasPrefix("network.") || $0.rule.hasPrefix("persistence.") }
        }
        let prior = (result.findings + result.ignoredFindings).filter(replaced)
        let dates = Dictionary(prior.map { ($0.id, $0.firstSeen) }, uniquingKeysWith: min)
        result.findings.removeAll(where: replaced)
        result.ignoredFindings.removeAll(where: replaced)
        result.findings += fresh.map { f in dates[f.id].map(f.withFirstSeen) ?? f }
    }
}
