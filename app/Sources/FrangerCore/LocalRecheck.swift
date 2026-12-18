import Foundation

/// A finding can belong to a nested project. Match complete path components.
extension ScanResult {
    public func projectRoot(containing path: String) -> String? {
        projects.lazy.map(\.path).filter { path == $0 || path.hasPrefix($0 + "/") }
            .max { $0.count < $1.count }
    }
}

public enum LocalRecheck: Sendable {
    case credentials(String?, [CredentialItem])
    case project(Project, [Finding], Bool)
    case area(String, AuditSection)

    public static func credentials(path: String?, includeHistory: Bool, home: String = CredentialInventory.defaultHome) -> Self {
        .credentials(path, CredentialInventory.scan(home: home, includeHistory: includeHistory, only: path))
    }

    public static func project(root: String, area: String?, previous: ScanResult,
                               registry: PackageRegistry? = nil) throws -> Self {
        guard previous.projects.contains(where: { $0.path == root }),
              (root as NSString).resolvingSymlinksInPath == root,
              (try URL(fileURLWithPath: root).resourceValues(forKeys: [.isDirectoryKey])).isDirectory == true
        else { throw CocoaError(.fileReadNoSuchFile) }
        switch area {
        case "deps":
            let section = DependencyInventory.check(projects: [root], tool: DependencyScan.locate(), inventory: nil,
                                                    registry: registry, previous: previous.dependencyRecord).1
            return .area(root, section)
        case "repo": return .area(root, RepoOpenCheck.section(projects: [root]))
        case "actions": return .area(root, ActionsCheck.section(projects: [root]))
        case "code": return .area(root, CodePatternScan.section(projects: [root], tool: CodePatternScan.locate()))
        case nil:
            var project = ProjectDiscovery.inspect(root)
            let tool = SecretScan.locate()
            if let tool { project.codeScan = SecretScan.scan(projects: [root], tool: tool)[root] }
            let fresh = ProjectDiscovery.findings(from: [project]) + SecretScan.findings(from: [project], toolAvailable: true)
            return .project(project, fresh, tool != nil)
        default: throw CocoaError(.featureUnsupported)
        }
    }

    public func apply(to result: inout ScanResult) {
        let fresh: [Finding]
        let replaced: (Finding) -> Bool
        switch self {
        case let .credentials(path, items):
            result.credentials.removeAll { path == nil || $0.path == path }
            result.credentials += items
            fresh = CredentialInventory.findings(from: items)
            replaced = { $0.rule.hasPrefix("credentials.") && (path == nil || $0.path == path) }
        case let .project(project, findings, checkedCode):
            guard let i = result.projects.firstIndex(where: { $0.path == project.path }) else { return }
            let prior = result.projects[i].codeScan
            result.projects[i] = project
            if !checkedCode { result.projects[i].codeScan = prior }
            let snapshot = result
            replaced = { f in
                guard f.rule.hasPrefix("secrets."), let file = f.path,
                      snapshot.projectRoot(containing: file) == project.path else { return false }
                return checkedCode || f.rule.hasPrefix("secrets.env-") || f.rule == "secrets.dotenvx-keys-file"
            }
            fresh = findings
        case let .area(root, section):
            guard let old = result.auditSections.first(where: { $0.key == section.key }) else { return }
            let snapshot = result
            func belongs(_ path: String) -> Bool { snapshot.projectRoot(containing: path) == root }
            let entries = old.entries.filter { !belongs(String($0.id.dropFirst(section.key.count + 1))) } + section.entries
            let findings = old.findings.filter { !belongs($0.path ?? "") } + section.findings
            let unchecked = old.uncheckedRules.filter { !belongs(String($0.split(separator: "|", maxSplits: 1).last ?? "")) }
            let merged = AuditSection(key: old.key, title: old.title, symbol: old.symbol,
                                      summary: "Rechecked " + HomeDisplay.tilde(root) + ". Other projects retain their previous results.",
                                      entries: entries, findings: findings, coverage: .partial(section.summary),
                                      uncheckedRules: unchecked.union(section.uncheckedRules),
                                      uncheckedEntryPrefixes: old.uncheckedEntryPrefixes + section.uncheckedEntryPrefixes)
            AuditRefresh.section(merged).apply(to: &result)
            return
        }
        let dates = Dictionary((result.findings + result.ignoredFindings).filter(replaced).map { ($0.id, $0.firstSeen) },
                               uniquingKeysWith: min)
        result.findings.removeAll(where: replaced)
        result.ignoredFindings.removeAll(where: replaced)
        result.findings += fresh.map { f in dates[f.id].map(f.withFirstSeen) ?? f }
    }
}
