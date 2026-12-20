import Foundation

/// Reconcile cached file findings using metadata only. An unavailable scan root or
/// a permission error is not evidence that a file was deleted.
public struct DeletedSecretFiles: Sendable {
    private let paths: Set<String>
    public var isEmpty: Bool { paths.isEmpty }

    private static func filePath(_ f: Finding) -> String? {
        guard f.rule.hasPrefix("secrets.env-") ||
                ["secrets.dotenvx-keys-file", "secrets.code-secret", "secrets.code-committed"].contains(f.rule)
        else { return nil }
        return f.path
    }

    public init(scan: ScanResult) {
        var candidates = Set((scan.findings + scan.ignoredFindings).compactMap(Self.filePath))
        for project in scan.projects {
            candidates.formUnion(project.envFiles.map(\.path))
            if let code = project.codeScan {
                for item in code.secrets + code.ignoredSecrets {
                    candidates.insert(project.path + "/" + item.relativePath)
                }
            }
        }
        let roots = scan.roots.sorted { $0.count > $1.count }
        var available: [String: Bool] = [:]
        paths = candidates.filter { path in
            var info = stat()
            guard lstat(path, &info) != 0, errno == ENOENT || errno == ENOTDIR,
                  let root = roots.first(where: { path.hasPrefix($0 == "/" ? "/" : $0 + "/") }) else { return false }
            if let known = available[root] { return known }
            let reachable = stat(root, &info) == 0 && info.st_mode & S_IFMT == S_IFDIR
            available[root] = reachable
            return reachable
        }
    }

    /// Merge into the latest result so concurrent changes to unrelated sections survive.
    public func apply(to scan: inout ScanResult) {
        func deleted(_ f: Finding) -> Bool { Self.filePath(f).map(paths.contains) == true }
        scan.findings.removeAll(where: deleted)
        scan.ignoredFindings.removeAll(where: deleted)
        scan.ignoredPaths.subtract(paths)
        for i in scan.projects.indices {
            let p = scan.projects[i]
            let files = p.envFiles.filter { !paths.contains($0.path) }
            var code = p.codeScan
            func missing(_ item: CodeSecret) -> Bool { paths.contains(p.path + "/" + item.relativePath) }
            code?.secrets.removeAll(where: missing)
            code?.ignoredSecrets.removeAll(where: missing)
            guard files.count != p.envFiles.count || code != p.codeScan else { continue }
            if var updated = code, updated.secrets.isEmpty, updated.ignoredSecrets.isEmpty,
               !updated.truncated, (updated.scannerState ?? updated.state) == .found {
                updated.state = .clean
                updated.scannerState = .clean
                code = updated
            }
            scan.projects[i] = Project(path: p.path, name: p.name, frameworks: p.frameworks,
                                       isGitRepo: p.isGitRepo, envFiles: files, codeScan: code)
        }
    }
}
