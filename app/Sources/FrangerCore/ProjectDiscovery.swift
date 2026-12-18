import Foundation

public struct Project: Identifiable, Sendable, Hashable, Codable {
    public var id: String { path }
    public let path: String
    public let name: String
    public let frameworks: [String]
    public let isGitRepo: Bool
    public let envFiles: [EnvFile]
    public var codeScan: CodeScan? = nil // nil: Gitleaks not available

    public var plaintextEnvFiles: [EnvFile] { envFiles.filter { !$0.ignored && ($0.protection == .plaintext || $0.protection == .partial) } }
    public var isProtected: Bool {
        let real = envFiles.filter { !$0.ignored && $0.kind == .environment && $0.protection != .empty }
        return !real.isEmpty && real.allSatisfy { $0.protection == .encrypted } && !envFiles.contains { $0.kind == .dotenvxKeys }
    }
}

/// Finds development projects under user-approved roots and inventories their env files (PLAN §5.3).
/// Does not follow symlinks, skips dependency/build folders, bounds depth and entry count.
public enum ProjectDiscovery {
    static let skipDirs: Set<String> = ["node_modules", "vendor", ".git", ".hg", ".svn", ".build", "build", "dist",
                                        "DerivedData", "Pods", "Carthage", ".next", ".nuxt", "target", "tmp", "log",
                                        "logs", "coverage", "__pycache__", ".venv", "venv", ".tox", ".cache",
                                        ".gradle", ".idea", ".terraform", "storage", "public", "Library", ".Trash"]
    static let manifests: [(String, String)] = [
        ("Gemfile", "Ruby"), ("package.json", "Node"), ("composer.json", "PHP"), ("Cargo.toml", "Rust"),
        ("go.mod", "Go"), ("pyproject.toml", "Python"), ("requirements.txt", "Python"), ("Package.swift", "Swift"),
        ("pom.xml", "Java"), ("build.gradle", "Java"), ("mix.exs", "Elixir"), ("wp-config.php", "WordPress"),
    ]
    static let maxDepth = 6
    static let maxEntries = 300_000

    /// `found` is called with the projects found so far, as each one is found.
    public static func discover(roots: [String], found: ([Project]) -> Void = { _ in }) -> [Project] {
        var projects: [Project] = []
        var seen = Set<String>()
        for root in roots {
            let resolved = (root as NSString).resolvingSymlinksInPath
            for dir in projectDirs(under: resolved) where seen.insert(dir).inserted {
                projects.append(inspect(dir))
                found(projects)
            }
        }
        return projects.sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
    }

    static func isProjectDir(_ path: String, fm: FileManager) -> Bool {
        if fm.fileExists(atPath: path + "/.git") { return true }
        return manifests.contains { fm.fileExists(atPath: path + "/" + $0.0) }
    }

    /// Breadth-first walk; a project directory is recorded and not descended into further.
    static func projectDirs(under root: String) -> [String] {
        let fm = FileManager.default
        var result: [String] = []
        var queue: [(String, Int)] = [(root, 0)]
        var visited = 0
        while !queue.isEmpty, visited < maxEntries {
            let (dir, depth) = queue.removeFirst()
            if isProjectDir(dir, fm: fm) { result.append(dir); continue }
            guard depth < maxDepth, let names = try? fm.contentsOfDirectory(atPath: dir) else { continue }
            for name in names {
                visited += 1
                if skipDirs.contains(name) || (name.hasPrefix(".") && name != ".config") { continue }
                let child = dir + "/" + name
                var isDir: ObjCBool = false
                guard let attrs = try? fm.attributesOfItem(atPath: child),
                      attrs[.type] as? FileAttributeType == .typeDirectory,
                      fm.fileExists(atPath: child, isDirectory: &isDir), isDir.boolValue else { continue } // no symlinks
                if child.hasSuffix(".app") || child.hasSuffix(".xcodeproj") || child.hasSuffix(".xcworkspace") { continue }
                queue.append((child, depth + 1))
            }
        }
        return result
    }

    static func frameworks(at p: String, fm: FileManager) -> [String] {
        func has(_ f: String) -> Bool { fm.fileExists(atPath: p + "/" + f) }
        var f: [String] = []
        if has("config/application.rb") && has("Gemfile") { f.append("Rails") }
        if has("artisan") && has("composer.json") { f.append("Laravel") }
        if ["next.config.js", "next.config.mjs", "next.config.ts"].contains(where: has) { f.append("Next.js") }
        if has("wp-config.php") || has("wp-content") { f.append("WordPress") }
        if ["compose.yml", "compose.yaml", "docker-compose.yml", "docker-compose.yaml"].contains(where: has) { f.append("Docker Compose") }
        for (file, lang) in manifests where has(file) && !f.contains(lang) {
            if lang == "Ruby" && f.contains("Rails") { continue }
            if lang == "PHP" && f.contains("Laravel") { continue }
            if lang == "Node" && f.contains("Next.js") { continue }
            if lang == "WordPress" && f.contains("WordPress") { continue }
            f.append(lang)
        }
        return f
    }

    static func inspect(_ dir: String) -> Project {
        let fm = FileManager.default
        let isGit = fm.fileExists(atPath: dir + "/.git/index") || fm.fileExists(atPath: dir + "/.git")
        return Project(path: dir, name: (dir as NSString).lastPathComponent, frameworks: frameworks(at: dir, fm: fm),
                       isGitRepo: isGit, envFiles: envFiles(in: dir, isGit: isGit))
    }

    /// Env files within a project, up to 4 levels deep (monorepo apps, config/ dirs).
    static func envFiles(in project: String, isGit: Bool) -> [EnvFile] {
        let fm = FileManager.default
        var out: [EnvFile] = []
        var queue: [(String, Int)] = [(project, 0)]
        while !queue.isEmpty {
            let (dir, depth) = queue.removeFirst()
            guard let names = try? fm.contentsOfDirectory(atPath: dir) else { continue }
            for name in names {
                let path = dir + "/" + name
                guard let attrs = try? fm.attributesOfItem(atPath: path) else { continue }
                let type = attrs[.type] as? FileAttributeType
                if type == .typeDirectory {
                    if depth < 4 && !skipDirs.contains(name) && !name.hasPrefix(".") { queue.append((path, depth + 1)) }
                    continue
                }
                guard type == .typeRegular, let kind = EnvParser.kind(forFileName: name) else { continue }
                let size = (attrs[.size] as? NSNumber)?.intValue ?? 0
                let rel = String(path.dropFirst(project.count + 1))
                var summary = EnvParser.Summary()
                if size <= 1 << 20, let data = fm.contents(atPath: path) {
                    summary = EnvParser.summarise(String(decoding: data, as: UTF8.self))
                }
                out.append(EnvFile(
                    path: path, relativePath: rel, kind: kind, variableNames: summary.names,
                    encryptedCount: summary.encrypted, plaintextCount: summary.plaintext,
                    likelySecretNames: summary.likelySecretNames, hasCommandSubstitution: summary.commandSubstitution,
                    permissions: (attrs[.posixPermissions] as? NSNumber)?.intValue ?? 0,
                    trackedInGit: isGit ? GitFacts.isTracked(relativePath: rel, repoRoot: project) : nil,
                    ignoredByGitignore: isGit ? GitFacts.isIgnored(fileName: name, relativePath: rel, repoRoot: project) : nil,
                    modified: attrs[.modificationDate] as? Date,
                    publicKeys: summary.publicKeys.isEmpty ? nil : PublicKeySummary(
                        plaintext: summary.plaintext, likely: summary.likelySecretNames, matches: summary.publicKeys)))
            }
        }
        return out.sorted { $0.relativePath < $1.relativePath }
    }

    public static func findings(from projects: [Project]) -> [Finding] {
        var out: [Finding] = []
        for p in projects {
            for f in p.envFiles {
                let asset = "\(p.name)/\(f.relativePath)"
                if f.kind == .dotenvxKeys {
                    out.append(Finding(rule: "secrets.dotenvx-keys-file", title: "Plaintext decryption keys (.env.keys)",
                        severity: f.trackedInGit == true ? .critical : .high, confidence: .confirmed, category: .secrets,
                        asset: asset, evidence: "\(f.variableNames.count) key(s): \(f.variableNames.joined(separator: ", "))" + (f.trackedInGit == true ? " · committed to git" : ""),
                        why: "Anyone who can read this file can decrypt every encrypted env file it belongs to. It defeats the encryption.",
                        recommendation: "Move these keys into Franger's protected key store (coming in M2), then delete the file. Rotate secrets if it was ever committed or shared.", path: f.path))
                }
                if f.kind == .environment && f.plaintextCount > 0 {
                    let tracked = f.trackedInGit == true
                    let sev: Severity = tracked ? .critical : (f.likelySecretNames.isEmpty ? .low : .medium)
                    var ev = "\(f.plaintextCount) plaintext value(s)"
                    if !f.likelySecretNames.isEmpty { ev += "; credential-like names: \(f.likelySecretNames.prefix(8).joined(separator: ", "))" }
                    if tracked { ev += " · committed to git" }
                    out.append(Finding(rule: tracked ? "secrets.env-committed" : "secrets.env-plaintext",
                        title: tracked ? "Plaintext env file is committed to git" : "Plaintext env file",
                        severity: sev, confidence: f.likelySecretNames.isEmpty ? .possible : .likely, category: .secrets,
                        asset: asset, evidence: ev,
                        why: tracked ? "Committed secrets stay in git history and reach every clone, fork and CI system."
                            : "Infostealers and malicious dependencies read .env files first. Plaintext secrets on disk also end up in backups and snapshots.",
                        recommendation: tracked ? "Remove it from the repository, add it to .gitignore, and rotate every secret in it."
                            : "Encrypt this file (Franger M2) or move the secrets to a password manager.",
                        limitations: "Values are classified by name and shape only; Franger never reads them out or validates them.", path: f.path))
                }
                if f.hasCommandSubstitution {
                    out.append(Finding(rule: "secrets.env-command-substitution", title: "Env file contains $(…) command substitution",
                        severity: .medium, confidence: .confirmed, category: .secrets, asset: asset,
                        evidence: "The file contains `$(` (flagged wherever it appears, including inside quotes)",
                        why: "Some loaders (including dotenvx) run $(…) through a shell at launch. Anyone who can edit this file can run commands — and read decrypted keys — on the next launch.",
                        recommendation: "Replace command substitution with plain values or a wrapper script you control.", path: f.path))
                }
                if f.kind != .template && f.isGroupOrWorldReadable && (f.plaintextCount > 0 || f.kind == .dotenvxKeys) {
                    out.append(Finding(rule: "secrets.env-permissions", title: "Env file is readable by other users",
                        severity: .low, confidence: .confirmed, category: .secrets, asset: asset,
                        evidence: "mode \(f.permissionString)",
                        why: "Other local accounts and services running as other users can read it.",
                        recommendation: "Run `chmod 600` on the file.", path: f.path))
                }
            }
        }
        return out
    }
}
