import CryptoKit
import Foundation

/// Lockfiles in each project checked against OSV for known-vulnerable and malicious versions (PLAN §5.4).
///
/// Privacy and safety:
/// - Franger downloads OSV's public per-ecosystem databases itself, only when asked. Nothing about the projects
///   leaves the Mac: the download names an ecosystem (npm, PyPI…), never a package.
/// - OSV-Scanner runs offline under `sandbox-exec` with the network denied, writes only to a private folder, can
///   start no other program, and uses Franger's empty config, so an `osv-scanner.toml` in a project can't hide
///   results.
/// - Franger finds the lockfiles and passes each one with `-L`, so the list it reports as checked is exactly what was
///   checked. A lockfile whose ecosystem has no downloaded data is reported as unchecked, never as clean (the scanner
///   itself just leaves such packages out of its report).
public enum DependencyScan {
    public struct Tool: Sendable, Codable {
        public let path: String
        public let version: String
    }

    public struct Lockfile: Sendable, Hashable {
        public let project: String
        public let path: String
        public let ecosystem: String
        public var relativePath: String { path.hasPrefix(project + "/") ? String(path.dropFirst(project.count + 1)) : path }
    }

    public struct Advisory: Sendable, Hashable {
        public let id: String
        public let aliases: [String]
        public let summary: String
        public let score: Double?   // highest CVSS base score OSV-Scanner computed for the group
        public let label: String?   // the database's own word (CRITICAL, HIGH, MODERATE, LOW)
        public let fixed: [String]
        public var malicious: Bool { id.hasPrefix("MAL-") }
    }

    public struct Issue: Sendable, Hashable {
        public let lockfile: Lockfile
        public let name: String
        public let version: String
        public let advisories: [Advisory]
        public var malicious: Bool { advisories.contains(where: \.malicious) }
    }

    /// One resolved package in a lockfile.
    public struct Package: Sendable, Hashable, Codable, Comparable {
        public let name: String
        public let version: String
        public init(name: String, version: String) { self.name = name; self.version = version }
        public var key: String { name + "@" + version }
        public static func < (a: Package, b: Package) -> Bool { (a.name, a.version) < (b.name, b.version) }
    }

    public struct Result: Sendable {
        public var lockfiles: [Lockfile] = []
        /// Every package of each checked lockfile (lockfile path → packages), for the inventory and change tracking.
        public var packages: [String: [Package]] = [:]
        public var checked: Set<String> = []                // lockfile paths
        public var unchecked: [String: String] = [:]        // lockfile path → reason
        public var issues: [Issue] = []
        public var missingData: Set<String> = []            // ecosystems with lockfiles but no database
        public var dataAge: TimeInterval?                   // oldest database used
        public var failure: String?                         // the scan as a whole didn't run
    }

    /// Lockfile names OSV-Scanner reads, by OSV ecosystem (checked against v2.7.1 with synthetic files).
    /// CocoaPods' Podfile.lock is not supported by the scanner.
    static let lockfileNames: [String: String] = [
        "package-lock.json": "npm", "npm-shrinkwrap.json": "npm", "yarn.lock": "npm", "pnpm-lock.yaml": "npm", "bun.lock": "npm",
        "poetry.lock": "PyPI", "Pipfile.lock": "PyPI", "pdm.lock": "PyPI", "uv.lock": "PyPI", "pylock.toml": "PyPI",
        "Gemfile.lock": "RubyGems", "gems.locked": "RubyGems",
        "Cargo.lock": "crates.io",
        "go.mod": "Go",
        "composer.lock": "Packagist",
        "pom.xml": "Maven", "gradle.lockfile": "Maven", "buildscript-gradle.lockfile": "Maven",
        "packages.lock.json": "NuGet",
        "pubspec.lock": "Pub",
        "mix.lock": "Hex",
        "renv.lock": "CRAN",
        "Package.resolved": "SwiftURL",
    ]
    public static let ecosystems = Set(lockfileNames.values).sorted()
    public static func isLockfile(_ path: String) -> Bool { ecosystem(forFileName: (path as NSString).lastPathComponent) != nil }

    static func ecosystem(forFileName name: String) -> String? {
        if let e = lockfileNames[name] { return e }
        if name.hasSuffix(".txt"), name.hasPrefix("requirements") { return "PyPI" }
        return nil
    }

    static let skipDirs: Set<String> = ["node_modules", ".git", ".hg", ".svn", ".build", "build", "dist", "target", "vendor",
                                        ".venv", "venv", ".tox", "__pycache__", "Pods", ".next", ".nuxt", ".cache",
                                        "bower_components", "DerivedData", ".gradle", "deps", "_build"]
    static let maxDepth = 6
    static let maxPerProject = 200
    static let maxLockfileBytes = 64 << 20
    static let timeout: TimeInterval = 600
    static let maxOutput = 64 << 20
    static let maxIssuesPerLockfile = 300
    static let maxPackagesPerLockfile = 20_000

    // MARK: - Finding lockfiles

    /// Lockfiles under each project, without following symlinks or entering dependency and build folders.
    public static func lockfiles(in projects: [String]) -> [Lockfile] {
        var out: [Lockfile] = []
        for project in projects {
            var found: [Lockfile] = []
            var queue: [(String, Int)] = [(project, 0)]
            var visited = 0
            while !queue.isEmpty, found.count < maxPerProject, visited < 20_000 {
                let (dir, depth) = queue.removeFirst()
                guard let names = try? FileManager.default.contentsOfDirectory(atPath: dir) else { continue }
                for name in names.sorted() {
                    visited += 1
                    let path = dir + "/" + name
                    var st = stat()
                    guard lstat(path, &st) == 0 else { continue }
                    switch st.st_mode & S_IFMT {
                    case S_IFDIR:
                        if depth < maxDepth, !skipDirs.contains(name), !name.hasPrefix(".") { queue.append((path, depth + 1)) }
                    case S_IFREG:
                        if let eco = ecosystem(forFileName: name), st.st_size <= maxLockfileBytes {
                            found.append(Lockfile(project: project, path: path, ecosystem: eco))
                        }
                    default: continue
                    }
                }
            }
            out += found.prefix(maxPerProject)
        }
        return out
    }

    // MARK: - Locating OSV-Scanner

    static let candidates = ["/opt/homebrew/bin/osv-scanner", "/usr/local/bin/osv-scanner"]

    /// The copy bundled in the app (hash-checked) first, then Homebrew's. Rejects files others can write.
    public static func locate() -> Tool? {
        var paths: [String] = []
        if let bundled = Bundle.main.url(forAuxiliaryExecutable: "osv-scanner")?.path { paths.append(bundled) }
        paths += candidates
        let fm = FileManager.default
        for p in paths {
            guard let real = SecretScan.realpath(p) else { continue }
            let fromHomebrew = real.contains("/Cellar/osv-scanner/")
            let fromBundle = Bundle.main.bundlePath != "/" && real.hasPrefix(Bundle.main.bundlePath + "/")
            if fromBundle, BundledComponents.component(at: real).map({ BundledComponents.check($0) }) != .verified { continue }
            guard fromHomebrew || fromBundle,
                  let attrs = try? fm.attributesOfItem(atPath: real),
                  attrs[.type] as? FileAttributeType == .typeRegular,
                  let mode = (attrs[.posixPermissions] as? NSNumber)?.intValue, mode & 0o022 == 0,
                  let owner = (attrs[.ownerAccountID] as? NSNumber)?.uint32Value, owner == 0 || owner == getuid()
            else { continue }
            let r = Subprocess.run(real, ["--version"], timeout: 10, maxOutput: 1024)
            // Output parsing is written against the v2 JSON report.
            guard r.status == 0,
                  let m = r.stdout.range(of: #"osv-scanner version: 2\.\d{1,3}\.\d{1,3}"#, options: .regularExpression)
            else { continue }
            return Tool(path: real, version: String(r.stdout[m].dropFirst("osv-scanner version: ".count)))
        }
        return nil
    }

    // MARK: - Scanning

    /// Checks the lockfiles against the downloaded databases. Never downloads anything.
    public static func scan(projects: [String], tool: Tool?, database: OSVDatabase = OSVDatabase()) -> Result {
        var result = Result()
        result.lockfiles = lockfiles(in: projects)
        guard !result.lockfiles.isEmpty else { return result }
        guard let tool else {
            result.failure = "OSV-Scanner isn't available"
            for l in result.lockfiles { result.unchecked[l.path] = "OSV-Scanner isn't available" }
            return result
        }
        var runnable: [Lockfile] = []
        var ages: [TimeInterval] = []
        for l in result.lockfiles {
            if l.path.contains(":") {
                result.unchecked[l.path] = "The path contains a colon, which OSV-Scanner reads as a parser name"
            } else if let age = database.age(of: l.ecosystem) {
                runnable.append(l)
                ages.append(age)
            } else {
                result.missingData.insert(l.ecosystem)
                result.unchecked[l.path] = "No \(l.ecosystem) vulnerability data has been downloaded yet"
            }
        }
        result.dataAge = ages.max()
        guard !runnable.isEmpty else { return result }

        guard let ws = Workspace() else {
            result.failure = "Franger could not prepare a private scan folder"
            for l in runnable { result.unchecked[l.path] = result.failure }
            return result
        }
        defer { ws.remove() }
        let args = ["-p", profile(tool: tool.path, workspace: ws.base), tool.path, "scan", "source", "--offline",
                    "--format", "json", "--config", ws.config, "--no-call-analysis", "all", "--verbosity", "error", "--all-packages"]
            + runnable.flatMap { ["-L", $0.path] }
        let env = ["PATH": "/usr/bin:/bin", "HOME": ws.home, "TMPDIR": ws.tmp, "LANG": "C", "LC_ALL": "C",
                   "OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY": database.directory]
        let r = Subprocess.run("/usr/bin/sandbox-exec", args, timeout: timeout, maxOutput: maxOutput, environment: env,
                               currentDirectory: ws.cwd)
        switch interpretReport(r, lockfiles: runnable) {
        case .failure(let reason):
            result.failure = reason.message
            for l in runnable { result.unchecked[l.path] = reason.message }
        case .success(let parsed):
            result.issues = parsed.issues
            result.packages = parsed.packages
            result.checked = Set(runnable.map(\.path))
        }
        return result
    }

    /// Writes only to the workspace, no network, runs nothing but the scanner. Reads are open: projects can be anywhere.
    static func profile(tool: String, workspace: String) -> String {
        func paths(_ p: String) -> String { SafeInstall.spellings(p).map { "(subpath \(SafeInstall.lit($0)))" }.joined(separator: " ") }
        func literal(_ p: String) -> String { SafeInstall.spellings(p).map { "(literal \(SafeInstall.lit($0)))" }.joined(separator: " ") }
        return """
        (version 1)
        (allow default)
        (deny network*)
        (deny file-write*)
        (allow file-write* \(paths(workspace)) (literal "/dev/null"))
        (deny process-exec)
        (allow process-exec \(literal(tool)))
        (deny mach-lookup (global-name "com.apple.coreservices.launchservicesd") (global-name "com.apple.pasteboard.1"))
        (deny appleevent-send)
        """
    }

    struct ParseError: Error { let message: String }

    struct Parsed { var issues: [Issue] = []; var packages: [String: [Package]] = [:] }

    static func interpret(_ r: CommandResult, lockfiles: [Lockfile]) -> Swift.Result<[Issue], ParseError> {
        interpretReport(r, lockfiles: lockfiles).map(\.issues)
    }

    /// Fails closed: anything unexpected makes the whole run "not checked", never "clean".
    static func interpretReport(_ r: CommandResult, lockfiles: [Lockfile]) -> Swift.Result<Parsed, ParseError> {
        if r.timedOut { return .failure(ParseError(message: "The dependency check took longer than \(Int(timeout / 60)) minutes and was stopped")) }
        if r.truncated { return .failure(ParseError(message: "OSV-Scanner produced more output than Franger accepts")) }
        // 0: nothing found, 1: vulnerabilities found. Anything else is an error.
        guard r.status == 0 || r.status == 1 else {
            return .failure(ParseError(message: "OSV-Scanner stopped with an error (exit status \(r.status))"))
        }
        if r.stderr.contains("could not load db") || r.stderr.contains("Error during extraction") {
            return .failure(ParseError(message: "OSV-Scanner couldn't read its vulnerability data or a lockfile"))
        }
        return parse(r.stdout, lockfiles: lockfiles).flatMap { parsed in
            if (r.status == 1) != !parsed.issues.isEmpty { return .failure(ParseError(message: "OSV-Scanner's exit status did not match its report")) }
            return .success(parsed)
        }
    }

    private struct Report: Decodable {
        struct Source: Decodable { let path: String }
        struct Package: Decodable { let name: String; let version: String?; let ecosystem: String }
        struct Group: Decodable { let ids: [String]; let aliases: [String]?; let max_severity: String? }
        struct Event: Decodable { let fixed: String? }
        struct Range: Decodable { let events: [Event]? }
        struct Affected: Decodable { let package: Package?; let ranges: [Range]? }
        struct Specific: Decodable { let severity: String? }
        struct Vuln: Decodable {
            let id: String
            let summary: String?
            let aliases: [String]?
            let affected: [Affected]?
            let database_specific: Specific?
        }
        struct Entry: Decodable { let package: Package; let groups: [Group]?; let vulnerabilities: [Vuln]? }
        struct Item: Decodable { let source: Source; let packages: [Entry]? }
        let results: [Item]
    }

    static func parse(_ text: String, lockfiles: [Lockfile]) -> Swift.Result<Parsed, ParseError> {
        guard let report = try? JSONDecoder().decode(Report.self, from: Data(text.utf8)) else {
            return .failure(ParseError(message: "OSV-Scanner's report could not be read"))
        }
        let byPath = Dictionary(lockfiles.map { ($0.path, $0) }, uniquingKeysWith: { a, _ in a })
        var issues: [Issue] = []
        var packages: [String: [Package]] = [:]
        for item in report.results {
            guard let lockfile = byPath[item.source.path] else {
                return .failure(ParseError(message: "OSV-Scanner reported a file Franger didn't ask about, so its report was discarded"))
            }
            var count = 0
            var all = Set<Package>()
            for entry in item.packages ?? [] {
                if all.count < maxPackagesPerLockfile {
                    all.insert(Package(name: display(entry.package.name, limit: 214), version: display(entry.package.version ?? "", limit: 64)))
                }
                let vulns = entry.vulnerabilities ?? []
                guard !vulns.isEmpty, count < maxIssuesPerLockfile else { continue }
                count += 1
                let groups = entry.groups ?? []
                let advisories = vulns.map { v -> Advisory in
                    let group = groups.first { $0.ids.contains(v.id) }
                    let fixed = (v.affected ?? []).filter { $0.package?.name == entry.package.name }
                        .flatMap { ($0.ranges ?? []).flatMap { ($0.events ?? []).compactMap(\.fixed) } }
                    return Advisory(id: safeID(v.id), aliases: (v.aliases ?? []).map(safeID).filter { $0 != "?" }.prefix(4).map { $0 },
                                    summary: display(v.summary ?? "", limit: 200),
                                    score: group?.max_severity.flatMap(Double.init).flatMap { (0...10).contains($0) ? $0 : nil },
                                    label: v.database_specific?.severity.map { display($0, limit: 16).uppercased() },
                                    fixed: Array(NSOrderedSet(array: fixed.map { display($0, limit: 40) })).compactMap { $0 as? String }.prefix(3).map { $0 })
                }
                issues.append(Issue(lockfile: lockfile, name: display(entry.package.name, limit: 214),
                                    version: display(entry.package.version ?? "", limit: 64),
                                    advisories: advisories.sorted { ($0.malicious ? 0 : 1, $0.id) < ($1.malicious ? 0 : 1, $1.id) }))
            }
            packages[lockfile.path, default: []] += all.sorted()
        }
        return .success(Parsed(issues: issues, packages: packages))
    }

    /// Advisory IDs look like GHSA-xxxx-xxxx-xxxx, CVE-2024-1234, MAL-2026-998, PYSEC-2021-1.
    static func safeID(_ s: String) -> String {
        s.range(of: #"^[A-Za-z][A-Za-z0-9]{1,15}-[A-Za-z0-9\-.:]{1,40}$"#, options: .regularExpression) != nil ? s : "?"
    }

    /// Text from lockfiles and the database, made safe to show: no control, format or separator characters (which can
    /// reorder or hide text), bounded length.
    static func display(_ s: String, limit: Int) -> String {
        var out = String.UnicodeScalarView()
        for u in s.unicodeScalars {
            switch u.properties.generalCategory {
            case .control, .format, .lineSeparator, .paragraphSeparator, .surrogate, .privateUse, .unassigned:
                out.append(" ")
            case .spaceSeparator:
                out.append(" ")
            default:
                out.append(u)
            }
        }
        let flat = String(out).split(separator: " ", omittingEmptySubsequences: true).joined(separator: " ")
        return flat.count > limit ? String(flat.prefix(limit - 1)) + "…" : flat
    }

    /// Private, empty folders for one run: config, HOME, TMPDIR and cwd (mode 0700).
    final class Workspace: Sendable {
        let base, config, home, tmp, cwd: String

        init?() {
            let fm = FileManager.default
            base = fm.temporaryDirectory.appendingPathComponent("franger-osv-\(UUID().uuidString)").path
            config = base + "/franger-osv.toml"
            home = base + "/home"
            tmp = base + "/tmp"
            cwd = base + "/cwd"
            do {
                try fm.createDirectory(atPath: base, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
                for d in [home, tmp, cwd] {
                    try fm.createDirectory(atPath: d, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
                }
                // Empty on purpose: overrides any osv-scanner.toml in the projects (IgnoredVulns, PackageOverrides).
                guard fm.createFile(atPath: config, contents: Data(), attributes: [.posixPermissions: 0o600]) else { return nil }
            } catch { return nil }
        }

        func remove() { try? FileManager.default.removeItem(atPath: base) }
    }
}

// MARK: - The downloaded databases

/// OSV's public per-ecosystem databases, kept in Franger's data folder in the layout OSV-Scanner expects
/// (`osv-scalibr/<ecosystem>/all.zip`). Downloaded only when the user asks.
public struct OSVDatabase: Sendable {
    public let directory: String
    static let source = "https://osv-vulnerabilities.storage.googleapis.com/"
    static let maxBytes: Int64 = 1 << 30

    public init(directory: String = HistoryStore.defaultDirectory + "/osv") { self.directory = directory }

    func zipPath(_ ecosystem: String) -> String { directory + "/osv-scalibr/" + ecosystem + "/all.zip" }
    func etagPath(_ ecosystem: String) -> String { zipPath(ecosystem) + ".etag" }

    /// Seconds since the database was last downloaded or confirmed current; nil if there is none.
    public func age(of ecosystem: String, now: Date = Date()) -> TimeInterval? {
        guard let attrs = try? FileManager.default.attributesOfItem(atPath: zipPath(ecosystem)),
              attrs[.type] as? FileAttributeType == .typeRegular,
              let date = attrs[.modificationDate] as? Date else { return nil }
        return max(0, now.timeIntervalSince(date))
    }

    public enum Outcome: Sendable, Equatable {
        case downloaded(bytes: Int64)
        case current
        case failed(String)
    }

    /// Downloads (or confirms current, by ETag) each ecosystem's database. Sends nothing but the ecosystem's name.
    public func update(_ ecosystems: [String], progress: (String) -> Void = { _ in }) -> [String: Outcome] {
        var out: [String: Outcome] = [:]
        for eco in ecosystems where DependencyScan.ecosystems.contains(eco) {
            progress(eco)
            out[eco] = update(eco)
        }
        return out
    }

    private final class Box: @unchecked Sendable {
        var file: URL?
        var response: HTTPURLResponse?
        var error: String?
    }

    func update(_ eco: String) -> Outcome {
        let fm = FileManager.default
        let dir = (zipPath(eco) as NSString).deletingLastPathComponent
        do {
            try fm.createDirectory(atPath: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        } catch { return .failed("couldn't create \(dir)") }
        guard let encoded = eco.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed),
              let url = URL(string: Self.source + encoded + "/all.zip") else { return .failed("bad ecosystem name") }
        var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 60)
        request.setValue("Franger", forHTTPHeaderField: "User-Agent")
        if fm.fileExists(atPath: zipPath(eco)), let etag = try? String(contentsOfFile: etagPath(eco), encoding: .utf8),
           etag.range(of: #"^"[0-9a-f]{32}"$"#, options: .regularExpression) != nil {
            request.setValue(etag, forHTTPHeaderField: "If-None-Match")
        }
        let config = URLSessionConfiguration.ephemeral
        config.httpCookieStorage = nil
        config.urlCache = nil
        config.timeoutIntervalForResource = 30 * 60
        let session = URLSession(configuration: config)
        defer { session.finishTasksAndInvalidate() }
        let box = Box()
        let done = DispatchSemaphore(value: 0)
        let task = session.downloadTask(with: request) { file, response, error in
            box.response = response as? HTTPURLResponse
            if let error { box.error = error.localizedDescription }
            // The temporary file is deleted when this handler returns: move it somewhere of ours first.
            if let file {
                let kept = URL(fileURLWithPath: dir + "/all.zip.part")
                try? FileManager.default.removeItem(at: kept)
                if (try? FileManager.default.moveItem(at: file, to: kept)) != nil { box.file = kept }
            }
            done.signal()
        }
        task.resume()
        done.wait()
        let part = dir + "/all.zip.part"
        defer { try? fm.removeItem(atPath: part) }
        if let e = box.error { return .failed(e) }
        guard let http = box.response, http.url?.host == url.host else { return .failed("unexpected response") }
        if http.statusCode == 304 {
            // Confirmed current: the file's date records when it was last checked.
            try? fm.setAttributes([.modificationDate: Date()], ofItemAtPath: zipPath(eco))
            return .current
        }
        guard http.statusCode == 200, let file = box.file else { return .failed("HTTP \(http.statusCode)") }
        guard let size = (try? fm.attributesOfItem(atPath: file.path))?[.size] as? NSNumber, size.int64Value > 0,
              size.int64Value <= Self.maxBytes,
              http.expectedContentLength < 0 || http.expectedContentLength == size.int64Value
        else { return .failed("the download was incomplete or too large") }
        // Google Cloud Storage sends the object's MD5: a check against truncation and corruption (TLS covers tampering).
        guard let md5 = Self.md5Header(http.value(forHTTPHeaderField: "x-goog-hash")),
              Self.md5Base64(ofFileAt: file.path) == md5 else { return .failed("the download didn't match its checksum") }
        guard let h = FileHandle(forReadingAtPath: file.path), let magic = try? h.read(upToCount: 4), magic == Data([0x50, 0x4b, 0x03, 0x04])
        else { return .failed("the download isn't a zip file") }
        try? h.close()
        do {
            if fm.fileExists(atPath: zipPath(eco)) {
                _ = try fm.replaceItemAt(URL(fileURLWithPath: zipPath(eco)), withItemAt: file)
            } else {
                try fm.moveItem(at: file, to: URL(fileURLWithPath: zipPath(eco)))
            }
            try fm.setAttributes([.posixPermissions: 0o600, .modificationDate: Date()], ofItemAtPath: zipPath(eco))
        } catch { return .failed("couldn't save the database") }
        if let etag = http.value(forHTTPHeaderField: "ETag") {
            try? etag.write(toFile: etagPath(eco), atomically: true, encoding: .utf8)
        }
        return .downloaded(bytes: size.int64Value)
    }

    /// `x-goog-hash: crc32c=…, md5=…` (URLSession joins repeated headers with commas).
    static func md5Header(_ value: String?) -> String? {
        guard let value else { return nil }
        for part in value.split(separator: ",") {
            let t = part.trimmingCharacters(in: .whitespaces)
            if t.hasPrefix("md5=") { return String(t.dropFirst(4)) }
        }
        return nil
    }

    static func md5Base64(ofFileAt path: String) -> String? {
        guard let h = FileHandle(forReadingAtPath: path) else { return nil }
        defer { try? h.close() }
        var hasher = Insecure.MD5()
        while let chunk = try? h.read(upToCount: 1 << 20), !chunk.isEmpty { hasher.update(data: chunk) }
        return Data(hasher.finalize()).base64EncodedString()
    }
}

// MARK: - Audit section and findings

extension DependencyScan {
    static let staleAfter: TimeInterval = 7 * 86400

    public static func section(from r: Result, toolAvailable: Bool, sources: [String: LockfileSources.Report] = [:],
                               inventory: DependencyInventory.Record? = nil, packages: PackageChecks? = nil, now: Date = Date()) -> AuditSection {
        var findings: [Finding] = []
        var entries: [AuditEntry] = []
        var unchecked: Set<String> = []
        let byLockfile = Dictionary(grouping: r.issues, by: \.lockfile.path)
        for l in r.lockfiles {
            let issues = byLockfile[l.path] ?? []
            let where_ = (l.project as NSString).lastPathComponent + "/" + l.relativePath
            var flags: [String] = []
            let detail: String
            if let reason = r.unchecked[l.path] {
                unchecked.insert("deps.malicious|" + l.path)
                unchecked.insert("deps.vulnerable|" + l.path)
                detail = "Not checked: " + reason
            } else if issues.isEmpty {
                detail = "No known vulnerable or malicious versions"
            } else {
                let bad = issues.filter(\.malicious)
                if !bad.isEmpty { flags.append("Malicious: " + bad.map { "\($0.name) \($0.version)" }.joined(separator: ", ")) }
                let vulnerable = issues.count - bad.count
                if vulnerable > 0 { flags.append(CredentialInventory.plural(vulnerable, "package") + " with known vulnerabilities") }
                detail = CredentialInventory.plural(issues.count, "package") + " with known problems"
            }
            if let c = inventory?.changes[l.path], !c.firstCheck, !c.isEmpty {
                var parts: [String] = []
                if !c.added.isEmpty { parts.append("\(c.added.count) added") }
                if !c.updated.isEmpty { parts.append("\(c.updated.count) updated") }
                if !c.removed.isEmpty { parts.append("\(c.removed.count) removed") }
                if !c.newHosts.isEmpty { parts.append("new source " + c.newHosts.prefix(3).joined(separator: ", ")) }
                flags.append("Since the last check: " + parts.joined(separator: ", "))
            }
            if let src = sources[l.path] {
                let registries = src.hosts.subtracting(LockfileSources.defaultRegistries)
                if !registries.isEmpty { flags.append("Downloads from " + registries.sorted().prefix(4).joined(separator: ", ")) }
                findings += sourceFindings(l, src, changes: inventory?.changes[l.path])
            }
            flags += packages?.flags[l.path] ?? []
            entries.append(AuditEntry(id: "deps:" + l.path, title: where_, detail: detail, tag: l.ecosystem, flags: flags))
        }
        findings += packages?.findings ?? []
        findings += r.issues.map { i in
            finding(for: i, firstSeen: inventory?.firstSeen(i.lockfile.path, Package(name: i.name, version: i.version)), now: now)
        }
        findings.sort { ($0.severity, $1.title) > ($1.severity, $0.title) }

        let unavailable = !toolAvailable && !r.lockfiles.isEmpty
        if unavailable {
            findings.append(Finding(rule: "deps.scanner-unavailable", title: "Dependency checks are off", severity: .info,
                confidence: .confirmed, category: .dependencies, asset: "OSV-Scanner",
                evidence: "OSV-Scanner was not found, so \(CredentialInventory.plural(r.lockfiles.count, "lockfile")) weren't checked",
                why: "Lockfiles pin the exact package versions a project installs. OSV lists versions with known vulnerabilities and packages published as malware.",
                recommendation: "Use a Franger build that bundles OSV-Scanner, or install it with `brew install osv-scanner`, then scan again."))
        } else if let failure = r.failure, r.checked.isEmpty, !r.lockfiles.isEmpty {
            findings.append(Finding(rule: "deps.check-failed", title: "The dependency check didn't finish", severity: .low,
                confidence: .confirmed, category: .dependencies, asset: "OSV-Scanner", evidence: failure,
                why: "Until it runs, lockfiles aren't checked for vulnerable or malicious versions.",
                recommendation: "Scan again. If it keeps failing, run `frangerctl deps` to see the error."))
        }
        if !r.missingData.isEmpty {
            let ecos = r.missingData.sorted()
            findings.append(Finding(rule: "deps.no-data", title: "Dependency check needs vulnerability data", severity: .low,
                confidence: .confirmed, category: .dependencies, asset: ecos.joined(separator: ","),
                evidence: "No downloaded OSV data for " + ecos.joined(separator: ", ") + ", so those lockfiles weren't checked",
                why: "Franger checks lockfiles offline, against OSV's public databases, so it never sends your package lists anywhere. The data has to be downloaded first.",
                recommendation: "Choose Download vulnerability data in Franger, or run `frangerctl deps --update`. Only the ecosystem names (such as npm) are sent, to osv.dev's public storage.",
                limitations: "npm's database is large (about 220 MB), mostly malicious-package reports."))
        }
        if let age = r.dataAge, age > staleAfter, !r.checked.isEmpty {
            let days = Int(age / 86400)
            findings.append(Finding(rule: "deps.stale-data", title: "Vulnerability data is \(days) days old", severity: .low,
                confidence: .confirmed, category: .dependencies, asset: "osv-data",
                evidence: "The oldest downloaded OSV database was last updated \(days) days ago",
                why: "Malicious packages are usually reported within days of being published. Old data misses them.",
                recommendation: "Choose Download vulnerability data in Franger, or run `frangerctl deps --update`."))
        }

        let summary: String
        let coverage: AuditSection.Coverage
        if r.lockfiles.isEmpty {
            summary = "No lockfiles found in the scanned projects"
            coverage = .complete
        } else if unavailable || (r.checked.isEmpty && r.failure != nil) {
            summary = "\(CredentialInventory.plural(r.lockfiles.count, "lockfile")) not checked"
            coverage = .unavailable(r.failure ?? "OSV-Scanner isn't available")
        } else {
            let bad = r.issues.filter(\.malicious).count
            summary = "\(r.checked.count) of \(CredentialInventory.plural(r.lockfiles.count, "lockfile")) checked"
                + (bad > 0 ? ", \(CredentialInventory.plural(bad, "malicious package"))" : "")
                + ", \(CredentialInventory.plural(r.issues.count - bad, "vulnerable package"))"
            coverage = r.unchecked.isEmpty ? .complete
                : .partial("\(CredentialInventory.plural(r.unchecked.count, "lockfile")) not checked")
        }
        return AuditSection(key: "deps", title: "Dependencies", symbol: "shippingbox", summary: summary, entries: entries,
                            findings: findings, coverage: coverage, uncheckedRules: unchecked)
    }

    /// "`git log -p -- path`" when the path is plain (letters, digits, "._-/"), else a generic hint. Recommendations are
    /// rendered as Markdown, so a scanned path with backticks or brackets must never reach one.
    static func gitLogHint(_ relativePath: String) -> String {
        let plain = !relativePath.isEmpty && relativePath.count <= 200 && relativePath.unicodeScalars.allSatisfy {
            $0.isASCII && (CharacterSet.alphanumerics.contains($0) || "._-/".unicodeScalars.contains($0))
        }
        return plain ? "`git log -p -- \(relativePath)`" : "`git log -p` on the lockfile"
    }

    /// Packages that don't come from a default registry over HTTPS, one finding per lockfile and kind.
    static func sourceFindings(_ l: Lockfile, _ src: LockfileSources.Report, changes: DependencyInventory.Changes?) -> [Finding] {
        let project = (l.project as NSString).lastPathComponent
        let asset = HomeDisplay.tilde(l.path)
        func names(_ list: [LockfileSources.Source]) -> String {
            let shown = list.prefix(5).map { $0.package.isEmpty ? "the gem source" : $0.package }
            return shown.joined(separator: ", ") + (list.count > 5 ? " and \(list.count - 5) more" : "")
        }
        var out: [Finding] = []
        let byKind = Dictionary(grouping: src.unusual, by: \.kind)
        if let list = byKind[.insecureHTTP] {
            out.append(Finding(rule: "deps.source-insecure", title: "Packages download over plain HTTP in \(project)", severity: .high,
                confidence: .confirmed, category: .dependencies, asset: asset,
                evidence: "\(names(list)) from " + Set(list.map(\.host)).sorted().prefix(3).joined(separator: ", ") + " (http://) in \(l.relativePath)",
                why: "Without HTTPS, anyone on the network path (public Wi-Fi, a compromised router or proxy) can swap the package for malware while it downloads.",
                recommendation: "Change the registry or URL to https:// and regenerate the lockfile. Check who changed it, if you didn't.", path: l.path))
        }
        if let list = byKind[.exec] {
            out.append(Finding(rule: "deps.source-exec", title: "A package is built by running a script in \(project)", severity: .high,
                confidence: .confirmed, category: .dependencies, asset: asset,
                evidence: "\(names(list)) use Yarn's exec: protocol in \(l.relativePath)",
                why: "exec: runs a script on your Mac to produce the package, at install time, with your access to keys and tokens.",
                recommendation: "Read the script it runs before installing. Prefer a registry version.", path: l.path))
        }
        if let changes, !changes.firstCheck, !changes.newHosts.isEmpty {
            out.append(Finding(rule: "deps.source-new-host", title: "\(project) now downloads packages from a new place", severity: .medium,
                confidence: .confirmed, category: .dependencies, asset: asset,
                evidence: changes.newHosts.prefix(5).joined(separator: ", ") + " appeared in \(l.relativePath) since the last check",
                why: "A new registry or download host in a lockfile is how dependency-confusion attacks and tampered pull requests show up: "
                    + "a package name you use is served from somewhere else.",
                recommendation: "If you didn't add this source, look at the lockfile's recent changes (\(gitLogHint(l.relativePath))) and don't install until you know why it's there.",
                path: l.path))
        }
        let direct = (byKind[.git] ?? []) + (byKind[.tarball] ?? [])
        if !direct.isEmpty {
            out.append(Finding(rule: "deps.source-direct", title: "Packages installed straight from git or a URL in \(project)", severity: .low,
                confidence: .confirmed, category: .dependencies, asset: asset,
                evidence: "\(names(direct)) from " + Set(direct.map(\.host)).sorted().prefix(3).joined(separator: ", ") + " in \(l.relativePath)",
                why: "These skip the registry, so malware reports and vulnerability databases don't cover them, and whoever controls that repository controls the code you install.",
                recommendation: "Prefer published registry versions. If you need the git version, pin it to a commit you've reviewed.",
                limitations: "Monorepo and fork setups use these on purpose.", path: l.path))
        }
        return out
    }

    static func finding(for issue: Issue, firstSeen: Date? = nil, now: Date = Date()) -> Finding {
        let l = issue.lockfile
        let project = (l.project as NSString).lastPathComponent
        let ids = issue.advisories.map(\.id)
        let shown = ids.prefix(5).joined(separator: ", ") + (ids.count > 5 ? " and \(ids.count - 5) more" : "")
        // Shown under the title, and part of the finding's ID: the lockfile and the package (one name per lockfile).
        let asset = HomeDisplay.tilde(l.path) + " · " + issue.name
        // How long it has been there: one added an hour ago probably never ran; one that's been there for weeks likely has.
        var since = ""
        var longHeld = false
        if let firstSeen, now.timeIntervalSince(firstSeen) > 86400 {
            let f = DateFormatter(); f.dateStyle = .medium; f.timeStyle = .none
            since = ". Franger first saw it in this lockfile on " + f.string(from: firstSeen)
            longHeld = true
        }
        if issue.malicious {
            return Finding(rule: "deps.malicious", title: (longHeld ? "Malicious package you've had for a while" : "Malicious package") + " in \(project): \(issue.name)",
                severity: .critical,
                confidence: .confirmed, category: .dependencies, asset: asset,
                evidence: "\(issue.name) \(issue.version) (\(l.ecosystem)) in \(l.relativePath): \(shown)" + since,
                why: "OSV lists this package as malware. If it was ever installed, its install script may already have run and read "
                    + "credentials (SSH keys, cloud and npm tokens, browser data, the Keychain).",
                recommendation: "Don't install the project's dependencies again. Remove the package from the manifest and lockfile and delete "
                    + "its installed copy. If it was installed on this Mac, treat the Mac as possibly compromised: open Live Monitor's "
                    + "What to do, or run `frangerctl monitor respond`, and rotate the credentials it lists.",
                limitations: "Reports cover published versions; a package can be malicious before anyone reports it.", path: l.path)
        }
        let score = issue.advisories.compactMap(\.score).max()
        let labels = Set(issue.advisories.compactMap(\.label))
        let severity: Severity = (score ?? 0) >= 9 || labels.contains("CRITICAL") ? .high
            : (score ?? 0) >= 7 || labels.contains("HIGH") ? .medium : .low
        let fixed = Array(NSOrderedSet(array: issue.advisories.flatMap(\.fixed))).compactMap { $0 as? String }.prefix(3)
        let top = issue.advisories.first { !$0.summary.isEmpty }?.summary
        return Finding(rule: "deps.vulnerable", title: "Vulnerable \(issue.name) in \(project)", severity: severity,
            confidence: .confirmed, category: .dependencies, asset: asset,
            evidence: "\(issue.name) \(issue.version) (\(l.ecosystem)) in \(l.relativePath): \(shown)" + since
                + (score.map { String(format: ", highest CVSS %.1f", $0) } ?? "") + (top.map { ". \($0)" } ?? ""),
            why: "The installed version has publicly known vulnerabilities. Whether they matter depends on how the project uses the package.",
            recommendation: (fixed.isEmpty ? "Update to a version without these advisories" : "Update to a fixed version (fixed in " + fixed.joined(separator: ", ") + ")")
                + ", then regenerate the lockfile. Look up the advisory IDs on osv.dev for details.",
            path: l.path)
    }
}
