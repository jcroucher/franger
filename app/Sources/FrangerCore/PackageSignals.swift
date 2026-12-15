import Foundation

/// Offline warning signs about the packages in a lockfile, beyond OSV's known-bad lists (PLAN §5.7, A3):
///
/// - **Install scripts in new packages.** npm records `hasInstallScript` for every package in package-lock v2/v3,
///   and older pnpm lockfiles record `requiresBuild`. An install script runs on your Mac with your access the moment
///   the package installs, which is how most npm credential stealers start. A new dependency that runs one is worth a
///   look before the next install.
/// - **Lookalike names.** A direct dependency whose name is one typo away from a popular package (`expres`,
///   `crossenv`) and isn't itself a known package. Typosquats rely on a slip of the keyboard, or an AI assistant
///   inventing a plausible name.
///
/// Both are heuristics: they say "look at this", never "this is malware".
public enum PackageSignals {
    /// Names of packages whose lockfile entry says they run a script at install time. Nil when the lockfile format
    /// doesn't record it (Yarn, Bundler) or couldn't be read.
    public static func installScripts(lockfile path: String) -> Set<String>? {
        let name = (path as NSString).lastPathComponent
        guard ["package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml"].contains(name),
              let bytes = SSHRemediation.readNoFollow(path, limit: DependencyScan.maxLockfileBytes) else { return nil }
        if name == "pnpm-lock.yaml" { return pnpmBuilds(String(decoding: bytes, as: UTF8.self)) }
        return npmInstallScripts(bytes)
    }

    static func npmInstallScripts(_ bytes: [UInt8]) -> Set<String>? {
        guard let root = try? JSONSerialization.jsonObject(with: Data(bytes)) as? [String: Any],
              let packages = root["packages"] as? [String: Any] else { return nil } // v1 lockfiles don't record it
        var out: Set<String> = []
        for (key, value) in packages where !key.isEmpty {
            guard let v = value as? [String: Any], v["hasInstallScript"] as? Bool == true else { continue }
            out.insert(npmName(key, v))
        }
        return out
    }

    /// pnpm v6–v8 write `requiresBuild: true` under a package's key; v9 dropped it, which reads as "not recorded".
    static func pnpmBuilds(_ text: String) -> Set<String>? {
        var out: Set<String> = []
        var current = ""
        var recorded = false
        for line in text.split(separator: "\n") {
            let indent = line.prefix { $0 == " " }.count
            let t = line.trimmingCharacters(in: .whitespaces)
            if indent == 2, t.hasSuffix(":") {
                current = LockfileSources.packageName(fromSpec: t.dropLast().trimmingCharacters(in: CharacterSet(charactersIn: "'\"/")))
            } else if t == "requiresBuild: true", !current.isEmpty {
                out.insert(current)
                recorded = true
            } else if t.hasPrefix("lockfileVersion:") {
                let v = t.dropFirst("lockfileVersion:".count).trimmingCharacters(in: CharacterSet(charactersIn: " '\""))
                recorded = recorded || (Double(v) ?? 9) < 9
            }
        }
        return recorded ? out : nil
    }

    // MARK: - Direct dependencies

    /// The packages the project asks for by name (package.json next to an npm lockfile, the DEPENDENCIES section of
    /// a Gemfile.lock). Typosquats arrive as direct dependencies: someone typed or pasted the wrong name.
    public static func directDependencies(lockfile path: String) -> Set<String> {
        let dir = (path as NSString).deletingLastPathComponent
        switch (path as NSString).lastPathComponent {
        case "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock":
            guard let bytes = SSHRemediation.readNoFollow(dir + "/package.json", limit: 4 << 20),
                  let root = try? JSONSerialization.jsonObject(with: Data(bytes)) as? [String: Any] else { return [] }
            var out: Set<String> = []
            for key in ["dependencies", "devDependencies", "optionalDependencies"] {
                for (name, spec) in root[key] as? [String: Any] ?? [:] {
                    // "alias": "npm:real-package@^1" installs real-package under another name.
                    if let s = spec as? String, s.hasPrefix("npm:") { out.insert(LockfileSources.packageName(fromSpec: String(s.dropFirst(4)))) }
                    else { out.insert(name) }
                }
            }
            return out
        case "Gemfile.lock", "gems.locked":
            guard let bytes = SSHRemediation.readNoFollow(path, limit: DependencyScan.maxLockfileBytes) else { return [] }
            var out: Set<String> = [], inSection = false
            for line in String(decoding: bytes, as: UTF8.self).split(separator: "\n") {
                if !line.hasPrefix(" ") { inSection = line == "DEPENDENCIES"; continue }
                if inSection, line.hasPrefix("  "), !line.hasPrefix("   "), let name = line.split(separator: " ").first {
                    out.insert(String(name).trimmingCharacters(in: CharacterSet(charactersIn: "!")))
                }
            }
            return out
        default:
            return []
        }
    }

    /// Locked versions read straight from package-lock v2/v3 or Gemfile.lock, for when OSV-Scanner didn't list the
    /// lockfile's packages (no vulnerability data yet). Nil for other formats.
    public static func lockedPackages(lockfile path: String) -> [DependencyScan.Package]? {
        let name = (path as NSString).lastPathComponent
        guard let bytes = SSHRemediation.readNoFollow(path, limit: DependencyScan.maxLockfileBytes) else { return nil }
        switch name {
        case "package-lock.json", "npm-shrinkwrap.json":
            guard let root = try? JSONSerialization.jsonObject(with: Data(bytes)) as? [String: Any],
                  let packages = root["packages"] as? [String: Any] else { return nil }
            var out: Set<DependencyScan.Package> = []
            for (key, value) in packages where key.contains("node_modules/") {
                guard let v = value as? [String: Any], !(v["link"] as? Bool ?? false), let version = v["version"] as? String else { continue }
                out.insert(.init(name: npmName(key, v), version: version))
            }
            return out.sorted()
        case "Gemfile.lock", "gems.locked":
            var out: Set<DependencyScan.Package> = [], inSpecs = false
            for line in String(decoding: bytes, as: UTF8.self).split(separator: "\n") {
                if !line.hasPrefix(" ") { inSpecs = false; continue }
                if line.trimmingCharacters(in: .whitespaces) == "specs:" { inSpecs = true; continue }
                // "    rack (3.0.0)" is a spec; deeper lines are its own dependencies.
                guard inSpecs, line.hasPrefix("    "), !line.hasPrefix("     "),
                      let open = line.firstIndex(of: "("), line.hasSuffix(")") else { continue }
                let n = line[..<open].trimmingCharacters(in: .whitespaces)
                let v = line[line.index(after: open)..<line.index(before: line.endIndex)]
                if !n.isEmpty { out.insert(.init(name: n, version: String(v))) }
            }
            return out.sorted()
        default:
            return nil
        }
    }

    /// A package-lock entry's real package name: its `name` field (set for aliases, `"x": "npm:real@1"`, which install
    /// under node_modules/x), else the folder it installs into.
    static func npmName(_ key: String, _ v: [String: Any]) -> String {
        if let n = v["name"] as? String, !n.isEmpty { return n }
        return key.components(separatedBy: "node_modules/").last ?? key
    }

    /// Names the lockfile itself shows downloading from a public default registry over HTTPS, read from each
    /// package's download URL (so aliases give the real name). Nil when the format doesn't record where packages
    /// come from (Yarn Berry, pnpm v9, bun, package-lock v1): then nothing is looked up, because a private package's
    /// name must never be sent to the public registry.
    public static func publicRegistryNames(lockfile path: String) -> Set<String>? {
        registrySources(lockfile: path)?.names
    }

    enum Tarball: Equatable { case name(String, version: String), odd }   // odd: a default-registry URL that isn't a plain tarball path

    /// What a default-registry tarball URL downloads. npm serves "/name/-/name-1.0.0.tgz" and
    /// "/@scope/name/-/name-1.0.0.tgz" (the "/" may be encoded); anything else on the registry (dot segments, extra
    /// "/-/", backslashes, a file named for another package) is `.odd`, because npm normalises such paths and may
    /// fetch a different package from the one the URL seems to name. Nil when it isn't a default registry over HTTPS.
    static func registryTarball(_ raw: String) -> Tarball? {
        let s = raw.trimmingCharacters(in: CharacterSet(charactersIn: "\"' "))
        guard let u = URL(string: s), let h = u.host?.lowercased(), LockfileSources.defaultRegistries.contains(h) else { return nil }
        guard u.scheme?.lowercased() == "https", u.user == nil, u.port == nil || u.port == 443, !s.contains("\\") else { return .odd }
        // Work on the raw path, before Foundation decodes it: "%2e" is a dot, "%2f" the scope separator only.
        let rawPath = (URLComponents(string: s)?.percentEncodedPath ?? "")
        guard !rawPath.lowercased().contains("%2e"), !rawPath.contains("%5c"), !rawPath.contains("%5C") else { return .odd }
        let path = rawPath.replacingOccurrences(of: "%2f", with: "/", options: .caseInsensitive)
        let parts = path.split(separator: "/", omittingEmptySubsequences: false).map(String.init)
        // ["", name, "-", file] or ["", "@scope", name, "-", file]
        guard parts.first == "", parts.filter({ $0 == "-" }).count == 1, let dash = parts.firstIndex(of: "-"),
              dash == parts.count - 2, dash == 2 || (dash == 3 && parts[1].hasPrefix("@")) else { return .odd }
        let nameParts = Array(parts[1..<dash])
        guard nameParts.allSatisfy({ !$0.isEmpty && $0 != "." && $0 != ".." }) else { return .odd }
        let unscoped = nameParts.last!
        let file = parts[dash + 1]
        guard file.hasPrefix(unscoped + "-"), file.hasSuffix(".tgz"), file.count > unscoped.count + 5 else { return .odd }
        let version = String(file.dropFirst(unscoped.count + 1).dropLast(4)).removingPercentEncoding ?? ""
        guard !version.isEmpty else { return .odd }
        return .name(nameParts.joined(separator: "/"), version: version)
    }

    static func registryTarballName(_ raw: String) -> String? {
        if case .name(let n, _)? = registryTarball(raw) { return n }
        return nil
    }

    /// What each installed entry is asked for: entry key → the package names its dependents request (the alias target
    /// for "npm:" specs, else the folder name). Each dependent's request is resolved with node's lookup (its own
    /// node_modules, then each parent's, up to the top), so a declaration only vouches for the folder it reaches.
    /// The root entry is left out: package.json is the authority for the project's own dependencies.
    static let maxNesting = 64
    static let maxLookupSteps = 2_000_000
    static let maxKeyBytes = 4096      // an entry key ("node_modules/a/node_modules/b")
    static let maxFolderBytes = 512    // one dependency name

    /// `tooComplex` when the lockfile nests deeper than `maxNesting`, has an entry key or dependency name longer than
    /// the caps, or needs more than `maxLookupSteps`: a hostile file could otherwise make this slow, so it's reported
    /// rather than skipped.
    ///
    /// `workspaces`: for entries without node_modules in their key (workspace packages), their dependencies as their
    /// own package.json gives them (or, when that can't be read, the lockfile's copy with its aliases removed). The
    /// lockfile's copy is written by whoever wrote the lockfile, so it can't vouch for an alias.
    static func dependencyRequests(_ packages: [String: Any], workspaces: [String: [String: Any]] = [:])
        -> (requests: [String: [String]], tooComplex: Bool) {
        var out: [String: [String]] = [:]
        var steps = 0
        for (dependent, value) in packages where !dependent.isEmpty {
            guard dependent.utf8.count <= maxKeyBytes else { return (out, true) }
            let workspace = !dependent.contains("node_modules/")
            guard let v = workspace ? workspaces[dependent] : value as? [String: Any] else { continue }
            // The folders node searches, nearest first: …/b/node_modules, …/a/node_modules, then the top.
            let segments = dependent.components(separatedBy: "/node_modules/")
            guard segments.count <= maxNesting else { return (out, true) }
            var bases: [String] = []
            for i in stride(from: segments.count, to: 0, by: -1) { bases.append(segments[0..<i].joined(separator: "/node_modules/")) }
            if !(bases.last ?? "").isEmpty { bases.append("") }
            // Workspace entries (no node_modules in the key) install their devDependencies too.
            let fields = dependent.contains("node_modules/") ? ["dependencies", "optionalDependencies", "peerDependencies"]
                                                             : ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"]
            for field in fields {
                for (folder, spec) in v[field] as? [String: Any] ?? [:] {
                    guard folder.utf8.count <= maxFolderBytes else { return (out, true) }
                    let s = spec as? String ?? ""
                    let wanted = s.hasPrefix("npm:") ? LockfileSources.packageName(fromSpec: String(s.dropFirst(4))) : folder
                    for base in bases {
                        steps += 1
                        if steps > maxLookupSteps { return (out, true) }
                        let candidate = (base.isEmpty ? "" : base + "/") + "node_modules/" + folder
                        if packages[candidate] != nil { out[candidate, default: []].append(wanted); break }
                    }
                }
            }
        }
        return (out, false)
    }

    static let dependencyFields = ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"]

    /// Dependency folders an entry or manifest maps to an "npm:" alias.
    static func aliasFolders(_ v: [String: Any]) -> Set<String> {
        var out: Set<String> = []
        for field in dependencyFields {
            for (folder, spec) in v[field] as? [String: Any] ?? [:] where (spec as? String)?.hasPrefix("npm:") == true { out.insert(folder) }
        }
        return out
    }

    /// The package `folder` is aliased to in an entry or manifest, or nil when it isn't an alias.
    static func aliasTarget(_ v: [String: Any], _ folder: String) -> String? {
        for field in dependencyFields {
            if let s = (v[field] as? [String: Any])?[folder] as? String, s.hasPrefix("npm:") {
                return LockfileSources.packageName(fromSpec: String(s.dropFirst(4)))
            }
        }
        return nil
    }

    /// A workspace package's own package.json, read without following links: `key` must be a plain relative path
    /// inside the project (no "/" at the start, no "." or ".." parts) and no folder along it may be a symlink.
    static let maxWorkspaces = 500
    static let maxWorkspaceBytes = 32 << 20   // all workspace package.json files read for one lockfile

    /// Only the dependency fields are kept. `budget` is the bytes left to read; it goes to zero or below when a read
    /// would take more than remains (and that read is refused).
    static func workspaceManifest(lockDir: String, key: String, budget: inout Int) -> [String: Any]? {
        guard key.utf8.count <= maxKeyBytes, !key.hasPrefix("/"), !key.contains("\\") else { return nil }
        let parts = key.split(separator: "/", omittingEmptySubsequences: false).map(String.init)
        guard !parts.isEmpty, parts.allSatisfy({ !$0.isEmpty && $0 != "." && $0 != ".." }) else { return nil }
        var dir = lockDir
        for part in parts {
            dir += "/" + part
            var st = stat()
            guard lstat(dir, &st) == 0, st.st_mode & S_IFMT == S_IFDIR else { return nil }
        }
        guard budget > 0, let bytes = SSHRemediation.readNoFollow(dir + "/package.json", limit: min(4 << 20, budget)) else {
            var st = stat() // refused for size: spend the rest of the budget so the caller reports it
            if lstat(dir + "/package.json", &st) == 0, Int(st.st_size) > min(4 << 20, budget) { budget = min(budget, 0) }
            return nil
        }
        budget -= bytes.count
        guard let m = try? JSONSerialization.jsonObject(with: Data(bytes)) as? [String: Any] else { return nil }
        return m.filter { dependencyFields.contains($0.key) }
    }

    /// Public registry names, plus package-lock entries whose registry download isn't the package they're filed
    /// under: a different package, an undeclared "alias", or a registry URL npm would read differently. Each is
    /// how an edited lockfile swaps the code a familiar name installs.
    static func registrySources(lockfile path: String) -> (names: Set<String>, mismatched: [String])? {
        let file = (path as NSString).lastPathComponent
        guard let bytes = SSHRemediation.readNoFollow(path, limit: DependencyScan.maxLockfileBytes) else { return nil }
        func fromURL(_ raw: String) -> String? { registryTarballName(raw) }
        switch file {
        case "package-lock.json", "npm-shrinkwrap.json":
            guard let root = try? JSONSerialization.jsonObject(with: Data(bytes)) as? [String: Any],
                  let packages = root["packages"] as? [String: Any] else { return nil }
            // Aliases: package.json is the authority for the project's own dependencies; a transitive alias can only
            // be checked against the lockfile entries that declare it (nothing else records it).
            var direct: [String: String] = [:]   // folder → spec, from package.json
            let manifest = (path as NSString).deletingLastPathComponent + "/package.json"
            if let m = SSHRemediation.readNoFollow(manifest, limit: 4 << 20),
               let mroot = try? JSONSerialization.jsonObject(with: Data(m)) as? [String: Any] {
                for key in ["dependencies", "devDependencies", "optionalDependencies"] {
                    for (folder, spec) in mroot[key] as? [String: Any] ?? [:] { direct[folder] = spec as? String ?? "" }
                }
            }
            func show(_ s: String) -> String { DependencyScan.display(s, limit: 80) }
            var out: Set<String> = [], mismatched: Set<String> = []
            // Workspace packages: their aliases come from their own package.json, never the lockfile's copy.
            // A `link` flag isn't honoured here: it would only drop the entry's requests, which can expose a swap.
            var workspaces: [String: [String: Any]] = [:]
            let lockDir = (path as NSString).deletingLastPathComponent
            var manifestBudget = maxWorkspaceBytes
            let workspaceKeys = packages.keys.filter { !$0.isEmpty && !$0.contains("node_modules/") }
            var tooManyWorkspaces = workspaceKeys.count > maxWorkspaces
            for key in workspaceKeys.sorted().prefix(maxWorkspaces) {
                guard let v = packages[key] as? [String: Any] else { continue }
                guard let m = workspaceManifest(lockDir: lockDir, key: key, budget: &manifestBudget) else {
                    if manifestBudget <= 0 { tooManyWorkspaces = true; break }
                    if aliasFolders(v).isEmpty == false {
                        mismatched.insert("workspace " + show(key) + " → its package.json can't be read to check the aliases the lockfile gives it")
                    }
                    // Its plain requests still count against an alias; its alias claims vouch for nothing.
                    var plain = v
                    for field in dependencyFields {
                        if var deps = v[field] as? [String: Any] {
                            for (folder, spec) in deps where (spec as? String)?.hasPrefix("npm:") == true { deps[folder] = "*" }
                            plain[field] = deps
                        }
                    }
                    workspaces[key] = plain
                    continue
                }
                for folder in aliasFolders(v) where aliasTarget(v, folder) != aliasTarget(m, folder) {
                    mismatched.insert("workspace " + show(key) + " → the lockfile's alias for " + show(folder) + " isn't in its package.json")
                }
                workspaces[key] = m
            }
            let (requests, tooComplex) = dependencyRequests(packages, workspaces: workspaces)
            if tooManyWorkspaces { mismatched.insert("the lockfile lists too many workspace packages to check (possibly crafted)") }
            if tooComplex { mismatched.insert("the lockfile is too large or nests packages too deeply to check (possibly crafted)") }
            for (key, value) in packages where key.contains("node_modules/") {
                guard let v = value as? [String: Any], !(v["link"] as? Bool ?? false) else { continue }
                let folder = key.components(separatedBy: "node_modules/").last ?? key
                let topLevel = key == "node_modules/" + folder
                var entry = folder
                if let n = v["name"] as? String, !n.isEmpty, n != folder {
                    let declared: Bool
                    if topLevel, let spec = direct[folder] {
                        declared = spec.hasPrefix("npm:") && LockfileSources.packageName(fromSpec: String(spec.dropFirst(4))) == n
                    } else {
                        // Every entry that resolves to this folder must ask for the same alias.
                        let r = requests[key] ?? []
                        declared = !r.isEmpty && r.allSatisfy { $0 == n }
                    }
                    guard declared else { mismatched.insert(show(folder) + " → " + show(n) + " (undeclared alias)"); continue }
                    entry = n
                } else if topLevel, let spec = direct[folder], spec.hasPrefix("npm:"),
                          LockfileSources.packageName(fromSpec: String(spec.dropFirst(4))) != folder {
                    // package.json asks for an alias, but the lockfile installs the folder's own name.
                    mismatched.insert(show(folder) + " → not the aliased package package.json asks for")
                    continue
                } else if let r = requests[key], r.contains(where: { $0 != folder }) {
                    mismatched.insert(show(folder) + " → not the aliased package a dependent asks for")
                    continue
                }
                guard let resolved = v["resolved"] as? String, let tarball = registryTarball(resolved) else { continue }
                switch tarball {
                case .name(let n, let version) where n == entry:
                    guard let locked = v["version"] as? String else {
                        mismatched.insert(show(entry) + " → version " + show(version) + " (no locked version)")
                        continue
                    }
                    if locked != version, locked.split(separator: "+").first.map(String.init) != version {
                        mismatched.insert(show(entry) + " " + show(locked) + " → version " + show(version))
                    } else {
                        out.insert(n)
                    }
                case .name(let n, _): mismatched.insert(show(entry) + " → " + show(n))
                case .odd: mismatched.insert(show(entry) + " → an unusual registry address")
                }
            }
            return (out, mismatched.sorted())
        case "yarn.lock":
            let text = String(decoding: bytes, as: UTF8.self)
            guard !text.contains("__metadata:") else { return nil } // Berry doesn't record the registry
            var out: Set<String> = []
            for line in text.split(separator: "\n") {
                let t = line.trimmingCharacters(in: .whitespaces)
                if t.hasPrefix("resolved "), let n = fromURL(String(t.dropFirst("resolved ".count))) { out.insert(n) }
            }
            return (out, [])
        case "Gemfile.lock", "gems.locked":
            var out: Set<String> = [], section = "", publicRemote = false, inSpecs = false
            for line in String(decoding: bytes, as: UTF8.self).split(separator: "\n") {
                if !line.hasPrefix(" ") { section = String(line); publicRemote = false; inSpecs = false; continue }
                let t = line.trimmingCharacters(in: .whitespaces)
                if t.hasPrefix("remote: ") {
                    let u = URL(string: String(t.dropFirst("remote: ".count)))
                    publicRemote = section == "GEM" && u?.scheme == "https" && u?.user == nil && (u?.port == nil || u?.port == 443)
                        && LockfileSources.defaultRegistries.contains(u?.host?.lowercased() ?? "")
                } else if t == "specs:" { inSpecs = true }
                else if inSpecs, publicRemote, line.hasPrefix("    "), !line.hasPrefix("     "), let n = t.split(separator: " ").first {
                    out.insert(String(n))
                }
            }
            return (out, [])
        default:
            return nil
        }
    }

    // MARK: - Lookalike names

    /// The popular package `name` imitates, or nil. `name` must not itself be a known package; it matches when it
    /// equals a popular name once "-", "_" and "." are ignored (`crossenv`), or is one edit (a missing, extra,
    /// changed or swapped character) from a popular name of five or more characters (`expres`, `loadsh`).
    public static func lookalike(_ name: String, ecosystem: String) -> String? {
        let known: Set<String>
        switch ecosystem {
        case "npm": known = popularNPM
        case "RubyGems": known = popularGems
        default: return nil
        }
        let n = name.lowercased()
        guard !n.hasPrefix("@"), !known.contains(n), n.count >= 3, n.count <= 64 else { return nil }
        func squash(_ s: String) -> String { String(s.filter { $0 != "-" && $0 != "_" && $0 != "." }) }
        let sq = squash(n)
        var best: String?
        for p in known.sorted() {
            if squash(p) == sq { return p }
            if best == nil, p.count >= 5, abs(p.count - n.count) <= 1, editDistanceIsOne(Array(n), Array(p)) { best = p }
        }
        return best
    }

    /// Damerau–Levenshtein distance exactly 1 (one insertion, deletion, substitution or adjacent swap).
    static func editDistanceIsOne(_ a: [Character], _ b: [Character]) -> Bool {
        if a == b { return false }
        if a.count == b.count {
            let diffs = a.indices.filter { a[$0] != b[$0] }
            if diffs.count == 1 { return true }
            return diffs.count == 2 && diffs[1] == diffs[0] + 1 && a[diffs[0]] == b[diffs[1]] && a[diffs[1]] == b[diffs[0]]
        }
        let (short, long) = a.count < b.count ? (a, b) : (b, a)
        guard long.count == short.count + 1 else { return false }
        var i = 0
        while i < short.count, short[i] == long[i] { i += 1 }
        return Array(short[i...]) == Array(long[(i + 1)...])
    }

    // Well-known packages. Being on the list exempts a name (so `preact` isn't a lookalike of `react`); each entry is
    // also a name worth imitating. Unscoped names only.
    static let popularNPM: Set<String> = [
        "react", "react-dom", "preact", "vue", "svelte", "angular", "next", "nuxt", "gatsby", "remix", "astro", "solid-js",
        "express", "koa", "fastify", "hapi", "restify", "connect", "body-parser", "cookie-parser", "cors", "helmet", "morgan",
        "multer", "compression", "serve-static", "express-session", "passport", "jsonwebtoken", "bcrypt", "bcryptjs",
        "lodash", "lodash-es", "underscore", "ramda", "immer", "immutable", "rxjs", "async", "bluebird", "q",
        "axios", "node-fetch", "cross-fetch", "got", "request", "superagent", "ky", "undici", "ws", "socket.io",
        "socket.io-client", "graphql", "apollo-server", "typescript", "ts-node", "tslib", "tsx", "esbuild", "webpack",
        "webpack-cli", "rollup", "vite", "parcel", "babel-core", "browserify", "gulp", "grunt", "eslint", "prettier",
        "jest", "mocha", "chai", "sinon", "jasmine", "karma", "vitest", "cypress", "playwright", "puppeteer", "supertest",
        "nodemon", "pm2", "forever", "concurrently", "cross-env", "dotenv", "dotenv-expand", "rimraf", "mkdirp", "glob",
        "minimatch", "chokidar", "fs-extra", "graceful-fs", "del", "execa", "shelljs", "cross-spawn", "which", "semver",
        "yargs", "commander", "minimist", "inquirer", "chalk", "colors", "color", "kleur", "picocolors", "ora", "debug",
        "winston", "pino", "bunyan", "log4js", "moment", "dayjs", "date-fns", "luxon", "uuid", "nanoid", "shortid",
        "crypto-js", "bignumber.js", "decimal.js", "validator", "joi", "yup", "zod", "ajv", "classnames", "clsx",
        "styled-components", "emotion", "tailwindcss", "postcss", "autoprefixer", "sass", "less", "stylus", "bootstrap",
        "jquery", "d3", "chart.js", "three", "redux", "react-redux", "mobx", "zustand", "recoil", "jotai", "formik",
        "react-router", "react-router-dom", "react-query", "swr", "mongoose", "mongodb", "mysql", "mysql2", "pg",
        "sequelize", "typeorm", "prisma", "knex", "redis", "ioredis", "sqlite3", "better-sqlite3", "electron",
        "electron-builder", "aws-sdk", "firebase", "firebase-admin", "stripe", "twilio", "nodemailer", "sharp", "jimp",
        "canvas", "cheerio", "jsdom", "marked", "markdown-it", "highlight.js", "handlebars", "ejs", "pug", "mustache",
        "nunjucks", "yaml", "js-yaml", "xml2js", "fast-xml-parser", "csv-parse", "papaparse", "qs", "query-string",
        "form-data", "busboy", "mime", "mime-types", "path-to-regexp", "http-proxy", "http-proxy-middleware", "ethers",
        "web3", "bn.js", "tweetnacl", "node-forge", "jose", "openai", "langchain", "core-js", "regenerator-runtime",
        "object-assign", "inherits", "safe-buffer", "string-width", "strip-ansi", "ansi-regex", "ansi-styles",
        "supports-color", "has-flag", "escape-string-regexp", "readable-stream", "buffer", "events", "process", "util",
        "path", "url", "punycode", "iconv-lite", "once", "wrappy", "isarray", "kind-of", "is-number", "fill-range",
        "braces", "micromatch", "picomatch", "event-stream", "flatmap-stream", "left-pad", "ua-parser-js", "coa", "rc",
        "eslint-scope", "node-ipc", "faker", "nx", "turbo", "lerna", "husky", "lint-staged", "serve", "http-server",
        "body", "raw-body", "cookie", "statuses", "depd", "send", "finalhandler", "accepts", "negotiator", "vary",
    ]

    static let popularGems: Set<String> = [
        "rails", "railties", "activesupport", "activerecord", "actionpack", "actionview", "activemodel", "actionmailer",
        "activejob", "actioncable", "activestorage", "rack", "rack-test", "rack-cors", "sinatra", "puma", "unicorn",
        "thin", "passenger", "rake", "bundler", "thor", "nokogiri", "json", "oj", "multi_json", "httparty", "faraday",
        "rest-client", "excon", "typhoeus", "net-http", "devise", "omniauth", "warden", "pundit", "cancancan", "bcrypt",
        "jwt", "doorkeeper", "rspec", "rspec-rails", "rspec-core", "minitest", "capybara", "selenium-webdriver",
        "factory_bot", "factory_bot_rails", "faker", "webmock", "vcr", "simplecov", "rubocop", "rubocop-rails",
        "standard", "brakeman", "bundler-audit", "pry", "pry-rails", "byebug", "debug", "irb", "sidekiq", "resque",
        "delayed_job", "good_job", "solid_queue", "redis", "hiredis", "pg", "mysql2", "sqlite3", "mongoid", "sequel",
        "kaminari", "will_paginate", "pagy", "ransack", "friendly_id", "paperclip", "carrierwave", "shrine",
        "image_processing", "mini_magick", "aws-sdk", "aws-sdk-s3", "aws-sdk-core", "fog", "stripe", "twilio-ruby",
        "sendgrid-ruby", "mail", "premailer", "sass", "sassc", "sass-rails", "sprockets", "sprockets-rails", "webpacker",
        "jsbundling-rails", "cssbundling-rails", "importmap-rails", "turbo-rails", "stimulus-rails", "tailwindcss-rails",
        "propshaft", "haml", "slim", "erubi", "jbuilder", "active_model_serializers", "dotenv", "dotenv-rails", "figaro",
        "bootsnap", "listen", "spring", "rubyzip", "mime-types", "addressable", "public_suffix", "concurrent-ruby",
        "i18n", "tzinfo", "zeitwerk", "activeadmin", "rails_admin", "sorbet", "graphql", "grape", "rouge", "kramdown",
        "redcarpet", "commonmarker", "chronic", "whenever", "clockwork", "rufus-scheduler", "bootstrap", "jquery-rails",
        "colorize", "rainbow", "tty-prompt", "highline", "ffi", "rexml", "strong_migrations", "lograge",
        "sentry-ruby", "sentry-rails", "honeybadger", "newrelic_rpm", "skylight", "rack-attack", "rack-mini-profiler",
        "bullet", "annotate", "letter_opener", "foreman", "capistrano", "kamal", "mina", "net-ssh", "net-scp", "ed25519",
        "bcrypt_pbkdf", "openssl", "digest", "rbnacl", "money", "money-rails", "geocoder", "countries", "phonelib",
    ]
}
