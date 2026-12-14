import Foundation

/// Where each package in a lockfile is downloaded from, read from the lockfile itself (npm, Yarn, pnpm, Bundler).
///
/// OSV checks *which* versions are installed; this checks *where they come from*. A package fetched over plain
/// HTTP can be swapped in transit; Yarn's `exec:` runs a script to produce the package; git and tarball URLs
/// bypass the registry, so malware reports never cover them; and a registry that appears in a lockfile for the
/// first time is how dependency-confusion and lockfile-tampering attacks show up in a pull request.
///
/// Lockfiles are untrusted input: they're read without following links, size-capped, and only URLs and package
/// names are taken from them, cleaned before they're shown.
public enum LockfileSources {
    public enum Kind: String, Sendable, Codable, Comparable {
        case insecureHTTP, exec, git, tarball, registry
        public static func < (a: Kind, b: Kind) -> Bool { a.rank < b.rank }
        var rank: Int { switch self { case .insecureHTTP: 0; case .exec: 1; case .git: 2; case .tarball: 3; case .registry: 4 } }
    }

    public struct Source: Sendable, Hashable {
        public let kind: Kind
        public let host: String      // "" for exec
        public let package: String
    }

    public struct Report: Sendable {
        public var supported = true
        /// Hosts packages are downloaded from (registries, tarball and git hosts), default registries included.
        public var hosts: Set<String> = []
        /// Anything other than a default registry over HTTPS.
        public var unusual: [Source] = []
    }

    static let defaultRegistries: Set<String> = ["registry.npmjs.org", "registry.yarnpkg.com", "registry.npmjs.com",
                                                 "rubygems.org", "index.rubygems.org", "gems.rubygems.org"]
    static let maxUnusual = 500

    public static func check(_ lockfiles: [DependencyScan.Lockfile]) -> [String: Report] {
        var out: [String: Report] = [:]
        for l in lockfiles { out[l.path] = report(for: l.path) }
        return out
    }

    public static func report(for path: String) -> Report {
        let name = (path as NSString).lastPathComponent
        var r = Report()
        guard ["package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "Gemfile.lock", "gems.locked"].contains(name) else {
            r.supported = false
            return r
        }
        guard let bytes = SSHRemediation.readNoFollow(path, limit: DependencyScan.maxLockfileBytes) else { r.supported = false; return r }
        let text = String(decoding: bytes, as: UTF8.self)
        var entries: [(package: String, location: String)] = []
        switch name {
        case "package-lock.json", "npm-shrinkwrap.json": entries = npm(bytes)
        case "yarn.lock": entries = yarn(text)
        case "pnpm-lock.yaml": entries = pnpm(text)
        default: entries = bundler(text)
        }
        for e in entries {
            guard let source = classify(e.location, package: e.package) else { continue }
            if !source.host.isEmpty { r.hosts.insert(source.host) }
            if !(source.kind == .registry && defaultRegistries.contains(source.host)), r.unusual.count < maxUnusual {
                r.unusual.append(source)
            }
        }
        r.unusual = Array(Set(r.unusual)).sorted { ($0.kind, $0.package) < ($1.kind, $1.package) }
        return r
    }

    /// Nil for local sources (file:, link:, workspace:, portal:, patch:), which are part of the project.
    static func classify(_ raw: String, package: String) -> Source? {
        let location = raw.trimmingCharacters(in: CharacterSet(charactersIn: "\"' "))
        let pkg = DependencyScan.display(package, limit: 214)
        let lower = location.lowercased()
        func host(_ s: String) -> String {
            // git+ssh://git@github.com/x, git@github.com:x/y, https://host/…
            var t = s
            if let r = t.range(of: "://") { t = String(t[r.upperBound...]) }
            if let at = t.firstIndex(of: "@"), at < (t.firstIndex(of: "/") ?? t.endIndex) { t = String(t[t.index(after: at)...]) }
            let h = t.prefix { $0 != "/" && $0 != ":" && $0 != "?" && $0 != "#" }
            return DependencyScan.display(h.lowercased(), limit: 100)
        }
        for local in ["file:", "link:", "workspace:", "portal:", "patch:"] where lower.hasPrefix(local) { return nil }
        if lower.hasPrefix("exec:") { return Source(kind: .exec, host: "", package: pkg) }
        if lower.hasPrefix("http://") { return Source(kind: .insecureHTTP, host: host(location), package: pkg) }
        if lower.hasPrefix("git") || lower.hasPrefix("ssh://") || lower.hasPrefix("github:") || lower.hasPrefix("gitlab:") || lower.hasPrefix("bitbucket:")
            || (lower.split(separator: "#").first ?? "").hasSuffix(".git") || lower.contains("codeload.github.com") {
            let h = lower.hasPrefix("github:") ? "github.com" : lower.hasPrefix("gitlab:") ? "gitlab.com" : lower.hasPrefix("bitbucket:") ? "bitbucket.org" : host(location)
            return Source(kind: .git, host: h, package: pkg)
        }
        if lower.hasPrefix("https://") {
            let h = host(location)
            // Registry tarballs live under /-/ (npm) or /gems/ (RubyGems); a GEM section's remote is a registry.
            let isRegistry = location.contains("/-/") || defaultRegistries.contains(h) || package.isEmpty
            return Source(kind: isRegistry ? .registry : .tarball, host: h, package: pkg)
        }
        return nil
    }

    // MARK: - Parsers

    /// package-lock v2/v3 (`packages`, keyed by install path) and v1 (`dependencies`, nested).
    static func npm(_ bytes: [UInt8]) -> [(package: String, location: String)] {
        guard let root = try? JSONSerialization.jsonObject(with: Data(bytes)) as? [String: Any] else { return [] }
        var out: [(String, String)] = []
        if let packages = root["packages"] as? [String: Any] {
            for (key, value) in packages {
                guard let v = value as? [String: Any], !(v["link"] as? Bool ?? false), let resolved = v["resolved"] as? String else { continue }
                let name = key.components(separatedBy: "node_modules/").last ?? key
                out.append((name, resolved))
            }
        }
        func walk(_ deps: [String: Any], depth: Int) {
            guard depth < 64 else { return }
            for (name, value) in deps {
                guard let v = value as? [String: Any] else { continue }
                if let resolved = v["resolved"] as? String { out.append((name, resolved)) }
                else if let version = v["version"] as? String, version.contains(":") { out.append((name, version)) }
                if let nested = v["dependencies"] as? [String: Any] { walk(nested, depth: depth + 1) }
            }
        }
        if root["packages"] == nil, let deps = root["dependencies"] as? [String: Any] { walk(deps, depth: 0) }
        return out
    }

    /// Yarn v1 (`resolved "url"`) and Yarn Berry (`resolution: "name@protocol:…"`).
    static func yarn(_ text: String) -> [(package: String, location: String)] {
        var out: [(String, String)] = []
        var current = ""
        for line in text.split(separator: "\n", omittingEmptySubsequences: true) {
            if !line.hasPrefix(" "), !line.hasPrefix("#"), line.hasSuffix(":") {
                // "left-pad@^1.0.0, left-pad@^1.1.0:" or "\"@scope/x@npm:1.0.0\":"
                let first = line.dropLast().split(separator: ",").first.map { $0.trimmingCharacters(in: CharacterSet(charactersIn: "\" ")) } ?? ""
                current = packageName(fromSpec: first)
                continue
            }
            let t = line.trimmingCharacters(in: .whitespaces)
            if t.hasPrefix("resolved ") {
                out.append((current, String(t.dropFirst("resolved ".count))))
            } else if t.hasPrefix("resolution: ") {
                // name@protocol:rest. npm: is the registry (location not in the lockfile), so it's skipped.
                let spec = t.dropFirst("resolution: ".count).trimmingCharacters(in: CharacterSet(charactersIn: "\""))
                let name = packageName(fromSpec: spec)
                let rest = String(spec.dropFirst(name.count + 1))
                if !rest.hasPrefix("npm:") { out.append((name, rest)) }
            }
        }
        return out
    }

    /// "@scope/name@range" → "@scope/name"; "name@range" → "name".
    static func packageName(fromSpec spec: String) -> String {
        let body = spec.hasPrefix("@") ? String(spec.dropFirst()) : spec
        let name = body.split(separator: "@", maxSplits: 1).first.map(String.init) ?? body
        return spec.hasPrefix("@") ? "@" + name : name
    }

    /// pnpm: `tarball:` and `repo:` entries, under the package key they belong to.
    static func pnpm(_ text: String) -> [(package: String, location: String)] {
        var out: [(String, String)] = []
        var current = ""
        for line in text.split(separator: "\n") {
            let indent = line.prefix { $0 == " " }.count
            let t = line.trimmingCharacters(in: .whitespaces)
            if indent == 2, t.hasSuffix(":") {
                // "/left-pad@1.3.0:" or "'@scope/x@1.0.0':"
                let key = t.dropLast().trimmingCharacters(in: CharacterSet(charactersIn: "'\"/"))
                current = packageName(fromSpec: key)
            }
            for field in ["tarball: ", "repo: "] {
                if let r = t.range(of: field) {
                    let value = t[r.upperBound...].prefix { $0 != "," && $0 != "}" }
                    out.append((current, String(value)))
                }
            }
        }
        return out
    }

    /// Bundler: `remote:` of GEM (registries) and GIT sections. PATH sections are local.
    static func bundler(_ text: String) -> [(package: String, location: String)] {
        var out: [(String, String)] = []
        var section = ""
        var remote = ""
        for line in text.split(separator: "\n", omittingEmptySubsequences: false) {
            if !line.hasPrefix(" "), !line.isEmpty { section = String(line); remote = ""; continue }
            let t = line.trimmingCharacters(in: .whitespaces)
            if t.hasPrefix("remote: ") {
                remote = String(t.dropFirst("remote: ".count))
                if section == "GEM" || section == "PLUGIN SOURCE" { out.append(("", remote)) }
            } else if section == "GIT", line.hasPrefix("    "), !line.hasPrefix("      "), let name = t.split(separator: " ").first {
                out.append((String(name), remote.hasSuffix(".git") || remote.hasPrefix("git") ? remote : "git+" + remote))
            }
        }
        return out
    }
}
