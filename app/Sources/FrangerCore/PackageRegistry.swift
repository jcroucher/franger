import Foundation

/// What the public registry says about a package version (PLAN §5.7, A4–A5): whether it exists, when it and the
/// package were published, and, for npm, whether it was built with provenance and by whom.
///
/// **Opt-in.** This is the only dependency check that asks a server about specific packages. It sends package names
/// to the registry they came from (registry.npmjs.org, rubygems.org), the same servers your package manager already
/// downloads them from, and nothing else: no versions, project names or paths. It only asks about packages added or
/// updated since the last check and the project's direct dependencies, at most `maxLookups` per check, and keeps the
/// answers for `cacheLifetime` (`registry-cache.json` in Franger's data folder, mode 600).
///
/// Responses are untrusted: size-capped, parsed as JSON only, and names are checked against each registry's
/// naming rules before they go into a URL.
public struct PackageRegistry: Sendable {
    public struct Info: Codable, Sendable, Equatable {
        public var exists = true            // the package is on the registry
        public var versionExists = true     // this version is on it
        public var takenDown = false        // npm replaced it with a security placeholder, or it was unpublished
        public var created: Date?           // the package's first release
        public var published: Date?         // this version's release
        public var attested: Bool?          // npm: this version has provenance (nil: unknown)
        public var previousAttested: Bool?  // npm: the version released before it did
        public var publisher: String?       // npm: the account that published this version
        public var previousPublisher: String?
        public var previousPublished: Date?     // the release before it in the same major line
        /// npm: everyone who published or maintained any earlier release. A publisher outside it is new to the package.
        public var previousMaintainers: [String] = []
        public var fetched = Date()
    }

    public enum Answer: Sendable { case found(Data), notFound, failed(String) }
    public typealias Fetch = @Sendable (URL) -> Answer

    public let cachePath: String
    let fetch: Fetch
    public static let maxLookups = 300
    static let cacheLifetime: TimeInterval = 3 * 86400
    static let maxBytes = 48 << 20

    public init(directory: String = HistoryStore.defaultDirectory, fetch: @escaping Fetch = PackageRegistry.download) {
        cachePath = directory + "/registry-cache.json"
        self.fetch = fetch
    }

    public static let supportedEcosystems: Set<String> = ["npm", "RubyGems"]

    /// Looks up each package (cached answers first). Keys are `ecosystem|name@version`.
    public func lookup(_ wanted: [(ecosystem: String, package: DependencyScan.Package)], now: Date = Date()) -> [String: Info] {
        var cache = loadCache()
        var out: [String: Info] = [:]
        var fetched: [String: Answer] = [:] // one request per package name, shared by its versions
        var lookups = 0
        for w in wanted {
            let key = w.ecosystem + "|" + w.package.key
            if out[key] != nil { continue }
            if let c = cache[key], now.timeIntervalSince(c.fetched) < Self.cacheLifetime { out[key] = c; continue }
            guard let url = Self.url(ecosystem: w.ecosystem, name: w.package.name) else { continue }
            let nameKey = w.ecosystem + "|" + w.package.name
            if fetched[nameKey] == nil {
                guard lookups < Self.maxLookups else { continue }
                lookups += 1
                fetched[nameKey] = fetch(url)
            }
            let info: Info?
            switch fetched[nameKey]! {
            case .notFound: info = Info(exists: false, versionExists: false, fetched: now)
            case .failed: info = nil
            case .found(let data):
                info = w.ecosystem == "npm" ? Self.npm(data, version: w.package.version, now: now)
                                            : Self.rubygems(data, version: w.package.version, now: now)
            }
            if let info { out[key] = info; cache[key] = info }
        }
        saveCache(cache.filter { now.timeIntervalSince($0.value.fetched) < Self.cacheLifetime })
        return out
    }

    // MARK: - Names and URLs

    static func url(ecosystem: String, name: String) -> URL? {
        switch ecosystem {
        case "npm":
            // npm names: lowercase URL-safe characters, an optional @scope/, at most 214 characters (older packages
            // may have capitals).
            guard name.count <= 214, name.range(of: #"^(@[A-Za-z0-9][A-Za-z0-9._~-]*/)?[A-Za-z0-9._~-][A-Za-z0-9._~-]*$"#,
                                                options: .regularExpression) != nil, !name.hasPrefix("."), !name.contains("..") else { return nil }
            return URL(string: "https://registry.npmjs.org/" + name.replacingOccurrences(of: "/", with: "%2F"))
        case "RubyGems":
            guard name.count <= 128, name.range(of: #"^[A-Za-z0-9][A-Za-z0-9._-]*$"#, options: .regularExpression) != nil,
                  !name.contains("..") else { return nil }
            return URL(string: "https://rubygems.org/api/v1/versions/" + name + ".json")
        default:
            return nil
        }
    }

    // MARK: - Parsing

    static func date(_ any: Any?) -> Date? {
        guard let s = any as? String else { return nil }
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        if let d = f.date(from: s) { return d }
        f.formatOptions = [.withInternetDateTime]
        return f.date(from: s)
    }

    static func isPrerelease(_ v: String) -> Bool { v.contains("-") }
    static func major(_ v: String) -> Substring { v.split(separator: ".").first ?? Substring(v) }

    /// npm's full package document: `time` (per version, `created`, `unpublished`), `versions[v].dist.attestations`,
    /// `versions[v]._npmUser` and `maintainers`, `dist-tags`.
    static func npm(_ data: Data, version: String, now: Date) -> Info? {
        guard let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return nil }
        var info = Info(fetched: now)
        let time = root["time"] as? [String: Any] ?? [:]
        let versions = root["versions"] as? [String: Any] ?? [:]
        let latest = (root["dist-tags"] as? [String: Any])?["latest"] as? String
        // npm takes malware down by replacing the package with "0.0.1-security"; unpublished packages keep only `time`.
        info.takenDown = time["unpublished"] != nil || (latest?.hasSuffix("-security") ?? false)
        info.created = date(time["created"])
        info.published = date(time[version])
        guard let v = versions[version] as? [String: Any] else {
            info.versionExists = false
            return info
        }
        func attested(_ v: [String: Any]) -> Bool { ((v["dist"] as? [String: Any])?["attestations"] as? [String: Any]) != nil }
        func user(_ v: [String: Any]) -> String? { (v["_npmUser"] as? [String: Any])?["name"] as? String }
        info.attested = attested(v)
        info.publisher = user(v)
        // The release before this one in the same major line (4.x and 5.x are often published by different people,
        // and only newer lines use provenance), skipping pre-releases unless this is one.
        if let mine = info.published {
            let earlier = versions.keys.compactMap { k -> (String, Date)? in
                guard k != version, let d = date(time[k]), d < mine else { return nil }
                return (k, d)
            }
            let sameLine = earlier.filter { major($0.0) == major(version) && (!isPrerelease($0.0) || isPrerelease(version)) }
            if let prev = sameLine.max(by: { $0.1 < $1.1 }), let pv = versions[prev.0] as? [String: Any] {
                info.previousAttested = attested(pv)
                info.previousPublisher = user(pv)
                info.previousPublished = prev.1
            }
            var people: Set<String> = []
            for (k, _) in earlier {
                guard let v = versions[k] as? [String: Any] else { continue }
                if let u = user(v) { people.insert(u) }
                for m in v["maintainers"] as? [[String: Any]] ?? [] { if let n = m["name"] as? String { people.insert(n) } }
            }
            info.previousMaintainers = people.sorted()
        }
        return info
    }

    /// RubyGems' versions list: `[{number, platform, created_at}]`. Lockfile versions may carry a platform suffix.
    static func rubygems(_ data: Data, version: String, now: Date) -> Info? {
        guard let list = try? JSONSerialization.jsonObject(with: data) as? [[String: Any]] else { return nil }
        var info = Info(fetched: now)
        let dated = list.compactMap { e -> (String, String, Date)? in
            guard let n = e["number"] as? String, let d = date(e["created_at"]) else { return nil }
            return (n, e["platform"] as? String ?? "ruby", d)
        }
        info.exists = !dated.isEmpty
        info.created = dated.map(\.2).min()
        let match = dated.filter { $0.0 == version || version == $0.0 + "-" + $0.1 }
        info.versionExists = !match.isEmpty
        info.published = match.map(\.2).min()
        return info
    }

    // MARK: - Network and cache

    private final class Box: @unchecked Sendable { var answer: Answer = .failed("no response") }

    /// HTTPS GET with an ephemeral session (no cookies or cache), a 30-second timeout and a size cap.
    public static let download: Fetch = { url in
        var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 30)
        request.setValue("Franger", forHTTPHeaderField: "User-Agent")
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        let config = URLSessionConfiguration.ephemeral
        config.httpCookieStorage = nil
        config.urlCache = nil
        config.timeoutIntervalForResource = 120
        let session = URLSession(configuration: config)
        defer { session.finishTasksAndInvalidate() }
        let box = Box()
        let done = DispatchSemaphore(value: 0)
        session.dataTask(with: request) { data, response, error in
            defer { done.signal() }
            if let error { box.answer = .failed(error.localizedDescription); return }
            guard let http = response as? HTTPURLResponse, http.url?.host == url.host else { box.answer = .failed("unexpected response"); return }
            switch http.statusCode {
            case 200:
                guard let data, data.count <= maxBytes else { box.answer = .failed("response too large"); return }
                box.answer = .found(data)
            case 404, 410: box.answer = .notFound
            default: box.answer = .failed("HTTP \(http.statusCode)")
            }
        }.resume()
        done.wait()
        return box.answer
    }

    func loadCache() -> [String: Info] {
        guard let bytes = SSHRemediation.readNoFollow(cachePath, limit: 32 << 20) else { return [:] }
        let d = JSONDecoder()
        d.dateDecodingStrategy = .secondsSince1970
        return (try? d.decode([String: Info].self, from: Data(bytes))) ?? [:]
    }

    func saveCache(_ c: [String: Info]) {
        let e = JSONEncoder()
        e.dateEncodingStrategy = .secondsSince1970
        guard let data = try? e.encode(c) else { return }
        let dir = (cachePath as NSString).deletingLastPathComponent
        try? FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let temp = dir + "/.registry-cache-\(UUID().uuidString).json"
        guard FileManager.default.createFile(atPath: temp, contents: data, attributes: [.posixPermissions: 0o600]) else { return }
        if rename(temp, cachePath) != 0 { try? FileManager.default.removeItem(atPath: temp) }
    }
}
