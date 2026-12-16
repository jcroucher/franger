import Foundation

/// Every package Franger has seen in each lockfile, with when it first saw it, plus the hosts each lockfile
/// downloads from. It answers "how long has this been here?" (a package reported as malicious today that you've had
/// for three weeks is a different emergency from one added an hour ago) and "what changed since the last check?".
///
/// Stored in Franger's data folder (`deps-inventory.json`, mode 600). Only names and versions, never file contents.
/// A lockfile that couldn't be checked keeps its previous record: it isn't treated as emptied.
public struct DependencyInventory: Sendable {
    public let path: String

    public init(directory: String = HistoryStore.defaultDirectory) { path = directory + "/deps-inventory.json" }

    /// Snapshot runs without their own data folder must not write into the real one.
    public static var enabled: Bool {
        let env = ProcessInfo.processInfo.environment
        return !(env["FRANGER_SNAPSHOT_DIR"] != nil && env["FRANGER_DATA_DIR"] == nil)
    }

    /// The whole dependency check as the app and CLI run it: OSV, where packages come from, and what changed.
    /// `registry` (opt-in) asks the public registries about new and direct dependencies: see PackageRegistry.
    public static func check(projects: [String], tool: DependencyScan.Tool?, database: OSVDatabase = OSVDatabase(),
                             inventory: DependencyInventory? = DependencyInventory.enabled ? DependencyInventory() : nil,
                             registry: PackageRegistry? = nil, previous: Record? = nil)
        -> (DependencyScan.Result, AuditSection, Record?) {
        let r = DependencyScan.scan(projects: projects, tool: tool, database: database)
        let sources = LockfileSources.check(r.lockfiles)
        // `previous`: the changes shown so far. With no inventory (a re-check that mustn't move the baseline) they're
        // reused as they are; otherwise a lockfile with no new changes keeps the ones not yet replaced.
        var record = inventory?.record(r, sources: sources)
        if let previous { record = record.map { $0.keepingChanges(from: previous) } ?? previous }
        let packages = PackageChecks.run(r, sources: sources, record: record, registry: registry)
        return (r, DependencyScan.section(from: r, toolAvailable: tool != nil, sources: sources, inventory: record, packages: packages), record)
    }

    struct Stored: Codable {
        var version = 1
        var lockfiles: [String: Entry] = [:]
    }

    struct Entry: Codable {
        var packages: [String: Double]          // "name@version" → first seen (seconds since 1970)
        var hosts: [String: Double]             // download host → first seen
        var checkedAt: Double
    }

    public struct Changes: Sendable, Equatable, Codable {
        public var firstCheck = false
        public var added: [DependencyScan.Package] = []
        public var removed: [DependencyScan.Package] = []
        public var updated: [Update] = []
        /// Download hosts that weren't in this lockfile at the last check.
        public var newHosts: [String] = []
        public var isEmpty: Bool { added.isEmpty && removed.isEmpty && updated.isEmpty && newHosts.isEmpty }

        public struct Update: Sendable, Equatable, Codable { public let name, from, to: String }
    }

    public struct Record: Sendable, Codable {
        public var changes: [String: Changes] = [:]             // lockfile path → changes
        var firstSeen: [String: [String: Double]] = [:]          // lockfile path → package key → time
        public func firstSeen(_ lockfile: String, _ package: DependencyScan.Package) -> Date? {
            firstSeen[lockfile]?[package.key].map { Date(timeIntervalSince1970: $0) }
        }
        /// This record plus `earlier`'s changes not yet shown away: added and updated packages still installed at that
        /// version, removals not since re-added, and new download hosts. A full scan starts afresh instead.
        public func keepingChanges(from earlier: Record) -> Record {
            var out = self
            for (path, f) in earlier.firstSeen where out.firstSeen[path] == nil { out.firstSeen[path] = f }
            for (path, old) in earlier.changes where !old.isEmpty {
                var c = out.changes[path] ?? Changes()
                let present = out.firstSeen[path] ?? [:]
                let checkedNow = out.changes[path] != nil // when not checked this time, keep everything
                func installed(_ name: String, _ version: String) -> Bool {
                    !checkedNow || present[DependencyScan.Package(name: name, version: version).key] != nil
                }
                for p in old.added where installed(p.name, p.version) && !c.added.contains(p) { c.added.append(p) }
                for u in old.updated where installed(u.name, u.to) && !c.updated.contains(u) && !c.updated.contains(where: { $0.name == u.name }) {
                    c.updated.append(u)
                }
                for p in old.removed where !c.removed.contains(p) && !(checkedNow && present.keys.contains { $0.hasPrefix(p.name + "@") }) {
                    c.removed.append(p)
                }
                for h in old.newHosts where !c.newHosts.contains(h) { c.newHosts.append(h) }
                out.changes[path] = c
            }
            return out
        }
    }

    /// Compares this check with the stored one, then stores it. Only lockfiles that were checked are updated.
    @discardableResult
    public func record(_ r: DependencyScan.Result, sources: [String: LockfileSources.Report], now: Date = Date()) -> Record {
        var stored = load()
        var out = Record()
        let t = now.timeIntervalSince1970
        for l in r.lockfiles where r.checked.contains(l.path) {
            let current = r.packages[l.path] ?? []
            let hosts = sources[l.path]?.hosts ?? []
            let previous = stored.lockfiles[l.path]
            var changes = Changes(firstCheck: previous == nil)
            var entry = Entry(packages: [:], hosts: [:], checkedAt: t)
            for p in current { entry.packages[p.key] = previous?.packages[p.key] ?? t }
            for h in hosts { entry.hosts[h] = previous?.hosts[h] ?? t }
            if let previous {
                let before = Set(previous.packages.keys.compactMap(Self.package))
                let now = Set(current)
                let beforeByName = Dictionary(grouping: before, by: \.name)
                let nowByName = Dictionary(grouping: now, by: \.name)
                for name in Set(beforeByName.keys).union(nowByName.keys).sorted() {
                    let was = Set(beforeByName[name] ?? []), is_ = Set(nowByName[name] ?? [])
                    if was == is_ { continue }
                    if was.count == 1, is_.count == 1 {
                        changes.updated.append(.init(name: name, from: was.first!.version, to: is_.first!.version))
                    } else {
                        changes.added += is_.subtracting(was).sorted()
                        changes.removed += was.subtracting(is_).sorted()
                    }
                }
                changes.newHosts = hosts.subtracting(previous.hosts.keys).sorted()
            }
            stored.lockfiles[l.path] = entry
            out.changes[l.path] = changes
            out.firstSeen[l.path] = entry.packages
        }
        // Forget lockfiles that no longer exist (a deleted project), not ones that just weren't scanned this time.
        for key in stored.lockfiles.keys where !FileManager.default.fileExists(atPath: key) { stored.lockfiles[key] = nil }
        save(stored)
        return out
    }

    static func package(_ key: String) -> DependencyScan.Package? {
        // The version never contains "@"; scoped names (@scope/x) do.
        guard let at = key.lastIndex(of: "@"), at != key.startIndex else { return nil }
        return DependencyScan.Package(name: String(key[..<at]), version: String(key[key.index(after: at)...]))
    }

    func load() -> Stored {
        guard let bytes = SSHRemediation.readNoFollow(path, limit: 256 << 20),
              let s = try? JSONDecoder().decode(Stored.self, from: Data(bytes)), s.version == 1 else { return Stored() }
        return s
    }

    func save(_ s: Stored) {
        guard let data = try? JSONEncoder().encode(s) else { return }
        let dir = (path as NSString).deletingLastPathComponent
        try? FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let temp = dir + "/.deps-inventory-\(UUID().uuidString).json"
        guard SSHRemediation.writeNew(temp, [UInt8](data), mode: 0o600) else { return }
        if rename(temp, path) != 0 { unlink(temp) }
    }
}
