import Foundation
import SQLite3

/// Local monitor database (`monitor.sqlite` in Franger's data folder; FRANGER_DATA_DIR overrides it).
/// Same care as the history database: 0700 folder, 0600 file, opened by real path with NOFOLLOW.
/// Holds paths, code-signing identities, pids and counters only: never file contents or command lines.
public final class MonitorStore {
    /// The home folder whose credential files are ranked first in an incident's paths.
    public var home = NSHomeDirectory()
    let db: OpaquePointer
    public let path: String
    static let retentionDays: Double = 30
    static let maxAccessRows = 200_000

    public struct StoreError: Error, CustomStringConvertible { public let description: String }

    public static var defaultDirectory: String {
        if let d = ProcessInfo.processInfo.environment["FRANGER_DATA_DIR"], !d.isEmpty { return d }
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        return base.appendingPathComponent("Franger").path
    }

    /// Opens (creating if needed) for writing. Refuses to run as root: files in the user's folder must stay theirs.
    public init(directory: String = MonitorStore.defaultDirectory) throws {
        guard getuid() != 0 else { throw StoreError(description: "run the monitor as your own user, not with sudo (only eslogger needs sudo)") }
        let fm = FileManager.default
        try fm.createDirectory(atPath: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        try fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: directory)
        guard let real = Darwin.realpath(directory, nil) else { throw StoreError(description: "cannot resolve \(directory)") }
        path = String(cString: real) + "/monitor.sqlite"
        free(real)
        if !fm.fileExists(atPath: path) {
            guard fm.createFile(atPath: path, contents: nil, attributes: [.posixPermissions: 0o600]) else {
                throw StoreError(description: "cannot create \(path)")
            }
        }
        try fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: path)
        db = try Self.open(path, flags: SQLITE_OPEN_READWRITE)
        try exec("""
            PRAGMA journal_mode = WAL;
            PRAGMA secure_delete = ON;
            CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS accesses(id INTEGER PRIMARY KEY, at REAL NOT NULL, kind TEXT NOT NULL, path TEXT NOT NULL,
                destination TEXT, rules TEXT NOT NULL, category TEXT NOT NULL, write INTEGER NOT NULL, trust TEXT NOT NULL,
                exe TEXT NOT NULL, signing_id TEXT, team_id TEXT, platform INTEGER NOT NULL, adhoc INTEGER NOT NULL, cdhash TEXT,
                pid INTEGER NOT NULL, ppid INTEGER, rpid INTEGER, rpath TEXT);
            CREATE INDEX IF NOT EXISTS accesses_at ON accesses(at);
            CREATE TABLE IF NOT EXISTS incidents(id INTEGER PRIMARY KEY, dedupe TEXT NOT NULL, kind TEXT NOT NULL,
                severity INTEGER NOT NULL, title TEXT NOT NULL, detail TEXT NOT NULL, first_seen REAL NOT NULL, last_seen REAL NOT NULL,
                count INTEGER NOT NULL, accessor TEXT NOT NULL, categories TEXT NOT NULL, paths TEXT NOT NULL,
                exe TEXT NOT NULL, signing_id TEXT, team_id TEXT, platform INTEGER NOT NULL, adhoc INTEGER NOT NULL, cdhash TEXT,
                pid INTEGER NOT NULL, ppid INTEGER, rpid INTEGER, rpath TEXT);
            CREATE INDEX IF NOT EXISTS incidents_dedupe ON incidents(dedupe, last_seen);
            CREATE TABLE IF NOT EXISTS baseline(accessor TEXT NOT NULL, category TEXT NOT NULL, first_seen REAL NOT NULL,
                last_seen REAL NOT NULL, count INTEGER NOT NULL, cdhash TEXT, PRIMARY KEY(accessor, category));
            CREATE TABLE IF NOT EXISTS exclusions(id INTEGER PRIMARY KEY, accessor TEXT NOT NULL, category TEXT,
                created_at REAL NOT NULL, expires_at REAL NOT NULL, note TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS health(id INTEGER PRIMARY KEY CHECK(id = 1), json TEXT NOT NULL);
            """)
        // M4.5: where an incident's code came from, and the stealer behaviour (both nullable, so old rows stay valid).
        var columns: Set<String> = []
        try query("PRAGMA table_info(incidents)", []) { columns.insert($0.text(1)) }
        if !columns.contains("origin") { try exec("ALTER TABLE incidents ADD COLUMN origin TEXT") }
        if !columns.contains("behaviour") { try exec("ALTER TABLE incidents ADD COLUMN behaviour TEXT") }
    }

    /// Opens an existing database read-only (the app). Nil when the monitor has never run.
    public init?(readOnlyDirectory directory: String) {
        guard let real = Darwin.realpath(directory, nil) else { return nil }
        path = String(cString: real) + "/monitor.sqlite"
        free(real)
        // Read-write without CREATE: a read-only connection can't attach to a WAL database whose -shm is gone.
        // query_only stops this connection from changing anything.
        guard FileManager.default.fileExists(atPath: path), let h = try? Self.open(path, flags: SQLITE_OPEN_READWRITE) else { return nil }
        db = h
        sqlite3_exec(db, "PRAGMA query_only = ON", nil, nil, nil)
    }

    static func open(_ path: String, flags: Int32) throws -> OpaquePointer {
        var handle: OpaquePointer?
        guard sqlite3_open_v2(path, &handle, flags | SQLITE_OPEN_NOFOLLOW, nil) == SQLITE_OK, let handle else {
            sqlite3_close(handle)
            throw StoreError(description: "cannot open monitor database")
        }
        sqlite3_busy_timeout(handle, 3000)
        return handle
    }

    deinit { sqlite3_close(db) }

    // MARK: - Meta and baseline

    public func meta(_ key: String) throws -> String? {
        var v: String?
        try query("SELECT value FROM meta WHERE key = ?", [.text(key)]) { v = $0.text(0) }
        return v
    }

    public func setMeta(_ key: String, _ value: String) throws {
        try run("INSERT INTO meta(key, value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value = excluded.value", [.text(key), .text(value)])
    }

    /// When baseline learning began (set on first use).
    public func learningStarted(now: Date = Date()) throws -> Date {
        if let s = try meta("learning_started"), let t = Double(s) { return Date(timeIntervalSince1970: t) }
        try setMeta("learning_started", String(now.timeIntervalSince1970))
        return now
    }

    public struct BaselineEntry: Sendable, Hashable {
        public let accessor: String
        public let category: AssetCategory
        public let firstSeen: Date
        public var lastSeen: Date
        public var count: Int
        public var cdhash: String?
    }

    public func baseline() throws -> [BaselineEntry] {
        var out: [BaselineEntry] = []
        try query("SELECT accessor, category, first_seen, last_seen, count, cdhash FROM baseline ORDER BY first_seen", []) { r in
            guard let c = AssetCategory(rawValue: r.text(1)) else { return }
            out.append(BaselineEntry(accessor: r.text(0), category: c, firstSeen: r.date(2), lastSeen: r.date(3), count: r.int(4), cdhash: r.optText(5)))
        }
        return out
    }

    func saveBaseline(_ e: BaselineEntry) throws {
        try run("""
            INSERT INTO baseline(accessor, category, first_seen, last_seen, count, cdhash) VALUES(?,?,?,?,?,?)
            ON CONFLICT(accessor, category) DO UPDATE SET last_seen = excluded.last_seen, count = excluded.count, cdhash = excluded.cdhash
            """, [.text(e.accessor), .text(e.category.rawValue), .real(e.firstSeen.timeIntervalSince1970),
                  .real(e.lastSeen.timeIntervalSince1970), .int(Int64(e.count)), .optText(e.cdhash)])
    }

    // MARK: - Exclusions (always expire)

    public struct Exclusion: Sendable, Hashable, Identifiable {
        public let id: Int64
        public let accessor: String
        public let category: AssetCategory?
        public let createdAt: Date
        public let expiresAt: Date
        public let note: String

        /// Decoys are only covered by an exclusion made for decoys: nothing legitimate touches them, so a broad
        /// "ignore this program" must not quiet them.
        public func covers(accessor a: String, category c: AssetCategory, at: Date) -> Bool {
            a == accessor && (category == c || (category == nil && c != .canary)) && at < expiresAt
        }
    }

    /// Whether an incident is hidden by the active exclusions: it was last seen before an exclusion covering its
    /// program and every kind it lists was made (anything raised since then is shown, whatever the exclusions).
    /// Technique incidents (behaviour) are never hidden this way.
    public static func hides(_ exclusions: [Exclusion], _ inc: Incident, now: Date = Date()) -> Bool {
        guard inc.behaviour == nil, !inc.accessorKey.hasPrefix("behaviour:"), !inc.categories.isEmpty else { return false }
        return inc.categories.allSatisfy { c in
            exclusions.contains { $0.covers(accessor: inc.accessorKey, category: c, at: now) && inc.lastSeen <= $0.createdAt }
        }
    }

    @discardableResult
    public func addExclusion(accessor: String, category: AssetCategory?, days: Double, note: String, now: Date = Date()) throws -> Int64 {
        guard days > 0, days <= 365 else { throw StoreError(description: "exclusions last between a moment and 365 days") }
        try run("INSERT INTO exclusions(accessor, category, created_at, expires_at, note) VALUES(?,?,?,?,?)",
                [.text(accessor), .optText(category?.rawValue), .real(now.timeIntervalSince1970),
                 .real(now.addingTimeInterval(days * 86_400).timeIntervalSince1970), .text(note)])
        return sqlite3_last_insert_rowid(db)
    }

    public func exclusions(activeAt now: Date? = Date()) throws -> [Exclusion] {
        var out: [Exclusion] = []
        let sql = "SELECT id, accessor, category, created_at, expires_at, note FROM exclusions" + (now == nil ? "" : " WHERE expires_at > ?")
        try query(sql + " ORDER BY expires_at", now.map { [.real($0.timeIntervalSince1970)] } ?? []) { r in
            out.append(Exclusion(id: r.int64(0), accessor: r.text(1), category: r.optText(2).flatMap(AssetCategory.init(rawValue:)),
                                 createdAt: r.date(3), expiresAt: r.date(4), note: r.text(5)))
        }
        return out
    }

    // MARK: - Accesses and incidents

    func insert(_ a: SensitiveAccess) throws {
        let p = a.process
        try run("""
            INSERT INTO accesses(at, kind, path, destination, rules, category, write, trust, exe, signing_id, team_id, platform, adhoc,
                cdhash, pid, ppid, rpid, rpath) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            """, [.real(a.time.timeIntervalSince1970), .text(a.kind.rawValue), .text(a.path), .optText(a.destination),
                  .text(a.rules.joined(separator: ",")), .text(a.category.rawValue), .int(a.write ? 1 : 0), .text(a.trust.storageValue)]
                + Self.processValues(p) + [.optText(a.responsiblePath)])
    }

    static func processValues(_ p: ProcessIdentity) -> [Value] {
        [.text(p.executablePath), .optText(p.signingID), .optText(p.teamID), .int(p.platformBinary ? 1 : 0), .int(p.adhocSigned ? 1 : 0),
         .optText(p.cdhash), .int(Int64(p.pid)), p.ppid.map { .int(Int64($0)) } ?? .null, p.responsiblePid.map { .int(Int64($0)) } ?? .null]
    }

    static func process(_ r: Row, from i: Int32) -> ProcessIdentity {
        ProcessIdentity(executablePath: r.text(i), signingID: r.optText(i + 1), teamID: r.optText(i + 2), platformBinary: r.int(i + 3) != 0,
                        adhocSigned: r.int(i + 4) != 0, cdhash: r.optText(i + 5), pid: r.int(i + 6),
                        ppid: r.isNull(i + 7) ? nil : r.int(i + 7), responsiblePid: r.isNull(i + 8) ? nil : r.int(i + 8))
    }

    /// Adds an incident, or folds it into the same one seen within `window` (count, last seen, paths).
    func upsert(_ i: Incident, dedupe: String, window: TimeInterval) throws -> Bool {
        var existing: (Int64, Int, String)?
        // Never folds into an incident from before the list was cleared (by row): new activity starts a new one.
        // The clearing record itself always folds.
        let floor = window.isInfinite ? 0 : i.lastSeen.timeIntervalSince1970 - window
        let minID = dedupe == Self.clearedDedupe ? 0 : try clearedID()
        try query("SELECT id, count, paths FROM incidents WHERE dedupe = ? AND last_seen >= ? AND id > ? ORDER BY last_seen DESC LIMIT 1",
                  [.text(dedupe), .real(floor), .int(minID)]) { existing = ($0.int64(0), $0.int(1), $0.text(2)) }
        if let (id, count, paths) = existing {
            // At most 20 paths, by priority: canonical credential files (id_ed25519, login.keychain-db, ...), then the
            // first 10 already recorded (earlier evidence is never pushed out by later reads), then other well-known
            // names, then the newest report's, then the rest.
            let old = paths.split(separator: "\n").map(String.init)
            var all: [String] = []
            // The newest report's first path always gets a slot too (sweep reports put their triggering file first).
            // Canonical paths are de-duplicated before anything else; only 8 such files exist, so they need no cap.
            let rank = { MonitorEngine.wellKnownRank($0, home: self.home) }
            var seen = Set<String>()
            let canonical = (old + i.paths).filter { rank($0) == 2 && seen.insert($0).inserted }
            for p in canonical + i.paths.prefix(1) + old.prefix(10) + (old + i.paths).filter({ rank($0) == 1 }) + i.paths + old
            where !all.contains(p) && all.count < 20 { all.append(p) }
            // Latest wording wins (a growing multi-category incident lists more kinds each time).
            try run("""
                UPDATE incidents SET last_seen = ?, count = ?, paths = ?, severity = MAX(severity, ?), title = ?, detail = ?, categories = ?,
                    origin = COALESCE(origin, ?), behaviour = COALESCE(behaviour, ?)
                WHERE id = ?
                """, [.real(i.lastSeen.timeIntervalSince1970), .int(Int64(count + 1)), .text(all.joined(separator: "\n")),
                      .int(Int64(i.severity.rawValue)), .text(i.title), .text(i.detail),
                      .text(i.categories.map(\.rawValue).joined(separator: ",")), Self.originValue(i.origin), .optText(i.behaviour?.rawValue),
                      .int(id)])
            return false
        }
        try run("""
            INSERT INTO incidents(dedupe, kind, severity, title, detail, first_seen, last_seen, count, accessor, categories, paths,
                exe, signing_id, team_id, platform, adhoc, cdhash, pid, ppid, rpid, rpath, origin, behaviour)
                VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            """, [.text(dedupe), .text(i.kind.rawValue), .int(Int64(i.severity.rawValue)), .text(i.title), .text(i.detail),
                  .real(i.firstSeen.timeIntervalSince1970), .real(i.lastSeen.timeIntervalSince1970), .int(Int64(i.count)),
                  .text(i.accessorKey), .text(i.categories.map(\.rawValue).joined(separator: ",")), .text(i.paths.joined(separator: "\n"))]
                + Self.processValues(i.process) + [.optText(i.responsiblePath), Self.originValue(i.origin), .optText(i.behaviour?.rawValue)])
        return true
    }

    static func originValue(_ o: Origin?) -> Value {
        .optText(o.flatMap { try? encoder.encode($0) }.map { String(decoding: $0, as: UTF8.self) })
    }

    public func recentAccesses(limit: Int = 200, unexpectedOnly: Bool = false) throws -> [SensitiveAccess] {
        var out: [SensitiveAccess] = []
        try query("""
            SELECT id, at, kind, path, destination, rules, category, write, trust, exe, signing_id, team_id, platform, adhoc, cdhash,
                pid, ppid, rpid, rpath FROM accesses \(unexpectedOnly ? "WHERE trust = ''" : "") ORDER BY at DESC, id DESC LIMIT ?
            """, [.int(Int64(limit))]) { r in
            out.append(SensitiveAccess(id: r.int64(0), time: r.date(1), kind: EventKind(rawValue: r.text(2)) ?? .open, path: r.text(3),
                                       destination: r.optText(4), rules: r.text(5).split(separator: ",").map(String.init),
                                       category: AssetCategory(rawValue: r.text(6)) ?? .watched, write: r.int(7) != 0,
                                       process: Self.process(r, from: 9), responsiblePath: r.optText(18), trust: Trust(storageValue: r.text(8))))
        }
        return out
    }

    /// When the incident list was last cleared: incidents last seen before then are hidden (not deleted).
    public func clearedAt() throws -> Date? {
        try meta("incidents_cleared_at").flatMap(Double.init).map { Date(timeIntervalSince1970: $0) }
    }

    /// Clears the incident list: hides every incident seen so far, and starts new ones fresh instead of folding into
    /// them. Nothing is deleted (the incidents and the access history stay, `includeCleared` shows them), and the
    /// clearing is itself recorded as an incident, so something clearing the list to hide its tracks shows up.
    public func clearIncidents(by who: String, now: Date = Date()) throws {
      try transaction {
        // By row, not by time: everything stored up to now is hidden; anything written after (whatever its event
        // time, e.g. a flush that was in flight) stays visible.
        let hidden = try incidents(limit: 100_000).filter { $0.title != Self.clearedTitle }
        guard !hidden.isEmpty else { return } // nothing to hide, nothing to record
        let high = hidden.filter { $0.severity == .high }.count
        var maxID: Int64 = 0
        try query("SELECT COALESCE(MAX(id), 0) FROM incidents", []) { maxID = $0.int64(0) }
        try setMeta("incidents_cleared_id", String(maxID))
        try setMeta("incidents_cleared_at", String(now.timeIntervalSince1970))
        let t = now.addingTimeInterval(0.001)
        // Medium when it hid high alerts: clearing those is exactly what malware would want.
        let i = Incident(kind: .settingsChanged, severity: high > 0 ? .medium : .low, title: Self.clearedTitle,
                         detail: "\(hidden.count) earlier alert(s)" + (high > 0 ? ", \(high) of them high," : "") + " were cleared by \(who). "
                            + "They're kept, not deleted: `frangerctl monitor status --all` lists them. If you didn't clear them, check what else ran.",
                         firstSeen: t, lastSeen: t, count: 1, accessorKey: "franger-settings", categories: [], paths: [],
                         process: ProcessIdentity(executablePath: who, pid: 0), responsiblePath: nil, origin: nil)
        // One record for all clearings: it keeps the highest severity, counts them, and keeps the earlier clearings
        // in its detail (newest first), so repeated clears neither push it out of view nor overwrite who did what.
        var earlier = ""
        try query("SELECT detail FROM incidents WHERE dedupe = ? LIMIT 1", [.text(Self.clearedDedupe)]) { earlier = $0.text(0) }
        var record = i
        let stamp = now.formatted(date: .abbreviated, time: .standard)
        record.detail = "\(stamp): " + i.detail + (earlier.isEmpty ? "" : "\n\nEarlier:\n" + String(earlier.prefix(4000)))
        _ = try upsert(record, dedupe: Self.clearedDedupe, window: .infinity)
      }
    }

    static let clearedDedupe = "settings-changed|alerts-cleared"

    func clearedID() throws -> Int64 { try meta("incidents_cleared_id").flatMap { Int64($0) } ?? 0 }

    static let clearedTitle = "Alerts cleared"

    /// Incidents since the list was last cleared; the record of each clearing always stays in the list.
    public func incidents(limit: Int = 100, includeCleared: Bool = false) throws -> [Incident] {
        var out: [Incident] = []
        let since = includeCleared ? 0 : try clearedID()
        try query("""
            SELECT id, kind, severity, title, detail, first_seen, last_seen, count, accessor, categories, paths,
                exe, signing_id, team_id, platform, adhoc, cdhash, pid, ppid, rpid, rpath, origin, behaviour
                FROM incidents WHERE id > ? OR dedupe = ? ORDER BY (dedupe = ?) DESC, last_seen DESC LIMIT ?
            """, [.int(since), .text(Self.clearedDedupe), .text(Self.clearedDedupe), .int(Int64(limit))]) { r in
            out.append(Incident(id: r.int64(0), kind: Incident.Kind(rawValue: r.text(1)) ?? .unattributed,
                                severity: Incident.Severity(rawValue: r.int(2)) ?? .low, title: r.text(3), detail: r.text(4),
                                firstSeen: r.date(5), lastSeen: r.date(6), count: r.int(7), accessorKey: r.text(8),
                                categories: r.text(9).split(separator: ",").compactMap { AssetCategory(rawValue: String($0)) },
                                paths: r.text(10).split(separator: "\n").map(String.init),
                                process: Self.process(r, from: 11), responsiblePath: r.optText(20),
                                origin: r.optText(21).flatMap { try? Self.decoder.decode(Origin.self, from: Data($0.utf8)) },
                                behaviour: r.optText(22).flatMap(Behaviour.init(rawValue:))))
        }
        return out
    }

    public func accessCount() throws -> Int {
        var n = 0
        try query("SELECT COUNT(*) FROM accesses", []) { n = $0.int(0) }
        return n
    }

    // MARK: - Health

    public func saveHealth(_ h: MonitorHealth) throws {
        let json = String(decoding: try Self.encoder.encode(h), as: UTF8.self)
        try run("INSERT INTO health(id, json) VALUES(1, ?) ON CONFLICT(id) DO UPDATE SET json = excluded.json", [.text(json)])
    }

    public func health() throws -> MonitorHealth? {
        var h: MonitorHealth?
        try query("SELECT json FROM health WHERE id = 1", []) { h = try? Self.decoder.decode(MonitorHealth.self, from: Data($0.text(0).utf8)) }
        return h
    }

    /// Keeps the access log bounded: 30 days, and at most 200,000 rows.
    public func prune(now: Date = Date()) throws {
        try run("DELETE FROM accesses WHERE at < ?", [.real(now.addingTimeInterval(-Self.retentionDays * 86_400).timeIntervalSince1970)])
        try run("DELETE FROM accesses WHERE id <= (SELECT id FROM accesses ORDER BY id DESC LIMIT 1 OFFSET ?)", [.int(Int64(Self.maxAccessRows))])
        try run("DELETE FROM exclusions WHERE expires_at < ?", [.real(now.addingTimeInterval(-30 * 86_400).timeIntervalSince1970)])
    }

    public func transaction(_ body: () throws -> Void) throws {
        try exec("BEGIN IMMEDIATE")
        do { try body(); try exec("COMMIT") } catch { try? exec("ROLLBACK"); throw error }
    }

    static let encoder: JSONEncoder = { let e = JSONEncoder(); e.dateEncodingStrategy = .secondsSince1970; e.outputFormatting = .sortedKeys; return e }()
    static let decoder: JSONDecoder = { let d = JSONDecoder(); d.dateDecodingStrategy = .secondsSince1970; return d }()

    // MARK: - SQLite helpers

    enum Value {
        case int(Int64), real(Double), text(String), null
        static func optText(_ s: String?) -> Value { s.map { .text($0) } ?? .null }
    }

    struct Row {
        let stmt: OpaquePointer
        func isNull(_ i: Int32) -> Bool { sqlite3_column_type(stmt, i) == SQLITE_NULL }
        func text(_ i: Int32) -> String { sqlite3_column_text(stmt, i).map { String(cString: $0) } ?? "" }
        func optText(_ i: Int32) -> String? { isNull(i) ? nil : text(i) }
        func real(_ i: Int32) -> Double { sqlite3_column_double(stmt, i) }
        func date(_ i: Int32) -> Date { Date(timeIntervalSince1970: real(i)) }
        func int64(_ i: Int32) -> Int64 { sqlite3_column_int64(stmt, i) }
        func int(_ i: Int32) -> Int { Int(sqlite3_column_int64(stmt, i)) }
    }

    private static let transient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)

    private func fail(_ what: String) -> StoreError { StoreError(description: "\(what): \(String(cString: sqlite3_errmsg(db)))") }

    func exec(_ sql: String) throws {
        guard sqlite3_exec(db, sql, nil, nil, nil) == SQLITE_OK else { throw fail("exec") }
    }

    func query(_ sql: String, _ binds: [Value], row: (Row) throws -> Void) throws {
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let stmt else { throw fail("prepare") }
        defer { sqlite3_finalize(stmt) }
        for (i, v) in binds.enumerated() {
            let idx = Int32(i + 1)
            switch v {
            case .int(let x): sqlite3_bind_int64(stmt, idx, x)
            case .real(let x): sqlite3_bind_double(stmt, idx, x)
            case .text(let s): sqlite3_bind_text(stmt, idx, s, -1, Self.transient)
            case .null: sqlite3_bind_null(stmt, idx)
            }
        }
        while true {
            let rc = sqlite3_step(stmt)
            if rc == SQLITE_ROW { try row(Row(stmt: stmt)); continue }
            if rc == SQLITE_DONE { return }
            throw fail("step")
        }
    }

    func run(_ sql: String, _ binds: [Value]) throws { try query(sql, binds) { _ in } }
}
