import Foundation
import SQLite3

public struct HistoryEvent: Sendable, Hashable, Identifiable {
    public enum Kind: String, Sendable { case new, resolved, reopened, added, removed, changed }
    public let id: Int64
    public let kind: Kind
    public let subjectKind: String // finding, launch-item, audit, listener, project
    public let title: String
    public let detail: String
    public let severity: Severity
    public let changedAt: Date?    // when the thing itself changed (e.g. file date), if known
}

public struct ActivityItem: Sendable, Hashable, Identifiable {
    public enum Kind: String, Sendable { case run, protect, refused, factors }
    public let id: Int64
    public let at: Date
    public let kind: Kind
    public let project: String
    public let detail: String
}

public struct HistoryScan: Sendable, Hashable, Identifiable {
    public let id: Int64
    public let startedAt: Date
    public let isBaseline: Bool
    public let openFindings: Int
    public let events: [HistoryEvent]
}

/// Local findings and snapshot database (PLAN §5.4, §8: SQLite, restrictive permissions).
///
/// Stores redacted findings and snapshots of security settings, launch items, exposed listeners and
/// projects, and records what changed between scans. Holds names, paths and states only, never secret
/// values (findings never carry them). Something not checked in a scan (folder no longer scanned,
/// code scan incomplete or unavailable) is never marked resolved or removed.
public final class HistoryStore {
    private let db: OpaquePointer
    static let retentionDays: Double = 365

    public static var defaultDirectory: String {
        if let d = ProcessInfo.processInfo.environment["FRANGER_DATA_DIR"], !d.isEmpty { return d }
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        return base.appendingPathComponent("Franger").path
    }

    public struct StoreError: Error, CustomStringConvertible { public let description: String }

    public init(directory: String = HistoryStore.defaultDirectory) throws {
        let fm = FileManager.default
        try fm.createDirectory(atPath: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        try fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: directory)
        // SQLITE_OPEN_NOFOLLOW rejects a symlink anywhere in the path, so open via the real path.
        guard let real = Darwin.realpath(directory, nil) else { throw StoreError(description: "cannot resolve \(directory)") }
        let path = String(cString: real) + "/history.sqlite"
        free(real)
        if !fm.fileExists(atPath: path) {
            guard fm.createFile(atPath: path, contents: nil, attributes: [.posixPermissions: 0o600]) else {
                throw StoreError(description: "cannot create \(path)")
            }
        }
        try fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: path)
        var handle: OpaquePointer?
        guard sqlite3_open_v2(path, &handle, SQLITE_OPEN_READWRITE | SQLITE_OPEN_NOFOLLOW, nil) == SQLITE_OK, let handle else {
            sqlite3_close(handle)
            throw StoreError(description: "cannot open history database")
        }
        db = handle
        sqlite3_busy_timeout(db, 3000)
        try exec("""
            PRAGMA foreign_keys = ON;
            PRAGMA secure_delete = ON;
            CREATE TABLE IF NOT EXISTS scans(id INTEGER PRIMARY KEY, started_at REAL NOT NULL, finished_at REAL,
                baseline INTEGER NOT NULL, open_findings INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS findings(id TEXT PRIMARY KEY, rule TEXT NOT NULL, title TEXT NOT NULL,
                severity INTEGER NOT NULL, category TEXT NOT NULL, asset TEXT NOT NULL, path TEXT, evidence TEXT NOT NULL,
                first_seen REAL NOT NULL, last_seen REAL NOT NULL, resolved_at REAL);
            CREATE TABLE IF NOT EXISTS items(kind TEXT NOT NULL, key TEXT NOT NULL, label TEXT NOT NULL, state TEXT NOT NULL,
                first_seen REAL NOT NULL, last_seen REAL NOT NULL, removed_at REAL, PRIMARY KEY(kind, key));
            CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
                kind TEXT NOT NULL, subject_kind TEXT NOT NULL, title TEXT NOT NULL, detail TEXT NOT NULL,
                severity INTEGER NOT NULL, changed_at REAL);
            CREATE INDEX IF NOT EXISTS events_scan ON events(scan_id);
            CREATE TABLE IF NOT EXISTS activity(id INTEGER PRIMARY KEY, at REAL NOT NULL, kind TEXT NOT NULL,
                project TEXT NOT NULL, detail TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS ssh_observations(fingerprint TEXT PRIMARY KEY, first_seen REAL NOT NULL, last_seen REAL NOT NULL);
            CREATE TABLE IF NOT EXISTS last_scan(id INTEGER PRIMARY KEY CHECK (id = 1), saved_at REAL NOT NULL,
                format INTEGER NOT NULL, body TEXT NOT NULL);
            """)
    }

    /// Track public fingerprints across renames and scans, never key data or private file paths.
    public func observingSSH(_ report: SSHInventory.Report) throws -> SSHInventory.Report {
        var result = report
        var dates: [String: Date] = [:]
        let time = report.scannedAt.timeIntervalSince1970
        for fingerprint in Set(report.keys.compactMap(\.fingerprint)) {
            let first = min(report.firstSeenByFingerprint?[fingerprint]?.timeIntervalSince1970 ?? time, time)
            try query("""
                INSERT INTO ssh_observations VALUES(?,?,?)
                ON CONFLICT(fingerprint) DO UPDATE SET first_seen = min(first_seen, excluded.first_seen),
                    last_seen = max(last_seen, excluded.last_seen)
                RETURNING first_seen
                """, [.text(fingerprint), .real(first), .real(time)]) { row in
                dates[fingerprint] = Date(timeIntervalSince1970: row.real(0))
            }
        }
        result.firstSeenByFingerprint = dates
        return result
    }

    // MARK: - Last scan

    /// Bumped when ScanResult's stored shape changes: an older saved scan is then ignored (the next scan replaces it).
    public static let lastScanFormat = 1

    /// Keeps the latest full scan result, so the app shows it at once on the next launch (after an update too)
    /// instead of starting empty. Same rules as the rest of this database: names, paths and states, never secret
    /// values (no type in a ScanResult carries one; SavedScanTests checks a real scan of planted secrets).
    public func saveLastScan(_ r: ScanResult, at now: Date = Date()) throws {
        let body = String(decoding: try JSONEncoder().encode(r), as: UTF8.self)
        try run("INSERT INTO last_scan(id, saved_at, format, body) VALUES(1,?,?,?) "
                + "ON CONFLICT(id) DO UPDATE SET saved_at = excluded.saved_at, format = excluded.format, body = excluded.body",
                [.real(now.timeIntervalSince1970), .int(Int64(Self.lastScanFormat)), .text(body)])
    }

    /// A slow section refresh must not overwrite a newer snapshot or a full scan from the CLI.
    public func saveRefresh(_ r: ScanResult, at date: Date) throws {
        let body = String(decoding: try JSONEncoder().encode(r), as: UTF8.self)
        try run("""
            UPDATE last_scan SET saved_at = ?, body = ?
            WHERE id = 1 AND format = ? AND saved_at <= ?
              AND json_extract(body, '$.startedAt') = json_extract(?, '$.startedAt')
            """, [.real(date.timeIntervalSince1970), .text(body), .int(Int64(Self.lastScanFormat)),
                  .real(date.timeIntervalSince1970), .text(body)])
    }

    /// The saved scan, or nil when there's none or it's from an older format.
    public func lastScan() throws -> ScanResult? {
        var out: ScanResult?
        try query("SELECT format, body FROM last_scan WHERE id = 1", []) { row in
            guard row.int(0) == Self.lastScanFormat else { return }
            out = try? JSONDecoder().decode(ScanResult.self, from: Data(row.text(1).utf8))
        }
        return out
    }

    deinit { sqlite3_close(db) }

    // MARK: - Recording

    public struct Outcome: Sendable {
        public let scanID: Int64
        public let isBaseline: Bool
        public let firstSeen: [String: Date] // finding id → first observed
        public let newFindings: Int
        public let resolvedFindings: Int
    }

    /// Records one scan and its differences from what was stored before, in a single transaction.
    public func record(_ r: ScanResult) throws -> Outcome {
        let now = r.finishedAt ?? Date()
        try exec("BEGIN IMMEDIATE")
        do {
            let baseline = try scalarInt("SELECT COUNT(*) FROM scans") == 0
            try run("INSERT INTO scans(started_at, finished_at, baseline, open_findings) VALUES(?,?,?,0)",
                    [.real(r.startedAt.timeIntervalSince1970), .real(now.timeIntervalSince1970), .int(baseline ? 1 : 0)])
            let scanID = sqlite3_last_insert_rowid(db)
            var events: [(HistoryEvent.Kind, String, String, String, Severity, Date?)] = []

            // Findings
            struct Stored { let firstSeen: Double; let resolved: Bool; let rule, category, title: String; let path: String?; let severity: Int }
            var stored: [String: Stored] = [:]
            try query("SELECT id, first_seen, resolved_at, rule, category, title, path, severity FROM findings", []) { row in
                stored[row.text(0)] = Stored(firstSeen: row.real(1), resolved: !row.isNull(2), rule: row.text(3),
                                             category: row.text(4), title: row.text(5), path: row.optText(6), severity: row.int(7))
            }
            var firstSeen: [String: Date] = [:]
            var newCount = 0, resolvedCount = 0
            let currentIDs = Set(r.findings.map(\.id))
            // One row per finding id: a scan that reports the same finding twice (two checks agreeing) records it once
            // instead of failing the whole scan's history.
            var recorded = Set<String>()
            for f in r.findings where recorded.insert(f.id).inserted {
                if let s = stored[f.id] {
                    firstSeen[f.id] = Date(timeIntervalSince1970: s.firstSeen)
                    if s.resolved { events.append((.reopened, "finding", f.title, f.asset, f.severity, nil)) ; newCount += 1 }
                    try run("""
                        UPDATE findings SET title=?, severity=?, asset=?, path=?, evidence=?, last_seen=?, resolved_at=NULL WHERE id=?
                        """, [.text(f.title), .int(Int64(f.severity.rawValue)), .text(f.asset), .optText(f.path), .text(f.evidence),
                              .real(now.timeIntervalSince1970), .text(f.id)])
                } else {
                    firstSeen[f.id] = now
                    if !baseline { events.append((.new, "finding", f.title, f.asset, f.severity, nil)); newCount += 1 }
                    try run("""
                        INSERT INTO findings(id, rule, title, severity, category, asset, path, evidence, first_seen, last_seen)
                        VALUES(?,?,?,?,?,?,?,?,?,?)
                        """, [.text(f.id), .text(f.rule), .text(f.title), .int(Int64(f.severity.rawValue)), .text(f.category.rawValue),
                              .text(f.asset), .optText(f.path), .text(f.evidence), .real(now.timeIntervalSince1970), .real(now.timeIntervalSince1970)])
                }
            }
            let ignoredIDs = Set(r.ignoredFindings.map(\.id))
            for (id, s) in stored where !s.resolved && !currentIDs.contains(id) {
                // Ignored, or its check turned off: closed without a "resolved" event, since nothing was fixed.
                if ignoredIDs.contains(id) || r.turnedOffRulePrefixes.contains(where: { s.rule.hasPrefix($0) })
                    || (ScanSettings.canIgnoreFile(rule: s.rule) && s.path.map({ r.ignoredPaths.contains($0) }) == true) {
                    try run("UPDATE findings SET resolved_at=? WHERE id=?", [.real(now.timeIntervalSince1970), .text(id)])
                    continue
                }
                guard r.covers(rule: s.rule, category: s.category, path: s.path) else { continue }
                try run("UPDATE findings SET resolved_at=? WHERE id=?", [.real(now.timeIntervalSince1970), .text(id)])
                let asset = id.split(separator: "|", maxSplits: 1).last.map(String.init) ?? ""
                events.append((.resolved, "finding", s.title, asset, Severity(rawValue: s.severity) ?? .info, nil))
                resolvedCount += 1
            }

            // Snapshots
            for snap in r.snapshotItems() {
                var old: (state: String, removed: Bool)?
                try query("SELECT state, removed_at FROM items WHERE kind=? AND key=?", [.text(snap.kind), .text(snap.key)]) { row in
                    old = (row.text(0), !row.isNull(1))
                }
                if let old {
                    if old.removed {
                        events.append((.added, snap.kind, snap.label, snap.state, snap.severityIfAdded, snap.changedAt))
                    } else if old.state != snap.state {
                        events.append((.changed, snap.kind, snap.label, "\(old.state) → \(snap.state)", snap.severityIfChanged, snap.changedAt))
                    }
                    try run("UPDATE items SET label=?, state=?, last_seen=?, removed_at=NULL WHERE kind=? AND key=?",
                            [.text(snap.label), .text(snap.state), .real(now.timeIntervalSince1970), .text(snap.kind), .text(snap.key)])
                } else {
                    if !baseline { events.append((.added, snap.kind, snap.label, snap.state, snap.severityIfAdded, snap.changedAt)) }
                    try run("INSERT INTO items(kind, key, label, state, first_seen, last_seen) VALUES(?,?,?,?,?,?)",
                            [.text(snap.kind), .text(snap.key), .text(snap.label), .text(snap.state),
                             .real(now.timeIntervalSince1970), .real(now.timeIntervalSince1970)])
                }
            }
            let currentKeys = Set(r.snapshotItems().map { $0.kind + "\u{0}" + $0.key })
            var missing: [(String, String, String)] = []
            try query("SELECT kind, key, label FROM items WHERE removed_at IS NULL", []) { row in
                let k = row.text(0), key = row.text(1)
                if !currentKeys.contains(k + "\u{0}" + key) { missing.append((k, key, row.text(2))) }
            }
            for (kind, key, label) in missing where r.coversSnapshot(kind: kind, key: key) {
                try run("UPDATE items SET removed_at=? WHERE kind=? AND key=?", [.real(now.timeIntervalSince1970), .text(kind), .text(key)])
                events.append((.removed, kind, label, "", .info, nil))
            }

            for e in events {
                try run("INSERT INTO events(scan_id, kind, subject_kind, title, detail, severity, changed_at) VALUES(?,?,?,?,?,?,?)",
                        [.int(scanID), .text(e.0.rawValue), .text(e.1), .text(e.2), .text(e.3), .int(Int64(e.4.rawValue)),
                         e.5.map { .real($0.timeIntervalSince1970) } ?? .null])
            }
            let open = try scalarInt("SELECT COUNT(*) FROM findings WHERE resolved_at IS NULL")
            try run("UPDATE scans SET open_findings=? WHERE id=?", [.int(Int64(open)), .int(scanID)])
            try prune(now: now)
            try exec("COMMIT")
            return Outcome(scanID: scanID, isBaseline: baseline, firstSeen: firstSeen, newFindings: newCount, resolvedFindings: resolvedCount)
        } catch {
            try? exec("ROLLBACK")
            throw error
        }
    }

    /// Closes open findings the user has chosen to ignore (or whose check they turned off), without a "resolved"
    /// event: nothing was fixed. They reopen if the user stops ignoring them and a scan finds them again.
    public func close(findingIDs: [String], at now: Date = Date()) throws {
        try exec("BEGIN IMMEDIATE")
        do {
            for id in findingIDs {
                try run("UPDATE findings SET resolved_at=? WHERE id=? AND resolved_at IS NULL", [.real(now.timeIntervalSince1970), .text(id)])
            }
            try exec("COMMIT")
        } catch {
            try? exec("ROLLBACK")
            throw error
        }
    }

    /// Drops scans and events past the retention window, and findings/items resolved or removed before it.
    func prune(now: Date) throws {
        let cutoff = now.timeIntervalSince1970 - Self.retentionDays * 86_400
        try run("DELETE FROM scans WHERE started_at < ?", [.real(cutoff)])
        try run("DELETE FROM findings WHERE resolved_at IS NOT NULL AND resolved_at < ?", [.real(cutoff)])
        try run("DELETE FROM items WHERE removed_at IS NOT NULL AND removed_at < ?", [.real(cutoff)])
        try run("DELETE FROM ssh_observations WHERE last_seen < ?", [.real(cutoff)])
        try run("DELETE FROM activity WHERE at < ?", [.real(cutoff)])
    }

    // MARK: - Secret use (audit trail)

    /// Records a use of protected secrets: which project, which program, how many variables, which factor.
    /// Callers must pass names and counts only — never values or full command lines (arguments can hold secrets).
    public func recordActivity(kind: ActivityItem.Kind, project: String, detail: String, at: Date = Date()) throws {
        try run("INSERT INTO activity(at, kind, project, detail) VALUES(?,?,?,?)",
                [.real(at.timeIntervalSince1970), .text(kind.rawValue), .text(project), .text(detail)])
        try prune(now: at)
    }

    public func recentActivity(limit: Int = 200) throws -> [ActivityItem] {
        var out: [ActivityItem] = []
        try query("SELECT id, at, kind, project, detail FROM activity ORDER BY id DESC LIMIT ?", [.int(Int64(limit))]) { row in
            out.append(ActivityItem(id: row.int64(0), at: Date(timeIntervalSince1970: row.real(1)),
                                    kind: ActivityItem.Kind(rawValue: row.text(2)) ?? .run, project: row.text(3), detail: row.text(4)))
        }
        return out
    }

    // MARK: - Reading

    /// Recent scans, newest first. Scans with no changes are included so the timeline shows coverage.
    public func recentScans(limit: Int = 100) throws -> [HistoryScan] {
        var scans: [(Int64, Date, Bool, Int)] = []
        try query("SELECT id, started_at, baseline, open_findings FROM scans ORDER BY id DESC LIMIT ?", [.int(Int64(limit))]) { row in
            scans.append((row.int64(0), Date(timeIntervalSince1970: row.real(1)), row.int(2) != 0, row.int(3)))
        }
        return try scans.map { s in
            var events: [HistoryEvent] = []
            try query("""
                SELECT id, kind, subject_kind, title, detail, severity, changed_at FROM events WHERE scan_id=?
                ORDER BY severity DESC, id
                """, [.int(s.0)]) { row in
                events.append(HistoryEvent(id: row.int64(0), kind: HistoryEvent.Kind(rawValue: row.text(1)) ?? .changed,
                                           subjectKind: row.text(2), title: row.text(3), detail: row.text(4),
                                           severity: Severity(rawValue: row.int(5)) ?? .info,
                                           changedAt: row.isNull(6) ? nil : Date(timeIntervalSince1970: row.real(6))))
            }
            return HistoryScan(id: s.0, startedAt: s.1, isBaseline: s.2, openFindings: s.3, events: events)
        }
    }

    /// Findings open at the last recorded scan. Confidence isn't stored, so it reads as "likely".
    public func openFindings() throws -> [Finding] {
        var out: [Finding] = []
        try query("SELECT rule, title, severity, category, asset, path, evidence, first_seen FROM findings WHERE resolved_at IS NULL", []) { row in
            out.append(Finding(rule: row.text(0), title: row.text(1), severity: Severity(rawValue: row.int(2)) ?? .info, confidence: .likely,
                               category: FindingCategory(rawValue: row.text(3)) ?? .system, asset: row.text(4), evidence: row.text(6),
                               why: "", recommendation: "", path: row.isNull(5) ? nil : row.text(5),
                               firstSeen: Date(timeIntervalSince1970: row.real(7))))
        }
        return out
    }

    public func trackingSince() throws -> Date? {
        var d: Date?
        try query("SELECT MIN(started_at) FROM scans", []) { row in if !row.isNull(0) { d = Date(timeIntervalSince1970: row.real(0)) } }
        return d
    }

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

    func scalarInt(_ sql: String) throws -> Int {
        var n = 0
        try query(sql, []) { n = $0.int(0) }
        return n
    }
}

// MARK: - What a scan covered

public struct SnapshotItem: Sendable, Hashable {
    public let kind: String // launch-item, audit, listener, project
    public let key: String
    public let label: String
    public let state: String
    public let changedAt: Date?
    public let severityIfAdded: Severity
    public let severityIfChanged: Severity
}

extension ScanResult {
    /// The state Franger snapshots for change detection (PLAN §5.4).
    public func snapshotItems() -> [SnapshotItem] {
        var out: [SnapshotItem] = []
        for c in auditChecks where c.status != .unknown { // "couldn't tell" is not a change
            let bad = c.status == .fail || c.status == .warning
            out.append(SnapshotItem(kind: "audit", key: c.key, label: c.title, state: c.status.rawValue.capitalized,
                                    changedAt: nil, severityIfAdded: .info, severityIfChanged: bad ? c.severityIfFailing : .info))
        }
        for l in launchItems {
            var state = l.program ?? "(no program)"
            if l.runAtLoad { state += " · runs at load" }
            if l.keepAlive { state += " · kept alive" }
            out.append(SnapshotItem(kind: "launch-item", key: l.plistPath, label: "\(l.label) (\(l.scope.rawValue.lowercased()))",
                                    state: state, changedAt: l.modified,
                                    severityIfAdded: .medium, severityIfChanged: .medium))
        }
        for l in Dictionary(grouping: listeners.filter(\.isAllInterfaces), by: { "\($0.command)|\($0.port)" }).values.compactMap(\.first) {
            out.append(SnapshotItem(kind: "listener", key: "\(l.command)|\(l.port)", label: "\(l.command) on port \(l.port)",
                                    state: "all interfaces", changedAt: nil, severityIfAdded: .low, severityIfChanged: .low))
        }
        // New startup items, permission grants and extensions are what an infostealer leaves behind.
        let addedSeverity: [String: Severity] = ["startup": .medium, "tcc": .medium, "browser": .low, "netadmin": .medium]
        for section in auditSections where section.wasChecked {
            for e in section.entries where section.checked(entry: e.id) {
                out.append(SnapshotItem(kind: section.key, key: e.id, label: "\(e.title) (\(e.tag.lowercased()))",
                                        state: e.state ?? (e.flags.isEmpty ? "present" : e.flags.joined(separator: "; ")), changedAt: nil,
                                        severityIfAdded: addedSeverity[section.key] ?? .low, severityIfChanged: .low))
            }
        }
        for c in credentials where c.state != .unknown {
            out.append(SnapshotItem(kind: "credential", key: c.path, label: "\(c.tool) \(c.displayPath)", state: c.state.rawValue,
                                    changedAt: nil, severityIfAdded: c.state.isExposed ? .low : .info,
                                    severityIfChanged: c.state.isExposed ? .low : .info))
        }
        for p in projects {
            let state = p.isProtected ? "encrypted" : (p.plaintextEnvFiles.isEmpty ? "no plaintext env files" : "plaintext env files")
            out.append(SnapshotItem(kind: "project", key: p.path, label: p.name, state: state, changedAt: nil,
                                    severityIfAdded: .info, severityIfChanged: .info))
        }
        return out
    }

    func isInScannedRoot(_ path: String) -> Bool {
        roots.contains { path == $0 || path.hasPrefix($0.hasSuffix("/") ? $0 : $0 + "/") }
    }

    /// Whether this scan looked at what a stored item describes, so its absence means it is gone.
    func coversSnapshot(kind: String, key: String) -> Bool {
        if hiddenSections.contains(where: { $0.key == kind }) || turnedOffSectionKinds.contains(kind) { return false } // check turned off
        return switch kind {
        case "project": isInScannedRoot(key)
        case "credential":
            !credentials.contains { $0.path == key && $0.state == .unknown }
                && (checkedShellHistory || !CredentialInventory.historyFiles.contains { key.hasSuffix("/" + $0) })
        case let k where auditSections.contains(where: { $0.key == k }): auditSections.first { $0.key == k }!.checked(entry: key)
        case "audit": !auditChecks.contains { $0.key == key && $0.status == .unknown }
        default: true
        }
    }

    /// Whether this scan checked what a stored finding is about, so its absence means it is resolved.
    func covers(rule: String, category: String, path: String?) -> Bool {
        if let area = auditSections.first(where: { rule.hasPrefix($0.key + ".") }) { return area.checked(rule: rule, path: path) }
        // A credential file that couldn't be read this time proves nothing about the finding it had before.
        if rule.hasPrefix("credentials."), let path, credentials.contains(where: { $0.path == path && $0.state == .unknown }) { return false }
        if rule.hasPrefix("audit.") {  // a check that could not be read this time proves nothing
            let key = String(rule.dropFirst("audit.".count))
            return !auditChecks.contains { $0.key == key && $0.status == .unknown }
        }
        guard category == FindingCategory.secrets.rawValue, let path else { return true }
        guard let project = projects.first(where: { path == $0.path || path.hasPrefix($0.path + "/") }) else { return false }
        if rule == "secrets.code-secret" || rule == "secrets.code-committed" {
            // A cut-short list proves nothing about files past the limit.
            guard project.codeScan?.truncated != true else { return false }
            let state = project.codeScan?.scannerState ?? project.codeScan?.state
            return state == .clean || state == .found
        }
        return true
    }
}
