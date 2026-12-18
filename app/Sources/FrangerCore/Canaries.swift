import CryptoKit
import Darwin
import Foundation

/// Decoy credentials (plan D1): realistic-looking files that nothing you use ever opens, so any program that does is
/// very likely looking for credentials to steal. The monitor treats every planted path as its own rule and alerts on
/// any access except Franger itself, Apple's indexers and known backup or security software.
///
/// The contents are made up and useless: the SSH key fails its own integrity check, so no tool can load it, and the
/// cloud and API keys are random strings no service issued. Nothing is sent anywhere; detection is local only.
///
/// Safety: Franger never overwrites or follows a link when planting (O_CREAT|O_EXCL|O_NOFOLLOW at every step), and
/// only deletes a decoy that still has exactly the bytes it wrote. Folders it had to create are removed only if empty.
public enum Canaries {
    public enum Kind: String, Codable, CaseIterable, Sendable {
        case sshKey = "ssh-key", aws, dotenv

        public var title: String {
            switch self {
            case .sshKey: "Decoy SSH key"
            case .aws: "Decoy AWS credentials"
            case .dotenv: "Decoy project .env"
            }
        }

        /// Where it goes, relative to the home folder. Each stays inside a folder the monitor's built-in rules
        /// already watch (`~/.ssh`, `~/.aws`, any `.env`), so the Endpoint Security pre-filter passes it too.
        public var defaultRelativePath: String {
            switch self {
            case .sshKey: ".ssh/id_ed25519_backup"
            case .aws: ".aws/credentials.bak"
            case .dotenv: "payments-api-archive/.env"
            }
        }

        public var explanation: String {
            switch self {
            case .sshKey: "Programs that steal SSH keys copy everything in ~/.ssh. ssh and ssh-add only open the key names they're told to or the standard ones, never this."
            case .aws: "Stealers copy the whole ~/.aws folder. The AWS tools read only `config`, `credentials` and their caches, never this file."
            case .dotenv: "Stealers search the home folder for .env files. Nothing you work on lives in this folder, so no editor or tool has a reason to open it."
            }
        }
    }

    public struct Entry: Codable, Hashable, Sendable, Identifiable {
        public var id: String { path }
        public let kind: Kind
        public let path: String          // absolute
        public let sha256: String        // of the bytes Franger wrote
        public let created: Date
        public let createdFolders: [String] // folders Franger made for it, innermost last
    }

    public enum Status: Equatable, Sendable {
        case inPlace
        case missing
        case changed     // different bytes, or no longer a plain file: someone wrote to it, replaced or moved it
        case unreadable(String)

        public var label: String {
            switch self {
            case .inPlace: "In place"
            case .missing: "Missing"
            case .changed: "Changed"
            case .unreadable: "Couldn't check"
            }
        }
    }

    public struct CanaryError: Error, CustomStringConvertible {
        public let description: String
        init(_ d: String) { description = d }
    }

    static let maxBytes = 64 << 10

    // MARK: Registry

    public static func registryPath(dataDirectory: String = HistoryStore.defaultDirectory) -> String {
        dataDirectory + "/canaries.json"
    }

    public static func load(dataDirectory: String = HistoryStore.defaultDirectory) -> [Entry] {
        (try? loadChecked(dataDirectory: dataDirectory)) ?? []
    }

    /// Like `load`, but a list that exists and can't be read or parsed is an error rather than "no decoys"
    /// (the monitor reports it instead of silently watching nothing).
    public static func loadChecked(dataDirectory: String = HistoryStore.defaultDirectory) throws -> [Entry] {
        let path = registryPath(dataDirectory: dataDirectory)
        guard let data = readNoFollow(path) else {
            var st = stat()
            if lstat(path, &st) != 0 && errno == ENOENT { return [] }
            throw CanaryError("Couldn't read the decoy list at \(path).")
        }
        let d = JSONDecoder()
        d.dateDecodingStrategy = .iso8601
        do { return try d.decode([Entry].self, from: data) } catch {
            throw CanaryError("The decoy list at \(path) is damaged: \(error).")
        }
    }

    static func save(_ entries: [Entry], dataDirectory: String) throws {
        try FileManager.default.createDirectory(atPath: dataDirectory, withIntermediateDirectories: true,
                                                attributes: [.posixPermissions: 0o700])
        let e = JSONEncoder()
        e.dateEncodingStrategy = .iso8601
        e.outputFormatting = [.prettyPrinted, .sortedKeys]
        let url = URL(fileURLWithPath: registryPath(dataDirectory: dataDirectory))
        try e.encode(entries).write(to: url, options: .atomic)
        chmod(url.path, 0o600)
    }

    /// Planted decoys that still hold exactly what Franger wrote: the ones the monitor watches. The list lives in
    /// the user's folder, so a matching hash alone proves nothing (anyone who can edit the list can hash a file).
    public static func intactPaths(dataDirectory: String = HistoryStore.defaultDirectory) -> Set<String> {
        Set(load(dataDirectory: dataDirectory).filter { status($0) == .inPlace }.map(\.path))
    }

    /// Decoy SSH keys the inventories may leave out. Besides being listed and intact, the file itself must be one
    /// no tool can use (unencrypted, with mismatched check numbers), so an edited list can never hide a real key.
    public static func hiddenKeyPaths(dataDirectory: String = HistoryStore.defaultDirectory) -> Set<String> {
        var out: Set<String> = []
        for e in load(dataDirectory: dataDirectory) where e.kind == .sshKey {
            let fd = open(e.path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
            guard fd >= 0 else { continue }
            defer { close(fd) }
            if let b = readRegular(fd), hash(b) == e.sha256, isUnusableKey(b) { out.insert(e.path) }
        }
        return out
    }

    /// An OpenSSH private key file with no encryption whose two check numbers differ: OpenSSH rejects it as corrupt,
    /// so it can't be anyone's working key.
    static func isUnusableKey(_ bytes: [UInt8]) -> Bool {
        let text = String(decoding: bytes, as: UTF8.self)
        let lines = text.split(separator: "\n").map { $0.trimmingCharacters(in: .whitespaces) }
        guard lines.first == "-----BEGIN OPENSSH PRIVATE KEY-----", lines.last == "-----END OPENSSH PRIVATE KEY-----", lines.count > 2,
              let data = Data(base64Encoded: lines.dropFirst().dropLast().joined()) else { return false }
        let b = [UInt8](data)
        var i = 0
        func u32() -> Int? {
            guard i + 4 <= b.count else { return nil }
            defer { i += 4 }
            return b[i..<i + 4].reduce(0) { $0 << 8 | Int($1) }
        }
        func string() -> [UInt8]? {
            guard let n = u32(), n <= b.count - i else { return nil }
            defer { i += n }
            return Array(b[i..<i + n])
        }
        let magic = Array("openssh-key-v1".utf8) + [0]
        guard b.count > magic.count, Array(b[0..<magic.count]) == magic else { return false }
        i = magic.count
        guard string() == Array("none".utf8), string() == Array("none".utf8), string() != nil,
              u32() == 1, string() != nil, let priv = string(), priv.count >= 8 else { return false }
        return priv[0..<4] != priv[4..<8]
    }

    // MARK: Status

    public static func status(_ e: Entry) -> Status {
        let fd = open(e.path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else {
            let err = errno
            if err == ENOENT { return .missing }
            if err == ELOOP { return .changed } // replaced by a link
            return .unreadable(String(cString: strerror(err)))
        }
        defer { close(fd) }
        guard let bytes = readRegular(fd) else { return .changed }
        return hash(bytes) == e.sha256 ? .inPlace : .changed
    }

    // MARK: Plant

    /// Writes a new decoy at `path` (default: the kind's usual place under `home`) and records it. Refuses to
    /// overwrite anything, to follow links, or to write outside `home`.
    @discardableResult
    public static func plant(_ kind: Kind, home: String, path: String? = nil,
                             dataDirectory: String = HistoryStore.defaultDirectory, now: Date = Date()) throws -> Entry {
        var entries = try loadChecked(dataDirectory: dataDirectory)
        let target = path ?? (home + "/" + kind.defaultRelativePath)
        let rel = try relative(target, home: home)
        guard !entries.contains(where: { $0.path == target }) else { throw CanaryError("A decoy is already planted at \(target).") }
        let bytes = Array(content(for: kind).utf8)

        var parts = rel.split(separator: "/").map(String.init)
        let name = parts.removeLast()
        var fd = open(home, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { throw CanaryError("Couldn't open the home folder \(home).") }
        var made: [String] = []
        var walked = home
        func undoFolders() { for f in made.reversed() { rmdir(f) } }
        for p in parts {
            walked += "/" + p
            var next = openat(fd, p, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
            if next < 0 && errno == ENOENT {
                guard mkdirat(fd, p, 0o700) == 0 else {
                    close(fd); undoFolders()
                    throw CanaryError("Couldn't create \(walked): \(String(cString: strerror(errno))).")
                }
                made.append(walked)
                next = openat(fd, p, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
            }
            close(fd)
            guard next >= 0 else {
                undoFolders()
                throw CanaryError("\(walked) isn't a plain folder (it may be a link), so Franger won't write there.")
            }
            fd = next
        }
        let out = openat(fd, name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
        let openErr = errno
        close(fd)
        guard out >= 0 else {
            undoFolders()
            throw CanaryError(openErr == EEXIST ? "\(target) already exists. Franger never overwrites a file; pick another place."
                                                : "Couldn't create \(target): \(String(cString: strerror(openErr))).")
        }
        var written = 0
        while written < bytes.count {
            let n = bytes.withUnsafeBytes { write(out, $0.baseAddress! + written, bytes.count - written) }
            if n <= 0 { break }
            written += n
        }
        fsync(out)
        close(out)
        guard written == bytes.count else {
            unlink(target); undoFolders()
            throw CanaryError("Couldn't write \(target).")
        }
        let entry = Entry(kind: kind, path: target, sha256: hash(bytes), created: now, createdFolders: made)
        entries.append(entry)
        do {
            try save(entries, dataDirectory: dataDirectory)
        } catch {
            unlink(target); undoFolders()
            throw CanaryError("Couldn't record the decoy, so it was taken away again: \(error).")
        }
        return entry
    }

    // MARK: Remove

    public enum Removal: Equatable, Sendable {
        case removed
        case alreadyGone
        case keptChanged // the file no longer holds what Franger wrote: left alone, forgotten
    }

    /// Deletes a decoy if it still holds exactly what Franger wrote, then forgets it. A changed file is left in
    /// place (it may now be someone's real data) and forgotten all the same.
    @discardableResult
    public static func remove(_ entry: Entry, dataDirectory: String = HistoryStore.defaultDirectory) throws -> Removal {
        let entries = try loadChecked(dataDirectory: dataDirectory)
        guard entries.contains(where: { $0.path == entry.path && $0.sha256 == entry.sha256 }) else {
            throw CanaryError("The decoy list changed. Check again before removing this decoy.")
        }
        let result: Removal
        switch status(entry) {
        case .inPlace:
            guard unlink(entry.path) == 0 else { throw CanaryError("Couldn't delete \(entry.path): \(String(cString: strerror(errno))).") }
            for f in entry.createdFolders.reversed() { rmdir(f) } // only empty ones go
            result = .removed
        case .missing: result = .alreadyGone
        case .changed: result = .keptChanged
        case .unreadable(let why): throw CanaryError("Couldn't check \(entry.path) (\(why)), so it was left alone.")
        }
        try save(entries.filter { $0.path != entry.path }, dataDirectory: dataDirectory)
        return result
    }

    // MARK: Content

    /// Made-up contents that look like the real thing. Fresh random values every time, so a leaked decoy
    /// can be told apart from another Mac's.
    public static func content(for kind: Kind) -> String {
        switch kind {
        case .sshKey: return fakeOpenSSHKey()
        case .aws:
            return """
            [default]
            aws_access_key_id = AKIA\(random(16, from: upperBase32))
            aws_secret_access_key = \(random(40, from: base64Chars))
            region = us-east-1

            """
        case .dotenv:
            return """
            # payments-api: production (archived)
            NODE_ENV=production
            DATABASE_URL=postgres://payments:\(random(24, from: alnum))@payments-db.internal:5432/payments
            STRIPE_SECRET_KEY=sk_live_\(random(24, from: alnum))
            AWS_ACCESS_KEY_ID=AKIA\(random(16, from: upperBase32))
            AWS_SECRET_ACCESS_KEY=\(random(40, from: base64Chars))
            JWT_SECRET=\(random(48, from: Array("0123456789abcdef")))

            """
        }
    }

    /// An unencrypted OpenSSH ed25519 key file whose two check numbers differ on purpose: OpenSSH (and any other
    /// reader that checks them) rejects it as corrupt, so it can't sign anything. It looks real to a thief.
    static func fakeOpenSSHKey() -> String {
        func u32(_ v: UInt32) -> [UInt8] { [UInt8(v >> 24), UInt8(v >> 16 & 0xff), UInt8(v >> 8 & 0xff), UInt8(v & 0xff)] }
        func str(_ b: [UInt8]) -> [UInt8] { u32(UInt32(b.count)) + b }
        func str(_ s: String) -> [UInt8] { str(Array(s.utf8)) }
        let pub = randomBytes(32), seed = randomBytes(32)
        let pubBlob = str("ssh-ed25519") + str(pub)
        let check = UInt32.random(in: 0...UInt32.max)
        var priv = u32(check) + u32(check ^ UInt32.random(in: 1...UInt32.max)) // never equal
        priv += str("ssh-ed25519") + str(pub) + str(seed + pub) + str("backup")
        var pad: UInt8 = 1
        while priv.count % 8 != 0 { priv.append(pad); pad += 1 }
        let blob = Array("openssh-key-v1".utf8) + [0] + str("none") + str("none") + str([UInt8]()) + u32(1) + str(pubBlob) + str(priv)
        let b64 = Data(blob).base64EncodedString()
        var lines: [String] = []
        var i = b64.startIndex
        while i < b64.endIndex {
            let j = b64.index(i, offsetBy: 70, limitedBy: b64.endIndex) ?? b64.endIndex
            lines.append(String(b64[i..<j]))
            i = j
        }
        return "-----BEGIN OPENSSH PRIVATE KEY-----\n" + lines.joined(separator: "\n") + "\n-----END OPENSSH PRIVATE KEY-----\n"
    }

    static let upperBase32 = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")
    static let alnum = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789")
    static let base64Chars = alnum + ["/", "+"]

    static func random(_ n: Int, from chars: [Character]) -> String {
        var rng = SystemRandomNumberGenerator()
        return String((0..<n).map { _ in chars.randomElement(using: &rng)! })
    }

    static func randomBytes(_ n: Int) -> [UInt8] {
        var rng = SystemRandomNumberGenerator()
        return (0..<n).map { _ in UInt8.random(in: 0...255, using: &rng) }
    }

    // MARK: Helpers

    static func relative(_ path: String, home: String) throws -> String {
        let h = home.hasSuffix("/") ? String(home.dropLast()) : home
        guard path.hasPrefix(h + "/") else { throw CanaryError("Decoys go inside the home folder (\(h)).") }
        let rel = String(path.dropFirst(h.count + 1))
        let parts = rel.split(separator: "/", omittingEmptySubsequences: false)
        guard !parts.isEmpty, !parts.contains(where: { $0.isEmpty || $0 == "." || $0 == ".." }) else {
            throw CanaryError("\(path) isn't a plain path.")
        }
        return rel
    }

    static func hash(_ b: [UInt8]) -> String { SHA256.hash(data: b).map { String(format: "%02x", $0) }.joined() }

    static func readNoFollow(_ path: String) -> Data? {
        let fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else { return nil }
        defer { close(fd) }
        return readRegular(fd, limit: 1 << 20).map { Data($0) }
    }

    static func readRegular(_ fd: Int32, limit: Int = maxBytes) -> [UInt8]? {
        var st = stat()
        guard fstat(fd, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG, st.st_size <= limit else { return nil }
        var buf = [UInt8](repeating: 0, count: Int(st.st_size))
        var got = 0
        while got < buf.count {
            let n = buf.withUnsafeMutableBytes { read(fd, $0.baseAddress! + got, $0.count - got) }
            if n <= 0 { break }
            got += n
        }
        return got == buf.count ? buf : nil
    }

    // MARK: Audit section

    /// "Decoy credentials" in the scan: each decoy and whether it's still in place.
    public static func section(dataDirectory: String = HistoryStore.defaultDirectory, home: String = CredentialInventory.defaultHome) -> AuditSection {
        let entries: [Entry]
        do { entries = try loadChecked(dataDirectory: dataDirectory) }
        catch {
            return AuditSection(key: "canaries", title: "Decoy credentials", symbol: "bell.badge",
                                summary: "Couldn’t read the decoy list.", entries: [], findings: [],
                                coverage: .unavailable(String(describing: error)))
        }
        var findings: [Finding] = []
        let rows = entries.map { e -> AuditEntry in
            let s = status(e)
            let shown = e.path.hasPrefix(home + "/") ? "~" + e.path.dropFirst(home.count) : e.path
            var flags: [String] = []
            switch s {
            case .inPlace: break
            case .missing: flags = ["Gone: something deleted or moved it. The monitor reports which program, if it was running."]
            case .changed: flags = ["Changed: it no longer holds what Franger wrote."]
            case .unreadable(let why): flags = ["Couldn't check it: \(why)."]
            }
            if s == .missing || s == .changed {
                findings.append(Finding(rule: "canaries.tampered", title: "\(e.kind.title) was \(s == .missing ? "removed" : "changed")",
                                        severity: .high, confidence: .likely, category: .credentials, asset: shown,
                                        evidence: s == .missing ? "\(shown) is gone" : "\(shown) no longer holds what Franger wrote",
                                        why: "Nothing you use should touch a decoy. Something deleted, moved or rewrote \(shown), which is what a program hunting for credentials might do.",
                                        recommendation: "Check the monitor's activity for this file to see which program it was. Then remove the decoy from Franger and plant a new one.", path: e.path))
            }
            return AuditEntry(id: "canary:" + e.path, title: shown, detail: e.kind.title + ", planted " + e.created.formatted(date: .abbreviated, time: .omitted),
                              tag: s.label, flags: flags)
        }
        let summary = entries.isEmpty ? "No decoys planted. A decoy is a fake credential file nothing legitimate opens, so the monitor can catch a thief in the act."
            : "\(entries.count) decoy\(entries.count == 1 ? "" : "s"); the monitor alerts when any program opens one."
        return AuditSection(key: "canaries", title: "Decoy credentials", symbol: "bell.badge", summary: summary, entries: rows,
                            findings: findings, coverage: .complete)
    }
}
