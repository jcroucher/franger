import Foundation

/// Removes history entries that contain a token or password from a shell or REPL history file (PLAN track D3).
///
/// Works on the file's bytes, so zsh's own encoding of unusual characters is kept as it was. Removes whole entries:
/// zsh and bash commands continued with a trailing backslash, and fish's multi-line entries. Never keeps a copy
/// (that would keep the secrets), and refuses when the file is a link, isn't yours, or changes while it works.
public enum HistoryScrub {
    public struct Plan: Sendable, Equatable {
        public let path: String
        public let entries: Int      // entries to remove
        public let lines: [Int]      // their first line numbers, 1-based
        public let kinds: [String]   // what was recognised, e.g. "GitHub token ×2"
        public let problem: String?  // set when Franger can't remove everything safely: nothing is changed then
    }

    public enum Outcome: Sendable, Equatable {
        case removed(entries: Int)
        case nothingToRemove
        case refused(String)
    }

    static let maxBytes = CredentialInventory.maxHistoryBytes

    /// Groups the file's lines into entries: (first line index, last line index), 0-based and inclusive.
    ///
    /// bash with timestamps (`#1700000000` lines) starts an entry at each timestamp line, so a multi-line command
    /// stays whole; otherwise a line ending in "\\" continues onto the next.
    static func entries(_ lines: [ArraySlice<UInt8>], fish: Bool) -> [(Int, Int)] {
        var out: [(Int, Int)] = []
        let stamped = !fish && lines.contains(where: isTimestamp)
        var i = 0
        while i < lines.count {
            var end = i
            if stamped {
                while end + 1 < lines.count, !isTimestamp(lines[end + 1]) { end += 1 }
            } else if fish {
                // "- cmd: …" then indented "  when: …", "  paths:", "    - …" lines.
                while end + 1 < lines.count, lines[end + 1].first == UInt8(ascii: " ") { end += 1 }
            } else {
                while end + 1 < lines.count, lines[end].last == UInt8(ascii: "\\") { end += 1 }
            }
            out.append((i, end))
            i = end + 1
        }
        return out
    }

    static func isTimestamp(_ line: ArraySlice<UInt8>) -> Bool {
        line.count >= 10 && line.count <= 12 && line.first == UInt8(ascii: "#") && line.dropFirst().allSatisfy { $0 >= 0x30 && $0 <= 0x39 }
    }

    static let keyMarker = try! NSRegularExpression(pattern: "-----(BEGIN|END) [A-Z ]*PRIVATE KEY-----")

    /// Whether a private key is still open after `s`, given whether one was open before it: markers in order.
    static func keyOpen(after s: String, wasOpen: Bool) -> Bool {
        var open = wasOpen
        for m in keyMarker.matches(in: s, range: NSRange(s.startIndex..., in: s)) {
            open = (s as NSString).substring(with: m.range(at: 1)) == "BEGIN"
        }
        return open
    }

    static func split(_ bytes: [UInt8]) -> [ArraySlice<UInt8>] {
        var out: [ArraySlice<UInt8>] = [], start = 0
        for (i, b) in bytes.enumerated() where b == 0x0A { out.append(bytes[start..<i]); start = i + 1 }
        if start < bytes.count { out.append(bytes[start...]) }
        return out
    }

    /// The entries to remove from `bytes`, and the bytes without them.
    ///
    /// A private key pasted into a command spans many lines that don't look like secrets on their own: removal
    /// carries on to its END line. With no END line, `problem` is set and nothing should be changed.
    static func scrub(_ bytes: [UInt8], fish: Bool) -> (plan: (entries: Int, lines: [Int], kinds: [String: Int], problem: String?), output: [UInt8]) {
        let lines = split(bytes)
        var keep: [UInt8] = [], removed = 0, firstLines: [Int] = [], kinds: [String: Int] = [:], keptLast = false
        var problem: String?
        keep.reserveCapacity(bytes.count)
        let groups = entries(lines, fish: fish)
        var g = 0
        while g < groups.count {
            let start = groups[g].0
            var end = groups[g].1
            var text = ""
            for i in start...end { text += String(decoding: lines[i], as: UTF8.self) + "\n" }
            let hits = CredentialInventory.tokenHits(in: text, wholeLines: true)
            if keyOpen(after: text, wasOpen: false) {
                // Take following entries until no key is open.
                var next = g + 1, open = true
                while next < groups.count, open {
                    var more = ""
                    for i in groups[next].0...groups[next].1 { more += String(decoding: lines[i], as: UTF8.self) + "\n" }
                    open = keyOpen(after: more, wasOpen: true)
                    end = groups[next].1
                    next += 1
                }
                if open { problem = "A private key starts on or after line \(start + 1) but has no END line. Remove it by hand." }
                g = next - 1
            }
            g += 1
            if hits.lines.isEmpty {
                for i in start...end { keep += lines[i]; keep.append(0x0A) }
                keptLast = end == lines.count - 1
            } else {
                keptLast = false
                removed += 1
                firstLines.append(start + 1)
                for (k, n) in hits.counts { kinds[k, default: 0] += n }
            }
        }
        // A file that didn't end with a newline still doesn't, when its last line is kept.
        if let last = bytes.last, last != 0x0A, keptLast { keep.removeLast() }
        return ((removed, firstLines, kinds, problem), keep)
    }

    static func isFish(_ path: String) -> Bool { path.hasSuffix("/fish_history") }

    /// Only the history files Franger knows (zsh, bash, fish, REPLs): never an arbitrary file.
    public static func isHistoryFile(_ path: String, home: String = CredentialInventory.defaultHome) -> Bool {
        CredentialInventory.historyFiles.contains { home + "/" + $0 == path }
    }

    /// What `remove` would take out. Nil when the file can't be read safely.
    public static func plan(path: String) -> Plan? {
        guard let bytes = readOwnRegular(path)?.bytes else { return nil }
        let p = scrub(bytes, fish: isFish(path)).plan
        return Plan(path: path, entries: p.entries, lines: p.lines,
                    kinds: p.kinds.sorted { ($0.value, $1.key) > ($1.value, $0.key) }.map { "\($0.key) ×\($0.value)" }, problem: p.problem)
    }

    /// Rewrites the file without the entries that hold secrets: a new file with the same permissions, put in place
    /// with one rename. Refuses when the file changed while it was being read (a shell appended to it).
    public static func remove(path: String) -> Outcome {
        guard let (bytes, st) = readOwnRegular(path) else {
            return .refused("The file couldn't be read safely: it's missing, a link, too large, or not yours.")
        }
        let (plan, output) = scrub(bytes, fish: isFish(path))
        if let problem = plan.problem { return .refused(problem) }
        guard plan.entries > 0 else { return .nothingToRemove }
        let dir = (path as NSString).deletingLastPathComponent
        let temp = dir + "/." + (path as NSString).lastPathComponent + ".franger-" + UUID().uuidString.prefix(8)
        let fd = open(temp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, st.st_mode & 0o600)
        guard fd >= 0 else { return .refused("Couldn't write next to the file (\(String(cString: strerror(errno))).") }
        var ok = output.withUnsafeBytes { buf -> Bool in
            var done = 0
            while done < buf.count {
                let n = write(fd, buf.baseAddress! + done, buf.count - done)
                if n <= 0 { return false }
                done += n
            }
            return true
        }
        ok = ok && fsync(fd) == 0
        close(fd)
        // The file must still be exactly what was read: otherwise a shell wrote to it meanwhile, and replacing it
        // would lose those commands.
        var now = stat()
        let unchanged = lstat(path, &now) == 0 && now.st_ino == st.st_ino && now.st_size == st.st_size
            && now.st_mtimespec.tv_sec == st.st_mtimespec.tv_sec && now.st_mtimespec.tv_nsec == st.st_mtimespec.tv_nsec
        guard ok, unchanged, rename(temp, path) == 0 else {
            unlink(temp)
            return .refused(unchanged ? "Couldn't replace the file." : "The file changed while Franger was reading it (a shell wrote to it). Try again.")
        }
        return .removed(entries: plan.entries)
    }

    /// The file's bytes when it's a regular file (not a link) owned by this user, within the size limit.
    static func readOwnRegular(_ path: String) -> (bytes: [UInt8], stat: stat)? {
        let fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else { return nil }
        defer { close(fd) }
        var st = stat()
        guard fstat(fd, &st) == 0, st.st_mode & S_IFMT == S_IFREG, st.st_uid == getuid(), Int(st.st_size) <= maxBytes else { return nil }
        guard let bytes = Canaries.readRegular(fd, limit: maxBytes) else { return nil }
        return (bytes, st)
    }
}
