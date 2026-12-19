import Foundation

/// What the env file finding sheet can do with the file: a preview that never shows a value, removing the plaintext
/// values (names kept), moving the file to the Trash and adding it to .gitignore.
///
/// Like history scrubbing, every change refuses a link, a file that isn't the user's, a file over 1 MB, and a file
/// that changed while Franger read it. Untracking runs sandboxed Git only after confirmation.
public enum EnvFileActions {
    static let maxBytes = 1 << 20

    /// What a value is, never what it says.
    public enum Value: Sendable, Equatable {
        case empty, placeholder, encrypted, publicKey
        case plaintext(characters: Int)

        public var isPlaintext: Bool { if case .plaintext = self { true } else { false } }
        public var description: String {
            switch self {
            case .empty: "empty"
            case .placeholder: "placeholder"
            case .encrypted: "encrypted"
            case .publicKey: "dotenvx public key"
            case .plaintext(let n): "plaintext, \(n) character\(n == 1 ? "" : "s")"
            }
        }
    }

    /// One entry of the file: a value can span several lines when quoted.
    public struct Line: Sendable, Equatable, Identifiable {
        public enum Kind: Sendable, Equatable {
            case blank
            case comment                                   // text hidden: comments can hold secrets too
            case variable(name: String, value: Value, commentedOut: Bool)
            case unrecognised                              // hidden, and left as it is when cleaning
        }
        public var id: Int { first }
        public let first: Int, last: Int                   // line numbers, 1-based
        public let kind: Kind
        public internal(set) var pair: EnvPair? = nil
        public var likelySecret: Bool {
            if case .variable(let name, let value, _) = kind { return value.isPlaintext && EnvParser.looksLikeSecretName(name) }
            return false
        }
    }

    public enum Outcome: Sendable, Equatable {
        case cleaned(values: Int)
        case trashed
        case addedToGitignore
        case untracked(project: String)
        case nothingToDo(String)
        case refused(String)
    }

    // MARK: Preview

    public static func preview(path: String) -> Result<[Line], RefusedError> {
        guard let (bytes, _) = readOwnRegular(path) else { return .failure(RefusedError(readProblem)) }
        return .success(walk(String(decoding: bytes, as: UTF8.self)).map(\.line))
    }

    public struct RefusedError: Error, Sendable, Equatable {
        public let message: String
        init(_ m: String) { message = m }
    }

    // MARK: Clean

    /// How many plaintext values cleaning would remove (live and commented out).
    public static func plaintextCount(path: String) -> Int? {
        guard let (bytes, _) = readOwnRegular(path) else { return nil }
        return walk(String(decoding: bytes, as: UTF8.self)).filter { $0.replacement != nil }.count
    }

    /// Replaces each plaintext value with nothing (`NAME=`), commented-out ones too, keeping names, encrypted values,
    /// placeholders and everything else. The original goes to the Trash first, so the values can still be recovered
    /// from there until it's emptied.
    public static func clean(path: String, trash: (String) throws -> Void = moveToTrash) -> Outcome {
        guard let (bytes, st) = readOwnRegular(path) else { return .refused(readProblem) }
        let text = String(decoding: bytes, as: UTF8.self)
        guard text.utf8.elementsEqual(bytes) else { return .refused("The file isn't plain UTF-8 text, so Franger won't rewrite it.") }
        let entries = walk(text)
        let removed = entries.filter { $0.replacement != nil }.count
        guard removed > 0 else { return .nothingToDo("There are no plaintext values left in this file.") }
        let output = render(text, entries)
        let dir = (path as NSString).deletingLastPathComponent
        let temp = dir + "/." + (path as NSString).lastPathComponent + ".franger-" + UUID().uuidString.prefix(8)
        let fd = open(temp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, st.st_mode & 0o600)
        guard fd >= 0 else { return .refused("Couldn't write next to the file (\(String(cString: strerror(errno))).") }
        let data = Array(output.utf8)
        var ok = data.withUnsafeBytes { buf -> Bool in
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
        guard ok, unchanged(path, st) else {
            unlink(temp)
            return .refused(ok ? "The file changed while Franger was reading it. Try again." : "Couldn't write the cleaned file.")
        }
        do { try trash(path) } catch {
            unlink(temp)
            return .refused("Couldn't move the original to the Trash, so nothing was changed.")
        }
        guard rename(temp, path) == 0 else {
            return .refused("The original is in the Trash, but the cleaned file couldn't be put in its place: it's at \(temp).")
        }
        return .cleaned(values: removed)
    }

    // MARK: Trash

    public static func trash(path: String, trash: (String) throws -> Void = moveToTrash) -> Outcome {
        guard let (_, st) = readOwnRegular(path), unchanged(path, st) else { return .refused(readProblem) }
        do { try trash(path) } catch { return .refused("Couldn't move it to the Trash.") }
        return .trashed
    }

    public static func moveToTrash(_ path: String) throws {
        try FileManager.default.trashItem(at: URL(fileURLWithPath: path), resultingItemURL: nil)
    }

    // MARK: .gitignore

    /// Adds `/relativePath` to the project's own .gitignore (made when missing). Refuses a link.
    public static func addToGitignore(relativePath: String, projectRoot: String) -> Outcome {
        guard !relativePath.isEmpty, !relativePath.hasPrefix("/"), !relativePath.split(separator: "/").contains(".."),
              !relativePath.contains("\n"), !relativePath.contains("\r") else { return .refused("That path can't be added safely.") }
        let path = projectRoot + "/.gitignore"
        var existing: [UInt8] = []
        var lst = stat()
        if lstat(path, &lst) == 0 {
            guard let (bytes, _) = readOwnRegular(path) else { return .refused("The project's .gitignore couldn't be read safely: it's a link, too large, or not yours.") }
            existing = bytes
        }
        let entry = "/" + escapeGitignore(relativePath)
        let lines = String(decoding: existing, as: UTF8.self).split(separator: "\n").map { $0.trimmingCharacters(in: .whitespaces) }
        if lines.contains(entry) { return .nothingToDo("It's already in .gitignore.") }
        var add = ""
        if let last = existing.last, last != UInt8(ascii: "\n") { add += "\n" }
        add += "# Added by Franger: env files hold secrets\n" + entry + "\n"
        let fd = open(path, O_WRONLY | O_APPEND | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0o644)
        guard fd >= 0 else { return .refused("Couldn't open .gitignore (\(String(cString: strerror(errno))).") }
        defer { close(fd) }
        var st = stat()
        // One link only: a hard link would make this append to whatever file it shares (a shell startup file, say).
        guard fstat(fd, &st) == 0, st.st_mode & S_IFMT == S_IFREG, st.st_uid == getuid(), st.st_nlink == 1 else {
            return .refused("The project's .gitignore isn't a regular file of yours with a single link.")
        }
        let bytes = Array(add.utf8)
        guard bytes.withUnsafeBytes({ write(fd, $0.baseAddress!, $0.count) }) == bytes.count else { return .refused("Couldn't write .gitignore.") }
        return .addedToGitignore
    }

    /// Backslash-escapes the characters .gitignore patterns treat specially, so the entry matches only this file.
    static func escapeGitignore(_ s: String) -> String {
        var out = ""
        for (i, c) in s.enumerated() {
            if "*?[\\".contains(c) || (i == 0 && (c == "#" || c == "!")) { out.append("\\") }
            out.append(c)
        }
        if out.hasSuffix(" ") { out.removeLast(); out += "\\ " }
        return out
    }

    // MARK: Parsing

    struct Entry {
        let line: Line
        let replacement: String? // the text for lines first...last when cleaning; nil keeps them
    }

    /// Walks the file with the same rules as `EnvParser.summarise`, so a cleaned file summarises with no plaintext.
    static func walk(_ raw: String) -> [Entry] {
        let text = raw.replacingOccurrences(of: "\r\n", with: "\n")
        let lines = text.split(separator: "\n", omittingEmptySubsequences: false).map(String.init)
        var out: [Entry] = []
        var i = 0
        while i < lines.count {
            let start = i
            let original = lines[i]
            i += 1
            let trimmed = original.trimmingCharacters(in: .whitespaces)
            if trimmed.isEmpty {
                if start == lines.count - 1 && original.isEmpty { break } // the newline at the end of the file
                out.append(Entry(line: Line(first: start + 1, last: start + 1, kind: .blank), replacement: nil)); continue
            }
            if trimmed.hasPrefix("#") {
                // A commented-out assignment still holds its value: `# API_KEY=sk_live_…`. Single line only.
                let inner = trimmed.drop { $0 == "#" }.trimmingCharacters(in: .whitespaces)
                if let v = assignment(inner, lines: [], at: 0), v.consumed == 0 {
                    let line = Line(first: start + 1, last: start + 1, kind: .variable(name: v.name, value: v.value, commentedOut: true))
                    let indent = original.prefix { $0 == " " || $0 == "\t" }
                    out.append(Entry(line: line, replacement: v.value.isPlaintext ? indent + "# " + v.prefix + v.name + "=" : nil))
                } else {
                    out.append(Entry(line: Line(first: start + 1, last: start + 1, kind: .comment), replacement: nil))
                }
                continue
            }
            guard let v = assignment(trimmed, lines: lines, at: i) else {
                out.append(Entry(line: Line(first: start + 1, last: start + 1, kind: .unrecognised), replacement: nil)); continue
            }
            i += v.consumed
            let indent = original.prefix { $0 == " " || $0 == "\t" }
            out.append(Entry(line: Line(first: start + 1, last: i, kind: .variable(name: v.name, value: v.value, commentedOut: false), pair: v.pair),
                             replacement: v.value.isPlaintext ? indent + v.prefix + v.name + "=" : nil))
        }
        return out
    }

    /// Parses `[export ]NAME=value` starting on `line`; `lines[at...]` are the following lines, for quoted values.
    static func assignment(_ line: String, lines: [String], at next: Int) -> (prefix: String, name: String, value: Value, consumed: Int, pair: EnvPair?)? {
        var line = line
        var prefix = ""
        if line.hasPrefix("export ") { line = String(line.dropFirst(7)).trimmingCharacters(in: .whitespaces); prefix = "export " }
        guard let eq = line.firstIndex(of: "=") else { return nil }
        let name = line[..<eq].trimmingCharacters(in: .whitespaces)
        guard let first = name.first, first.isLetter || first == "_",
              name.allSatisfy({ $0.isLetter || $0.isNumber || $0 == "_" || $0 == "." || $0 == "-" }) else { return nil }
        var value = line[line.index(after: eq)...].trimmingCharacters(in: .whitespaces)
        var consumed = 0
        if let q = value.first, q == "\"" || q == "'" || q == "`" {
            var body = String(value.dropFirst())
            var extra = 0
            var close = EnvParser.closingQuote(in: body, quote: q)
            while close == nil && next + extra < lines.count && extra < EnvParser.maxQuotedLines {
                body += "\n" + lines[next + extra]
                extra += 1
                close = EnvParser.closingQuote(in: body, quote: q)
            }
            if let close {
                consumed = extra
                value = String(body[..<close])
            } else if let hash = value.range(of: " #") {
                value = String(value[..<hash.lowerBound]).trimmingCharacters(in: .whitespaces)
            }
        } else if let hash = value.range(of: " #") {
            value = String(value[..<hash.lowerBound]).trimmingCharacters(in: .whitespaces)
        }
        let kind: Value
        if name.uppercased().hasPrefix("DOTENV_PUBLIC_KEY") { kind = .publicKey }
        else if value.isEmpty { kind = .empty }
        else if value.hasPrefix("encrypted:") { kind = .encrypted }
        else if EnvParser.isPlaceholder(value) { kind = .placeholder }
        else { kind = .plaintext(characters: value.count) }
        return (prefix, name, kind, consumed, kind.isPlaintext ? EnvPair(name: name, value: value) : nil)
    }

    static func render(_ raw: String, _ entries: [Entry]) -> String {
        let crlf = raw.contains("\r\n")
        let text = raw.replacingOccurrences(of: "\r\n", with: "\n")
        var lines = text.split(separator: "\n", omittingEmptySubsequences: false).map(String.init)
        for e in entries.reversed() {
            guard let r = e.replacement else { continue }
            lines.replaceSubrange((e.line.first - 1)...(e.line.last - 1), with: [r])
        }
        let out = lines.joined(separator: "\n")
        return crlf ? out.replacingOccurrences(of: "\n", with: "\r\n") : out
    }

    // MARK: Files

    static let readProblem = "The file couldn't be read safely: it's missing, a link (symbolic or hard), larger than 1 MB, or not yours."

    static func readOwnRegular(_ path: String) -> (bytes: [UInt8], stat: stat)? {
        let fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else { return nil }
        defer { close(fd) }
        var st = stat()
        guard fstat(fd, &st) == 0, st.st_mode & S_IFMT == S_IFREG, st.st_uid == getuid(), st.st_nlink == 1, Int(st.st_size) <= maxBytes,
              let bytes = Canaries.readRegular(fd, limit: maxBytes) else { return nil }
        return (bytes, st)
    }

    static func unchanged(_ path: String, _ st: stat) -> Bool {
        var now = stat()
        return lstat(path, &now) == 0 && now.st_mode & S_IFMT == S_IFREG && now.st_ino == st.st_ino && now.st_size == st.st_size
            && now.st_mtimespec.tv_sec == st.st_mtimespec.tv_sec && now.st_mtimespec.tv_nsec == st.st_mtimespec.tv_nsec
    }
}

extension EnvFileActions {
    /// Bind a bulk confirmation to the regular file inspected during review.
    public struct Review: Sendable {
        public let path: String
        public let count: Int
        private let original: stat

        public init?(path: String) {
            guard (path as NSString).resolvingSymlinksInPath == path,
                  let (bytes, st) = readOwnRegular(path), unchanged(path, st) else { return nil }
            self.path = path
            original = st
            count = walk(String(decoding: bytes, as: UTF8.self)).filter { $0.replacement != nil }.count
        }

        public func perform(cleaning: Bool, move: (String) throws -> Void = moveToTrash) -> Outcome {
            func matches() -> Bool {
                (path as NSString).resolvingSymlinksInPath == path && unchanged(path, original)
            }
            guard matches() else { return .refused("File changed since review.") }
            func checkedMove(_ file: String) throws {
                guard matches() else { throw CocoaError(.fileWriteUnknown) }
                try move(file)
            }
            return cleaning ? clean(path: path, trash: checkedMove) : trash(path: path, trash: checkedMove)
        }
    }
}
