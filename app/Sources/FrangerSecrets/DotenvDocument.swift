import Foundation

/// A `.env` file parsed with the dotenv/dotenvx line grammar, keeping source positions so values can be
/// replaced in place without disturbing comments, ordering or formatting.
///
/// Grammar: the `LINE` expression from motdotla/dotenv (used by dotenvx), with `\w` narrowed to ASCII
/// as in JavaScript. Quotes are stripped; in double quotes `\n` and `\r` become newlines. Later
/// duplicates win. No `$(…)` execution and no `${…}` expansion, ever.
public struct DotenvDocument: Sendable {
    public struct Entry: Sendable, Hashable {
        public let key: String
        public let value: String         // decoded value (quotes removed, \n expanded in double quotes)
        public let quote: Character?     // ', ", ` or nil
        public let rawValueRange: Range<String.Index>? // the value token in `source`, quotes included
        public let line: Int
    }

    public enum Issue: Sendable, Hashable, CustomStringConvertible {
        case commandSubstitution(key: String, line: Int)
        case variableReference(key: String, line: Int)
        case escapes(key: String, line: Int)
        case hashInUnquotedValue(key: String, line: Int)
        case unparsedLine(line: Int)
        case duplicateKey(key: String, line: Int)

        /// Blocking issues stop a migration: the result could behave differently from today.
        public var isBlocking: Bool {
            switch self {
            case .commandSubstitution, .unparsedLine: true
            default: false
            }
        }

        public var description: String {
            switch self {
            case .commandSubstitution(let k, let l):
                "line \(l), \(k): contains $( … ). dotenvx runs this as a shell command; Franger never does, so the app would get different values."
            case .variableReference(let k, let l):
                "line \(l), \(k): refers to another variable ($NAME or ${NAME}). Some loaders expand it; Franger passes it literally."
            case .escapes(let k, let l):
                "line \(l), \(k): has backslash escapes. Loaders disagree on these beyond \\n and \\r."
            case .hashInUnquotedValue(let k, let l):
                "line \(l), \(k): has # in an unquoted value. Some loaders cut the value there, others keep it."
            case .unparsedLine(let l):
                "line \(l): not a valid KEY=value line. Loaders silently skip it, and it would stay as plain text."
            case .duplicateKey(let k, let l):
                "line \(l), \(k): defined more than once. The last definition wins."
            }
        }
    }

    public let source: String
    public let entries: [Entry]
    public let issues: [Issue]

    /// Final value of each key (later definitions win), as an app using dotenv would see it.
    public var values: [String: String] {
        var v: [String: String] = [:]
        for e in entries { v[e.key] = e.value }
        return v
    }

    public var publicKeyEntry: Entry? { entries.last { $0.key.hasPrefix("DOTENV_PUBLIC_KEY") } }

    // swiftlint:disable:next line_length
    static let line = try! NSRegularExpression(
        pattern: #"(?:^|^)\s*(?:export\s+)?([A-Za-z0-9_.\-]+)(?:\s*=\s*?|:\s+?)(\s*'(?:\\'|[^'])*'|\s*"(?:\\"|[^"])*"|\s*`(?:\\`|[^`])*`|[^#\r\n]+)?\s*(?:#.*)?(?:$|$)"#,
        options: [.anchorsMatchLines])

    public init(_ text: String) {
        // dotenv normalises line endings first.
        let src = text.replacingOccurrences(of: "\r\n", with: "\n").replacingOccurrences(of: "\r", with: "\n")
        source = src
        let ns = src as NSString
        var entries: [Entry] = []
        var covered = IndexSet()
        for m in Self.line.matches(in: src, range: NSRange(location: 0, length: ns.length)) {
            guard let keyR = Range(m.range(at: 1), in: src) else { continue }
            covered.insert(integersIn: m.range.location..<(m.range.location + max(m.range.length, 1)))
            let key = String(src[keyR])
            var raw = ""
            var rawRange: Range<String.Index>?
            if let r = Range(m.range(at: 2), in: src) {
                let token = src[r]
                // Trim surrounding whitespace, keeping the range of the trimmed token.
                let start = token.firstIndex { !$0.isWhitespace } ?? token.endIndex
                let end = token.lastIndex { !$0.isWhitespace }.map { token.index(after: $0) } ?? start
                raw = String(src[start..<end])
                rawRange = start < end ? start..<end : nil
            }
            var value = raw
            var quote: Character?
            if let q = raw.first, "'\"`".contains(q), raw.count >= 2, raw.last == q {
                quote = q
                value = String(raw.dropFirst().dropLast())
                if q == "\"" { value = value.replacingOccurrences(of: "\\n", with: "\n").replacingOccurrences(of: "\\r", with: "\r") }
            }
            let line = src[..<keyR.lowerBound].reduce(1) { $1 == "\n" ? $0 + 1 : $0 }
            entries.append(Entry(key: key, value: value, quote: quote, rawValueRange: rawRange, line: line))
        }
        self.entries = entries

        var issues: [Issue] = []
        var seen = Set<String>()
        for e in entries {
            if !seen.insert(e.key).inserted { issues.append(.duplicateKey(key: e.key, line: e.line)) }
            if Dotenvx.isEncrypted(e.value) { continue }
            if e.value.contains("$(") { issues.append(.commandSubstitution(key: e.key, line: e.line)) }
            if e.quote != "'" && e.value.range(of: #"\$\{?[A-Za-z_]"#, options: .regularExpression) != nil {
                issues.append(.variableReference(key: e.key, line: e.line))
            }
            if e.quote == "\"", e.value.contains("\\") { issues.append(.escapes(key: e.key, line: e.line)) }
            if e.quote == nil, let r = e.rawValueRange {
                // The grammar cuts unquoted values at #; a loader that needs whitespace first would keep it.
                let after = src[r.upperBound...].prefix { $0 != "\n" }
                if after.trimmingCharacters(in: .whitespaces).hasPrefix("#"), !after.hasPrefix(" "), !after.hasPrefix("\t") {
                    issues.append(.hashInUnquotedValue(key: e.key, line: e.line))
                }
            }
        }
        // Lines that are not blank, not comments and not part of any entry.
        var offset = 0
        for (i, lineText) in src.components(separatedBy: "\n").enumerated() {
            let len = (lineText as NSString).length
            let t = lineText.trimmingCharacters(in: .whitespaces)
            if !t.isEmpty && !t.hasPrefix("#") && !covered.intersects(integersIn: offset..<(offset + max(len, 1))) {
                issues.append(.unparsedLine(line: i + 1))
            }
            offset += len + 1
        }
        self.issues = issues
    }

    // MARK: - Encryption rewrite

    /// Keys dotenvx leaves in plain text: the public key itself and names ending in _PLAIN.
    public static func staysPlain(_ key: String) -> Bool {
        key.hasPrefix("DOTENV_PUBLIC_KEY") || key.hasSuffix("_PLAIN")
    }

    /// Public-key variable name for a file, following dotenvx: .env → DOTENV_PUBLIC_KEY,
    /// .env.production → DOTENV_PUBLIC_KEY_PRODUCTION, .env.production.local → …_PRODUCTION_LOCAL.
    public static func publicKeyName(forFileName name: String) -> String {
        guard name.hasPrefix(".env.") else { return "DOTENV_PUBLIC_KEY" }
        let parts = name.dropFirst(5).split(separator: ".").prefix(2).filter { $0 != "txt" }
        let suffix = parts.map { $0.uppercased().map { $0.isLetter || $0.isNumber ? String($0) : "_" }.joined() }.joined(separator: "_")
        return suffix.isEmpty ? "DOTENV_PUBLIC_KEY" : "DOTENV_PUBLIC_KEY_" + suffix
    }

    /// Source with every plaintext value encrypted to `publicKey`, and the public key declared at the top
    /// if it isn't already. Comments, order and formatting are kept. Returns the keys that were encrypted.
    public func encrypted(toPublicKey publicKey: String, publicKeyName: String, fileName: String) throws -> (text: String, encryptedKeys: [String]) {
        var out = source
        var done: [String] = []
        // Replace from the end so earlier ranges stay valid.
        for e in entries.reversed() where !Self.staysPlain(e.key) && !e.value.isEmpty && !Dotenvx.isEncrypted(e.value) {
            guard let r = e.rawValueRange else { continue }
            let cipher = try Dotenvx.encrypt(e.value, toPublicKey: publicKey)
            let q = e.quote ?? "\""
            out.replaceSubrange(r, with: "\(q)\(cipher)\(q)")
            done.append(e.key)
        }
        if publicKeyEntry == nil {
            let header = """
                #/-------------------[DOTENV_PUBLIC_KEY]--------------------/
                #/            public-key encryption for .env files          /
                #/   private key is held by Franger, not in .env.keys       /
                #/----------------------------------------------------------/
                \(publicKeyName)="\(publicKey)"

                # \(fileName)

                """
            if out.hasPrefix("#!"), let nl = out.firstIndex(of: "\n") {
                out.insert(contentsOf: header, at: out.index(after: nl))
            } else {
                out = header + out
            }
        }
        return (out, done.reversed())
    }
}
