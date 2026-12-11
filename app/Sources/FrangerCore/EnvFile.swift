import Foundation

/// Summary of one environment file. Holds variable NAMES and counts only — never values (PLAN §4.2, §4.3).
public struct EnvFile: Identifiable, Sendable, Hashable {
    public enum Kind: String, Sendable {
        case template = "Template"         // .env.example, .env.sample …
        case environment = "Environment"   // .env, .env.local, .env.production …
        case dotenvxKeys = "Private keys"  // .env.keys — dotenvx decryption keys in plaintext
        case vault = "Vault"               // .env.vault (dotenv-vault, encrypted)
    }

    public enum Protection: String, Sendable {
        case encrypted = "Encrypted"
        case partial = "Partly encrypted"
        case plaintext = "Plaintext"
        case empty = "No values"
        case notApplicable = "—"
    }

    public var id: String { path }
    public let path: String
    public let relativePath: String
    public let kind: Kind
    public let variableNames: [String]
    public let encryptedCount: Int
    public let plaintextCount: Int       // non-empty, non-placeholder, non-encrypted values
    public let likelySecretNames: [String] // plaintext values whose names look like credentials
    public let hasCommandSubstitution: Bool
    public let permissions: Int
    public let trackedInGit: Bool?       // nil: not a git repo / index unreadable
    public let ignoredByGitignore: Bool? // approximate; nil when no .gitignore
    public let modified: Date?

    public var protection: Protection {
        guard kind == .environment else { return .notApplicable }
        if encryptedCount == 0 && plaintextCount == 0 { return .empty }
        if plaintextCount == 0 { return .encrypted }
        return encryptedCount > 0 ? .partial : .plaintext
    }

    public var isGroupOrWorldReadable: Bool { permissions & 0o044 != 0 }
    public var permissionString: String { String(permissions, radix: 8) }
}

public enum EnvParser {
    public struct Summary: Sendable, Equatable {
        public var names: [String] = []
        public var encrypted = 0
        public var plaintext = 0
        public var likelySecretNames: [String] = []
        public var commandSubstitution = false
    }

    static let templateSuffixes = [".example", ".sample", ".template", ".dist", ".defaults", ".tmpl", ".schema"]
    static let secretNameHints = ["KEY", "SECRET", "TOKEN", "PASSWORD", "PASSWD", "PASS", "PRIVATE", "CREDENTIAL",
                                  "AUTH", "DSN", "DATABASE_URL", "_URL_WITH_AUTH", "CERT", "SALT", "WEBHOOK"]

    public static func kind(forFileName name: String) -> EnvFile.Kind? {
        guard name == ".env" || name.hasPrefix(".env.") || name.hasSuffix(".env") else { return nil }
        if name == ".env.keys" { return .dotenvxKeys }
        if name == ".env.vault" { return .vault }
        if templateSuffixes.contains(where: { name.hasSuffix($0) }) { return .template }
        if name.hasSuffix(".env") && name != ".env" && !name.hasPrefix(".env") { return .environment } // e.g. production.env
        return .environment
    }

    static func isPlaceholder(_ v: String) -> Bool {
        let l = v.lowercased()
        if l.isEmpty { return true }
        if (l.hasPrefix("<") && l.hasSuffix(">")) || (l.hasPrefix("${") && l.hasSuffix("}")) { return true }
        let exact: Set<String> = ["changeme", "change-me", "change_me", "xxx", "xxxx", "todo", "tbd", "null", "none",
                                  "secret", "password", "example", "placeholder", "dummy", "test", "true", "false"]
        if exact.contains(l) { return true }
        if l.hasPrefix("your_") || l.hasPrefix("your-") || l.hasSuffix("_here") || l.hasSuffix("-here") { return true }
        if l.allSatisfy({ $0 == "x" || $0 == "*" }) { return true }
        return false
    }

    static func looksLikeSecretName(_ name: String) -> Bool {
        let u = name.uppercased()
        if u.hasPrefix("DOTENV_PUBLIC_KEY") || u.hasSuffix("_PUBLIC_KEY") || u.hasSuffix("_KEY_ID") && u.contains("PUBLISHABLE") { return false }
        return secretNameHints.contains { u.contains($0) }
    }

    /// Parses dotenv text. Values are inspected and discarded inside this function.
    public static func summarise(_ text: String) -> Summary {
        var s = Summary()
        let lines = text.replacingOccurrences(of: "\r\n", with: "\n").split(separator: "\n", omittingEmptySubsequences: false)
        var i = 0
        // Lines the grammar itself read as literal (comments, complete single-quoted values). The `$(`
        // fallback may exempt only these — never a line judged in isolation.
        var literalLines = Set<Int>()
        // Once a quote is left unterminated, a real loader may treat everything after it as quoted.
        var unterminatedAt: Int?
        while i < lines.count {
            let start = i
            var line = lines[i].trimmingCharacters(in: .whitespaces)
            i += 1
            if line.isEmpty || line.hasPrefix("#") { literalLines.insert(start); continue }
            if line.hasPrefix("export ") { line = String(line.dropFirst(7)).trimmingCharacters(in: .whitespaces) }
            guard let eq = line.firstIndex(of: "=") else { continue }
            let name = line[..<eq].trimmingCharacters(in: .whitespaces)
            guard let first = name.first, first.isLetter || first == "_",
                  name.allSatisfy({ $0.isLetter || $0.isNumber || $0 == "_" || $0 == "." || $0 == "-" }) else { continue }
            var value = line[line.index(after: eq)...].trimmingCharacters(in: .whitespaces)
            var singleQuoted = false
            if let q = value.first, q == "\"" || q == "'" || q == "`" {
                // Quoted value; may span lines. Only treat it as quoted if an unescaped closing quote
                // exists — an unterminated quote must not swallow (and hide) the rest of the file.
                var body = String(value.dropFirst())
                var consumed = 0
                var close = closingQuote(in: body, quote: q)
                while close == nil && i + consumed < lines.count && consumed < maxQuotedLines {
                    body += "\n" + lines[i + consumed]
                    consumed += 1
                    close = closingQuote(in: body, quote: q)
                }
                if let close {
                    i += consumed
                    value = String(body[..<close])
                    singleQuoted = q == "'"
                    let rest = body[body.index(after: close)...].trimmingCharacters(in: .whitespaces)
                    if singleQuoted && (rest.isEmpty || rest.hasPrefix("#")) { literalLines.formUnion(start...(start + consumed)) }
                } else {
                    if unterminatedAt == nil { unterminatedAt = start }
                    if let hash = value.range(of: " #") {
                        value = String(value[..<hash.lowerBound]).trimmingCharacters(in: .whitespaces) // this line only
                    }
                }
            } else if let hash = value.range(of: " #") {
                value = String(value[..<hash.lowerBound]).trimmingCharacters(in: .whitespaces)
            }
            s.names.append(name)
            if !singleQuoted && value.contains("$(") { s.commandSubstitution = true }
            if name.uppercased().hasPrefix("DOTENV_PUBLIC_KEY") { continue }
            if value.hasPrefix("encrypted:") { s.encrypted += 1; continue }
            if isPlaceholder(value) { continue }
            s.plaintext += 1
            if looksLikeSecretName(name) { s.likelySecretNames.append(name) }
        }
        // Fallback: flag any `$(` on a line the grammar did not itself read as literal. After an
        // unterminated quote nothing is exempt, since another loader may treat the rest as quoted.
        if !s.commandSubstitution {
            s.commandSubstitution = lines.indices.contains { idx in
                guard lines[idx].contains("$(") else { return false }
                if let u = unterminatedAt, idx >= u { return true }
                return !literalLines.contains(idx)
            }
        }
        return s
    }

    static let maxQuotedLines = 200

    /// Index of the first closing `quote` not preceded by a backslash (backslash escapes apply to " and `).
    static func closingQuote(in body: String, quote: Character) -> String.Index? {
        var escaped = false
        var idx = body.startIndex
        while idx < body.endIndex {
            let c = body[idx]
            if escaped { escaped = false } else if c == "\\" && quote != "'" { escaped = true } else if c == quote { return idx }
            idx = body.index(after: idx)
        }
        return nil
    }
}

/// Approximate git facts without running git (a hostile repo config can make git run commands).
enum GitFacts {
    /// True if `relativePath` appears as an entry in .git/index (index v2/v3 store NUL-terminated paths).
    static func isTracked(relativePath: String, repoRoot: String) -> Bool? {
        let indexPath = repoRoot + "/.git/index"
        guard let data = FileManager.default.contents(atPath: indexPath), data.count > 12 else { return nil }
        let version = data[4..<8].reduce(0) { $0 << 8 | Int($1) }
        guard version == 2 || version == 3 else { return nil } // v4 prefix-compresses paths
        var needle = Data(relativePath.utf8)
        needle.append(0)
        return data.range(of: needle) != nil
    }

    /// Very rough .gitignore check for env files; nil if no .gitignore.
    static func isIgnored(fileName: String, relativePath: String, repoRoot: String) -> Bool? {
        guard let text = try? String(contentsOfFile: repoRoot + "/.gitignore", encoding: .utf8) else { return nil }
        var ignored = false
        for raw in text.split(separator: "\n") {
            var p = raw.trimmingCharacters(in: .whitespaces)
            if p.isEmpty || p.hasPrefix("#") { continue }
            let negate = p.hasPrefix("!")
            if negate { p.removeFirst() }
            let pattern = p.hasPrefix("/") ? String(p.dropFirst()) : p
            if fnmatch(pattern, fileName, 0) == 0 || fnmatch(pattern, relativePath, 0) == 0 || fnmatch("**/" + pattern, relativePath, 0) == 0 {
                ignored = !negate
            }
        }
        return ignored
    }
}
