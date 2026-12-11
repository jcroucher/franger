import Foundation

/// Finds project setups that would hand the app ciphertext after protection (docs/m2, compat results).
///
/// `frangerctl run` puts real values in the environment. Loaders that only fill in *missing* variables
/// (dotenv defaults, Node --env-file, Rails dotenv, Compose interpolation) then work unchanged. Loaders
/// told to overwrite, and Compose `env_file:`, read the file directly and get `encrypted:…` strings.
/// This is a read-only text search with size and count limits; it never runs project code.
public enum Compatibility {
    public struct Note: Sendable, Hashable, CustomStringConvertible {
        public let file: String
        public let line: Int
        public let message: String
        public var description: String { "\(file):\(line): \(message)" }
    }

    static let overwriteFix = "it overwrites variables that are already set, so the app would get encrypted values. Remove the overwrite option."

    struct Rule {
        let appliesTo: (String) -> Bool  // file name
        let fileMustContain: String?      // cheap pre-filter, case-sensitive
        let pattern: NSRegularExpression
        let message: String
    }

    static func rx(_ p: String) -> NSRegularExpression { try! NSRegularExpression(pattern: p) }
    static func ext(_ e: [String]) -> (String) -> Bool { { name in e.contains { name.hasSuffix($0) } } }
    // Immutable tables; NSRegularExpression is thread-safe.
    nonisolated(unsafe) static let composeName: (String) -> Bool = { n in
        (n.hasPrefix("compose") || n.hasPrefix("docker-compose")) && (n.hasSuffix(".yml") || n.hasSuffix(".yaml"))
    }

    nonisolated(unsafe) static let rules: [Rule] = [
        Rule(appliesTo: ext([".rb", "Gemfile", ".ru"]), fileMustContain: "Dotenv",
             pattern: rx(#"Dotenv\.overload|Dotenv::Rails\.overwrite\s*=\s*true|overwrite:\s*true"#), message: "Ruby dotenv " + overwriteFix),
        Rule(appliesTo: ext([".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".tsx", ".jsx"]), fileMustContain: "dotenv",
             pattern: rx(#"override\s*:\s*true"#), message: "dotenv " + overwriteFix),
        Rule(appliesTo: ext([".py"]), fileMustContain: "dotenv",
             pattern: rx(#"load_dotenv\([^)]*override\s*=\s*True"#), message: "python-dotenv " + overwriteFix),
        Rule(appliesTo: ext([".php"]), fileMustContain: "Dotenv",
             pattern: rx(#"Dotenv::create(Unsafe)?Mutable"#), message: "phpdotenv's mutable loader " + overwriteFix),
        Rule(appliesTo: composeName, fileMustContain: "env_file",
             pattern: rx(#"^\s*env_file\s*:"#),
             message: "Compose env_file: passes the file into containers as written, so they would get encrypted values. List the variables under environment: (e.g. API_KEY: ${API_KEY}) and start Compose with frangerctl run."),
        Rule(appliesTo: { $0 == "package.json" || $0 == "Procfile" || $0.hasSuffix(".sh") || $0 == "Makefile" }, fileMustContain: "dotenvx",
             pattern: rx(#"dotenvx\s+(run|get)"#),
             message: "runs dotenvx, which can no longer decrypt this project (its key is held by Franger). Use frangerctl run instead."),
    ]

    static let skipDirs: Set<String> = ["node_modules", "vendor", ".git", "build", "dist", ".next", ".nuxt", "tmp", "log", "logs",
                                        "coverage", "__pycache__", ".venv", "venv", "target", ".build", "Pods", "storage", "public"]
    static let maxDepth = 5, maxFiles = 5_000, maxFileSize = 256 * 1024, maxNotes = 50

    public static func scan(project root: String) -> [Note] {
        let fm = FileManager.default
        var notes: [Note] = []
        var queue: [(String, Int)] = [(root, 0)]
        var seen = 0
        while !queue.isEmpty, seen < maxFiles, notes.count < maxNotes {
            let (dir, depth) = queue.removeFirst()
            guard let names = try? fm.contentsOfDirectory(atPath: dir) else { continue }
            for name in names.sorted() {
                let path = dir + "/" + name
                guard let attrs = try? fm.attributesOfItem(atPath: path) else { continue } // lstat: symlinks aren't followed
                switch attrs[.type] as? FileAttributeType {
                case .typeDirectory?:
                    if depth < maxDepth, !skipDirs.contains(name), !name.hasPrefix(".") { queue.append((path, depth + 1)) }
                case .typeRegular?:
                    seen += 1
                    let applicable = rules.filter { $0.appliesTo(name) }
                    guard !applicable.isEmpty, ((attrs[.size] as? NSNumber)?.intValue ?? 0) <= maxFileSize,
                          let text = try? String(contentsOfFile: path, encoding: .utf8) else { continue }
                    let rel = String(path.dropFirst(root.count + 1))
                    for rule in applicable where rule.fileMustContain.map(text.contains) ?? true {
                        for (i, line) in text.components(separatedBy: "\n").enumerated() {
                            let ns = line as NSString
                            guard rule.pattern.firstMatch(in: line, range: NSRange(location: 0, length: ns.length)) != nil else { continue }
                            let trimmed = line.trimmingCharacters(in: .whitespaces)
                            if trimmed.hasPrefix("#") || trimmed.hasPrefix("//") { continue }
                            notes.append(Note(file: rel, line: i + 1, message: rule.message))
                            break // one note per file and rule is enough
                        }
                    }
                default:
                    continue
                }
            }
        }
        return notes
    }
}
