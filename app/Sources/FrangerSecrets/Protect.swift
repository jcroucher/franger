import CryptoKit
import Foundation

/// Encrypts a project's env files in place (PLAN §5.3 protection workflow, steps 1–8).
///
/// Safety rules:
/// - `plan` only reads. Nothing changes without `apply`, and `apply` refuses a plan with blockers.
/// - The private key is stored (wrapped) and proven to unlock with the caller's factor *before* the env
///   file is touched, so a file is never left encrypted to a key Franger can't open.
/// - The rewritten text is decrypted again and must give exactly the original values, or nothing is written.
/// - Writes are atomic (temp file + rename in the same folder) and keep the file's permissions. A file that
///   changed since the plan was made is left alone.
/// - Symlinks, other users' files and hard-linked files are refused.
public enum Protector {
    public struct FilePlan: Sendable {
        public let relativePath: String
        public let path: String
        public let keysToEncrypt: [String]
        public let alreadyEncrypted: [String]
        public let keptPlain: [String]
        public let issues: [DotenvDocument.Issue]
        public let existingPublicKey: String?
        public let keySource: KeySource
        public let blockers: [String]
        let fingerprint: FileFingerprint

        public var needsChange: Bool { !keysToEncrypt.isEmpty || existingPublicKey == nil }
        public var warnings: [DotenvDocument.Issue] { issues.filter { !$0.isBlocking } }
    }

    public enum KeySource: Sendable, Equatable {
        case new              // a fresh key pair will be generated
        case franger          // already held by Franger
        case keysFile(String) // found in a .env.keys file; will be imported
        case missing          // encrypted with a key Franger can't find
    }

    public struct Plan: Sendable {
        public let projectPath: String
        public let files: [FilePlan]
        public let keysFiles: [String] // .env.keys files next to the env files
        public let compatibility: [Compatibility.Note] // setups that would read ciphertext after protection
        public var blockers: [String] { files.flatMap { f in f.blockers.map { "\(f.relativePath): \($0)" } } }
        public var warnings: [String] {
            files.flatMap { f in f.warnings.map { "\(f.relativePath): \($0)" } } + compatibility.map(\.description)
        }
    }

    public struct FileResult: Sendable {
        public let relativePath: String
        public let encryptedKeys: [String]
        public let publicKey: String
        public let importedFromKeysFile: Bool
    }

    public enum ProtectError: Error, CustomStringConvertible {
        case blocked([String]), changedSincePreviewMade(String), verificationFailed(String), unsafeFile(String), io(String)

        public var description: String {
            switch self {
            case .blocked(let b): "cannot protect this project yet:\n  " + b.joined(separator: "\n  ")
            case .changedSincePreviewMade(let f): "\(f) changed after the preview was made; nothing was written to it. Preview again."
            case .verificationFailed(let f): "\(f): the encrypted version did not decrypt to the original values, so it was not written"
            case .unsafeFile(let why): why
            case .io(let why): why
            }
        }
    }

    static let templateSuffixes = [".example", ".sample", ".template", ".dist", ".defaults", ".tmpl", ".schema"]

    /// Env files directly in the project folder that hold real values (not templates, keys or vault files).
    public static func defaultFiles(in project: String) -> [String] {
        let names = (try? FileManager.default.contentsOfDirectory(atPath: project)) ?? []
        return names.filter { n in
            (n == ".env" || n.hasPrefix(".env.")) && n != ".env.keys" && n != ".env.vault" && n != ".env.me"
                && !templateSuffixes.contains { n.hasSuffix($0) }
        }.sorted()
    }

    // MARK: - Plan (read-only)

    public static func plan(project: String, files: [String]? = nil, store: KeyStore) throws -> Plan {
        guard let root = realpath(project) else { throw ProtectError.io("cannot resolve \(project)") }
        let rels = files ?? defaultFiles(in: root)
        var plans: [FilePlan] = []
        var keysFiles = Set<String>()
        for rel in rels {
            guard !rel.hasPrefix("/"), !rel.split(separator: "/").contains("..") else {
                throw ProtectError.unsafeFile("\(rel): give a path inside the project")
            }
            let path = root + "/" + rel
            var blockers: [String] = []
            let fp: FileFingerprint
            do { fp = try FileFingerprint.read(path) } catch {
                plans.append(FilePlan(relativePath: rel, path: path, keysToEncrypt: [], alreadyEncrypted: [], keptPlain: [], issues: [],
                                      existingPublicKey: nil, keySource: .missing, blockers: ["\(error)"],
                                      fingerprint: FileFingerprint(size: 0, modified: 0, digest: Data(), mode: 0, text: "")))
                continue
            }
            if fp.text.contains("\u{0}") { blockers.append("looks like a binary file") }
            let doc = DotenvDocument(fp.text)
            blockers += doc.issues.filter(\.isBlocking).map(\.description)
            let toEncrypt = doc.entries.filter { !DotenvDocument.staysPlain($0.key) && !$0.value.isEmpty && !Dotenvx.isEncrypted($0.value) }.map(\.key)
            let already = doc.entries.filter { Dotenvx.isEncrypted($0.value) }.map(\.key)
            let plain = doc.entries.filter { DotenvDocument.staysPlain($0.key) && !$0.key.hasPrefix("DOTENV_PUBLIC_KEY") }.map(\.key)

            var source = KeySource.new
            var existing: String?
            if let pk = doc.publicKeyEntry {
                guard let normal = try? Dotenvx.normalisePublicKey(pk.value) else {
                    blockers.append("\(pk.key) is not a valid public key")
                    plans.append(FilePlan(relativePath: rel, path: path, keysToEncrypt: toEncrypt, alreadyEncrypted: already, keptPlain: plain,
                                          issues: doc.issues, existingPublicKey: nil, keySource: .missing, blockers: blockers, fingerprint: fp))
                    continue
                }
                existing = normal
                if let held = try store.entry(publicKey: normal) {
                    source = .franger
                    if held.projectPath != root || held.fileName != rel {
                        blockers.append("names the key of \(held.projectPath)/\(held.fileName); each key is only used for its own project and file")
                    }
                } else {
                    let keysPath = ((path as NSString).deletingLastPathComponent) + "/.env.keys"
                    if (try? KeysFile.privateKey(matching: normal, in: keysPath)) != nil {
                        source = .keysFile(keysPath)
                        keysFiles.insert(keysPath)
                    } else {
                        source = .missing
                        blockers.append("already encrypted with a key Franger doesn't hold and no matching .env.keys was found")
                    }
                }
            } else if !already.isEmpty {
                blockers.append("has encrypted values but no DOTENV_PUBLIC_KEY line")
            }
            let siblingKeys = ((path as NSString).deletingLastPathComponent) + "/.env.keys"
            if FileManager.default.fileExists(atPath: siblingKeys) { keysFiles.insert(siblingKeys) }
            plans.append(FilePlan(relativePath: rel, path: path, keysToEncrypt: toEncrypt, alreadyEncrypted: already, keptPlain: plain,
                                  issues: doc.issues, existingPublicKey: existing, keySource: source, blockers: blockers, fingerprint: fp))
        }
        return Plan(projectPath: root, files: plans, keysFiles: keysFiles.sorted(),
                    compatibility: plans.isEmpty ? [] : Compatibility.scan(project: root))
    }

    // MARK: - Apply

    /// Applies a plan. `factor` must unlock Franger's keys; it proves each stored key opens before files change.
    /// New keys are wrapped under `requirement`; keys Franger already holds keep their policy (`keys policy` changes it).
    public static func apply(_ plan: Plan, store: KeyStore, factor: KeyStore.Factor, removeKeysFiles: Bool = false,
                             requirement: Requirement = .touchID) throws -> [FileResult] {
        guard plan.blockers.isEmpty else { throw ProtectError.blocked(plan.blockers) }
        var results: [FileResult] = []
        for f in plan.files where f.needsChange || f.keySource != .franger {
            // 1. Key: reuse, import or create; store it wrapped; prove it unwraps.
            let privateKey: SecretBytes
            let publicKey: String
            switch f.keySource {
            case .new:
                (privateKey, publicKey) = try Dotenvx.generateKeyPair()
            case .franger:
                publicKey = f.existingPublicKey!
                privateKey = try store.unwrap(try store.entry(publicKey: publicKey)!, with: factor)
            case .keysFile(let path):
                publicKey = f.existingPublicKey!
                guard let k = try KeysFile.privateKey(matching: publicKey, in: path) else { throw ProtectError.io("\(path) changed") }
                privateKey = k
            case .missing:
                throw ProtectError.blocked(["\(f.relativePath): key missing"])
            }
            let existed = try store.entry(publicKey: publicKey) != nil
            let entry = try store.store(privateKey: privateKey, publicKey: publicKey, projectPath: plan.projectPath, fileName: f.relativePath,
                                        requirement: requirement, factor: factor)
            let check: SecretBytes
            do { check = try store.unwrap(entry, with: factor) } catch {
                if !existed { store.discard(entry) } // never used in a file yet; don't leave it behind
                throw error
            }
            guard check.data == privateKey.data else { throw ProtectError.verificationFailed(f.relativePath) }

            // 2. Rewrite and verify in memory.
            let current = try FileFingerprint.read(f.path)
            guard current.digest == f.fingerprint.digest else { throw ProtectError.changedSincePreviewMade(f.relativePath) }
            let doc = DotenvDocument(current.text)
            let name = doc.publicKeyEntry?.key ?? DotenvDocument.publicKeyName(forFileName: (f.relativePath as NSString).lastPathComponent)
            let (text, keys) = try doc.encrypted(toPublicKey: publicKey, publicKeyName: name, fileName: f.relativePath)
            let after = DotenvDocument(text)
            var decrypted: [String: String] = [:]
            for (k, v) in after.values where !(k.hasPrefix("DOTENV_PUBLIC_KEY") && doc.values[k] == nil) {
                decrypted[k] = Dotenvx.isEncrypted(v) ? try Dotenvx.decrypt(v, privateKey: privateKey) : v
            }
            var original = doc.values
            for (k, v) in original where Dotenvx.isEncrypted(v) { original[k] = try Dotenvx.decrypt(v, privateKey: privateKey) }
            guard decrypted == original, after.issues.filter(\.isBlocking).isEmpty,
                  after.entries.allSatisfy({ DotenvDocument.staysPlain($0.key) || $0.value.isEmpty || Dotenvx.isEncrypted($0.value) })
            else { throw ProtectError.verificationFailed(f.relativePath) }

            // 3. Write, if the file is still exactly what was checked.
            if text != current.text {
                guard try FileFingerprint.read(f.path).digest == f.fingerprint.digest else { throw ProtectError.changedSincePreviewMade(f.relativePath) }
                try AtomicFile.write(Data(text.utf8), to: f.path, mode: current.mode)
            }
            privateKey.wipe()
            results.append(FileResult(relativePath: f.relativePath, encryptedKeys: keys, publicKey: publicKey,
                                      importedFromKeysFile: { if case .keysFile = f.keySource { true } else { false } }()))
        }
        if removeKeysFiles {
            for path in plan.keysFiles {
                // Only delete a keys file whose every key is now held by Franger.
                guard let keys = try? KeysFile.publicKeys(in: path), !keys.isEmpty,
                      try keys.allSatisfy({ try store.entry(publicKey: $0) != nil }) else { continue }
                guard unlink(path) == 0 else { throw ProtectError.io("could not remove \(path)") }
            }
        }
        return results
    }

    public static func realpath(_ path: String) -> String? {
        guard let p = Darwin.realpath(path, nil) else { return nil }
        defer { free(p) }
        return String(cString: p)
    }
}

/// What a file looked like when it was read: used to refuse writing over a file that changed meanwhile.
struct FileFingerprint: Sendable {
    let size: Int
    let modified: Double
    let digest: Data
    let mode: mode_t
    let text: String

    static let maxSize = 1 << 20

    static func read(_ path: String) throws -> FileFingerprint {
        var st = stat()
        guard lstat(path, &st) == 0 else { throw Protector.ProtectError.io("cannot read \(path)") }
        guard (st.st_mode & S_IFMT) == S_IFREG else { throw Protector.ProtectError.unsafeFile("not a regular file (symlinks are not followed)") }
        guard st.st_uid == getuid() else { throw Protector.ProtectError.unsafeFile("owned by another user") }
        guard st.st_nlink == 1 else { throw Protector.ProtectError.unsafeFile("has other hard links, which would keep a plaintext copy") }
        guard Int(st.st_size) <= maxSize else { throw Protector.ProtectError.unsafeFile("larger than 1 MB") }
        let fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { throw Protector.ProtectError.io("cannot open \(path)") }
        defer { close(fd) }
        let data = FileHandle(fileDescriptor: fd, closeOnDealloc: false).readDataToEndOfFile()
        guard let text = String(data: data, encoding: .utf8) else { throw Protector.ProtectError.unsafeFile("not UTF-8 text") }
        return FileFingerprint(size: data.count, modified: Double(st.st_mtimespec.tv_sec), digest: Data(CryptoKit.SHA256.hash(data: data)),
                               mode: st.st_mode & 0o7777, text: text)
    }
}

/// Reads Dotenvx `.env.keys` files, which hold private keys in plain text, so they can be imported and removed.
enum KeysFile {
    static func privateKeys(in path: String) throws -> [SecretBytes] {
        let fp = try FileFingerprint.read(path)
        var out: [SecretBytes] = []
        for e in DotenvDocument(fp.text).entries where e.key.hasPrefix("DOTENV_PRIVATE_KEY") {
            for part in e.value.split(separator: ",") {
                var hex = part.trimmingCharacters(in: .whitespaces)
                if hex.hasPrefix("DOTENV-PRIVATE-KEY-3-SECP256K1-") { hex = String(hex.dropFirst("DOTENV-PRIVATE-KEY-3-SECP256K1-".count)) }
                if let d = Data(hex: hex), d.count == 32 { out.append(SecretBytes(d)) }
            }
        }
        return out
    }

    static func privateKey(matching publicKey: String, in path: String) throws -> SecretBytes? {
        try privateKeys(in: path).first { (try? Dotenvx.publicKey(for: $0)) == publicKey }
    }

    static func publicKeys(in path: String) throws -> [String] {
        try privateKeys(in: path).compactMap { try? Dotenvx.publicKey(for: $0) }
    }
}
