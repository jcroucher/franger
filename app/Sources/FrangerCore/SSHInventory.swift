import CryptoKit
import Darwin
import Foundation

/// SSH credential inventory, phase 1 of docs/ssh/plan.md: read-only. Finds keys, certificates, agents and the
/// settings that decide where keys go, and reports each property separately (on-disk protection, agent state,
/// hosts) rather than one "locked" flag. Never decrypts a key, never prompts, never runs `ssh` or evaluates
/// `Match exec`, and never writes anything. Text from files and agents is untrusted and is sanitised before display.
public enum SSHInventory {
    // MARK: Model

    /// How sure Franger is of a property (plan §10).
    public enum Evidence: String, Sendable, Codable { case verified, reportedByProvider, inferred, unknown, notApplicable }

    public enum Storage: String, Sendable, Codable {
        case softwareFile = "Key file"
        case securityKey = "Security key (FIDO2)"
        case secureEnclave = "Secure Enclave"
        case passwordManager = "1Password"
        case agentOnly = "Agent only"
        case publicOnly = "Public key only"
    }

    public enum Protection: String, Sendable, Codable {
        case encrypted = "Passphrase"
        case unencrypted = "No passphrase"
        case notApplicable = "Not a key file"
        case unknown = "Unknown"
    }

    public struct FileFacts: Sendable, Hashable, Codable {
        public let path: String
        public let displayPath: String
        public let mode: Int
        public let ownerIsMe: Bool
        public let isSymlink: Bool
        public let hasACL: Bool
        public let links: Int
        public let modified: Date?
        public var created: Date? = nil
        // Optional so older saved scans still load. Require a fresh identity before trashing a file.
        var fileIdentity: String?
    }

    public struct KeyFile: Sendable, Hashable, Codable {
        public enum Role: String, Sendable, Codable { case privateKey = "Private key", publicKey = "Public key", certificate = "Certificate" }
        public let role: Role
        public let facts: FileFacts
        public let format: String          // "OpenSSH", "PEM RSA", "PKCS#8", "public", "certificate"
        public let protection: Protection  // private keys only
    }

    public struct Certificate: Sendable, Hashable, Codable {
        public let path: String
        public let displayPath: String
        public let isUserCertificate: Bool
        public let keyID: String
        public let principals: [String]
        public let validAfter: Date?
        public let validBefore: Date?      // nil: valid forever
    }

    public enum AgentPresence: Sendable, Hashable, Codable { case loaded, notLoaded, unknown }

    public struct Key: Identifiable, Sendable, Hashable, Codable {
        public var id: String { fingerprint ?? "file:" + (files.first?.facts.path ?? "?") }
        public var fingerprint: String?               // SHA256:…, nil when it can't be read without unlocking
        public var fingerprintEvidence: Evidence
        public var type: String                       // wire name, e.g. ssh-ed25519
        public var algorithm: String                  // ED25519, RSA, ECDSA, DSA, ED25519-SK, ECDSA-SK
        public var bits: Int?
        public var comment: String
        public var storage: Storage
        public var storageEvidence: Evidence
        public var protection: Protection
        public var files: [KeyFile] = []
        public var agents: [String: AgentPresence] = [:]  // agent id → presence
        public var hosts: [String] = []                   // configured Host patterns (configured, not confirmed)
        public var isDefaultIdentity = false              // ssh tries it on every server unless told otherwise
        public var certificates: [Certificate] = []
        public var publicFileMismatch = false
        public var applicationUses: [ApplicationUse]?
        public var blob: [UInt8]?                         // public key, wire format

        public var name: String {
            if !comment.isEmpty { return comment }
            if let f = files.first { return (f.facts.displayPath as NSString).lastPathComponent }
            return fingerprint.map { "Key " + String($0.prefix(16)) + "…" } ?? "Key"
        }
        public var privateFiles: [KeyFile] { files.filter { $0.role == .privateKey } }
        public var isLoaded: Bool { agents.values.contains(.loaded) }
    }

    public struct Agent: Identifiable, Sendable, Hashable, Codable {
        public enum Kind: String, Sendable, Codable {
            case macOS = "macOS ssh-agent", secretive = "Secretive", onePassword = "1Password", gpg = "GnuPG agent", franger = "Franger SSH agent", other = "SSH agent"
        }
        public enum State: Sendable, Hashable, Codable {
            case listed(Int)
            case notQueried(String)
            case unavailable(String)
        }
        public var id: String { resolvedPath }
        public let kind: Kind
        public let socketPath: String
        public let displayPath: String
        public let resolvedPath: String
        public let sources: [String]   // "SSH_AUTH_SOCK", "IdentityAgent in ~/.ssh/config", "installed"
        public var state: State
        /// A listing never says whether a key needs confirmation or when it expires (plan §4.2).
        public var constraintsKnown: Bool { false }
        public var name: String { kind.rawValue }
    }

    public struct ConfigSummary: Sendable, Hashable, Codable {
        public var files: [String] = []                 // display paths read
        public var forwardAgentAll = false              // ForwardAgent on for every host (global or Host *)
        public var forwardAgentHosts: [String] = []
        public var useKeychain: [String] = []           // scopes with UseKeychain yes
        public var addKeysToAgent: [String] = []        // "scope: value"
        public var identitiesOnlyAll = false
        public var connectionSharing: [String] = []     // scopes with ControlMaster on
        public var proxyJumps: [String] = []
        public var matchBlocks = 0
        public var matchExec: [String] = []             // "file:line"
        public var unresolved: [String] = []            // IdentityFile/IdentityAgent/Include values Franger couldn't resolve
        public var problems: [String] = []
    }

    public struct Report: Sendable, Codable {
        public var keys: [Key] = []
        public var agents: [Agent] = []
        public var config = ConfigSummary()
        public var sshDirectory: FileFacts?
        public var configFile: FileFacts?
        public var problems: [String] = []
        /// Settings lines a fix may change (ForwardAgent, UseKeychain), with their file and line.
        public var configLines: [ConfigLine] = []
        public var scannedAt = Date()
        public var firstSeenByFingerprint: [String: Date]?

        public init() {}
    }

    public struct ConfigLine: Sendable, Hashable, Codable {
        public let path: String
        public let displayPath: String
        public let line: Int
        public let keyword: String   // lower-cased
        public let value: String
        public let scope: String
        public let appliesToEveryHost: Bool
    }

    /// Which agents to ask for their identity list. `.safe` skips agents that may show a prompt when asked
    /// (1Password asks to be unlocked); background scans use it. `.all` is for an explicit "Check now".
    public enum AgentQuery: Sendable { case safe, all, none }

    // MARK: Scan

    /// The environment that decides which agent is "the" agent. With FRANGER_INVENTORY_HOME set (tests and
    /// screenshots), the real SSH_AUTH_SOCK is ignored; FRANGER_SSH_AUTH_SOCK can stand in for it.
    public static var defaultEnvironment: [String: String] {
        let env = ProcessInfo.processInfo.environment
        guard env["FRANGER_INVENTORY_HOME"].map({ !$0.isEmpty }) == true else { return env }
        var out = env
        out["SSH_AUTH_SOCK"] = env["FRANGER_SSH_AUTH_SOCK"]
        return out
    }

    public static var defaultSystemConfig: String? {
        ProcessInfo.processInfo.environment["FRANGER_INVENTORY_HOME"].map { $0.isEmpty ? "/etc/ssh/ssh_config" : nil } ?? "/etc/ssh/ssh_config"
    }

    public static func scan(home: String = CredentialInventory.defaultHome, environment: [String: String] = defaultEnvironment,
                            systemConfig: String? = defaultSystemConfig, agents query: AgentQuery = .safe,
                            additionalKeyPaths: [String] = [],
                            decoys: @autoclosure () -> Set<String> = Canaries.hiddenKeyPaths()) -> Report {
        var r = Report()
        let sshDir = home + "/.ssh"
        r.sshDirectory = facts(sshDir, home: home)
        r.configFile = facts(sshDir + "/config", home: home)

        // Configuration: user first, then system (OpenSSH reads them in that order; the first value wins).
        var cfg = ParsedConfig()
        parseConfig(sshDir + "/config", baseDir: sshDir, home: home, into: &cfg, context: .global, depth: 0)
        if let systemConfig { parseConfig(systemConfig, baseDir: (systemConfig as NSString).deletingLastPathComponent, home: home, into: &cfg, context: .global, depth: 0) }
        r.config = summarise(cfg, home: home)
        r.configLines = cfg.entries.filter { ["forwardagent", "usekeychain"].contains($0.keyword) }.map {
            ConfigLine(path: $0.path, displayPath: $0.file, line: $0.line, keyword: $0.keyword, value: $0.args.first ?? "",
                       scope: $0.scopeLabel, appliesToEveryHost: $0.appliesToEveryHost)
        }

        // Files: everything in ~/.ssh, plus identity files the configuration names elsewhere.
        var paths: [String] = []
        if let names = try? FileManager.default.contentsOfDirectory(atPath: sshDir) {
            paths = names.sorted().filter { !skippedNames.contains($0) && !$0.hasPrefix(".") }.map { sshDir + "/" + $0 }
        }
        for e in cfg.entries where e.keyword == "identityfile" || e.keyword == "certificatefile" {
            guard let p = e.args.first.flatMap({ expand($0, home: home, environment: [:]) }) else { continue }
            for candidate in [p, p + ".pub", p + "-cert.pub"] where !paths.contains(candidate) && FileManager.default.fileExists(atPath: candidate) {
                paths.append(candidate)
            }
        }

        // Check only the documented default files, even if the VM manager has no SSH Include.
        for relative in appIdentities.keys.sorted() where !relative.hasPrefix(".ssh/") {
            for suffix in ["", ".pub"] {
                let path = home + "/" + relative + suffix
                guard !paths.contains(path), let info = CredentialInventory.lstatInfo(path), info.isRegular,
                      realPath(path) == realPath(home) + "/" + relative + suffix else { continue }
                paths.append(path)
            }
        }
        // A renamed external key can no longer be discovered from the old IdentityFile directive.
        for path in additionalKeyPaths where path.hasPrefix(home + "/") && !paths.contains(path) {
            guard realPath(path).hasPrefix(realPath(home) + "/") else { continue }
            paths.append(path)
        }
        let excluded = decoys()
        paths.removeAll { excluded.contains($0) }
        var blobs: [String: [UInt8]] = [:]
        func note(_ b: [UInt8]) -> String { let fp = fingerprint(b); blobs[fp] = b; return fp }
        var keys: [String: Key] = [:]   // by fingerprint, or "file:" + path when there's none
        var order: [String] = []
        func merge(_ key: Key) {
            let id = key.id
            if var k = keys[id] {
                k.files += key.files
                k.certificates += key.certificates
                if k.comment.isEmpty { k.comment = key.comment }
                if k.storage == .publicOnly || key.storage == .softwareFile || key.storage == .securityKey {
                    k.storage = key.storage; k.storageEvidence = key.storageEvidence
                }
                // The private key's own evidence wins: a matching .pub file doesn't prove what's inside the private one.
                if !key.privateFiles.isEmpty || k.fingerprintEvidence == .unknown { k.fingerprintEvidence = key.fingerprintEvidence }
                k.publicFileMismatch = k.publicFileMismatch || key.publicFileMismatch
                keys[id] = k
            } else {
                keys[id] = key
                order.append(id)
            }
        }

        var seen = Set<String>()
        for path in paths {
            guard seen.insert(realPath(path)).inserted, let f = facts(path, home: home) else { continue }
            guard let text = readKeyFile(path, home: home, facts: f, problems: &r.problems) else { continue }
            if let priv = parsePrivate(text) {
                var blob = priv.publicBlob
                var evidence = Evidence.verified
                var mismatch = false
                let pub = readPublic(path + ".pub", home: home)
                if blob == nil, let pub { blob = pub.blob; evidence = .inferred }
                else if let blob, let pub, pub.blob != blob { mismatch = true }
                let d: (type: String, algorithm: String, bits: Int?) = blob.map(describe) ?? (priv.type, algorithmName(priv.type), nil)
                let isSK = d.type.hasPrefix("sk-")
                let protection: Protection = isSK ? .notApplicable : priv.protection
                let file = KeyFile(role: .privateKey, facts: f, format: priv.format, protection: protection)
                merge(Key(fingerprint: blob.map(note), fingerprintEvidence: blob == nil ? .unknown : evidence,
                          type: d.type, algorithm: d.algorithm, bits: d.bits, comment: pub?.comment ?? "",
                          storage: isSK ? .securityKey : .softwareFile, storageEvidence: .verified, protection: protection,
                          files: [file], publicFileMismatch: mismatch))
            } else if path.hasSuffix(".pub"), let pub = parsePublicLine(text) {
                if let cert = parseCertificate(pub.blob, path: path, home: home) {
                    let d = describe(cert.keyBlob)
                    merge(Key(fingerprint: note(cert.keyBlob), fingerprintEvidence: .verified, type: d.type,
                              algorithm: d.algorithm, bits: d.bits, comment: pub.comment, storage: .publicOnly,
                              storageEvidence: .verified, protection: .notApplicable,
                              files: [KeyFile(role: .certificate, facts: f, format: "certificate", protection: .notApplicable)],
                              certificates: [cert.certificate]))
                } else {
                    let d = describe(pub.blob)
                    merge(Key(fingerprint: note(pub.blob), fingerprintEvidence: .verified, type: d.type,
                              algorithm: d.algorithm, bits: d.bits, comment: pub.comment, storage: .publicOnly,
                              storageEvidence: .verified, protection: .notApplicable,
                              files: [KeyFile(role: .publicKey, facts: f, format: "public", protection: .notApplicable)]))
                }
            }
        }

        // Agents: SSH_AUTH_SOCK, IdentityAgent sockets, and the well-known sockets of installed agents.
        r.agents = discoverAgents(cfg: cfg, home: home, environment: environment)
        for i in r.agents.indices {
            let agent = r.agents[i]
            let mayPrompt = agent.kind == .onePassword
            if query == .none || (query == .safe && mayPrompt) {
                r.agents[i].state = .notQueried(mayPrompt ? "1Password may ask you to unlock it, so Franger only checks when you ask."
                                                          : "Not checked.")
                continue
            }
            switch listIdentities(socket: agent.socketPath) {
            case .failure(let error): r.agents[i].state = .unavailable(error.description)
            case .success(let ids):
                r.agents[i].state = .listed(ids.count)
                for id in ids {
                    let d = describe(id.blob)
                    let fp = note(id.blob)
                    let storage: Storage = d.type.hasPrefix("sk-") ? .securityKey
                        : agent.kind == .secretive || agent.kind == .franger ? .secureEnclave : agent.kind == .onePassword ? .passwordManager : .agentOnly
                    if keys[fp] == nil {
                        merge(Key(fingerprint: fp, fingerprintEvidence: .reportedByProvider, type: d.type, algorithm: d.algorithm,
                                  bits: d.bits, comment: display(id.comment, limit: 120), storage: storage, storageEvidence: .inferred,
                                  protection: .notApplicable))
                    } else if keys[fp]!.storage == .publicOnly {
                        keys[fp]!.storage = storage
                        keys[fp]!.storageEvidence = .inferred
                    }
                    if keys[fp]!.comment.isEmpty { keys[fp]!.comment = display(id.comment, limit: 120) }
                    keys[fp]!.agents[agent.id] = .loaded
                }
            }
        }
        for id in order {
            for agent in r.agents where keys[id]!.agents[agent.id] == nil {
                if case .listed = agent.state { keys[id]!.agents[agent.id] = .notLoaded } else { keys[id]!.agents[agent.id] = .unknown }
            }
        }

        // Hosts: which Host blocks name each key (configured, not confirmed on the server).
        for e in cfg.entries where e.keyword == "identityfile" {
            guard let p = e.args.first.flatMap({ expand($0, home: home, environment: [:]) }) else { continue }
            let target = p.hasSuffix(".pub") ? String(p.dropLast(4)) : p
            let wanted = Set([target, target + ".pub", p].map(realPath))
            for id in order where keys[id]!.files.contains(where: { wanted.contains(realPath($0.facts.path)) }) {
                let scope = e.scopeLabel
                if !keys[id]!.hosts.contains(scope) { keys[id]!.hosts.append(scope) }
            }
        }
        if !r.config.identitiesOnlyAll {
            for id in order where keys[id]!.privateFiles.contains(where: { defaultIdentities.contains($0.facts.path.replacingOccurrences(of: sshDir + "/", with: "")) && $0.facts.path.hasPrefix(sshDir + "/") }) {
                keys[id]!.isDefaultIdentity = true
            }
        }

        // On-disk protection comes from every private file of the key: one plaintext copy is enough to expose it.
        r.keys = order.map { id in
            var k = keys[id]!
            k.blob = k.fingerprint.flatMap { blobs[$0] }
            let privates = k.privateFiles
            if privates.isEmpty || k.storage == .securityKey { k.protection = .notApplicable }
            else if privates.contains(where: { $0.protection == .unencrypted }) { k.protection = .unencrypted }
            else if privates.contains(where: { $0.protection == .unknown }) { k.protection = .unknown }
            else { k.protection = .encrypted }
            let uses = applicationUses(cfg, home: home, files: k.files)
            k.applicationUses = uses.isEmpty ? nil : uses
            k.comment = display(k.comment, limit: 120)
            return k
        }.sorted { (rank($0), $0.name) < (rank($1), $1.name) }
        return r
    }

    static func rank(_ k: Key) -> Int {
        switch k.storage {
        case .softwareFile: k.protection == .unencrypted ? 0 : 1
        case .agentOnly, .passwordManager: 2
        case .securityKey, .secureEnclave: 3
        case .publicOnly: 4
        }
    }

    static let skippedNames: Set<String> = ["known_hosts", "known_hosts.old", "config", "authorized_keys", "authorized_keys2",
                                            "environment", "rc", "agent", ".DS_Store"]
    static let defaultIdentities: Set<String> = ["id_rsa", "id_ecdsa", "id_ecdsa_sk", "id_ed25519", "id_ed25519_sk", "id_dsa", "id_xmss"]

    // MARK: Files

    public static func trashKeyFiles(_ files: [KeyFile]) throws {
        try trashKeyFiles(files, home: CredentialInventory.defaultHome) { url in
            var destination: NSURL?
            try FileManager.default.trashItem(at: url, resultingItemURL: &destination)
            return destination as URL?
        }
    }

    static func trashKeyFiles(_ files: [KeyFile], home: String, move: (URL) throws -> URL?) throws {
        // Check the whole selection before moving anything, then revalidate each file at use.
        for file in files { _ = try validatedTrashURL(file, home: home) }
        var moved: [(original: URL, trash: URL?)] = []
        do {
            for file in files {
                let url = try validatedTrashURL(file, home: home)
                moved.append((url, try move(url)))
            }
        } catch {
            var unrestored: [String] = []
            for item in moved.reversed() {
                guard let trash = item.trash,
                      renamex_np(trash.path, item.original.path, UInt32(RENAME_EXCL)) == 0 else {
                    unrestored.append(item.original.path)
                    continue
                }
            }
            if !unrestored.isEmpty {
                throw NSError(domain: "Franger.SSH", code: 2, userInfo: [NSLocalizedDescriptionKey:
                    "Couldn’t move every file. Check Trash for these files before retrying:\n" + unrestored.joined(separator: "\n")])
            }
            throw error
        }
    }

    static func validatedTrashURL(_ file: KeyFile, home: String) throws -> URL {
        let path = file.facts.path
        var st = stat()
        guard file.facts.fileIdentity != nil, file.facts.ownerIsMe, !file.facts.isSymlink,
              realPath(path).hasPrefix(realPath(home) + "/"),
              lstat(path, &st) == 0, st.st_mode & S_IFMT == S_IFREG,
              facts(path, home: home) == file.facts else {
            throw NSError(domain: "Franger.SSH", code: 1, userInfo: [NSLocalizedDescriptionKey:
                "Check again before retrying. The file may have changed. Only regular files you own inside your home folder can be moved to Trash."])
        }
        return URL(fileURLWithPath: path)
    }


    static func facts(_ path: String, home: String) -> FileFacts? {
        var st = stat()
        guard lstat(path, &st) == 0 else { return nil }
        var acl = false
        if let a = acl_get_link_np(path, ACL_TYPE_EXTENDED) {
            var entry: acl_entry_t?
            acl = acl_get_entry(a, ACL_FIRST_ENTRY.rawValue, &entry) == 0
            acl_free(UnsafeMutableRawPointer(a))
        }
        return FileFacts(path: path, displayPath: display(CredentialInventory.tilde(path, home: home), limit: 300),
                         mode: Int(st.st_mode & 0o7777), ownerIsMe: st.st_uid == getuid(),
                         isSymlink: st.st_mode & S_IFMT == S_IFLNK, hasACL: acl, links: Int(st.st_nlink),
                         modified: Date(timeIntervalSince1970: TimeInterval(st.st_mtimespec.tv_sec)),
                         created: st.st_birthtimespec.tv_sec > 0 ? Date(timeIntervalSince1970: TimeInterval(st.st_birthtimespec.tv_sec)) : nil,
                         fileIdentity: "\(st.st_dev):\(st.st_ino):\(st.st_ctimespec.tv_sec):\(st.st_ctimespec.tv_nsec)")
    }

    /// Reads a candidate key file (at most 64 KB). A symlink is followed only if it stays inside the home folder.
    static func readKeyFile(_ path: String, home: String, facts f: FileFacts, problems: inout [String]) -> String? {
        if f.isSymlink {
            let target = (path as NSString).resolvingSymlinksInPath
            guard target.hasPrefix(home + "/") else {
                problems.append("\(f.displayPath) links outside your home folder; not read.")
                return nil
            }
        }
        let read = CredentialInventory.readFollowingLinks(path, limit: 64 << 10)
        guard let data = read.data, !read.truncated else { return nil }
        return String(decoding: data, as: UTF8.self)
    }

    static func readPublic(_ path: String, home: String) -> (blob: [UInt8], comment: String)? {
        guard let f = facts(path, home: home), !f.isSymlink else { return nil }
        let read = CredentialInventory.readFollowingLinks(path, limit: 64 << 10)
        return read.data.flatMap { parsePublicLine(String(decoding: $0, as: UTF8.self)) }
    }

    // MARK: Key formats

    struct PrivateInfo { let format: String; let protection: Protection; let publicBlob: [UInt8]?; let type: String }

    /// Recognises a private key from its header without decrypting it. The OpenSSH format stores the public key in
    /// the clear, so its fingerprint is known even when the key is encrypted.
    static func parsePrivate(_ text: String) -> PrivateInfo? {
        guard let (protection, type) = CredentialInventory.sshKeyProtection(text) else { return nil }
        guard text.contains("BEGIN OPENSSH PRIVATE KEY") else {
            let p: Protection = protection == .passphrase ? .encrypted : protection == .none ? .unencrypted : .unknown
            let format = type == "PKCS#8" ? "PKCS#8" : "PEM " + type.replacingOccurrences(of: "ECDSA", with: "EC")
            return PrivateInfo(format: format, protection: p, publicBlob: nil, type: type == "PKCS#8" ? "unknown" : pemType(type))
        }
        let body = text.components(separatedBy: "-----BEGIN OPENSSH PRIVATE KEY-----").last?
            .components(separatedBy: "-----END").first?.components(separatedBy: .whitespacesAndNewlines).joined() ?? ""
        guard let data = Data(base64Encoded: body) else { return PrivateInfo(format: "OpenSSH", protection: .unknown, publicBlob: nil, type: "unknown") }
        var w = Wire(Array(data))
        guard w.take(15) == Array("openssh-key-v1".utf8) + [0], let cipher = w.string(), w.string() != nil, w.string() != nil,
              let count = w.u32(), count >= 1, let pub = w.string(), !pub.isEmpty
        else { return PrivateInfo(format: "OpenSSH", protection: .unknown, publicBlob: nil, type: "unknown") }
        let p: Protection = String(decoding: cipher, as: UTF8.self) == "none" ? .unencrypted : .encrypted
        return PrivateInfo(format: "OpenSSH", protection: p, publicBlob: pub, type: describe(pub).type)
    }

    static func pemType(_ t: String) -> String {
        switch t { case "RSA": "ssh-rsa"; case "DSA": "ssh-dss"; case "ECDSA": "ecdsa"; default: "unknown" }
    }

    /// `type base64 [comment]`, the first non-comment line.
    static func parsePublicLine(_ text: String) -> (blob: [UInt8], comment: String)? {
        guard let line = text.split(whereSeparator: \.isNewline).first(where: { !$0.hasPrefix("#") && !$0.allSatisfy(\.isWhitespace) })
        else { return nil }
        let parts = line.split(maxSplits: 2, whereSeparator: { $0 == " " || $0 == "\t" })
        guard parts.count >= 2, let data = Data(base64Encoded: String(parts[1])), !data.isEmpty else { return nil }
        let blob = Array(data)
        var w = Wire(blob)
        guard let t = w.string(), String(decoding: t, as: UTF8.self) == String(parts[0]) else { return nil }
        return (blob, parts.count > 2 ? String(parts[2]) : "")
    }

    /// Wire type, display name and size of a public key blob.
    static func describe(_ blob: [UInt8]) -> (type: String, algorithm: String, bits: Int?) {
        var w = Wire(blob)
        guard let t = w.string() else { return ("unknown", "Unknown", nil) }
        let type = String(decoding: t, as: UTF8.self)
        var bits: Int?
        switch type {
        case "ssh-rsa": _ = w.string(); bits = w.string().map(mpintBits)
        case "ssh-dss": bits = w.string().map(mpintBits)
        case "ecdsa-sha2-nistp256", "sk-ecdsa-sha2-nistp256@openssh.com": bits = 256
        case "ecdsa-sha2-nistp384": bits = 384
        case "ecdsa-sha2-nistp521": bits = 521
        case "ssh-ed25519", "sk-ssh-ed25519@openssh.com": bits = 256
        default: break
        }
        return (display(type, limit: 60), algorithmName(type), bits)
    }

    static func algorithmName(_ type: String) -> String {
        switch type {
        case "ssh-rsa": "RSA"
        case "ssh-dss": "DSA"
        case "ssh-ed25519": "ED25519"
        case "sk-ssh-ed25519@openssh.com": "ED25519-SK"
        case "sk-ecdsa-sha2-nistp256@openssh.com": "ECDSA-SK"
        case let t where t.hasPrefix("ecdsa"): "ECDSA"
        default: "Unknown"
        }
    }

    static func mpintBits(_ b: [UInt8]) -> Int {
        guard let first = b.firstIndex(where: { $0 != 0 }) else { return 0 }
        return (b.count - first - 1) * 8 + (8 - b[first].leadingZeroBitCount)
    }

    public static func fingerprint(_ blob: [UInt8]) -> String {
        "SHA256:" + Data(SHA256.hash(data: blob)).base64EncodedString().replacingOccurrences(of: "=", with: "")
    }

    /// OpenSSH certificate (PROTOCOL.certkeys): type, nonce, the key's own fields, serial, type, key id, principals,
    /// validity. Returns the certified key's plain blob, so the certificate joins its key by fingerprint.
    static func parseCertificate(_ blob: [UInt8], path: String, home: String) -> (keyBlob: [UInt8], certificate: Certificate)? {
        var w = Wire(blob)
        guard let t = w.string() else { return nil }
        let type = String(decoding: t, as: UTF8.self)
        guard type.hasSuffix("-cert-v01@openssh.com") else { return nil }
        var base = String(type.dropLast("-cert-v01@openssh.com".count))
        if base.hasPrefix("sk-") { base += "@openssh.com" }
        let fieldCount: Int
        switch base {
        case "ssh-rsa": fieldCount = 2
        case "ssh-dss": fieldCount = 4
        case "ssh-ed25519": fieldCount = 1
        case "sk-ssh-ed25519@openssh.com": fieldCount = 2
        case "sk-ecdsa-sha2-nistp256@openssh.com": fieldCount = 3
        case let b where b.hasPrefix("ecdsa-sha2-"): fieldCount = 2
        default: return nil
        }
        guard w.string() != nil else { return nil } // nonce
        var keyBlob = Wire.encode(Array(base.utf8))
        for _ in 0..<fieldCount {
            guard let f = w.string() else { return nil }
            keyBlob += Wire.encode(f)
        }
        guard w.u64() != nil, let certType = w.u32(), let keyID = w.string(), let principalsBlob = w.string(),
              let after = w.u64(), let before = w.u64() else { return nil }
        var pw = Wire(principalsBlob)
        var principals: [String] = []
        while let p = pw.string(), principals.count < 64 { principals.append(display(String(decoding: p, as: UTF8.self), limit: 80)) }
        func date(_ v: UInt64) -> Date? { v == 0 || v == UInt64.max ? nil : Date(timeIntervalSince1970: TimeInterval(min(v, 1 << 40))) }
        return (keyBlob, Certificate(path: path, displayPath: display(CredentialInventory.tilde(path, home: home), limit: 300),
                                     isUserCertificate: certType == 1, keyID: display(String(decoding: keyID, as: UTF8.self), limit: 120),
                                     principals: principals, validAfter: date(after), validBefore: before == UInt64.max ? nil : date(before)))
    }

    // MARK: Configuration

    struct ConfigEntry {
        enum Scope { case global, hosts([String]), match(String) }
        let keyword: String   // lower-cased
        let args: [String]
        let scope: Scope
        let block: Int
        let file: String      // for display
        let path: String      // as read, for edits
        let line: Int

        var appliesToEveryHost: Bool {
            switch scope {
            case .global: true
            case .hosts(let h): h.contains("*")
            case .match(let m): m.lowercased() == "all"
            }
        }
        var scopeLabel: String {
            switch scope {
            case .global: "every host"
            case .hosts(let h): h.contains("*") ? "every host" : h.joined(separator: " ")
            case .match(let m): "Match " + m
            }
        }
    }

    struct ParsedConfig {
        var entries: [ConfigEntry] = []
        var files: [String] = []
        var matchBlocks = 0
        var matchExec: [String] = []
        var unresolved: [String] = []
        var problems: [String] = []
    }

    /// A read-only parse that follows Include (globs, relative to the config's folder) to a fixed depth. Match blocks
    /// are recorded, never evaluated: `Match exec` would run a command.
    static func parseConfig(_ path: String, baseDir: String, home: String, into cfg: inout ParsedConfig,
                            context: ConfigEntry.Scope, depth: Int) {
        guard depth < 16, cfg.files.count < 64 else { cfg.problems.append("Too many nested Include files; stopped reading."); return }
        let shown = display(CredentialInventory.tilde(path, home: home), limit: 300)
        let read = CredentialInventory.readFollowingLinks(path, limit: 1 << 20)
        guard let data = read.data else { return }
        if read.truncated { cfg.problems.append("\(shown) is over 1 MB; only the start was read.") }
        cfg.files.append(shown)
        var scope = context
        var block = 0
        for (n, raw) in String(decoding: data, as: UTF8.self).split(omittingEmptySubsequences: false, whereSeparator: \.isNewline).enumerated() {
            let line = raw.trimmingCharacters(in: .whitespaces)
            guard !line.isEmpty, !line.hasPrefix("#") else { continue }
            guard let (keyword, args) = splitDirective(line), !keyword.isEmpty else { continue }
            switch keyword {
            case "host":
                block = n + 1
                scope = .hosts(args.map { display($0, limit: 80) })
            case "match":
                block = n + 1
                cfg.matchBlocks += 1
                let text = args.joined(separator: " ")
                if args.contains(where: { $0.lowercased() == "exec" || $0.lowercased() == "!exec" }) { cfg.matchExec.append("\(shown):\(n + 1)") }
                scope = .match(display(text, limit: 80))
            case "include":
                for arg in args {
                    guard let expanded = expand(arg, home: home, environment: [:]) ?? (arg.contains("%") || arg.contains("$") ? nil : baseDir + "/" + arg)
                    else { cfg.unresolved.append("Include \(display(arg, limit: 80))"); continue }
                    let pattern = expanded.hasPrefix("/") ? expanded : baseDir + "/" + expanded
                    for match in glob(pattern).prefix(64) {
                        parseConfig(match, baseDir: baseDir, home: home, into: &cfg, context: scope, depth: depth + 1)
                    }
                }
            default:
                cfg.entries.append(ConfigEntry(keyword: keyword, args: args, scope: scope, block: block, file: shown, path: path, line: n + 1))
            }
        }
    }

    /// `Keyword value`, `Keyword=value` or `Keyword = value`; arguments may be double-quoted.
    static func splitDirective(_ line: String) -> (String, [String])? {
        guard let end = line.firstIndex(where: { $0 == " " || $0 == "\t" || $0 == "=" }) else { return (line.lowercased(), []) }
        let keyword = line[..<end].lowercased()
        var rest = line[end...].drop { $0 == " " || $0 == "\t" }
        if rest.first == "=" { rest = rest.dropFirst().drop { $0 == " " || $0 == "\t" } }
        var args: [String] = [], current = "", quoted = false, any = false
        for c in rest {
            if c == "\"" { quoted.toggle(); any = true; continue }
            if !quoted, c == " " || c == "\t" {
                if any { args.append(current); current = ""; any = false }
                continue
            }
            current.append(c); any = true
        }
        if any { args.append(current) }
        return (keyword, args)
    }

    /// Expands `~`, `%d` and `${HOME}`. Returns nil for anything that depends on the host or connection
    /// (`%h`, `%r`, …) or another environment variable: Franger doesn't guess.
    static func expand(_ s: String, home: String, environment: [String: String]) -> String? {
        var out = s
        if out == "~" { out = home } else if out.hasPrefix("~/") { out = home + out.dropFirst(1) } else if out.hasPrefix("~") { return nil }
        out = out.replacingOccurrences(of: "%d", with: home).replacingOccurrences(of: "${HOME}", with: home)
            .replacingOccurrences(of: "%%", with: "\u{0}")
        if out.contains("%") || out.contains("${") { return nil }
        for (k, v) in environment { out = out.replacingOccurrences(of: "${\(k)}", with: v) }
        out = out.replacingOccurrences(of: "\u{0}", with: "%")
        return out.hasPrefix("/") ? out : nil
    }

    static func glob(_ pattern: String) -> [String] {
        var g = glob_t()
        defer { globfree(&g) }
        guard Darwin.glob(pattern, 0, nil, &g) == 0 else { return [] }
        return (0..<Int(g.gl_matchc)).compactMap { g.gl_pathv[$0].map { String(cString: $0) } }.sorted()
    }

    static func isOn(_ args: [String]) -> Bool? {
        guard let v = args.first?.lowercased() else { return nil }
        switch v {
        case "yes", "true", "on": return true
        case "no", "false", "off": return false
        default: return nil
        }
    }

    static func summarise(_ cfg: ParsedConfig, home: String) -> ConfigSummary {
        var s = ConfigSummary()
        s.files = cfg.files
        s.matchBlocks = cfg.matchBlocks
        s.matchExec = cfg.matchExec
        s.unresolved = cfg.unresolved
        s.problems = cfg.problems
        // OpenSSH uses the first value it finds, so only the first every-host setting counts.
        var forwardDecided = false, identitiesOnlyDecided = false
        for e in cfg.entries {
            switch e.keyword {
            case "forwardagent":
                // yes, or a socket path / environment variable, turns forwarding on.
                let on = isOn(e.args) ?? (e.args.first.map { !$0.isEmpty } ?? false)
                if e.appliesToEveryHost {
                    if !forwardDecided { s.forwardAgentAll = on; forwardDecided = true }
                } else if on, !s.forwardAgentHosts.contains(e.scopeLabel) {
                    s.forwardAgentHosts.append(e.scopeLabel)
                }
            case "identitiesonly":
                if e.appliesToEveryHost, !identitiesOnlyDecided { s.identitiesOnlyAll = isOn(e.args) == true; identitiesOnlyDecided = true }
            case "usekeychain":
                if isOn(e.args) == true, !s.useKeychain.contains(e.scopeLabel) { s.useKeychain.append(e.scopeLabel) }
            case "addkeystoagent":
                if let v = e.args.first, isOn(e.args) != false { s.addKeysToAgent.append("\(e.scopeLabel): \(display(v, limit: 20))") }
            case "controlmaster":
                if let v = e.args.first?.lowercased(), v != "no" { s.connectionSharing.append(e.scopeLabel) }
            case "proxyjump":
                if let v = e.args.first, v.lowercased() != "none" { s.proxyJumps.append("\(e.scopeLabel) → \(display(v, limit: 80))") }
            case "identityfile", "identityagent", "certificatefile":
                if let v = e.args.first, v.lowercased() != "none", v != "SSH_AUTH_SOCK", expand(v, home: home, environment: [:]) == nil {
                    s.unresolved.append("\(e.keyword == "identityagent" ? "IdentityAgent" : "IdentityFile") \(display(v, limit: 80)) (\(e.scopeLabel))")
                }
            default: break
            }
        }
        return s
    }

    // MARK: Agents

    static func discoverAgents(cfg: ParsedConfig, home: String, environment: [String: String]) -> [Agent] {
        var found: [(path: String, source: String)] = []
        if let s = environment["SSH_AUTH_SOCK"], !s.isEmpty { found.append((s, "SSH_AUTH_SOCK")) }
        for e in cfg.entries where e.keyword == "identityagent" {
            guard let v = e.args.first, v.lowercased() != "none", v != "SSH_AUTH_SOCK" else { continue }
            if let p = expand(v, home: home, environment: environment.filter { $0.key == "SSH_AUTH_SOCK" }) {
                found.append((p, "IdentityAgent (\(e.scopeLabel))"))
            }
        }
        for known in ["/Library/Containers/com.maxgoedjen.Secretive.SecretAgent/Data/socket.ssh",
                      "/Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock",
                      "/Library/Application Support/Franger/agent/ssh-agent.sock"] {
            found.append((home + known, "installed"))
        }
        var agents: [Agent] = []
        for (path, source) in found {
            var st = stat()
            guard stat(path, &st) == 0 else {
                if source != "installed" {
                    agents.append(Agent(kind: kind(of: path), socketPath: path, displayPath: display(CredentialInventory.tilde(path, home: home), limit: 300),
                                        resolvedPath: path, sources: [source], state: .unavailable("The socket doesn't exist.")))
                }
                continue
            }
            let resolved = (path as NSString).resolvingSymlinksInPath
            if let i = agents.firstIndex(where: { $0.resolvedPath == resolved }) {
                let a = agents[i]
                agents[i] = Agent(kind: a.kind, socketPath: a.socketPath, displayPath: a.displayPath, resolvedPath: a.resolvedPath,
                                  sources: a.sources + [source], state: a.state)
                continue
            }
            agents.append(Agent(kind: kind(of: resolved), socketPath: path, displayPath: display(CredentialInventory.tilde(path, home: home), limit: 300),
                                resolvedPath: resolved, sources: [source], state: .notQueried("Not checked.")))
        }
        return agents
    }

    static func kind(of path: String) -> Agent.Kind {
        if path.contains("com.maxgoedjen.Secretive") { return .secretive }
        if path.hasSuffix("/Franger/agent/ssh-agent.sock") { return .franger }
        if path.contains("com.1password") || path.contains("/.1password/") { return .onePassword }
        if path.contains("com.apple.launchd.") { return .macOS }
        if path.contains("gpg-agent") || path.contains("S.gpg-agent.ssh") { return .gpg }
        return .other
    }

    public struct AgentError: Error, Sendable, CustomStringConvertible {
        public let description: String
    }

    /// SSH2_AGENTC_REQUEST_IDENTITIES over the agent protocol (draft-miller-ssh-agent). The socket must be a socket
    /// owned by this user; replies are size-checked and time-limited.
    public static func listIdentities(socket path: String, timeout: TimeInterval = 2) -> Result<[(blob: [UInt8], comment: String)], AgentError> {
        agentRequest(socket: path, message: [11], timeout: timeout).flatMap(parseIdentitiesAnswer)
    }

    /// SSH2_AGENTC_REMOVE_IDENTITY: asks the agent to drop one key. Only used by a fix the user started.
    public static func removeIdentity(socket path: String, blob: [UInt8], timeout: TimeInterval = 5) -> Result<Void, AgentError> {
        agentRequest(socket: path, message: [18] + Wire.encode(blob), timeout: timeout).flatMap { reply in
            reply == [6] ? .success(()) : .failure(AgentError(description: reply == [5] ? "The agent refused to remove the key." : "The agent's answer was malformed."))
        }
    }

    static func agentRequest(socket path: String, message: [UInt8], timeout: TimeInterval) -> Result<[UInt8], AgentError> {
        var st = stat()
        guard stat(path, &st) == 0 else { return .failure(AgentError(description: "The socket doesn't exist.")) }
        guard st.st_mode & S_IFMT == S_IFSOCK else { return .failure(AgentError(description: "Not a socket.")) }
        guard st.st_uid == getuid() else { return .failure(AgentError(description: "The socket belongs to another user; not used.")) }
        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { return .failure(AgentError(description: "Couldn't open a socket.")) }
        defer { close(fd) }
        var one: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
        var tv = timeval(tv_sec: Int(timeout), tv_usec: Int32((timeout - floor(timeout)) * 1_000_000))
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let bytes = Array(path.utf8)
        guard bytes.count < MemoryLayout.size(ofValue: addr.sun_path) else { return .failure(AgentError(description: "Socket path too long.")) }
        withUnsafeMutableBytes(of: &addr.sun_path) { buf in for (i, b) in bytes.enumerated() { buf[i] = b } }
        addr.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        let connected = withUnsafePointer(to: &addr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) } }
        guard connected == 0 else { return .failure(AgentError(description: "No agent is listening.")) }
        let request = Wire.encode(message)
        guard request.withUnsafeBytes({ write(fd, $0.baseAddress, request.count) }) == request.count else {
            return .failure(AgentError(description: "The agent didn't accept the request."))
        }
        let deadline = Date().addingTimeInterval(timeout)
        func readExactly(_ n: Int) -> [UInt8]? {
            var out = [UInt8](repeating: 0, count: n), got = 0
            while got < n {
                guard Date() < deadline else { return nil }
                let r = out.withUnsafeMutableBytes { read(fd, $0.baseAddress! + got, n - got) }
                guard r > 0 else { return nil }
                got += r
            }
            return out
        }
        guard let header = readExactly(4) else { return .failure(AgentError(description: "The agent didn't answer in time.")) }
        let length = Int(header[0]) << 24 | Int(header[1]) << 16 | Int(header[2]) << 8 | Int(header[3])
        guard length >= 1, length <= 256 << 10 else { return .failure(AgentError(description: "The agent's answer was malformed.")) }
        guard let body = readExactly(length) else { return .failure(AgentError(description: "The agent didn't answer in time.")) }
        return .success(body)
    }

    static func parseIdentitiesAnswer(_ body: [UInt8]) -> Result<[(blob: [UInt8], comment: String)], AgentError> {
        var w = Wire(body)
        guard let type = w.take(1)?.first else { return .failure(AgentError(description: "The agent's answer was malformed.")) }
        if type == 5 { return .failure(AgentError(description: "The agent refused to list its keys.")) }
        guard type == 12, let count = w.u32(), count <= 1024 else { return .failure(AgentError(description: "The agent's answer was malformed.")) }
        var out: [(blob: [UInt8], comment: String)] = []
        for _ in 0..<count {
            guard let blob = w.string(), blob.count <= 16 << 10, let comment = w.string() else {
                return .failure(AgentError(description: "The agent's answer was malformed."))
            }
            out.append((blob, display(String(decoding: comment.prefix(1024), as: UTF8.self), limit: 120)))
        }
        return .success(out)
    }

    // MARK: Findings

    public static func findings(from r: Report, now: Date = Date()) -> [Finding] {
        var out: [Finding] = []
        let limits = "Read-only: Franger checks files, settings and agents on this Mac. It can't see copies made earlier, other agents, or which servers accept a key."

        if let dir = r.sshDirectory, !dir.isSymlink {
            if !dir.ownerIsMe || dir.mode & 0o022 != 0 {
                out.append(Finding(rule: "ssh.dir-permissions", title: "Other users can change your SSH folder", severity: .high, confidence: .confirmed,
                                   category: .credentials, asset: dir.displayPath,
                                   evidence: dir.ownerIsMe ? "Mode \(octal(dir.mode)): writable by others." : "Owned by another user.",
                                   why: "Anyone who can write here can add a key to authorized_keys or change your SSH settings.",
                                   recommendation: "Make the folder yours alone: `chmod 700 ~/.ssh`.", limitations: limits, path: dir.path))
            }
        }
        if let cfg = r.configFile, !cfg.isSymlink, !cfg.ownerIsMe || cfg.mode & 0o022 != 0 {
            out.append(Finding(rule: "ssh.config-permissions", title: "Other users can change your SSH settings", severity: .high, confidence: .confirmed,
                               category: .credentials, asset: cfg.displayPath,
                               evidence: cfg.ownerIsMe ? "Mode \(octal(cfg.mode)): writable by others." : "Owned by another user.",
                               why: "SSH settings can run commands (ProxyCommand, Match exec) and choose which key and agent ssh uses.",
                               recommendation: "`chmod 600 ~/.ssh/config`.", limitations: limits, path: cfg.path))
        }

        for key in r.keys {
            for file in key.privateFiles {
                let f = file.facts
                if !f.ownerIsMe || f.mode & 0o077 != 0 {
                    let readable = f.mode & 0o044 != 0
                    out.append(Finding(rule: "ssh.key-permissions", title: "Other users can access an SSH private key",
                                       severity: readable || !f.ownerIsMe ? .high : .medium, confidence: .confirmed, category: .credentials,
                                       asset: f.displayPath,
                                       evidence: f.ownerIsMe ? "Mode \(octal(f.mode))" + (readable ? ": readable by others." : ".") : "Owned by another user.",
                                       why: "A private key should be readable by you alone. OpenSSH refuses to use keys with loose permissions, and other accounts on this Mac can copy it.",
                                       recommendation: "`chmod 600 \(shellQuoted(f.displayPath))`.", limitations: limits, path: f.path))
                } else if f.hasACL {
                    out.append(Finding(rule: "ssh.key-acl", title: "An SSH private key has extra access rules", severity: .low, confidence: .possible,
                                       category: .credentials, asset: f.displayPath, evidence: "The file has an access control list (ACL).",
                                       why: "An ACL can let other users read a file whose mode looks private.",
                                       recommendation: "Check it with `ls -le \(shellQuoted(f.displayPath))`, and remove entries you didn't add.",
                                       limitations: limits, path: f.path))
                }
            }
            let asset = key.privateFiles.first?.facts.displayPath ?? key.files.first?.facts.displayPath ?? key.fingerprint ?? key.name
            let path = key.privateFiles.first?.facts.path ?? key.files.first?.facts.path
            // Only use the embedded public component here. An adjacent .pub can be unrelated.
            let copies = key.privateFiles.filter { $0.format == "OpenSSH" && !$0.facts.isSymlink && $0.facts.links == 1 }
            if copies.count > 1, key.storage != .securityKey, let fingerprint = key.fingerprint {
                let exposed = copies.contains { $0.protection == .unencrypted || $0.facts.mode & 0o077 != 0 }
                out.append(Finding(rule: "ssh.duplicate-key", title: "Multiple private files for one SSH key",
                                   severity: exposed ? .high : .medium, confidence: .likely, category: .credentials,
                                   asset: fingerprint, evidence: copies.map { "\($0.facts.displayPath) (\($0.protection.rawValue))" }.joined(separator: ", "),
                                   why: "Someone with an unprotected copy could use the key even if another copy has a passphrase.",
                                   recommendation: "Check which paths you use and keep a recovery method before removing redundant copies. Rotate the key if a copy may have been exposed.",
                                   limitations: "Matches the embedded public fingerprint without decrypting the private key.", path: copies[0].facts.path))
            }
            if key.algorithm == "DSA" || (key.algorithm == "RSA" && (key.bits ?? 4096) < 2048) {
                out.append(Finding(rule: "ssh.weak-algorithm", title: key.algorithm == "DSA" ? "DSA SSH key" : "Short RSA SSH key",
                                   severity: .high, confidence: .confirmed, category: .credentials, asset: asset,
                                   evidence: "\(key.algorithm)" + (key.bits.map { " \($0)-bit" } ?? "") + ", \(key.fingerprint ?? "fingerprint unknown").",
                                   why: key.algorithm == "DSA" ? "DSA keys are limited to 1024 bits and current OpenSSH no longer supports them."
                                                               : "RSA keys under 2048 bits can be factored with enough computing power.",
                                   recommendation: "Replace it with a new key (`ssh-keygen -t ed25519`, or a security key with `-t ed25519-sk`), add the new public key where this one is used, then remove this one from those servers.",
                                   limitations: limits, path: path))
            }
            if key.publicFileMismatch {
                out.append(Finding(rule: "ssh.public-key-mismatch", title: "An SSH public key file doesn't match its private key",
                                   severity: .low, confidence: .confirmed, category: .credentials, asset: asset,
                                   evidence: "The .pub file next to the key holds a different key.",
                                   why: "Tools that read the .pub file (and you, when you copy it to a server) will use the wrong key, and it may be a sign the file was changed.",
                                   recommendation: "Recreate it with `ssh-keygen -y -f \(shellQuoted(asset)) > \(shellQuoted(asset)).pub` after checking which key is right.",
                                   limitations: limits, path: path))
            }
            for cert in key.certificates {
                guard let end = cert.validBefore else { continue }
                if end < now {
                    out.append(Finding(rule: "ssh.certificate-expired", title: "Expired SSH certificate", severity: .low, confidence: .confirmed,
                                       category: .credentials, asset: cert.displayPath,
                                       evidence: "Key ID \(cert.keyID); expired \(end.formatted(date: .abbreviated, time: .shortened)).",
                                       why: "Servers reject an expired certificate; ssh may fall back to other keys.",
                                       recommendation: "Renew it through whoever issued it, or remove the file if it's no longer used.",
                                       limitations: limits, path: cert.path))
                } else if end.timeIntervalSince(now) < 7 * 86400 {
                    out.append(Finding(rule: "ssh.certificate-expiring", title: "SSH certificate expires soon", severity: .info, confidence: .confirmed,
                                       category: .credentials, asset: cert.displayPath,
                                       evidence: "Key ID \(cert.keyID); expires \(end.formatted(date: .abbreviated, time: .shortened)).",
                                       why: "Logins that rely on it will stop working when it expires.",
                                       recommendation: "Renew it through whoever issued it.", limitations: limits, path: cert.path))
                }
            }
        }

        let c = r.config
        if c.forwardAgentAll {
            out.append(Finding(rule: "ssh.forward-agent-all", title: "SSH agent forwarded to every server", severity: .high, confidence: .likely,
                               category: .credentials, asset: "ForwardAgent",
                               evidence: "ForwardAgent is on for every host in " + c.files.joined(separator: ", ") + ".",
                               why: "Anyone with root on a server you connect to can use your loaded keys for as long as you're connected, to log in wherever they work.",
                               recommendation: "Remove ForwardAgent from the every-host settings and turn it on only for the hosts that need it, or use ProxyJump instead.",
                               limitations: limits + " Match blocks aren't evaluated.", path: r.configFile?.path))
        }
        if !c.forwardAgentHosts.isEmpty {
            out.append(Finding(rule: "ssh.forward-agent-hosts", title: "SSH agent forwarded to some servers", severity: .info, confidence: .likely,
                               category: .credentials, asset: "ForwardAgent (hosts)",
                               evidence: "On for: " + c.forwardAgentHosts.prefix(10).joined(separator: "; ") + (c.forwardAgentHosts.count > 10 ? "; …" : "") + ".",
                               why: "Root on those servers can use your loaded keys while you're connected.",
                               recommendation: "Keep it only for servers you trust and need it on; ProxyJump covers most jump-host uses without forwarding.",
                               limitations: limits, path: r.configFile?.path))
        }
        if !c.useKeychain.isEmpty {
            out.append(Finding(rule: "ssh.use-keychain", title: "SSH key passphrases are kept in the Keychain", severity: .low, confidence: .likely,
                               category: .credentials, asset: "UseKeychain",
                               evidence: "UseKeychain yes for: " + c.useKeychain.joined(separator: "; ") + ".",
                               why: "ssh unlocks the key without asking you. A program running as you can usually do the same through ssh-add, so the passphrase mostly protects copies taken off this Mac.",
                               recommendation: "Fine for convenience keys. For keys that reach production, prefer a security key or the Secure Enclave, or remove UseKeychain for those hosts.",
                               limitations: limits, path: r.configFile?.path))
        }
        if !c.matchExec.isEmpty {
            out.append(Finding(rule: "ssh.match-exec", title: "SSH settings run a command on every connection", severity: .info, confidence: .confirmed,
                               category: .credentials, asset: "Match exec",
                               evidence: "Match exec at " + c.matchExec.joined(separator: ", ") + ".",
                               why: "`Match exec` runs a command each time ssh decides which settings apply. Franger doesn't run it, so settings inside those blocks aren't checked.",
                               recommendation: "Check you added these blocks yourself.", limitations: limits, path: r.configFile?.path))
        }

        for agent in r.agents {
            guard case .listed(let n) = agent.state, n > 0 else { continue }
            let loaded = r.keys.filter { $0.agents[agent.id] == .loaded }
            let plain = loaded.filter { $0.storage == .softwareFile || $0.storage == .agentOnly }
            out.append(Finding(rule: "ssh.agent-constraints-unknown", title: "\(agent.name) holds \(n) key\(n == 1 ? "" : "s")",
                               severity: .info, confidence: .confirmed, category: .credentials, asset: agent.displayPath,
                               evidence: loaded.map { "\($0.name) (\($0.algorithm))" }.prefix(8).joined(separator: ", ") + ".",
                               why: "Any program running as you can ask this agent to sign with these keys. An agent's key list doesn't say whether each key asks for confirmation or expires, so Franger can't tell."
                                   + (plain.isEmpty ? "" : " Software keys in an agent are usable whether or not the file on disk has a passphrase."),
                               recommendation: agent.kind == .secretive || agent.kind == .onePassword || agent.kind == .franger
                                   ? "Check the key's approval setting in \(agent.name)."
                                   : "Load keys with a time limit and confirmation (`ssh-add -t 1h -c`), or remove ones you aren't using (`ssh-add -d`).",
                               limitations: "Franger only asks the agent for its key list.", path: nil))
        }
        return out
    }

    // MARK: Helpers

    /// The file's real path (C realpath: unlike NSString's methods, it keeps /private). Falls back to the path itself.
    static func realPath(_ path: String) -> String {
        guard let p = Darwin.realpath(path, nil) else { return path }
        defer { free(p) }
        return String(cString: p)
    }

    static func octal(_ mode: Int) -> String { String(mode, radix: 8) }

    static func shellQuoted(_ s: String) -> String {
        s.hasPrefix("~/") ? "~/" + quote(String(s.dropFirst(2))) : quote(s)
    }
    private static func quote(_ s: String) -> String {
        s.allSatisfy { $0.isLetter || $0.isNumber || "._-/".contains($0) } ? s : "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    public static func display(_ s: String, limit: Int) -> String { DependencyScan.display(s, limit: limit) }

    /// SSH wire format: big-endian uint32 lengths.
    public struct Wire {
        public let b: [UInt8]
        public var i = 0
        public init(_ b: [UInt8]) { self.b = b }
        public var remaining: Int { b.count - i }

        public mutating func take(_ n: Int) -> [UInt8]? {
            guard n >= 0, i + n <= b.count else { return nil }
            defer { i += n }
            return Array(b[i..<i + n])
        }
        public mutating func u32() -> Int? {
            take(4).map { Int($0[0]) << 24 | Int($0[1]) << 16 | Int($0[2]) << 8 | Int($0[3]) }
        }
        public mutating func u64() -> UInt64? {
            take(8).map { $0.reduce(UInt64(0)) { $0 << 8 | UInt64($1) } }
        }
        public mutating func string() -> [UInt8]? {
            guard let n = u32() else { return nil }
            return take(n)
        }
        public static func encode(_ s: [UInt8]) -> [UInt8] {
            let n = s.count
            return [UInt8(n >> 24 & 0xff), UInt8(n >> 16 & 0xff), UInt8(n >> 8 & 0xff), UInt8(n & 0xff)] + s
        }
    }
}
