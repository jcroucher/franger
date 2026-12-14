import Darwin
import Foundation

/// The key rotation wizard, phase 3 of docs/ssh/plan.md §6.5. Replacing a key is a sequence the user works through,
/// so its progress is saved: create the new key, add it at each place that trusts the old one, test it there,
/// remove the old key from each, then retire the old key locally. Franger never changes a server or a Git host;
/// it shows what to do there, tests logins only when asked, and records what the user confirms.
public enum SSHRotation {
    public enum KeyType: String, Codable, Sendable, CaseIterable {
        case ed25519 = "ed25519"
        case ed25519SK = "ed25519-sk"
        case ecdsaSK = "ecdsa-sk"

        public var label: String {
            switch self {
            case .ed25519: "Ed25519 key file, with a passphrase"
            case .ed25519SK: "Security key (FIDO2), Ed25519"
            case .ecdsaSK: "Security key (FIDO2), ECDSA (for older keys)"
            }
        }
        public var isSecurityKey: Bool { self != .ed25519 }
    }

    public struct Destination: Codable, Sendable, Hashable, Identifiable {
        public enum Status: String, Codable, Sendable {
            case pending = "To do"
            case registered = "New key added"
            case tested = "New key works"
            case testFailed = "Test failed"
            case oldRemoved = "Old key removed"
            case skipped = "Skipped"
        }
        public var id: String { name }
        public var name: String           // Host alias, user@host, or a label like "GitHub"
        public var source: String         // "SSH settings", "default key", "added by you"
        public var status: Status = .pending
        public var note: String = ""
        public var updated = Date()

        public init(name: String, source: String) { self.name = name; self.source = source }
    }

    public struct Rotation: Codable, Sendable, Identifiable, Hashable {
        public var id = UUID()
        public var oldPath: String
        public var oldFingerprint: String?
        public var newPath: String
        public var newFingerprint: String
        public var newPublicKey: String
        public var type: KeyType
        public var destinations: [Destination]
        public var started = Date()
        public var retiredTo: String?
        public var finished: Date?

        /// Done only when every destination has the old key removed (or was skipped by the user) and it is retired.
        public var remaining: [Destination] { destinations.filter { $0.status != .oldRemoved && $0.status != .skipped } }
    }

    // MARK: Store

    public struct Store: Sendable {
        public let path: String
        public init(directory: String = HistoryStore.defaultDirectory) { path = directory + "/ssh-rotations.json" }

        public func all() -> [Rotation] {
            guard let data = SSHRemediation.readNoFollow(path, limit: 8 << 20) else { return [] }
            let dec = JSONDecoder()
            dec.dateDecodingStrategy = .iso8601
            return (try? dec.decode([Rotation].self, from: Data(data))) ?? []
        }

        public func save(_ r: Rotation) {
            var list = all().filter { $0.id != r.id }
            list.append(r)
            let enc = JSONEncoder()
            enc.dateEncodingStrategy = .iso8601
            guard let data = try? enc.encode(list.sorted { $0.started < $1.started }) else { return }
            try? FileManager.default.createDirectory(atPath: (path as NSString).deletingLastPathComponent, withIntermediateDirectories: true,
                                                     attributes: [.posixPermissions: 0o700])
            let temp = path + ".tmp-\(UUID().uuidString.prefix(6))"
            guard SSHRemediation.writeNew(temp, Array(data), mode: 0o600) else { return }
            if rename(temp, path) != 0 { unlink(temp) }
        }
    }

    // MARK: 1. Create the new key

    public struct Created: Sendable {
        public let path: String
        public let fingerprint: String
        public let publicKey: String
    }

    /// A free path next to the old key: id_ed25519_2026-12-14, then -2, -3…
    public static func suggestedPath(replacing old: String, type: KeyType, date: Date = Date()) -> String {
        let dir = (old as NSString).deletingLastPathComponent
        let f = DateFormatter()
        f.dateFormat = "yyyy-MM-dd"
        f.locale = Locale(identifier: "en_US_POSIX")
        let base = dir + "/id_\(type.rawValue.replacingOccurrences(of: "-", with: "_"))_\(f.string(from: date))"
        var candidate = base, n = 2
        while FileManager.default.fileExists(atPath: candidate) || FileManager.default.fileExists(atPath: candidate + ".pub") {
            candidate = base + "-\(n)"; n += 1
        }
        return candidate
    }

    /// Runs ssh-keygen on a private terminal. Software keys need a passphrase (at least the minimum length); security
    /// keys may have none (the file is only a handle) and ssh-keygen asks for a touch, and maybe the device PIN.
    public static func create(type: KeyType, path: String, comment: String, passphrase: [UInt8], pin: [UInt8]? = nil,
                              tools: SSHRemediation.Tools = .init(), home: String = CredentialInventory.defaultHome) -> Result<Created, SSHInventory.AgentError> {
        func fail(_ s: String) -> Result<Created, SSHInventory.AgentError> { .failure(.init(description: s)) }
        if !type.isSecurityKey, passphrase.count < SSHRemediation.minimumPassphraseLength {
            return fail("A key file needs a passphrase of at least \(SSHRemediation.minimumPassphraseLength) characters.")
        }
        guard !passphrase.contains(10), !passphrase.contains(13) else { return fail("The passphrase can't contain a line break.") }
        var st = stat()
        guard lstat(path, &st) != 0, lstat(path + ".pub", &st) != 0 else { return fail("A file already exists at that path.") }
        let dir = (path as NSString).deletingLastPathComponent
        guard lstat(dir, &st) == 0, st.st_mode & S_IFMT == S_IFDIR, st.st_uid == getuid(), st.st_mode & 0o022 == 0 else {
            return fail("The folder isn't yours alone.")
        }
        let safeComment = String(comment.unicodeScalars.filter { $0.value >= 0x20 && $0.value < 0x7f }.prefix(80).map(Character.init))
        var answers = 0
        let result = PTYProcess.run(tools.sshKeygen, ["-t", type.rawValue, "-f", path, "-C", safeComment],
                                    environment: SSHRemediation.minimalEnvironment(home: home), timeout: type.isSecurityKey ? 120 : 60) { out in
            if out.contains("Overwrite (y/n)") { return .abort("A file appeared at that path.") }
            if out.contains("Enter PIN for authenticator") {
                guard out.hasSuffix(": ") || out.hasSuffix(":") else { return .wait }
                guard let pin else { return .abort("The security key needs its PIN.") }
                return .send(pin + [10])
            }
            if out.contains("Enter passphrase") || out.contains("Enter same passphrase again") {
                guard out.hasSuffix(": ") || out.hasSuffix(":") else { return .wait }
                answers += 1
                guard answers <= 2 else { return .abort("ssh-keygen asked more often than expected.") }
                return .send(passphrase + [10])
            }
            if out.contains("do not match") { return .abort("ssh-keygen said the passphrases didn't match.") }
            return .wait
        }
        guard result.exitStatus == 0 else {
            _ = SSHRemediation.wipeAndRemove(path); unlink(path + ".pub")
            return fail(result.abortReason ?? (result.timedOut ? "ssh-keygen didn't finish in time (no touch?)." : "ssh-keygen failed: \(result.tail)"))
        }
        // Verify: private file in OpenSSH format of the right type and protection, .pub matching it.
        guard let text = SSHRemediation.readNoFollow(path).map({ String(decoding: $0, as: UTF8.self) }),
              let priv = SSHInventory.parsePrivate(text), let blob = priv.publicBlob,
              let pubText = SSHRemediation.readNoFollow(path + ".pub").map({ String(decoding: $0, as: UTF8.self) }),
              let pub = SSHInventory.parsePublicLine(pubText), pub.blob == blob else {
            return fail("The new key couldn't be read back.")
        }
        if !type.isSecurityKey, priv.protection != .encrypted { return fail("The new key isn't encrypted.") }
        if type.isSecurityKey, !priv.type.hasPrefix("sk-") { return fail("The new key isn't a security-key key.") }
        return .success(Created(path: path, fingerprint: SSHInventory.fingerprint(blob),
                                publicKey: pubText.trimmingCharacters(in: .whitespacesAndNewlines)))
    }

    /// Starts a rotation once the new key exists. Destinations come from the SSH settings that use the old key; the
    /// list is never complete (servers and Git hosts Franger can't see), so the user adds the rest.
    public static func start(old: SSHInventory.Key, created: Created, type: KeyType) -> Rotation {
        var destinations: [Destination] = old.hosts.filter { $0 != "every host" }.map { Destination(name: $0, source: "SSH settings") }
        if old.isDefaultIdentity || old.hosts.contains("every host") {
            destinations.append(Destination(name: "Servers and Git hosts that use your default key", source: "default key"))
        }
        return Rotation(oldPath: old.privateFiles.first?.facts.path ?? "", oldFingerprint: old.fingerprint, newPath: created.path,
                        newFingerprint: created.fingerprint, newPublicKey: created.publicKey, type: type, destinations: destinations)
    }

    // MARK: 2. Register: instructions only

    public static func registration(for d: Destination, rotation r: Rotation) -> (text: String, command: String?, link: String?) {
        let pub = CredentialInventory.tilde(r.newPath, home: CredentialInventory.defaultHome) + ".pub"
        switch hostKind(d.name) {
        case .github: return ("GitHub → Settings → SSH and GPG keys → New SSH key, and paste the public key.", "gh ssh-key add \(pub)",
                              "https://github.com/settings/ssh/new")
        case .gitlab: return ("GitLab → Preferences → SSH Keys → Add new key.", nil, "https://gitlab.com/-/user_settings/ssh_keys")
        case .bitbucket: return ("Bitbucket → Personal settings → SSH keys → Add key.", nil, "https://bitbucket.org/account/settings/ssh-keys/")
        case .server: return ("Add the public key to ~/.ssh/authorized_keys on the server. ssh-copy-id does it using the key that works today.",
                              "ssh-copy-id -i \(pub) \(d.name)", nil)
        case .other: return ("Add the public key wherever this key is trusted.", nil, nil)
        }
    }

    enum HostKind { case github, gitlab, bitbucket, server, other }

    static func hostKind(_ name: String) -> HostKind {
        let n = name.lowercased()
        if n.contains("github") { return .github }
        if n.contains("gitlab") { return .gitlab }
        if n.contains("bitbucket") { return .bitbucket }
        if n.contains(" ") || n.isEmpty { return .other }
        return .server
    }

    // MARK: 3. Test the new key at a destination

    public struct TestResult: Sendable {
        public let ok: Bool
        public let message: String
    }

    /// Connects once with only the new key offered first, and reports success only if the server accepted *that* key
    /// (read from ssh's own debug lines), so a working old key can't make the test pass. Started by the user only:
    /// it makes a network connection and uses their SSH settings. Unknown host keys and password prompts stop it.
    public static func test(host: String, keyPath: String, fingerprint: String, passphrase: [UInt8]?, tools: Tools = .init(),
                            home: String = CredentialInventory.defaultHome) -> TestResult {
        guard host.range(of: #"^[A-Za-z0-9._@:\[\]-]{1,253}$"#, options: .regularExpression) != nil, !host.hasPrefix("-") else {
            return .init(ok: false, message: "That doesn't look like a host name; Franger won't pass it to ssh.")
        }
        let git = hostKind(host)
        let target = [.github, .gitlab, .bitbucket].contains(git) && !host.contains("@") ? "git@" + host : host
        // The passphrase never goes near ssh or the server: the key is loaded into a private, throwaway agent by
        // ssh-add (which talks only to that agent), and ssh uses the agent. Any passphrase prompt during the
        // connection (a server banner or a hostile server can print one) aborts the test; nothing is typed into ssh.
        let fm = FileManager.default
        let dir = (realPath(NSTemporaryDirectory()) ?? "/private/tmp") + "/franger-test-\(UUID().uuidString.prefix(8))"
        guard (try? fm.createDirectory(atPath: dir, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])) != nil else {
            return .init(ok: false, message: "Couldn't prepare the test.")
        }
        let socket = dir + "/agent"
        let agent = Process()
        agent.executableURL = URL(fileURLWithPath: tools.sshAgent)
        agent.arguments = ["-D", "-a", socket]
        agent.environment = SSHRemediation.minimalEnvironment(home: home)
        agent.standardOutput = FileHandle.nullDevice; agent.standardError = FileHandle.nullDevice
        defer {
            if agent.isRunning { agent.terminate(); agent.waitUntilExit() }
            unlink(socket); rmdir(dir)
        }
        guard (try? agent.run()) != nil else { return .init(ok: false, message: "Couldn't start a private SSH agent for the test.") }
        for _ in 0..<50 where !fm.fileExists(atPath: socket) { usleep(20_000) }
        var env = SSHRemediation.minimalEnvironment(home: home)
        env["SSH_AUTH_SOCK"] = socket
        var typed = false
        let add = PTYProcess.run(tools.sshAdd, ["--", keyPath], environment: env, timeout: 30) { out in
            if out.contains("Bad passphrase") { return .abort("Wrong passphrase.") }
            if out.contains("Enter passphrase for") {
                guard let passphrase, !typed else { return .abort(passphrase == nil ? "The new key needs its passphrase." : "Wrong passphrase.") }
                typed = true
                return .send(passphrase + [10])
            }
            return .wait
        }
        if let why = add.abortReason { return .init(ok: false, message: why) }
        guard add.exitStatus == 0 else { return .init(ok: false, message: "Couldn't load the new key for the test.") }

        var args = ["-v", "-T", "-n", "-i", keyPath, "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=" + socket, "-o", "BatchMode=no",
                    "-o", "PreferredAuthentications=publickey", "-o", "PasswordAuthentication=no", "-o", "KbdInteractiveAuthentication=no",
                    "-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=15", "-o", "ControlMaster=no", "-o", "ControlPath=none",
                    "-o", "ForwardAgent=no", "-o", "AddKeysToAgent=no", "--", target]
        if git == .server { args.append("exit") }
        env["USER"] = NSUserName()
        var accepted = false, authenticated = false
        let result = PTYProcess.run(tools.ssh, args, environment: env, timeout: 40) { out in
            if out.contains("Server accepts key:") && out.contains(fingerprint) { accepted = true }
            if out.contains("Authenticated to") { authenticated = true }
            if out.contains("continue connecting (yes/no") { return .abort("This host isn't in known_hosts yet. Connect to it once yourself and check its key, then test again.") }
            if out.contains("password:") || out.contains("Password:") { return .abort("The server asked for a password, so the key wasn't accepted.") }
            if out.lowercased().contains("passphrase") { return .abort("Something asked for a passphrase during the connection. Franger never types one into ssh, so the test stopped.") }
            if out.contains("Confirm user presence") || out.contains("touch your authenticator") { return .wait }
            // Keep only recent output for matching (debug output is long).
            return out.count > 16 << 10 ? .send([]) : .wait
        }
        if accepted && authenticated { return .init(ok: true, message: "The server accepted the new key (\(fingerprint)).") }
        if let why = result.abortReason { return .init(ok: false, message: why) }
        if result.timedOut { return .init(ok: false, message: "The connection didn't finish in time.") }
        return .init(ok: false, message: authenticated ? "Logged in, but not with the new key." : "The server didn't accept the new key. Has it been added there?")
    }

    static func realPath(_ p: String) -> String? {
        guard let r = Darwin.realpath(p, nil) else { return nil }
        defer { free(r) }
        return String(cString: r).hasSuffix("/") ? String(String(cString: r).dropLast()) : String(cString: r)
    }

    public struct Tools: Sendable {
        public var ssh = "/usr/bin/ssh"
        public var sshAgent = "/usr/bin/ssh-agent"
        public var sshAdd = "/usr/bin/ssh-add"
        public init() {}
    }

    // MARK: 4. Point SSH settings at the new key

    /// Config edits for IdentityFile lines that name the old key: each one a reviewed, one-line change.
    public static func settingsPlans(for r: Rotation, home: String = CredentialInventory.defaultHome) -> [SSHRemediation.Plan] {
        var cfg = SSHInventory.ParsedConfig()
        SSHInventory.parseConfig(home + "/.ssh/config", baseDir: home + "/.ssh", home: home, into: &cfg, context: .global, depth: 0)
        let old = SSHInventory.realPath(r.oldPath)
        let newShown = CredentialInventory.tilde(r.newPath, home: home)
        return cfg.entries.filter { $0.keyword == "identityfile" }.compactMap { e in
            guard let arg = e.args.first, let p = SSHInventory.expand(arg, home: home, environment: [:]), SSHInventory.realPath(p) == old,
                  !newShown.contains(" ") else { return nil }
            let line = SSHInventory.ConfigLine(path: e.path, displayPath: e.file, line: e.line, keyword: "identityfile", value: arg,
                                               scope: e.scopeLabel, appliesToEveryHost: e.appliesToEveryHost)
            return SSHRemediation.configPlan(line, to: newShown, home: home)
        }
    }

    // MARK: 5. Retire the old key

    /// Moves the old key and its .pub into ~/.ssh/retired-<date> (mode 700): out of ssh's way, still recoverable.
    /// Not secure erasure, and not revocation: servers that still list it keep accepting it.
    public static func retire(_ r: inout Rotation, home: String = CredentialInventory.defaultHome, date: Date = Date()) -> Result<String, SSHInventory.AgentError> {
        let old = r.oldPath
        var st = stat()
        guard lstat(old, &st) == 0, st.st_mode & S_IFMT == S_IFREG, st.st_uid == getuid(), st.st_nlink == 1 else {
            return .failure(.init(description: "The old key isn't a plain file of yours any more (or has other names); nothing was moved."))
        }
        guard let text = SSHRemediation.readNoFollow(old).map({ String(decoding: $0, as: UTF8.self) }),
              SSHInventory.parsePrivate(text)?.publicBlob.map(SSHInventory.fingerprint) == r.oldFingerprint || r.oldFingerprint == nil else {
            return .failure(.init(description: "The file at that path is no longer the old key; nothing was moved."))
        }
        let f = DateFormatter()
        f.dateFormat = "yyyy-MM-dd"
        f.locale = Locale(identifier: "en_US_POSIX")
        let dir = (old as NSString).deletingLastPathComponent + "/retired-" + f.string(from: date)
        if lstat(dir, &st) != 0 { guard mkdir(dir, 0o700) == 0 else { return .failure(.init(description: "Couldn't make \(dir).")) } }
        guard lstat(dir, &st) == 0, st.st_mode & S_IFMT == S_IFDIR, st.st_uid == getuid() else { return .failure(.init(description: "The retired folder isn't a folder of yours.")) }
        let name = (old as NSString).lastPathComponent
        let dest = dir + "/" + name
        guard lstat(dest, &st) != 0 else { return .failure(.init(description: "\(dest) already exists.")) }
        guard rename(old, dest) == 0 else { return .failure(.init(description: "Couldn't move the key.")) }
        if lstat(old + ".pub", &st) == 0, st.st_mode & S_IFMT == S_IFREG { _ = rename(old + ".pub", dest + ".pub") }
        r.retiredTo = dest
        if r.remaining.isEmpty { r.finished = Date() }
        return .success(dest)
    }
}
