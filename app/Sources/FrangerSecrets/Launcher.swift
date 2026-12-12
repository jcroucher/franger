import Foundation
import LocalAuthentication

/// Runs a command with a project's env values (PLAN §5.3 launch, §5.3 step 5).
///
/// - Values are decrypted in this process and passed to the child as plain environment variables.
///   Private keys never reach the child, and `DOTENV_PRIVATE_KEY*` is removed from what it inherits,
///   so neither the app nor anything it starts can decrypt files itself.
/// - No shell: the command is started with posix_spawnp and an argument vector. `$(…)` and `${…}` in
///   values are passed literally, never run or expanded.
/// - Like dotenvx, variables already set in the environment win over file values; the first file listed
///   wins over later ones. Overridden names are reported so the difference is visible.
public enum Launcher {
    public struct Prepared {
        public var environment: [String: String]
        public let injected: [String]   // names set from env files
        public let decrypted: Int        // how many of them were encrypted
        public let shadowed: [String]    // file values not used because the environment already had them
    }

    public enum LaunchError: Error, CustomStringConvertible {
        case noFiles, notProtected(String), cannotStart(String, Int32), keyBelongsElsewhere(file: String, owner: String),
             locked(String), recoveryNotForRun(String, Requirement)

        public var description: String {
            switch self {
            case .noFiles: "no env files found; name them with --file"
            case .notProtected(let f): "\(f) has encrypted values but Franger holds no key for it"
            case .cannotStart(let cmd, let err): "cannot start \(cmd): \(String(cString: strerror(err)))"
            case .keyBelongsElsewhere(let file, let owner):
                "\(file) names the key of \(owner). Franger only uses a key for the project and file it protects, so nothing was decrypted."
            case .locked(let f): "\(f) is locked (policy: recovery code only), so it cannot be used to run anything"
            case .recoveryNotForRun(let f, let r):
                "\(f) requires \(r.label) to run. The recovery code is for getting access back (`frangerctl keys` enrol / policy), not for launches."
            }
        }
    }

    /// Never passed to the child: keys that would let it decrypt env files, and Franger's own settings.
    static func isStripped(_ name: String) -> Bool {
        name.hasPrefix("DOTENV_PRIVATE_KEY") || name == "DOTENV_KEY" || name.hasPrefix("FRANGER_")
    }

    public static func prepare(project: String, files: [String]? = nil, store: KeyStore, factor: KeyStore.Factor,
                               baseEnvironment: [String: String] = ProcessInfo.processInfo.environment) throws -> Prepared {
        guard let root = Protector.realpath(project) else { throw Protector.ProtectError.io("cannot resolve \(project)") }
        let rels = files ?? Protector.defaultFiles(in: root)
        guard !rels.isEmpty else { throw LaunchError.noFiles }
        var fromFiles: [String: String] = [:]
        var order: [String] = []
        var decrypted = 0
        for rel in rels {
            let fp = try FileFingerprint.read(root + "/" + rel)
            let doc = DotenvDocument(fp.text)
            var key: SecretBytes?
            defer { key?.wipe() }
            for (name, value) in doc.values.sorted(by: { $0.key < $1.key }) where !name.hasPrefix("DOTENV_PUBLIC_KEY") && !isStripped(name) {
                guard fromFiles[name] == nil else { continue } // first file wins
                var plain = value
                if Dotenvx.isEncrypted(value) {
                    if key == nil {
                        guard let pk = doc.publicKeyEntry.flatMap({ try? Dotenvx.normalisePublicKey($0.value) }),
                              let entry = try store.entry(publicKey: pk) else { throw LaunchError.notProtected(rel) }
                        // The public key comes from the file, which anyone who can edit the project controls.
                        // A key is only used for the project and file it was created for, so a planted file
                        // can't borrow another project's key to have its secrets decrypted here.
                        guard entry.projectPath == root, entry.fileName == rel else {
                            throw LaunchError.keyBelongsElsewhere(file: rel, owner: "\(entry.projectPath)/\(entry.fileName)")
                        }
                        // Software policy on top of the wraps (see Requirement): the recovery code and locked keys don't launch.
                        if entry.effectiveRequirement == .deny { throw LaunchError.locked(rel) }
                        if factor.usesRecoveryCode && entry.effectiveRequirement != .touchID {
                            throw LaunchError.recoveryNotForRun(rel, entry.effectiveRequirement)
                        }
                        key = try store.unwrap(entry, with: factor)
                    }
                    plain = try Dotenvx.decrypt(value, privateKey: key!)
                    decrypted += 1
                }
                fromFiles[name] = plain
                order.append(name)
            }
        }
        var env = baseEnvironment.filter { !isStripped($0.key) }
        var shadowed: [String] = []
        for name in order {
            if env[name] != nil { shadowed.append(name) } else { env[name] = fromFiles[name] }
        }
        return Prepared(environment: env, injected: order.filter { !shadowed.contains($0) }, decrypted: decrypted, shadowed: shadowed)
    }

    /// Starts the command with exactly `environment` and waits for it. Returns its exit status
    /// (128 + signal number if it was killed). Ctrl-C reaches the child directly; this process waits.
    public static func run(_ argv: [String], environment: [String: String], stdoutPath: String? = nil) throws -> Int32 {
        precondition(!argv.isEmpty)
        var attr = posix_spawnattr_t(nil as OpaquePointer?)
        posix_spawnattr_init(&attr)
        defer { posix_spawnattr_destroy(&attr) }
        var defaults = sigset_t(), empty = sigset_t()
        sigfillset(&defaults); sigemptyset(&empty)
        posix_spawnattr_setsigdefault(&attr, &defaults)
        posix_spawnattr_setsigmask(&attr, &empty)
        posix_spawnattr_setflags(&attr, Int16(POSIX_SPAWN_SETSIGDEF | POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_CLOEXEC_DEFAULT))
        // CLOEXEC_DEFAULT closes everything except what is inherited explicitly: stdin, stdout, stderr.
        var actions = posix_spawn_file_actions_t(nil as OpaquePointer?)
        posix_spawn_file_actions_init(&actions)
        defer { posix_spawn_file_actions_destroy(&actions) }
        for fd: Int32 in [0, 1, 2] { posix_spawn_file_actions_addinherit_np(&actions, fd) }
        if let stdoutPath { posix_spawn_file_actions_addopen(&actions, 1, stdoutPath, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0o600) }

        let cArgs = argv.map { strdup($0) } + [nil]
        let cEnv = environment.map { strdup("\($0.key)=\($0.value)") } + [nil]
        defer {
            cArgs.forEach { free($0) }
            for p in cEnv { if let p { memset_s(p, strlen(p), 0, strlen(p)); free(p) } }
        }
        // While the child runs, terminal signals go to it (same process group); this process just waits.
        let oldInt = signal(SIGINT, SIG_IGN), oldQuit = signal(SIGQUIT, SIG_IGN)
        defer { signal(SIGINT, oldInt); signal(SIGQUIT, oldQuit) }

        var pid: pid_t = 0
        // posix_spawnp searches PATH like a shell would, without involving one.
        let rc = cArgs.withUnsafeBufferPointer { a in
            cEnv.withUnsafeBufferPointer { e in
                posix_spawnp(&pid, argv[0], &actions, &attr, UnsafeMutablePointer(mutating: a.baseAddress!),
                             UnsafeMutablePointer(mutating: e.baseAddress!))
            }
        }
        guard rc == 0 else { throw LaunchError.cannotStart(argv[0], rc) }
        let forward = [SIGTERM, SIGHUP].map { sig -> DispatchSourceSignal in
            signal(sig, SIG_IGN)
            let s = DispatchSource.makeSignalSource(signal: sig, queue: .global())
            s.setEventHandler { kill(pid, sig) }
            s.resume()
            return s
        }
        defer { forward.forEach { $0.cancel() } }
        var status: Int32 = 0
        while waitpid(pid, &status, 0) == -1 && errno == EINTR {}
        let low = status & 0x7f
        return low == 0 ? (status >> 8) & 0xff : 128 + low
    }
}

/// Single-quotes a value for display in a copy-pasteable shell command. Folder names come from repositories
/// and can contain `$(…)`, `;` or quotes; quoted like this they are always taken literally by the shell.
public func shellQuoted(_ s: String) -> String {
    if !s.isEmpty, s.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || "/._-+:@,".contains($0)) }) { return s }
    return "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'"
}
