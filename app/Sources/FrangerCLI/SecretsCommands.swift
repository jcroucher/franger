import Foundation
import FrangerCore
import FrangerSecrets
import LocalAuthentication

// frangerctl keys init                      set up the Secure Enclave key and print a recovery code once
// frangerctl keys status                    enrolled factors and the projects whose keys Franger holds
// frangerctl protect PROJECT [options]      preview encrypting PROJECT's env files (nothing changes)
//     --apply                               do it (Touch ID once to prove the stored key opens)
//     --file NAME                           only this env file (repeatable; default: .env and .env.* at the top level)
//     --remove-keys-file                    delete .env.keys once every key in it is held by Franger
//     --recovery-code-file PATH             use the recovery code in PATH instead of Touch ID
// frangerctl run [--project DIR] [--file NAME]... [--recovery-code-file PATH] -- COMMAND [ARGS...]
//                                           run COMMAND with the project's values (Touch ID), no shell

let secretsUsage = """
      frangerctl keys init | keys status
      frangerctl protect PROJECT [--apply] [--file NAME]... [--remove-keys-file] [--recovery-code-file PATH]
      frangerctl run [--project DIR] [--file NAME]... [--recovery-code-file PATH] -- COMMAND [ARGS...]
    """

func fail(_ message: String, code: Int32 = 1) -> Int32 {
    FileHandle.standardError.write(Data("frangerctl: \(message)\n".utf8))
    return code
}

/// Handles the secrets commands; nil if `args` is not one of them.
func runSecretsCommand(_ args: [String]) -> Int32? {
    guard let cmd = args.first, ["keys", "protect", "run"].contains(cmd) else { return nil }
    do {
        switch cmd {
        case "keys": return try keysCommand(Array(args.dropFirst()))
        case "protect": return try protectCommand(Array(args.dropFirst()))
        default: return try runCommand(Array(args.dropFirst()))
        }
    } catch {
        return fail("\(error)")
    }
}

struct Options {
    var positional: [String] = []
    var files: [String] = []
    var flags: Set<String> = []
    var recoveryCodeFile: String?
    var project: String?
    var command: [String] = []

    init(_ args: [String], allowCommand: Bool = false) throws {
        var i = 0
        while i < args.count {
            let a = args[i]
            func value() throws -> String {
                i += 1
                guard i < args.count else { throw CLIError("\(a) needs a value") }
                return args[i]
            }
            switch a {
            case "--": if allowCommand { command = Array(args[(i + 1)...]); i = args.count; continue } else { throw CLIError("unexpected --") }
            case "--file": files.append(try value())
            case "--recovery-code-file": recoveryCodeFile = try value()
            case "--project": project = try value()
            case "--apply", "--remove-keys-file": flags.insert(a)
            default:
                if a.hasPrefix("--") { throw CLIError("unknown option \(a)") }
                positional.append(a)
            }
            i += 1
        }
    }
}

struct CLIError: Error, CustomStringConvertible {
    let description: String
    init(_ d: String) { description = d }
}

/// Touch ID by default; the recovery code (read from a file, never an argument) when asked.
func factor(_ o: Options, reason: String) throws -> KeyStore.Factor {
    if let path = o.recoveryCodeFile {
        var st = stat()
        if lstat(path, &st) == 0, st.st_mode & 0o077 != 0 {
            FileHandle.standardError.write(Data("frangerctl: warning: \(path) is readable by other users; chmod 600 it\n".utf8))
        }
        guard let code = try? String(contentsOfFile: path, encoding: .utf8) else { throw CLIError("cannot read \(path)") }
        return .recoveryCode(code.trimmingCharacters(in: .whitespacesAndNewlines))
    }
    let context = LAContext()
    context.localizedReason = reason
    return .secureEnclave(context)
}

func keysCommand(_ args: [String]) throws -> Int32 {
    let store = try KeyStore()
    switch args.first {
    case "init":
        let code = try store.initialise()
        print("""
            Franger's key store is ready in \(store.directory)

            Recovery code (shown once — write it down and keep it offline):

                \(code)

            It unlocks every project key if Touch ID is unavailable (new Mac, changed fingerprints,
            repair). Anyone with it can decrypt your protected env files. Franger does not keep a copy.
            """)
        return 0
    case "status":
        guard store.isInitialised else { print("Key store not set up. Run: frangerctl keys init"); return 0 }
        print("Key store: \(store.directory)\nFactors:")
        for r in try store.recipients() {
            let what = r.kind == .secureEnclave ? (r.requiresBiometry ? "Secure Enclave (Touch ID)" : "Secure Enclave (no Touch ID — test key)") : "Recovery code"
            print("  \(what) · id \(r.id) · added \(r.createdAt.formatted(date: .abbreviated, time: .omitted))")
        }
        let entries = try store.entries()
        print("Protected env files: \(entries.count)")
        for e in entries { print("  \(e.projectPath)/\(e.fileName) · key \(e.publicKey.prefix(12))… · \(e.wraps.count) wraps") }
        return 0
    default:
        return fail("usage:\n" + secretsUsage, code: 2)
    }
}

func protectCommand(_ args: [String]) throws -> Int32 {
    let o = try Options(args)
    guard o.positional.count == 1 else { return fail("usage:\n" + secretsUsage, code: 2) }
    let store = try KeyStore()
    guard store.isInitialised else { return fail("set up the key store first: frangerctl keys init") }
    let plan = try Protector.plan(project: o.positional[0], files: o.files.isEmpty ? nil : o.files, store: store)
    guard !plan.files.isEmpty else { print("No env files found in \(plan.projectPath)."); return 0 }

    print("Project: \(plan.projectPath)")
    for f in plan.files {
        let key: String = switch f.keySource {
        case .new: "new key"
        case .franger: "key already held by Franger"
        case .keysFile(let p): "key imported from \((p as NSString).lastPathComponent)"
        case .missing: "key missing"
        }
        print("  \(f.relativePath): encrypt \(f.keysToEncrypt.count) value(s)"
              + (f.alreadyEncrypted.isEmpty ? "" : ", \(f.alreadyEncrypted.count) already encrypted")
              + (f.keptPlain.isEmpty ? "" : ", \(f.keptPlain.count) kept plain (_PLAIN)") + " · \(key)")
        if !f.keysToEncrypt.isEmpty { print("      \(f.keysToEncrypt.joined(separator: ", "))") }
    }
    for w in plan.warnings { print("  ! \(w)") }
    for k in plan.keysFiles { print("  ! \(k) holds private keys in plain text" + (o.flags.contains("--remove-keys-file") ? "; it will be removed once imported" : "; add --remove-keys-file to remove it after import")) }
    if !plan.blockers.isEmpty {
        print("\nCannot protect this project yet:")
        for b in plan.blockers { print("  ✗ \(b)") }
        return 1
    }
    guard o.flags.contains("--apply") else {
        print("\nPreview only — nothing was changed. Add --apply to encrypt.")
        return 0
    }
    let viaRecovery = o.recoveryCodeFile != nil
    let results = try Protector.apply(plan, store: store,
                                      factor: try factor(o, reason: "protect the env files in \((plan.projectPath as NSString).lastPathComponent)"),
                                      removeKeysFiles: o.flags.contains("--remove-keys-file"))
    audit(.protect, project: plan.projectPath,
          detail: results.map { "\($0.relativePath): \($0.encryptedKeys.count) value(s) encrypted" }.joined(separator: "; ")
              + (viaRecovery ? " · unlocked with recovery code" : " · Touch ID"))
    print("")
    for r in results { print("  ✓ \(r.relativePath): \(r.encryptedKeys.count) value(s) encrypted · public key \(r.publicKey.prefix(12))…") }
    print("""

        Done. Run the project with: frangerctl run --project \(shellQuoted(plan.projectPath)) -- <command>
        Plaintext copies may remain in backups, APFS snapshots and git history. If a file was ever committed
        or shared, rotate the secrets in it.
        """)
    return 0
}

func runCommand(_ args: [String]) throws -> Int32 {
    let o = try Options(args, allowCommand: true)
    guard !o.command.isEmpty, o.positional.isEmpty else { return fail("usage:\n" + secretsUsage, code: 2) }
    let store = try KeyStore()
    guard store.isInitialised else { return fail("set up the key store first: frangerctl keys init") }
    let project = o.project ?? FileManager.default.currentDirectoryPath
    let name = (o.command[0] as NSString).lastPathComponent
    let resolved = (project as NSString).resolvingSymlinksInPath
    let prepared: Launcher.Prepared
    do {
        prepared = try Launcher.prepare(project: project, files: o.files.isEmpty ? nil : o.files, store: store,
                                        factor: try factor(o, reason: "run \(name) with the secrets of \((project as NSString).abbreviatingWithTildeInPath)"))
    } catch {
        audit(.refused, project: resolved, detail: "\(name): \(error)")
        throw error
    }
    audit(.run, project: resolved, detail: "\(name) · \(prepared.injected.count) variable(s), \(prepared.decrypted) decrypted"
          + (o.recoveryCodeFile != nil ? " · unlocked with recovery code" : " · Touch ID"))
    var note = "frangerctl: \(prepared.injected.count) variable(s) set (\(prepared.decrypted) decrypted)"
    if !prepared.shadowed.isEmpty { note += "; already set in your environment, so not overridden: \(prepared.shadowed.joined(separator: ", "))" }
    FileHandle.standardError.write(Data((note + "\n").utf8))
    return try Launcher.run(o.command, environment: prepared.environment)
}

/// Best effort: a history problem never blocks a run, but it is reported. Program name only, never arguments.
func audit(_ kind: ActivityItem.Kind, project: String, detail: String) {
    do { try HistoryStore().recordActivity(kind: kind, project: project, detail: detail) } catch {
        FileHandle.standardError.write(Data("frangerctl: warning: could not record this in history (\(error))\n".utf8))
    }
}
