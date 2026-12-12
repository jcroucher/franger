import Foundation
import FrangerCore
import FrangerFIDO2
import FrangerSecrets
import LocalAuthentication

// frangerctl keys init                      set up the Secure Enclave key and print a recovery code once
// frangerctl keys status                    enrolled factors and the env files whose keys Franger holds
// frangerctl keys enroll-yubikey NAME [--pin]   add a YubiKey (Touch ID to approve, then 2 touches)
// frangerctl keys revoke ID                 remove a YubiKey and every wrap that uses it
// frangerctl keys policy PROJECT --require R [--file NAME]...   change who may open these keys
// frangerctl keys rewrap                    give keys wraps for newly enrolled factors
// frangerctl keys rotate-recovery-code      add a new recovery code; the old one is retired once you type the new one back
// frangerctl keys confirm-recovery-code     finish an unconfirmed rotation
// frangerctl protect PROJECT [options]      preview encrypting PROJECT's env files (nothing changes)
//     --apply                               do it (proves the stored key opens before any file changes)
//     --require R                           policy for new keys (default touch-id)
//     --file NAME                           only this env file (repeatable; default: .env and .env.* at the top level)
//     --remove-keys-file                    delete .env.keys once every key in it is held by Franger
//     --recovery-code-file PATH             use the recovery code in PATH instead of Touch ID
// frangerctl run [--project DIR] [--file NAME]... [--recovery-code-file PATH] -- COMMAND [ARGS...]
//                                           run COMMAND with the project's values, no shell
//
// R is one of: touch-id, yubikey, touch-id-or-yubikey, touch-id-and-yubikey, deny.
// Approval uses Touch ID, plus a YubiKey touch when a key's policy needs one; --pin asks for the
// YubiKey's FIDO2 PIN (enrol with --pin to require it every time).

let secretsUsage = """
      frangerctl keys init | status | rewrap | rotate-recovery-code | confirm-recovery-code [--recovery-code-file PATH]
      frangerctl keys enroll-yubikey NAME [--pin]
      frangerctl keys revoke RECIPIENT-ID
      frangerctl keys policy PROJECT --require R [--file NAME]...
      frangerctl protect PROJECT [--apply] [--require R] [--file NAME]... [--remove-keys-file] [--recovery-code-file PATH]
      frangerctl run [--project DIR] [--file NAME]... [--recovery-code-file PATH] -- COMMAND [ARGS...]
      R: \(Requirement.allCases.map(\.rawValue).joined(separator: " | "))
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
    var requirement: Requirement?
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
            case "--require":
                let v = try value()
                guard let r = Requirement(rawValue: v) else { throw CLIError("--require must be one of: \(Requirement.allCases.map(\.rawValue).joined(separator: ", "))") }
                requirement = r
            case "--apply", "--remove-keys-file", "--pin": flags.insert(a)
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

/// Touch ID, plus any enrolled YubiKey (touched only if a key's policy needs it); or the recovery code
/// (read from a file, never an argument) when asked. Returns the YubiKey factor too, for the audit trail.
func factor(_ o: Options, store: KeyStore, reason: String) throws -> (KeyStore.Factor, YubiKeyFactor?) {
    if let path = o.recoveryCodeFile {
        var st = stat()
        if lstat(path, &st) == 0, st.st_mode & 0o077 != 0 {
            FileHandle.standardError.write(Data("frangerctl: warning: \(path) is readable by other users; chmod 600 it\n".utf8))
        }
        guard let code = try? String(contentsOfFile: path, encoding: .utf8) else { throw CLIError("cannot read \(path)") }
        return (.recoveryCode(code.trimmingCharacters(in: .whitespacesAndNewlines)), nil)
    }
    let context = LAContext()
    context.localizedReason = reason
    guard try store.recipients().contains(where: { $0.kind == .fido2 }) else { return (.secureEnclave(context), nil) }
    let yk = YubiKeyFactor(authenticator: LibFido2Authenticator(), operation: reason, pin: { readPIN() })
    yk.willTouch = { _ in FileHandle.standardError.write(Data("frangerctl: touch your YubiKey to approve…\n".utf8)) }
    return (.offering([.secureEnclave(context), .yubiKey(yk)]), yk)
}

func readPIN() -> String? {
    var buf = [CChar](repeating: 0, count: 128)
    defer { memset_s(&buf, buf.count, 0, buf.count) }
    guard readpassphrase("YubiKey PIN: ", &buf, buf.count, 0) != nil else { return nil }
    return String(cString: buf)
}

/// For the audit trail: which factors approved, never any secret.
func approvalNote(_ o: Options, _ yk: YubiKeyFactor?) -> String {
    if o.recoveryCodeFile != nil { return " · unlocked with recovery code" }
    let keys = (yk?.approvals ?? []).map { "YubiKey “\($0.name)”" + ($0.userVerified ? " with PIN" : "") }
    return keys.isEmpty ? " · Touch ID" : " · " + keys.joined(separator: ", ") + " (and Touch ID where the policy needs both)"
}

func keysCommand(_ args: [String]) throws -> Int32 {
    let store = try KeyStore()
    let o = try Options(Array(args.dropFirst()))
    let sub = args.first ?? ""
    if sub != "init" && sub != "status", !store.isInitialised { return fail("set up the key store first: frangerctl keys init") }
    switch sub {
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
            print("  \(r.label) · id \(r.id) · added \(r.createdAt.formatted(date: .abbreviated, time: .omitted))")
        }
        let entries = try store.entries()
        print("Protected env files: \(entries.count)")
        for e in entries {
            print("  \(e.projectPath)/\(e.fileName) · requires \(e.effectiveRequirement.label) · key \(e.publicKey.prefix(12))… · \(e.wraps.count) wraps")
        }
        if try store.recoveryRotationPending() {
            print("! A recovery-code change is unconfirmed: the old and new codes both work. Finish with: frangerctl keys confirm-recovery-code")
        }
        if let device = LibFido2Authenticator.connectedDevice() { print("Security key connected: \(device)") }
        return 0
    case "enroll-yubikey", "enrol-yubikey":
        guard let name = o.positional.first, o.positional.count == 1 else { return fail("usage: frangerctl keys enroll-yubikey NAME [--pin]", code: 2) }
        let pin = o.flags.contains("--pin") ? readPIN() : nil
        if o.flags.contains("--pin") && (pin ?? "").isEmpty { return fail("no PIN entered") }
        let (f, _) = try factor(o, store: store, reason: "enrol a YubiKey named \(name)")
        FileHandle.standardError.write(Data("frangerctl: approve with Touch ID, then touch the YubiKey twice when it blinks…\n".utf8))
        let (r, report) = try store.enrollYubiKey(authenticator: LibFido2Authenticator(), name: name, requireUV: pin != nil, pin: pin, factor: f)
        audit(.factors, project: store.directory, detail: "enrolled \(r.label) (id \(r.id))")
        print("Enrolled \(r.label) · id \(r.id). Nothing was stored on the key.")
        printRewrap(report)
        print("Use it with: frangerctl keys policy PROJECT --require yubikey   (or touch-id-and-yubikey)")
        return 0
    case "revoke":
        guard let id = o.positional.first, o.positional.count == 1 else { return fail("usage: frangerctl keys revoke RECIPIENT-ID", code: 2) }
        let (f, _) = try factor(o, store: store, reason: "remove an enrolled YubiKey")
        let lockedOut = try store.revoke(recipientID: id, factor: f)
        audit(.factors, project: store.directory, detail: "revoked factor \(id)")
        print("Revoked \(id). Its wraps were deleted from every key.")
        if !lockedOut.isEmpty { print("Now only the recovery code opens: \(lockedOut.joined(separator: ", ")). Enrol a key and set their policy.") }
        print("Copies of the key store made before now still hold the old wraps. If the key was lost or stolen, rotate those secrets.")
        return 0
    case "policy":
        guard o.positional.count == 1, let req = o.requirement else { return fail("usage: frangerctl keys policy PROJECT --require R [--file NAME]...", code: 2) }
        guard let root = Protector.realpath(o.positional[0]) else { return fail("cannot find \(o.positional[0])") }
        let targets = try store.entries().filter { $0.projectPath == root && (o.files.isEmpty || o.files.contains($0.fileName)) }
        guard !targets.isEmpty else { return fail("Franger holds no keys for \(root)" + (o.files.isEmpty ? "" : " (\(o.files.joined(separator: ", ")))")) }
        let (f, yk) = try factor(o, store: store, reason: "change who may open the secrets of \((root as NSString).lastPathComponent)")
        for e in targets {
            let from = e.effectiveRequirement
            _ = try store.setRequirement(req, for: e, factor: f)
            print("  ✓ \(e.fileName): \(from.label) → \(req.label)")
            audit(.factors, project: root, detail: "\(e.fileName): policy \(from.rawValue) → \(req.rawValue)" + approvalNote(o, yk))
        }
        return 0
    case "rewrap":
        let (f, _) = try factor(o, store: store, reason: "update Franger's key wraps")
        printRewrap(try store.rewrapAll(factor: f))
        return 0
    case "rotate-recovery-code":
        let (f, _) = try factor(o, store: store, reason: "replace Franger's recovery code")
        let code = try store.beginRecoveryRotation(factor: f)
        audit(.factors, project: store.directory, detail: "new recovery code added (old one still valid until confirmed)")
        print("""
            New recovery code (write it down and keep it offline):

                \(code)

            Your old code keeps working until you confirm the new one.
            """)
        return confirmRecovery(store, prompt: "Type the new code to confirm: ")
    case "confirm-recovery-code":
        return confirmRecovery(store, prompt: "Recovery code to keep: ", file: o.recoveryCodeFile)
    default:
        return fail("usage:\n" + secretsUsage, code: 2)
    }
}

/// Retires the old recovery code once the new one is typed back (or read from a file).
func confirmRecovery(_ store: KeyStore, prompt: String, file: String? = nil) -> Int32 {
    var typed: String?
    if let file { typed = try? String(contentsOfFile: file, encoding: .utf8) } else {
        var buf = [CChar](repeating: 0, count: 128)
        defer { memset_s(&buf, buf.count, 0, buf.count) }
        if readpassphrase(prompt, &buf, buf.count, RPP_ECHO_ON) != nil { typed = String(cString: buf) }
    }
    guard let typed, !typed.isEmpty else {
        print("Not confirmed. Both codes work for now; finish with: frangerctl keys confirm-recovery-code")
        return 1
    }
    do {
        try store.finishRecoveryRotation(confirming: typed.trimmingCharacters(in: .whitespacesAndNewlines))
        audit(.factors, project: store.directory, detail: "recovery code replaced; old code retired")
        print("Confirmed. The old recovery code no longer works.")
        return 0
    } catch {
        print("That didn't match the new code (\(error)). Both codes still work; try: frangerctl keys confirm-recovery-code")
        return 1
    }
}

func printRewrap(_ r: KeyStore.RewrapReport) {
    if !r.updated.isEmpty { print("Re-wrapped: \(r.updated.joined(separator: ", "))") }
    if !r.needsOtherFactor.isEmpty {
        print("Not updated (their policy needs a factor that wasn't offered, e.g. your other YubiKey): \(r.needsOtherFactor.joined(separator: ", "))")
        print("Insert that key and run: frangerctl keys rewrap")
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
    let enrolledKeys = try store.recipients().contains { $0.kind == .fido2 }
    for f in plan.files where f.keySource != .franger && Requirement.looksLikeProduction(f.relativePath) && !(o.requirement?.needsYubiKey ?? false) {
        print("  ! \(f.relativePath) looks like production: consider --require " + (enrolledKeys ? "touch-id-and-yubikey" : "yubikey (enrol one first: frangerctl keys enroll-yubikey NAME)"))
    }
    print("  New keys will require: \((o.requirement ?? .touchID).label)")
    guard o.flags.contains("--apply") else {
        print("\nPreview only — nothing was changed. Add --apply to encrypt.")
        return 0
    }
    let requirement = o.requirement ?? .touchID
    let (f, yk) = try factor(o, store: store, reason: "protect the env files in \((plan.projectPath as NSString).lastPathComponent)")
    let results = try Protector.apply(plan, store: store, factor: f, removeKeysFiles: o.flags.contains("--remove-keys-file"),
                                      requirement: requirement)
    audit(.protect, project: plan.projectPath,
          detail: results.map { "\($0.relativePath): \($0.encryptedKeys.count) value(s) encrypted" }.joined(separator: "; ")
              + " · new keys require \(requirement.rawValue)" + approvalNote(o, yk))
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
    var yk: YubiKeyFactor?
    do {
        let (f, ykFactor) = try factor(o, store: store, reason: "run \(name) with the secrets of \((project as NSString).abbreviatingWithTildeInPath)")
        yk = ykFactor
        prepared = try Launcher.prepare(project: project, files: o.files.isEmpty ? nil : o.files, store: store, factor: f)
    } catch {
        audit(.refused, project: resolved, detail: "\(name): \(error)")
        throw error
    }
    audit(.run, project: resolved, detail: "\(name) · \(prepared.injected.count) variable(s), \(prepared.decrypted) decrypted"
          + approvalNote(o, yk))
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
