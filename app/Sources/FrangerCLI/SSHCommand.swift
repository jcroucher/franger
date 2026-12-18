import Foundation
import FrangerCore

let sshUsage = """
  frangerctl ssh [--home DIR] [--check-all-agents]   SSH keys, agents and settings (read-only)
  frangerctl ssh fixes [--home DIR]                  list the guided fixes available now
  frangerctl ssh fix N [--home DIR] [--lifetime SECONDS] [--yes]   preview, then apply fix N and verify it
  frangerctl ssh log                                 the record of SSH fixes
  frangerctl ssh changes [--accept]                  changes to ~/.ssh since the accepted state (--accept: accept them)
  frangerctl ssh rotations                           key replacements and what's left to do (the wizard is in the app)
"""

/// frangerctl ssh: the SSH inventory (docs/ssh/plan.md, phase 1). Prints public facts only: fingerprints, file
/// modes, agent key counts and settings. Never reads a passphrase or a private key's secret part.
/// --check-all-agents also asks agents that may show a prompt (1Password asks to be unlocked).
/// Exit: 0 nothing to fix, 1 findings of medium or above.
func runSSHCommand(_ args: [String]) -> Int32 {
    var home = CredentialInventory.defaultHome
    if let i = args.firstIndex(of: "--home"), i + 1 < args.count { home = args[i + 1] }
    switch args.first {
    case "fixes": return runSSHFixes(home: home, apply: nil, args: args)
    case "fix":
        guard args.count > 1, let n = Int(args[1]) else { print("usage:\n" + sshUsage); return 2 }
        return runSSHFixes(home: home, apply: n, args: args)
    case "changes":
        let report = SSHInventory.scan(home: home)
        let store = SSHWatch.Store()
        if args.contains("--accept") { store.accept(report, home: home); print("Accepted the SSH folder as it is now."); return 0 }
        let (changes, since) = store.compare(report, home: home)
        if changes.isEmpty { print("No changes since \(since.formatted(date: .abbreviated, time: .shortened))."); return 0 }
        print("Changes since \(since.formatted(date: .abbreviated, time: .shortened)):")
        for c in changes { print("  [\(c.severity.label)] \(c.title) — \(c.displayPath)" + (c.detail.isEmpty ? "" : "\n      \(c.detail)")) }
        print("\nIf you made them: frangerctl ssh changes --accept")
        return changes.contains { $0.severity >= .high } ? 1 : 0
    case "rotations":
        let all = SSHRotation.Store().all()
        if all.isEmpty { print("No key replacements. Start one from a key in the app (Credentials → SSH → Replace This Key)."); return 0 }
        for r in all {
            print("\(CredentialInventory.tildePath(r.oldPath)) → \(CredentialInventory.tildePath(r.newPath)) (\(r.newFingerprint)), started \(r.started.formatted(date: .abbreviated, time: .omitted))"
                  + (r.finished != nil ? " — done" : ""))
            for d in r.destinations { print("    \(d.status.rawValue): \(d.name)" + (d.note.isEmpty ? "" : " — \(d.note)")) }
            print("    old key: " + (r.retiredTo.map { "retired to " + CredentialInventory.tildePath($0) } ?? "still in place"))
        }
        return 0
    case "log":
        let entries = SSHRemediation.AuditLog().entries()
        if entries.isEmpty { print("No SSH fixes recorded.") }
        for e in entries {
            print("\(e.time.formatted(date: .abbreviated, time: .standard))  \(e.status): \(e.action) — \(e.target)\n    \(e.message)")
        }
        return 0
    default: break
    }
    let r = SSHInventory.scan(home: home, agents: args.contains("--check-all-agents") ? .all : .safe)

    print("Keys (\(r.keys.count))")
    if r.keys.isEmpty { print("  none found") }
    for k in r.keys {
        print("  \(k.name) — \(k.algorithm)\(k.bits.map { " \($0)" } ?? "")  \(k.fingerprint ?? "fingerprint unknown (needs the passphrase)")")
        for use in k.applicationUses ?? [] {
            print("      " + use.label + " · " + use.purpose + (use.endpoint.map { " · " + $0 } ?? ""))
        }
        print("      storage: \(k.storage.rawValue)   on disk: \(k.protection.rawValue)")
        for f in k.files {
            let extra = (f.facts.isSymlink ? ", symlink" : "") + (f.facts.hasACL ? ", ACL" : "") + (f.facts.ownerIsMe ? "" : ", NOT YOURS")
            print("      \(f.role.rawValue.lowercased()): \(f.facts.displayPath) (\(f.format), mode \(String(f.facts.mode, radix: 8))\(extra))")
        }
        for a in r.agents {
            let state: String = switch k.agents[a.id] ?? .unknown {
            case .loaded: "loaded (confirmation and expiry unknown)"
            case .notLoaded: "not loaded"
            case .unknown: "unknown"
            }
            print("      \(a.name): \(state)")
        }
        if k.isDefaultIdentity { print("      offered to every server (a default key name, and IdentitiesOnly isn't set)") }
        if !k.hosts.isEmpty { print("      configured for: \(k.hosts.joined(separator: "; "))") }
        for c in k.certificates {
            print("      certificate \(c.keyID): \(c.principals.joined(separator: ", "))"
                  + (c.validBefore.map { ", valid until \($0.formatted(date: .abbreviated, time: .shortened))" } ?? ", valid forever"))
        }
    }
    print("\nAgents (\(r.agents.count))")
    if r.agents.isEmpty { print("  none found") }
    for a in r.agents {
        let state: String = switch a.state {
        case .listed(let n): "\(n) key\(n == 1 ? "" : "s")"
        case .notQueried(let why): why
        case .unavailable(let why): why
        }
        print("  \(a.name) — \(a.displayPath) [\(a.sources.joined(separator: ", "))]: \(state)")
    }
    let c = r.config
    print("\nSettings: \(c.files.isEmpty ? "no config files" : c.files.joined(separator: ", "))")
    print("  agent forwarding: " + (c.forwardAgentAll ? "every host" : c.forwardAgentHosts.isEmpty ? "off" : c.forwardAgentHosts.joined(separator: "; ")))
    print("  IdentitiesOnly for every host: \(c.identitiesOnlyAll ? "yes" : "no")")
    if !c.useKeychain.isEmpty { print("  UseKeychain: \(c.useKeychain.joined(separator: "; "))") }
    if !c.addKeysToAgent.isEmpty { print("  AddKeysToAgent: \(c.addKeysToAgent.joined(separator: "; "))") }
    if !c.connectionSharing.isEmpty { print("  connection sharing: \(c.connectionSharing.joined(separator: "; "))") }
    if c.matchBlocks > 0 { print("  \(c.matchBlocks) Match block(s), not evaluated") }
    for u in c.unresolved { print("  not resolved: \(u)") }
    for p in c.problems + r.problems { print("  note: \(p)") }

    let findings = SSHInventory.findings(from: r) + CredentialInventory.findings(from: CredentialInventory.scan(home: home)).filter { $0.rule == "credentials.ssh-no-passphrase" }
    print("\nFindings (\(findings.count))")
    for f in findings.sorted(by: { $0.severity > $1.severity }) {
        print("  [\(f.severity.label)] \(f.title) — \(f.asset)\n      \(f.evidence)\n      Fix: \(f.recommendation)")
    }
    return findings.contains { $0.severity >= .medium } ? 1 : 0
}

/// Lists the fixes for the current findings, or previews and applies one. Passphrases are read from the terminal
/// without echo (never from arguments or the environment).
func runSSHFixes(home: String, apply: Int?, args: [String]) -> Int32 {
    let report = SSHInventory.scan(home: home)
    let findings = (SSHInventory.findings(from: report)
        + CredentialInventory.findings(from: CredentialInventory.scan(home: home)).filter { $0.rule == "credentials.ssh-no-passphrase" })
        .sorted { ($0.severity, $1.id) > ($1.severity, $0.id) }
    let plans = findings.flatMap { f in SSHRemediation.plans(for: f, report: report, home: home).map { (f, $0) } }
    guard let n = apply else {
        if plans.isEmpty { print("No guided fixes available. (`frangerctl ssh` lists the findings; some can only be fixed by hand.)"); return 0 }
        for (i, (f, p)) in plans.enumerated() { print("\(i + 1). [\(f.severity.label)] \(p.title)\n      \(p.summary)") }
        print("\nRun `frangerctl ssh fix N` to preview and apply one.")
        return 0
    }
    guard n >= 1, n <= plans.count else { print("No fix \(n). Run `frangerctl ssh fixes` to list them."); return 2 }
    let plan = plans[n - 1].1
    print("\(plan.title)\n\n\(plan.summary)\n\nExact change:\n\(plan.change.split(separator: "\n").map { "  " + $0 }.joined(separator: "\n"))\n")
    if let fp = plan.fingerprint { print("Public key \(plan.fingerprintChanges ? "changes" : "stays the same"): \(fp)") }
    for line in plan.impact { print("• " + line.replacingOccurrences(of: "`", with: "")) }
    print("")
    var lifetime: Int?
    if plan.needsLifetime {
        lifetime = args.firstIndex(of: "--lifetime").flatMap { $0 + 1 < args.count ? Int(args[$0 + 1]) : nil } ?? 3600
        print("Time limit: \(lifetime! / 60) minutes (--lifetime SECONDS to change).")
    }
    if !args.contains("--yes") {
        print("Apply? [y/N] ", terminator: "")
        guard readLine()?.lowercased().hasPrefix("y") == true else { print("Nothing changed."); return 1 }
    }
    var secret: [UInt8]?
    if plan.needsNewPassphrase {
        guard let a = readSecret("New passphrase: "), let b = readSecret("Repeat it: ") else { print("A terminal is needed to type the passphrase."); return 2 }
        guard a == b else { print("They don't match. Nothing changed."); return 1 }
        secret = a
    } else if plan.needsPassphrase {
        guard let a = readSecret("The key's passphrase: ") else { print("A terminal is needed to type the passphrase."); return 2 }
        secret = a
    }
    let out = SSHRemediation.run(plan, passphrase: secret, lifetime: lifetime, home: home)
    if var s = secret { for i in s.indices { s[i] = 0 } }
    print("\n\(out.status.rawValue). \(out.message)")
    for c in out.checks { print("  • \(c)") }
    for f in out.followUps { print("Next: \(f.title) (run `frangerctl ssh fixes`)") }
    return out.status == .verified ? 0 : 1
}

/// Reads from the terminal with echo off (readpassphrase, which requires a terminal). Nothing is echoed or kept.
func readSecret(_ prompt: String) -> [UInt8]? {
    var buf = [CChar](repeating: 0, count: 1024)
    defer { for i in buf.indices { buf[i] = 0 } }
    guard readpassphrase(prompt, &buf, buf.count, RPP_REQUIRE_TTY) != nil else { return nil }
    let bytes = buf.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }
    return bytes.isEmpty ? nil : bytes
}
