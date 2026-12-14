import Foundation
import FrangerCore

let sshUsage = "  frangerctl ssh [--home DIR] [--check-all-agents]   SSH keys, agents and settings (read-only)"

/// frangerctl ssh: the SSH inventory (docs/ssh/plan.md, phase 1). Prints public facts only: fingerprints, file
/// modes, agent key counts and settings. Never reads a passphrase or a private key's secret part.
/// --check-all-agents also asks agents that may show a prompt (1Password asks to be unlocked).
/// Exit: 0 nothing to fix, 1 findings of medium or above.
func runSSHCommand(_ args: [String]) -> Int32 {
    var home = CredentialInventory.defaultHome
    if let i = args.firstIndex(of: "--home"), i + 1 < args.count { home = args[i + 1] }
    let r = SSHInventory.scan(home: home, agents: args.contains("--check-all-agents") ? .all : .safe)

    print("Keys (\(r.keys.count))")
    if r.keys.isEmpty { print("  none found") }
    for k in r.keys {
        print("  \(k.name) — \(k.algorithm)\(k.bits.map { " \($0)" } ?? "")  \(k.fingerprint ?? "fingerprint unknown (needs the passphrase)")")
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
