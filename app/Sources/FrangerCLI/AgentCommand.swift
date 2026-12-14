import Foundation
import FrangerAgent
import FrangerCore

let agentUsage = """
  frangerctl agent status                     whether Franger's SSH agent is running, and its keys
  frangerctl agent log                        every signing request: key, program, purpose, server, decision
  frangerctl agent use HOST… [--home DIR] [--yes]
                                              preview (and apply) a block in ~/.ssh/config so these hosts use Franger's agent
"""

func runAgentCommand(_ args: [String]) -> Int32 {
    let home = args.firstIndex(of: "--home").flatMap { $0 + 1 < args.count ? args[$0 + 1] : nil } ?? NSHomeDirectory()
    switch args.first {
    case "status":
        let socket = AgentServer.defaultSocketPath
        switch SSHInventory.listIdentities(socket: socket, timeout: 2) {
        case .success(let ids):
            print("Franger's SSH agent is running at \(CredentialInventory.tildePath(socket)), with \(ids.count) key\(ids.count == 1 ? "" : "s").")
            for id in ids { print("  \(SSHInventory.fingerprint(id.blob))  \(SSHInventory.display(id.comment, limit: 80))") }
        case .failure:
            print("Franger's SSH agent isn't running. It runs inside the Franger app once you turn it on (Credentials → SSH).")
        }
        return 0
    case "log":
        let entries = SigningLog().entries()
        if entries.isEmpty { print("No signing requests recorded.") }
        for e in entries {
            print("\(e.time.formatted(date: .abbreviated, time: .standard))  \(e.decision): \(e.client)\(e.clientVerified ? "" : " [unverified]") — \(e.purpose) with \(e.keyComment.isEmpty ? e.key : e.keyComment)"
                  + (e.destination.map { " → server \($0)" } ?? "") + (e.forwarded ? " (forwarded)" : "") + (e.reason.isEmpty ? "" : "\n    \(e.reason)"))
        }
        return 0
    case "use":
        var hosts: [String] = []
        var rest = args.dropFirst().makeIterator()
        while let a = rest.next() {
            if a == "--home" { _ = rest.next() } else if !a.hasPrefix("--") { hosts.append(a) }
        }
        guard let plan = SSHRemediation.useAgentPlan(hosts: hosts, socket: AgentServer.defaultSocketPath, agentName: "Franger's SSH agent", home: home) else {
            print("Give one or more host names or patterns (letters, digits, . - _ * ?), and make sure ~/.ssh/config is a file of yours.")
            return 2
        }
        print("\(plan.title)\n\n\(plan.summary)\n\nExact change (at the top of ~/.ssh/config):\n\(plan.change.split(separator: "\n", omittingEmptySubsequences: false).map { "  " + $0 }.joined(separator: "\n"))\n")
        for line in plan.impact { print("• " + line) }
        if !args.contains("--yes") {
            print("\nApply? [y/N] ", terminator: "")
            guard readLine()?.lowercased().hasPrefix("y") == true else { print("Nothing changed."); return 1 }
        }
        let out = SSHRemediation.run(plan, home: home)
        print("\n\(out.status.rawValue). \(out.message)")
        for c in out.checks { print("  • \(c)") }
        return out.status == .verified ? 0 : 1
    default:
        print("usage:\n" + agentUsage)
        return 2
    }
}
