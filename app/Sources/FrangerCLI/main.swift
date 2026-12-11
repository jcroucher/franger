import Foundation
import FrangerCore

// frangerctl scan [ROOT ...]   read-only scan; prints findings (never secret values)
let args = Array(CommandLine.arguments.dropFirst())
guard args.first == "scan" else {
    print("usage: frangerctl scan [PROJECT_ROOT ...]")
    exit(2)
}
let result = Scanner.run(roots: Array(args.dropFirst()))

print("System audit")
for c in result.auditChecks {
    let mark = ["pass": "✓", "warning": "!", "fail": "✗", "unknown": "?"][c.status.rawValue]!
    print("  \(mark) \(c.title) — \(c.evidence)")
}
print("\nProjects: \(result.projects.count)")
for p in result.projects {
    print("  \(p.name) [\(p.frameworks.joined(separator: ", "))] env files: \(p.envFiles.count)")
    for f in p.envFiles {
        print("     \(f.relativePath)  \(f.kind.rawValue) · \(f.protection.rawValue) · \(f.variableNames.count) vars · mode \(f.permissionString)"
              + (f.trackedInGit == true ? " · TRACKED" : "") + (f.ignoredByGitignore == true ? " · ignored" : ""))
    }
}
print("\nListening on all interfaces: " + result.listeners.filter(\.isAllInterfaces).map { "\($0.command):\($0.port)" }.joined(separator: ", "))
print("Launch items: \(result.launchItems.count)")
print("\nFindings: \(result.findings.count)")
for f in result.findings {
    print("  [\(f.severity.label)] \(f.title) — \(f.asset)\n      \(f.evidence)")
}
