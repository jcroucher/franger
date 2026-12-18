import Foundation
import FrangerCore

// frangerctl scan [--record] [ROOT ...]   read-only scan; prints findings (never secret values)
//   --record  also save the scan to Franger's history database (FRANGER_DATA_DIR overrides its folder)
var args = Array(CommandLine.arguments.dropFirst())
if let status = runSecretsCommand(args) { exit(status) }
if let status = runMonitorCommand(args) { exit(status) }
if args.first == "credentials" { exit(runCredentialsCommand(Array(args.dropFirst()))) }
if args.first == "ssh" { exit(runSSHCommand(Array(args.dropFirst()))) }
if args.first == "agent" { exit(runAgentCommand(Array(args.dropFirst()))) }
if args.first == "deps" { exit(runDepsCommand(Array(args.dropFirst()))) }
if args.first == "install" { exit(runInstallCommand(Array(args.dropFirst()))) }
if args.first == "check-repo" { exit(runRepoCheckCommand(Array(args.dropFirst()))) }
if args.first == "scan-history" { exit(runHistoryScanCommand(Array(args.dropFirst()))) }
if args.first == "check-actions" { exit(runActionsCommand(Array(args.dropFirst()))) }
if args.first == "check-code" { exit(runCodeCommand(Array(args.dropFirst()))) }
if args.first == "canary" { exit(runCanaryCommand(Array(args.dropFirst()))) }
if args.first == "settings" { exit(runSettingsCommand(Array(args.dropFirst()))) }
if args.first == "report" {
    // frangerctl report   the last seven days from the history database (scans recorded by the app or scan --record)
    do {
        let store = try HistoryStore()
        print(ExposureReport.make(scans: try store.recentScans(limit: 500), findings: try store.openFindings()).text, terminator: "")
        exit(0)
    } catch {
        print("Couldn't read the history: \(error)")
        exit(1)
    }
}
guard args.first == "scan" else {
    print("usage:\n  frangerctl scan [--record] [PROJECT_ROOT ...]\n  frangerctl credentials [--home DIR]\n  frangerctl credentials scrub-history FILE [--yes]\n  frangerctl report\n" + settingsUsage + "\n" + sshUsage + "\n" + agentUsage + "\n" + depsUsage + "\n" + repoCheckUsage + "\n" + actionsUsage + "\n" + codeUsage + "\n" + historyScanUsage + "\n" + canaryUsage + "\n" + installUsage + "\n" + secretsUsage + "\n" + monitorUsage)
    exit(2)
}
args.removeFirst()
let recordHistory = args.contains("--record")
args.removeAll { $0 == "--record" }
let settings = ScanSettings.load()
var result = Scanner.run(roots: args, settings: settings)
var historyNote: String?
if recordHistory {
    do {
        let store = try HistoryStore()
        if let ssh = result.ssh { result.ssh = try store.observingSSH(ssh) }
        let outcome = try store.record(result)
        try store.saveLastScan(result)
        historyNote = outcome.isBaseline ? "History: first scan recorded (baseline)"
            : "History: \(outcome.newFindings) new, \(outcome.resolvedFindings) resolved since the last recorded scan"
    } catch {
        historyNote = "History: not saved (\(error))"
    }
}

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
              + (f.trackedInGit == true ? " · TRACKED" : "") + (f.ignoredByGitignore == true ? " · gitignored" : "")
              + (f.ignored ? " · ignored by your settings" : ""))
    }
}
print("\nListening on all interfaces: " + result.listeners.filter(\.isAllInterfaces).map { "\($0.command):\($0.port)" }.joined(separator: ", "))
print("Launch items: \(result.launchItems.count)")
for s in result.auditSections {
    print("\n\(s.title): " + {
        switch s.coverage {
        case .complete: return s.summary
        case let .partial(gap): return s.summary + "\n  (gap: \(gap))"
        case let .unavailable(why): return "not checked. \(why)"
        }
    }())
    for e in s.entries where !e.flags.isEmpty { print("  ! \(e.title) [\(e.tag)] — \(e.flags.joined(separator: "; "))") }
}
print("\nFindings: \(result.findings.count)")
for f in result.findings {
    print("  [\(f.severity.label)] \(f.title) — \(f.asset)\n      \(f.evidence)")
}
if !result.ignoredFindings.isEmpty || !settings.disabledChecks.isEmpty {
    print("\nNot shown: \(result.ignoredFindings.count) finding(s) your settings ignore"
          + (settings.disabledChecks.isEmpty ? "" : "; checks turned off: " + settings.disabledChecks.map(\.title).sorted().joined(separator: ", "))
          + " (frangerctl settings)")
}
if let historyNote { print("\n" + historyNote) }
