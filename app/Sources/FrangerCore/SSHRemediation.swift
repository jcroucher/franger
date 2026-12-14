import CryptoKit
import Darwin
import Foundation

/// Guided SSH fixes, phase 2 of docs/ssh/plan.md. Each fix is a typed action, not a command line:
///
/// 1. `plans(for:report:)` describes it (what changes, the exact command or diff, the impact) and records the
///    target's identity (device, inode, size, time, content hash).
/// 2. `run` checks that identity again and refuses if anything changed, a link appeared, or the owner differs.
/// 3. It acts with native calls, or with Apple's `ssh-keygen`/`ssh-add` on a private terminal (passphrases go to the
///    program's own prompts, never in arguments, the environment or a log).
/// 4. It verifies the result independently and reports verified, partial or failed: never success on exit status
///    alone. Each run is written to a local audit log without secrets.
///
/// Everything runs with the user's own rights. Nothing touches a server.
public enum SSHRemediation {
    public enum Kind: Sendable, Hashable {
        case restrictMode(path: String, mode: Int, isDirectory: Bool)
        case addPassphrase(path: String)
        case unload(agentSocket: String, agentName: String, blob: [UInt8], keyName: String)
        case reload(agentSocket: String, agentName: String, keyPath: String, blob: [UInt8], encrypted: Bool)
        case setConfig(path: String, line: Int, keyword: String, from: String, to: String)
        /// Adds a block at the top of the settings file (first value wins, so it takes effect), creating the file if needed.
        case insertConfig(path: String, text: String)
    }

    /// What a file looked like when the plan was made.
    public struct Snapshot: Sendable, Hashable {
        let device: Int32
        let inode: UInt64
        let size: Int64
        let modified: Int
        let digest: String?   // SHA-256 of the content (files only)
    }

    public struct Plan: Identifiable, Sendable, Hashable {
        public let id = UUID()
        public let kind: Kind
        public let title: String
        public let summary: String
        public let change: String        // exact command or diff
        public let impact: [String]
        public let fingerprint: String?
        public let fingerprintChanges: Bool
        public let needsPassphrase: Bool
        public let needsNewPassphrase: Bool
        public let needsLifetime: Bool
        public let target: String        // display path or key name
        let snapshot: Snapshot?
    }

    public enum Status: String, Sendable { case verified = "Fixed and verified", partial = "Partly done", failed = "Not changed", unknown = "Unknown" }

    public struct Outcome: Sendable {
        public let status: Status
        public let message: String
        public let checks: [String]
        public let followUps: [Plan]
    }

    public static let lifetimes: [(String, Int)] = [("15 minutes", 900), ("1 hour", 3600), ("4 hours", 14_400), ("8 hours", 28_800)]
    public static let minimumPassphraseLength = 10

    // MARK: Plans

    /// The fixes Franger can do for a finding. Empty means it can only advise (rotation, renewal, removing an ACL).
    public static func plans(for finding: Finding, report: SSHInventory.Report, home: String = CredentialInventory.defaultHome) -> [Plan] {
        switch finding.rule {
        case "credentials.ssh-no-passphrase":
            return finding.path.flatMap { addPassphrasePlan(path: $0, report: report, home: home) }.map { [$0] } ?? []
        case "ssh.key-permissions", "ssh.config-permissions":
            return finding.path.flatMap { modePlan(path: $0, mode: 0o600, isDirectory: false, home: home) }.map { [$0] } ?? []
        case "ssh.dir-permissions":
            return finding.path.flatMap { modePlan(path: $0, mode: 0o700, isDirectory: true, home: home) }.map { [$0] } ?? []
        case "ssh.forward-agent-all":
            // OpenSSH uses the first value, so only the first every-host line decides.
            return report.configLines.first { $0.keyword == "forwardagent" && $0.appliesToEveryHost }
                .flatMap { configPlan($0, to: "no", home: home) }.map { [$0] } ?? []
        case "ssh.forward-agent-hosts":
            return report.configLines.filter { $0.keyword == "forwardagent" && !$0.appliesToEveryHost && SSHInventory.isOn([$0.value]) != false }
                .compactMap { configPlan($0, to: "no", home: home) }
        case "ssh.use-keychain":
            return report.configLines.filter { $0.keyword == "usekeychain" && SSHInventory.isOn([$0.value]) == true }
                .compactMap { configPlan($0, to: "no", home: home) }
        case "ssh.agent-constraints-unknown":
            guard let agent = report.agents.first(where: { $0.displayPath == finding.asset }) else { return [] }
            return report.keys.filter { $0.agents[agent.id] == .loaded }.flatMap { agentPlans(for: $0, agent: agent, home: home) }
        default:
            return []
        }
    }

    /// Unload, and (for keys with a file) reload with a time limit, for one key in one agent.
    public static func agentPlans(for key: SSHInventory.Key, agent: SSHInventory.Agent, home: String = CredentialInventory.defaultHome) -> [Plan] {
        // Franger's own agent is managed in Franger (its policies), and refuses removal requests by design.
        guard key.agents[agent.id] == .loaded, agent.kind != .franger, let fp = key.fingerprint, let blob = key.publicBlob else { return [] }
        var plans = [Plan(kind: .unload(agentSocket: agent.socketPath, agentName: agent.name, blob: blob, keyName: key.name),
                          title: "Remove \(key.name) from \(agent.name)",
                          summary: "Asks \(agent.name) to forget this key. The key file, if any, stays as it is.",
                          change: "Agent request: remove identity \(fp)\n(equivalent to: ssh-add -d <key>, against \(agent.displayPath))",
                          impact: ["Programs using this agent can no longer sign with the key until it's added again.",
                                   "Connections already open stay open. Other agents aren't affected."],
                          fingerprint: fp, fingerprintChanges: false, needsPassphrase: false, needsNewPassphrase: false, needsLifetime: false,
                          target: key.name, snapshot: nil)]
        if agent.kind != .secretive, agent.kind != .onePassword, let file = key.privateFiles.first, key.storage == .softwareFile,
           let snap = snapshot(file.facts.path, isDirectory: false) {
            plans.append(Plan(kind: .reload(agentSocket: agent.socketPath, agentName: agent.name, keyPath: file.facts.path, blob: blob,
                                            encrypted: file.protection == .encrypted),
                              title: "Reload \(key.name) with a time limit",
                              summary: "Removes the key from \(agent.name) and adds it back so the agent forgets it after the time you choose.",
                              change: "Agent request: remove identity \(fp)\n/usr/bin/ssh-add -t <seconds> \(file.facts.displayPath)",
                              impact: ["After the time limit, the key needs adding again (ssh does this if AddKeysToAgent is on).",
                                       "Confirmation on each use (ssh-add -c) isn't offered: macOS has no confirmation helper, so every signature would fail.",
                                       "The agent doesn't report a key's time limit, so Franger can check the key is loaded but not its limit."],
                              fingerprint: fp, fingerprintChanges: false, needsPassphrase: file.protection == .encrypted, needsNewPassphrase: false,
                              needsLifetime: true, target: file.facts.displayPath, snapshot: snap))
        }
        return plans
    }

    static func addPassphrasePlan(path: String, report: SSHInventory.Report, home: String) -> Plan? {
        guard let key = report.keys.first(where: { $0.privateFiles.contains { $0.facts.path == path } }),
              key.storage == .softwareFile, let file = key.privateFiles.first(where: { $0.facts.path == path }),
              file.protection == .unencrypted, let snap = snapshot(path, isDirectory: false) else { return nil }
        let display = file.facts.displayPath
        var impact = ["Nothing changes on servers: they see the same public key.",
                      "Copies of the key made before now (backups, Time Machine, anything already stolen) still have no passphrase. If the key may have been taken, replace it instead.",
                      "Scripts and tools that use this key without a person present will need the passphrase, or an agent."]
        if key.isLoaded { impact.append("The key is loaded in an agent; it stays usable there until removed. Franger offers that next.") }
        if !key.hosts.isEmpty || key.isDefaultIdentity { impact.append("Used for: " + (key.hostSummary ?? "")) }
        return Plan(kind: .addPassphrase(path: path), title: "Add a passphrase to \((display as NSString).lastPathComponent)",
                    summary: "Encrypts the private key file with a passphrase you choose. Franger works on a copy in the same folder, checks it, then swaps it in, so the original is untouched if anything fails.",
                    change: "/usr/bin/ssh-keygen -p -f <private copy of \(display)>\n(the passphrase is typed into ssh-keygen's own prompts, never into its arguments)",
                    impact: impact, fingerprint: key.fingerprint, fingerprintChanges: false, needsPassphrase: false, needsNewPassphrase: true,
                    needsLifetime: false, target: display, snapshot: snap)
    }

    static func modePlan(path: String, mode: Int, isDirectory: Bool, home: String) -> Plan? {
        guard let f = SSHInventory.facts(path, home: home), !f.isSymlink, let snap = snapshot(path, isDirectory: isDirectory) else { return nil }
        var impact = [isDirectory ? "Only this folder changes; nothing inside it." : "Only this file changes."]
        if f.hasACL { impact.append("It also has an access control list, which this doesn't remove. Check it with `ls -le`.") }
        return Plan(kind: .restrictMode(path: path, mode: mode, isDirectory: isDirectory),
                    title: "Make \((f.displayPath as NSString).lastPathComponent) private",
                    summary: "Changes the permissions from \(String(f.mode, radix: 8)) to \(String(mode, radix: 8)), so only you can \(isDirectory ? "open or change the folder" : "read or change the file").",
                    change: "chmod \(String(mode, radix: 8)) \(SSHInventory.shellQuoted(f.displayPath))\n(done with fchmod on the opened \(isDirectory ? "folder" : "file"), refusing links)",
                    impact: impact, fingerprint: nil, fingerprintChanges: false, needsPassphrase: false, needsNewPassphrase: false,
                    needsLifetime: false, target: f.displayPath, snapshot: snap)
    }

    static func configPlan(_ line: SSHInventory.ConfigLine, to: String, home: String) -> Plan? {
        // Only the user's own files: never /etc/ssh, which needs admin rights and belongs to the system.
        guard line.path.hasPrefix(home + "/"), let f = SSHInventory.facts(line.path, home: home), !f.isSymlink, f.ownerIsMe,
              let snap = snapshot(line.path, isDirectory: false),
              let data = FileManager.default.contents(atPath: line.path) else { return nil }
        let lines = String(decoding: data, as: UTF8.self).components(separatedBy: "\n")
        guard line.line >= 1, line.line <= lines.count else { return nil }
        let old = lines[line.line - 1]
        guard let new = replacedLine(old, keyword: line.keyword, to: to) else { return nil }
        let name = ["forwardagent": "ForwardAgent", "usekeychain": "UseKeychain", "identityfile": "IdentityFile"][line.keyword] ?? line.keyword
        var impact = ["One line changes; comments and everything else stay as they are. The old file is kept in Franger's data folder."]
        switch line.keyword {
        case "forwardagent":
            impact.append("Connections already open keep forwarding until they close. If you rely on forwarding for \(line.scope), turn it back on for just the hosts that need it.")
        case "usekeychain":
            impact.append("ssh will ask for the key's passphrase when it isn't already in an agent. The saved passphrase stays in the Keychain until you remove it.")
        default:
            impact.append("ssh uses the new key for \(line.scope) from the next connection. Make sure the new key has been added there first.")
        }
        return Plan(kind: .setConfig(path: line.path, line: line.line, keyword: line.keyword, from: line.value, to: to),
                    title: "Set \(name) to \(to) for \(line.scope)",
                    summary: "Edits \(line.displayPath), line \(line.line).",
                    change: "--- \(line.displayPath)\n+++ \(line.displayPath)\n@@ line \(line.line) @@\n-\(diffLine(old))\n+\(diffLine(new))",
                    impact: impact, fingerprint: nil, fingerprintChanges: false, needsPassphrase: false, needsNewPassphrase: false,
                    needsLifetime: false, target: "\(line.displayPath):\(line.line)", snapshot: snap)
    }

    /// A settings line for a diff: its indentation kept, the rest made safe to show.
    static func diffLine(_ line: String) -> String {
        let indent = line.prefix { $0 == " " || $0 == "\t" }.replacingOccurrences(of: "\t", with: "    ")
        return indent + SSHInventory.display(String(line.drop { $0 == " " || $0 == "\t" }), limit: 200)
    }

    /// The same line with the value replaced, keeping indentation and the keyword's spelling.
    static func replacedLine(_ line: String, keyword: String, to: String) -> String? {
        let indent = String(line.prefix { $0 == " " || $0 == "\t" })
        let body = line.dropFirst(indent.count)
        guard let (k, _) = SSHInventory.splitDirective(String(body)), k == keyword,
              let end = body.firstIndex(where: { $0 == " " || $0 == "\t" || $0 == "=" }) else { return nil }
        return indent + body[..<end] + " " + to
    }

    // MARK: Run

    public static func run(_ plan: Plan, passphrase: [UInt8]? = nil, lifetime: Int? = nil, home: String = CredentialInventory.defaultHome,
                           environment: [String: String] = SSHInventory.defaultEnvironment,
                           tools: Tools = Tools(), dataDirectory: String = HistoryStore.defaultDirectory,
                           log: AuditLog? = AuditLog()) -> Outcome {
        let outcome: Outcome
        switch plan.kind {
        case .restrictMode(let path, let mode, let isDirectory):
            outcome = restrictMode(path: path, mode: mode, isDirectory: isDirectory, plan: plan, home: home)
        case .addPassphrase(let path):
            outcome = addPassphrase(path: path, passphrase: passphrase ?? [], plan: plan, home: home, environment: environment, tools: tools)
        case .unload(let socket, let name, let blob, _):
            outcome = unload(socket: socket, agentName: name, blob: blob)
        case .reload(let socket, let name, let path, let blob, _):
            outcome = reload(socket: socket, agentName: name, path: path, blob: blob, passphrase: passphrase, lifetime: lifetime ?? 3600,
                             plan: plan, tools: tools)
        case .setConfig(let path, let line, let keyword, let from, let to):
            outcome = setConfig(path: path, line: line, keyword: keyword, from: from, to: to, plan: plan, home: home, dataDirectory: dataDirectory)
        case .insertConfig(let path, let text):
            outcome = insertConfig(path: path, text: text, plan: plan, home: home, dataDirectory: dataDirectory)
        }
        log?.record(plan: plan, outcome: outcome)
        // Franger's own change isn't news: accept just the files it touched into the change-tracking baseline.
        if outcome.status == .verified || outcome.status == .partial, let paths = changedPaths(plan.kind) {
            let store = SSHWatch.Store(directory: dataDirectory)
            if store.load() != nil {
                store.accept(SSHInventory.scan(home: home, environment: [:], systemConfig: nil, agents: .none), home: home, paths: paths)
            }
        }
        return outcome
    }

    static func changedPaths(_ kind: Kind) -> Set<String>? {
        switch kind {
        case .restrictMode(let path, _, _), .addPassphrase(let path), .setConfig(let path, _, _, _, _), .insertConfig(let path, _): [path]
        case .unload, .reload: nil
        }
    }

    /// The trusted binaries (overridable in tests only).
    public struct Tools: Sendable {
        public var sshKeygen = "/usr/bin/ssh-keygen"
        public var sshAdd = "/usr/bin/ssh-add"
        public init() {}
    }

    static func failed(_ message: String, _ checks: [String] = []) -> Outcome { Outcome(status: .failed, message: message, checks: checks, followUps: []) }

    // MARK: Permissions

    static func restrictMode(path: String, mode: Int, isDirectory: Bool, plan: Plan, home: String) -> Outcome {
        let fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | (isDirectory ? O_DIRECTORY : 0))
        guard fd >= 0 else { return failed(errno == ELOOP ? "It's a symbolic link now; Franger doesn't change permissions through links." : "Couldn't open it.") }
        defer { close(fd) }
        var st = stat()
        guard fstat(fd, &st) == 0 else { return failed("Couldn't check it.") }
        if let problem = changed(st, from: plan.snapshot, isDirectory: isDirectory) { return failed(problem) }
        if !isDirectory, st.st_nlink > 1 {
            return failed("The file has \(st.st_nlink) names (hard links); changing it would change them all. Check it yourself.")
        }
        guard fchmod(fd, mode_t(mode)) == 0 else { return failed("macOS refused the change.") }
        guard let after = SSHInventory.facts(path, home: home) else { return Outcome(status: .unknown, message: "Changed, but couldn't check the result.", checks: [], followUps: []) }
        var checks = ["Permissions are now \(String(after.mode, radix: 8))."]
        guard after.mode == mode, after.ownerIsMe, !after.isSymlink else { return failed("The permissions didn't come out as expected.", checks) }
        if after.hasACL {
            checks.append("An access control list is still attached and may give others access.")
            return Outcome(status: .partial, message: "Permissions fixed; an access list remains.", checks: checks, followUps: [])
        }
        checks.append("Owned by you; not a link; no access list.")
        return Outcome(status: .verified, message: "Only you can access it now.", checks: checks, followUps: [])
    }

    // MARK: Passphrase

    static func addPassphrase(path: String, passphrase: [UInt8], plan: Plan, home: String, environment: [String: String], tools: Tools) -> Outcome {
        guard passphrase.count >= minimumPassphraseLength else { return failed("The passphrase must be at least \(minimumPassphraseLength) characters.") }
        guard !passphrase.contains(10), !passphrase.contains(13) else { return failed("The passphrase can't contain a line break.") }
        let dir = (path as NSString).deletingLastPathComponent
        cleanStaleWork(in: dir)

        // 1. The original, as planned.
        guard var original = readChecked(path, snapshot: plan.snapshot) else { return failed("The key changed since Franger looked at it (or it's now a link). Nothing was done; scan again.") }
        defer { wipe(&original) }
        guard let before = SSHInventory.parsePrivate(String(decoding: original, as: UTF8.self)), before.protection == .unencrypted,
              !before.type.hasPrefix("sk-") else { return failed("It isn't an unencrypted private key any more.") }

        // 2. A private copy next to it (same disk, so the final swap is a single rename).
        let work = dir + "/.franger-work-" + UUID().uuidString.prefix(8)
        guard mkdir(work, 0o700) == 0 else { return failed("Couldn't make a working folder next to the key.") }
        let copy = work + "/key"
        defer { _ = wipeAndRemove(copy); rmdir(work) }
        guard writeNew(copy, original, mode: 0o600) else { return failed("Couldn't make a working copy.") }

        // Fingerprint before: from the file, or (PEM keys) from ssh-keygen -y on the unencrypted copy.
        guard let fpBefore = before.publicBlob.map(SSHInventory.fingerprint) ?? publicFingerprint(of: copy, tools: tools) else {
            return failed("Couldn't read the key's public half to compare afterwards.")
        }

        // 3. ssh-keygen -p on the copy, answering its prompts.
        var answered = 0
        let result = PTYProcess.run(tools.sshKeygen, ["-p", "-f", copy], environment: minimalEnvironment(home: home), timeout: 60) { out in
            if out.contains("Enter old passphrase") { return .abort("The key asked for an old passphrase, so it isn't unencrypted.") }
            if out.contains("do not match") { return .abort("ssh-keygen said the passphrases didn't match.") }
            if out.contains("Enter new passphrase") || out.contains("Enter same passphrase again") {
                guard out.hasSuffix(": ") || out.hasSuffix(":") else { return .wait }
                answered += 1
                guard answered <= 2 else { return .abort("ssh-keygen asked more often than expected.") }
                return .send(passphrase + [10])
            }
            if out.lowercased().contains("passphrase") && (out.hasSuffix(": ") || out.hasSuffix("? ")) {
                return .abort("ssh-keygen asked something unexpected.")
            }
            return .wait
        }
        guard result.exitStatus == 0 else {
            let why = result.abortReason ?? (result.timedOut ? "ssh-keygen didn't finish in time." : "ssh-keygen failed: \(redact(result.tail, passphrase))")
            return failed(why + " The original key is unchanged.")
        }

        // 4. Check the copy before using it.
        guard var encrypted = FileManager.default.contents(atPath: copy).map(Array.init),
              let after = SSHInventory.parsePrivate(String(decoding: encrypted, as: UTF8.self)) else {
            return failed("The new copy couldn't be read back. The original key is unchanged.")
        }
        defer { wipe(&encrypted) }
        guard after.protection == .encrypted else { return failed("The new copy isn't encrypted. The original key is unchanged.") }
        guard let blob = after.publicBlob, SSHInventory.fingerprint(blob) == fpBefore else {
            return failed("The new copy holds a different key. The original key is unchanged.")
        }

        // 5. Swap it in, only if the original is still exactly as planned.
        guard readChecked(path, snapshot: plan.snapshot).map({ var d = $0; defer { wipe(&d) }; return true }) == true else {
            return failed("The key changed while Franger was working. The original key is unchanged.")
        }
        guard rename(copy, path) == 0 else { return failed("Couldn't put the encrypted key in place. The original key is unchanged.") }

        // 6. Verify the file in place, independently of what ssh-keygen said.
        var checks: [String] = []
        guard let text = FileManager.default.contents(atPath: path).map({ String(decoding: $0, as: UTF8.self) }),
              let final = SSHInventory.parsePrivate(text), let finalBlob = final.publicBlob else {
            return Outcome(status: .unknown, message: "The key was replaced but couldn't be read back.", checks: [], followUps: [])
        }
        checks.append(final.protection == .encrypted ? "The key file is encrypted (OpenSSH format)." : "The key file is NOT encrypted.")
        checks.append(SSHInventory.fingerprint(finalBlob) == fpBefore ? "Same public key: \(fpBefore)." : "The public key changed.")
        let facts = SSHInventory.facts(path, home: home)
        checks.append("Permissions \(facts.map { String($0.mode, radix: 8) } ?? "?"), owned by you.")
        guard final.protection == .encrypted, SSHInventory.fingerprint(finalBlob) == fpBefore else {
            return Outcome(status: .failed, message: "The result didn't check out.", checks: checks, followUps: [])
        }
        if let pub = SSHInventory.readPublic(path + ".pub", home: home), pub.blob != finalBlob {
            checks.append("The .pub file next to it holds a different key (it was like that before).")
        }

        // 7. Agents: encryption doesn't unload a key.
        let report = SSHInventory.scan(home: home, environment: environment, systemConfig: nil)
        var followUps: [Plan] = []
        if let key = report.keys.first(where: { $0.fingerprint == fpBefore }) {
            for agent in report.agents where key.agents[agent.id] == .loaded {
                checks.append("Still loaded in \(agent.name): usable there without the passphrase until removed.")
                followUps += agentPlans(for: key, agent: agent, home: home).prefix(1)
            }
        }
        checks.append("Copies made before now (backups, snapshots) still have no passphrase.")
        return Outcome(status: .verified, message: "The key now needs its passphrase.", checks: checks, followUps: followUps)
    }

    static func publicFingerprint(of path: String, tools: Tools) -> String? {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: tools.sshKeygen)
        p.arguments = ["-y", "-f", path]
        p.environment = ["PATH": "/usr/bin:/bin", "LC_ALL": "C"]
        let out = Pipe()
        p.standardOutput = out
        p.standardError = FileHandle.nullDevice
        p.standardInput = FileHandle.nullDevice
        guard (try? p.run()) != nil else { return nil }
        let data = out.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        guard p.terminationStatus == 0 else { return nil }
        return SSHInventory.parsePublicLine(String(decoding: data, as: UTF8.self)).map { SSHInventory.fingerprint($0.blob) }
    }

    // MARK: Agents

    static func unload(socket: String, agentName: String, blob: [UInt8]) -> Outcome {
        let fp = SSHInventory.fingerprint(blob)
        if case .failure(let e) = SSHInventory.removeIdentity(socket: socket, blob: blob) {
            return failed("\(agentName): \(e.description)" + (agentName == "Secretive" || agentName == "1Password" ? " Remove it in \(agentName) instead." : ""))
        }
        switch SSHInventory.listIdentities(socket: socket) {
        case .success(let ids):
            if ids.contains(where: { $0.blob == blob }) { return failed("\(agentName) still lists the key.") }
            return Outcome(status: .verified, message: "\(agentName) no longer holds the key.",
                           checks: ["\(agentName) lists \(ids.count) other key\(ids.count == 1 ? "" : "s"); \(fp) isn't among them.",
                                    "Open connections and other agents aren't affected."], followUps: [])
        case .failure(let e):
            return Outcome(status: .unknown, message: "The agent accepted the request but couldn't be checked: \(e.description)", checks: [], followUps: [])
        }
    }

    static func reload(socket: String, agentName: String, path: String, blob: [UInt8], passphrase: [UInt8]?, lifetime: Int,
                       plan: Plan, tools: Tools) -> Outcome {
        guard lifetime > 0, lifetime <= 7 * 86400 else { return failed("Choose a time limit up to a week.") }
        guard readChecked(path, snapshot: plan.snapshot).map({ var d = $0; defer { wipe(&d) }; return true }) == true else {
            return failed("The key file changed since Franger looked at it. Nothing was done; scan again.")
        }
        // ssh-add sends the decrypted key to this socket, so it must be the user's own agent, in a folder nobody else
        // can change (so it can't be swapped after the check), and it must answer. Otherwise: refuse.
        guard let socket = trustedSocket(socket) else {
            return failed("\(agentName)'s socket isn't in a folder only you control, so Franger won't send a key to it.")
        }
        guard case .success(let ids) = SSHInventory.listIdentities(socket: socket) else {
            return failed("\(agentName) didn't answer, so Franger won't send a key to it.")
        }
        var checks: [String] = []
        if ids.contains(where: { $0.blob == blob }) {
            if case .failure(let e) = SSHInventory.removeIdentity(socket: socket, blob: blob) { return failed("\(agentName): \(e.description)") }
            checks.append("Removed from \(agentName).")
        }
        var env = minimalEnvironment(home: (path as NSString).deletingLastPathComponent)
        env["SSH_AUTH_SOCK"] = socket
        var sent = false
        let result = PTYProcess.run(tools.sshAdd, ["-t", String(lifetime), path], environment: env, timeout: 60) { out in
            if out.contains("Bad passphrase") { return .abort("Wrong passphrase.") }
            if out.contains("Enter passphrase for") {
                guard out.hasSuffix(": ") || out.hasSuffix(":") else { return .wait }
                guard let passphrase, !sent else { return .abort(passphrase == nil ? "The key needs its passphrase." : "ssh-add asked again.") }
                sent = true
                return .send(passphrase + [10])
            }
            return .wait
        }
        let loaded: Bool = {
            if case .success(let ids) = SSHInventory.listIdentities(socket: socket) { return ids.contains { $0.blob == blob } }
            return false
        }()
        guard result.exitStatus == 0, loaded else {
            let why = result.abortReason ?? (result.timedOut ? "ssh-add didn't finish in time." : "ssh-add failed: \(redact(result.tail, passphrase ?? []))")
            return Outcome(status: checks.isEmpty ? .failed : .partial,
                           message: why + (checks.isEmpty ? "" : " The key was removed from \(agentName) and is no longer loaded; add it again with ssh-add if you need it."),
                           checks: checks, followUps: [])
        }
        checks.append("\(agentName) lists the key again.")
        checks.append("Time limit requested: \(lifetime / 60) minutes. The agent doesn't report it, so Franger can't confirm it.")
        return Outcome(status: .verified, message: "Loaded with a time limit.", checks: checks, followUps: [])
    }

    /// The socket's real path, if it is a socket owned by this user whose folder is also this user's and not
    /// writable by anyone else. Nil otherwise.
    static func trustedSocket(_ path: String) -> String? {
        let real = SSHInventory.realPath(path)
        var st = stat(), dir = stat()
        guard lstat(real, &st) == 0, st.st_mode & S_IFMT == S_IFSOCK, st.st_uid == getuid(),
              lstat((real as NSString).deletingLastPathComponent, &dir) == 0, dir.st_mode & S_IFMT == S_IFDIR,
              dir.st_uid == getuid(), dir.st_mode & 0o022 == 0 else { return nil }
        return real
    }

    // MARK: Settings

    static func setConfig(path: String, line: Int, keyword: String, from: String, to: String, plan: Plan, home: String,
                          dataDirectory: String) -> Outcome {
        var st = stat()
        guard lstat(path, &st) == 0, st.st_mode & S_IFMT == S_IFREG, st.st_uid == getuid(), st.st_nlink == 1 else {
            return failed("The settings file is now a link, someone else's, or gone. Nothing was changed.")
        }
        guard var data = readChecked(path, snapshot: plan.snapshot) else { return failed("The settings file changed since Franger read it. Nothing was changed; scan again.") }
        defer { wipe(&data) }
        var lines = String(decoding: data, as: UTF8.self).components(separatedBy: "\n")
        guard line >= 1, line <= lines.count, let (k, args) = SSHInventory.splitDirective(lines[line - 1].trimmingCharacters(in: .whitespaces)),
              k == keyword, args.first == from, let new = replacedLine(lines[line - 1], keyword: keyword, to: to) else {
            return failed("Line \(line) isn't what Franger planned to change. Nothing was changed.")
        }
        lines[line - 1] = new
        let updated = Array(lines.joined(separator: "\n").utf8)

        var backup: String?
        if let failure = commitConfig(path: path, mode: Int(st.st_mode & 0o7777), old: data, updated: updated, plan: plan, dataDirectory: dataDirectory, backup: { backup = $0 }) {
            return failure
        }

        // Verify by reading the file again, and by what OpenSSH would now use.
        var checks = backup.map { ["Old settings saved to \(CredentialInventory.tilde($0, home: home))."] } ?? []
        let reread = FileManager.default.contents(atPath: path).map { String(decoding: $0, as: UTF8.self).components(separatedBy: "\n") } ?? []
        guard line <= reread.count, SSHInventory.splitDirective(reread[line - 1].trimmingCharacters(in: .whitespaces))?.1.first == to else {
            return Outcome(status: .unknown, message: "Written, but the line doesn't read back as expected.", checks: checks, followUps: [])
        }
        checks.append("Line \(line) now reads: \(SSHInventory.display(reread[line - 1].trimmingCharacters(in: .whitespaces), limit: 120))")
        let report = SSHInventory.scan(home: home, environment: [:], agents: .none)
        if keyword == "forwardagent", report.config.forwardAgentAll {
            checks.append("Another setting still turns forwarding on for every host.")
            return Outcome(status: .partial, message: "Changed, but forwarding is still on for every host.", checks: checks, followUps: [])
        }
        return Outcome(status: .verified, message: "Setting changed.", checks: checks, followUps: [])
    }

    /// Saves a copy of the old file (settings, not secrets) and swaps in the new one, only if the file is still exactly
    /// as planned. With no old file, the new one is linked into place, which fails if one appeared meanwhile. Nil on success.
    static func commitConfig(path: String, mode: Int, old: [UInt8]?, updated: [UInt8], plan: Plan, dataDirectory: String,
                             backup: (String) -> Void) -> Outcome? {
        if let old {
            let backups = dataDirectory + "/ssh-config-backups"
            try? FileManager.default.createDirectory(atPath: backups, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            let stamp = ISO8601DateFormatter().string(from: Date()).replacingOccurrences(of: ":", with: "-")
            let copy = backups + "/\(stamp)-\(UUID().uuidString.prefix(4))-\((path as NSString).lastPathComponent)"
            guard writeNew(copy, old, mode: 0o600) else { return failed("Couldn't save a copy of the old settings. Nothing was changed.") }
            backup(copy)
        }
        let temp = (path as NSString).deletingLastPathComponent + "/.\((path as NSString).lastPathComponent).franger-\(UUID().uuidString.prefix(8))"
        guard writeNew(temp, updated, mode: mode) else { return failed("Couldn't write the new settings. Nothing was changed.") }
        if old != nil {
            guard readChecked(path, snapshot: plan.snapshot).map({ var d = $0; defer { wipe(&d) }; return true }) == true else {
                unlink(temp)
                return failed("The settings file changed while Franger was working. Nothing was changed.")
            }
            guard rename(temp, path) == 0 else { unlink(temp); return failed("Couldn't replace the settings file. Nothing was changed.") }
        } else {
            defer { unlink(temp) }
            guard link(temp, path) == 0 else { return failed("A settings file appeared while Franger was working. Nothing was changed.") }
        }
        return nil
    }

    static func insertConfig(path: String, text: String, plan: Plan, home: String, dataDirectory: String) -> Outcome {
        var st = stat()
        let exists = lstat(path, &st) == 0
        var old: [UInt8]?
        if exists {
            guard st.st_mode & S_IFMT == S_IFREG, st.st_uid == getuid(), st.st_nlink == 1 else {
                return failed("The settings file is now a link, someone else's, or not a file. Nothing was changed.")
            }
            guard let data = readChecked(path, snapshot: plan.snapshot) else { return failed("The settings file changed since Franger read it. Nothing was changed; scan again.") }
            old = data
        } else if plan.snapshot != nil {
            return failed("The settings file is gone since Franger read it. Nothing was changed; scan again.")
        }
        let updated = Array(text.utf8) + (old ?? [])
        var backup: String?
        let failure = commitConfig(path: path, mode: exists ? Int(st.st_mode & 0o7777) : 0o600, old: old, updated: updated, plan: plan,
                                   dataDirectory: dataDirectory, backup: { backup = $0 })
        if var o = old { wipe(&o) }
        if let failure { return failure }
        var checks = backup.map { ["Old settings saved to \(CredentialInventory.tilde($0, home: home))."] } ?? ["Created \(CredentialInventory.tilde(path, home: home))."]
        guard let now = FileManager.default.contents(atPath: path), now.starts(with: Data(text.utf8)) else {
            return Outcome(status: .unknown, message: "Written, but the file doesn't read back as expected.", checks: checks, followUps: [])
        }
        checks.append("The new block is at the top of \(CredentialInventory.tilde(path, home: home)).")
        return Outcome(status: .verified, message: "Settings added.", checks: checks, followUps: [])
    }

    /// Route the given hosts to an SSH agent at `socket` (Franger's own) through a reviewed block at the top of
    /// ~/.ssh/config. Hosts are ssh_config patterns; nothing that could break out of the line is accepted.
    public static func useAgentPlan(hosts: [String], socket: String, agentName: String, home: String = NSHomeDirectory()) -> Plan? {
        let allowed = CharacterSet.alphanumerics.union(CharacterSet(charactersIn: ".-_*?!:[]@"))
        let hosts = hosts.map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
        guard !hosts.isEmpty, hosts.count <= 32, hosts.allSatisfy({ $0.count <= 255 && $0.unicodeScalars.allSatisfy(allowed.contains) }),
              socket.hasPrefix("/"), !socket.contains(where: { $0 == "\"" || $0 == "\n" || $0 == "%" || $0 == "$" }) else { return nil }
        let path = home + "/.ssh/config"
        var st = stat()
        let exists = lstat(path, &st) == 0
        if exists, st.st_mode & S_IFMT != S_IFREG || st.st_uid != getuid() { return nil }
        let snap = exists ? snapshot(path, isDirectory: false) : nil
        if exists, snap == nil { return nil }
        let shownSocket = socket.hasPrefix(home + "/") ? "~" + socket.dropFirst(home.count) : Substring(socket)
        var text = "# Added by Franger: these hosts use \(agentName). Remove this block to undo.\n"
        text += "Host \(hosts.joined(separator: " "))\n  IdentityAgent \"\(shownSocket)\"\n"
        // Settings that were global before stay global: a "Host *" line ends Franger's block.
        text += "Host *\n# End of Franger's block\n\n"
        return Plan(kind: .insertConfig(path: path, text: text),
                    title: "Use \(agentName) for \(hosts.joined(separator: ", "))",
                    summary: "Adds a block at the top of ~/.ssh/config so ssh asks \(agentName) for keys when connecting to these hosts.",
                    change: text.split(separator: "\n", omittingEmptySubsequences: false).dropLast().map { "+" + $0 }.joined(separator: "\n"),
                    impact: ["Other hosts keep using your current agent.",
                             "For these hosts ssh will only use keys in \(agentName): add the matching public key to each first.",
                             exists ? "A copy of your current settings is kept, so this can be undone." : "There's no ~/.ssh/config yet; Franger creates it (600)."],
                    fingerprint: nil, fingerprintChanges: false, needsPassphrase: false, needsNewPassphrase: false, needsLifetime: false,
                    target: path, snapshot: snap)
    }

    // MARK: Files

    static func snapshot(_ path: String, isDirectory: Bool) -> Snapshot? {
        var st = stat()
        guard lstat(path, &st) == 0, st.st_mode & S_IFMT == (isDirectory ? S_IFDIR : S_IFREG), st.st_uid == getuid() else { return nil }
        var digest: String?
        if !isDirectory {
            guard var data = readNoFollow(path) else { return nil }
            digest = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
            wipe(&data)
        }
        return Snapshot(device: st.st_dev, inode: st.st_ino, size: st.st_size, modified: st.st_mtimespec.tv_sec, digest: digest)
    }

    static func changed(_ st: stat, from snap: Snapshot?, isDirectory: Bool) -> String? {
        guard let snap else { return "Franger has no record of how it looked; scan again." }
        guard st.st_mode & S_IFMT == (isDirectory ? S_IFDIR : S_IFREG) else { return "It's no longer a \(isDirectory ? "folder" : "regular file")." }
        guard st.st_uid == getuid() else { return "It belongs to another user now." }
        guard st.st_dev == snap.device, st.st_ino == snap.inode else { return "It was replaced since Franger looked at it; scan again." }
        return nil
    }

    /// The file's bytes, only if it is still the same file with the same content as in the snapshot, and not a link.
    static func readChecked(_ path: String, snapshot snap: Snapshot?) -> [UInt8]? {
        guard let snap else { return nil }
        var st = stat()
        guard lstat(path, &st) == 0, changed(st, from: snap, isDirectory: false) == nil, st.st_nlink == 1,
              st.st_size == snap.size, st.st_mtimespec.tv_sec == snap.modified, var data = readNoFollow(path) else { return nil }
        guard SHA256.hash(data: data).map({ String(format: "%02x", $0) }).joined() == snap.digest else { wipe(&data); return nil }
        return data
    }

    public static func readNoFollow(_ path: String, limit: Int = 1 << 20) -> [UInt8]? {
        let fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK)
        guard fd >= 0 else { return nil }
        defer { close(fd) }
        var st = stat()
        guard fstat(fd, &st) == 0, st.st_mode & S_IFMT == S_IFREG, st.st_size <= limit else { return nil }
        var out = [UInt8](repeating: 0, count: Int(st.st_size))
        var got = 0
        while got < out.count {
            let total = out.count
            let n = out.withUnsafeMutableBytes { read(fd, $0.baseAddress! + got, total - got) }
            guard n > 0 else { return nil }
            got += n
        }
        return out
    }

    /// Creates a new file (never follows or overwrites anything) with the given mode.
    public static func writeNew(_ path: String, _ bytes: [UInt8], mode: Int) -> Bool {
        let fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, mode_t(0o600))
        guard fd >= 0 else { return false }
        defer { close(fd) }
        var written = 0
        while written < bytes.count {
            let n = bytes.withUnsafeBytes { write(fd, $0.baseAddress! + written, bytes.count - written) }
            guard n > 0 else { unlink(path); return false }
            written += n
        }
        guard fchmod(fd, mode_t(mode)) == 0, fsync(fd) == 0 else { unlink(path); return false }
        return true
    }

    /// Overwrites a working copy with zeros before removing it (best effort: APFS may keep old blocks).
    @discardableResult static func wipeAndRemove(_ path: String) -> Bool {
        var st = stat()
        guard lstat(path, &st) == 0, st.st_mode & S_IFMT == S_IFREG else { return false }
        // Overwrite only a file that is ours and has no other names: zeroing through a hard link would destroy
        // the other file. Otherwise just remove this name.
        let fd = open(path, O_WRONLY | O_NOFOLLOW | O_NONBLOCK)
        if fd >= 0 {
            var fst = stat()
            if fstat(fd, &fst) == 0, fst.st_mode & S_IFMT == S_IFREG, fst.st_nlink == 1, fst.st_uid == getuid(),
               fst.st_dev == st.st_dev, fst.st_ino == st.st_ino {
                let zeros = [UInt8](repeating: 0, count: Int(fst.st_size))
                _ = zeros.withUnsafeBytes { write(fd, $0.baseAddress, zeros.count) }
                fsync(fd)
            }
            close(fd)
        }
        return unlink(path) == 0
    }

    /// Working folders left by an interrupted run (they may hold an unencrypted copy): removed before starting.
    static func cleanStaleWork(in dir: String) {
        guard let names = try? FileManager.default.contentsOfDirectory(atPath: dir) else { return }
        for name in names where name.hasPrefix(".franger-work-") {
            let work = dir + "/" + name
            var st = stat()
            guard lstat(work, &st) == 0, st.st_mode & S_IFMT == S_IFDIR, st.st_uid == getuid() else { continue }
            for child in (try? FileManager.default.contentsOfDirectory(atPath: work)) ?? [] { wipeAndRemove(work + "/" + child) }
            rmdir(work)
        }
    }

    static func wipe(_ bytes: inout [UInt8]) { for i in bytes.indices { bytes[i] = 0 } }

    static func redact(_ text: String, _ secret: [UInt8]) -> String {
        let s = String(decoding: secret, as: UTF8.self)
        return s.isEmpty ? text : text.replacingOccurrences(of: s, with: "•••")
    }

    static func minimalEnvironment(home: String) -> [String: String] {
        ["PATH": "/usr/bin:/bin", "HOME": home, "LC_ALL": "C", "TERM": "dumb"]
    }

    // MARK: Audit

    /// Local record of each fix: when, what, which key or file, the result and the checks. No passphrases, no key
    /// material. JSON lines, mode 600, in Franger's data folder.
    public struct AuditLog: Sendable {
        public let path: String
        public init(path: String = HistoryStore.defaultDirectory + "/ssh-actions.jsonl") { self.path = path }

        public struct Entry: Codable, Sendable {
            public let time: Date
            public let action: String
            public let target: String
            public let fingerprint: String?
            public let status: String
            public let message: String
            public let checks: [String]
        }

        func record(plan: Plan, outcome: Outcome) {
            let entry = Entry(time: Date(), action: plan.title, target: plan.target, fingerprint: plan.fingerprint,
                              status: outcome.status.rawValue, message: outcome.message, checks: outcome.checks)
            let enc = JSONEncoder()
            enc.dateEncodingStrategy = .iso8601
            guard var line = try? enc.encode(entry) else { return }
            line.append(10)
            try? FileManager.default.createDirectory(atPath: (path as NSString).deletingLastPathComponent, withIntermediateDirectories: true,
                                                     attributes: [.posixPermissions: 0o700])
            let fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW, 0o600)
            guard fd >= 0 else { return }
            _ = line.withUnsafeBytes { write(fd, $0.baseAddress, line.count) }
            close(fd)
        }

        public func entries(limit: Int = 200) -> [Entry] {
            guard let data = FileManager.default.contents(atPath: path) else { return [] }
            let dec = JSONDecoder()
            dec.dateDecodingStrategy = .iso8601
            return data.split(separator: 10).suffix(limit).compactMap { try? dec.decode(Entry.self, from: Data($0)) }
        }
    }
}

extension SSHInventory.Key {
    /// The public key blob (needed to talk to agents about this key).
    public var publicBlob: [UInt8]? { blob }

    var hostSummary: String? {
        var parts = hosts
        if isDefaultIdentity { parts.insert("offered to every server", at: 0) }
        return parts.isEmpty ? nil : parts.prefix(4).joined(separator: ", ") + (parts.count > 4 ? ", …" : "")
    }
}
