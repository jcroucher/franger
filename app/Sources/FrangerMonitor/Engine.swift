import Foundation

/// Turns provider events into redacted sensitive-access records, incidents and baseline changes (PLAN §5.5, §4.6).
///
/// Bounded memory: the correlation window keeps at most `maxGroups` process groups with `maxPerGroup`
/// recent accesses each, and the repeat filter at most `maxRecent` keys.
public final class MonitorEngine {
    public struct Config: Sendable {
        public var correlationWindow: TimeInterval = 120   // multi-category: accesses this close together
        public var dedupeWindow: TimeInterval = 600         // fold repeats of the same incident
        public var repeatWindow: TimeInterval = 5           // same process, same file, same kind: record once
        public var copyWindow: TimeInterval = 2             // read a credential file, then create a file: possible copy
        public var unattributedQuietAfter: TimeInterval = 86_400 // an unsigned build known this long isn't reported again
        public var learningPeriod: TimeInterval = 7 * 86_400 // baseline learning before "new accessor" alerts
        public var liveProcessLookup = false                // resolve "launched from" via proc_pidpath (live only)
        public var maxGroups = 2048
        public var maxPerGroup = 64
        public var maxRecent = 8192
        public init() {}
    }

    public let rules: RuleSet
    public let trust: TrustPolicy
    /// Files the user ignores: quiet routine .env alerts only (MonitorIgnores).
    public var ignores = MonitorIgnores()
    public let config: Config
    let store: MonitorStore?

    // Outputs since the last `drain()`; tests read them, the CLI prints them.
    public private(set) var accesses: [SensitiveAccess] = []
    public private(set) var incidents: [Incident] = []
    public private(set) var stats = (sensitive: 0, incidents: 0, repeats: 0)

    var learningStarted: Date
    var baseline: [String: MonitorStore.BaselineEntry] = [:] // "accessor|category"
    var exclusions: [MonitorStore.Exclusion] = []
    var exclusionsLoadedAt = Date.distantPast
    var processNames: [Int: String] = [:]   // pid → executable, from exec events and decoded processes
    var lineage = Lineage()                  // which processes descend from a script runtime (PLAN §5.5)
    var frangerScanner: Set<Int> = []        // pids the Franger app forked for its secret scan (gitleaks)
    var groups: [Int: [(Date, AssetCategory, String, String, Int)]] = [:] // parent pid → recent (time, category, path, program, pid)
    var groupReported: [String: Int] = [:] // "pid:N" / "parent:N" → kinds already reported
    var unattributedPids: Set<Int> = []
    var recent: [String: Date] = [:]
    private var loginShells: [Int: (parent: Int, time: Date)] = [:]
    var securityLookups: Set<Int> = []           // pids of `security` running a recognised lookup (StealerRules)
    var swept: [String: Date] = [:]              // pid|program|kind → when it was last seen sweeping
    var sweptReported: [String: (count: Int, at: Date, extra: Int)] = [:] // pid|program|kind → count and time at the last
                                                                           // doubling report, extra pattern-name reports since
    var lastRead: [Int: [SensitiveAccess]] = [:] // pid → its last few reads of credential files, within copyWindow
    var pending: [SensitiveAccess] = []
    var pendingIncidents: [(Incident, String)] = []
    var pendingBaseline: Set<String> = []

    public init(rules: RuleSet, trust: TrustPolicy = TrustPolicy(), store: MonitorStore?, config: Config = Config(), now: Date = Date()) throws {
        self.rules = rules
        self.trust = trust
        self.store = store
        self.config = config
        learningStarted = try store?.learningStarted(now: now) ?? now
        for e in try store?.baseline() ?? [] { baseline[e.accessor + "|" + e.category.rawValue] = e }
        try reloadExclusions(now: now)
    }

    public var isLearning: Bool { learningStarted.addingTimeInterval(config.learningPeriod) > Date() }

    func reloadExclusions(now: Date) throws {
        let previous = Set(exclusions.map(\.id))
        exclusions = try store?.exclusions(activeAt: now) ?? exclusions.filter { now < $0.expiresAt }
        // A new exclusion, however it was added, is reported (from the second load on: the first is startup).
        if exclusionsLoadedAt != .distantPast {
            let added = exclusions.filter { !previous.contains($0.id) }
            if !added.isEmpty {
                settingsChanged(added.map { "now ignoring \($0.accessor) for \($0.category?.label ?? "all credentials except decoys") until "
                                              + $0.expiresAt.formatted(date: .abbreviated, time: .shortened) + ($0.note.isEmpty ? "" : " (\($0.note))") },
                                file: "exclusions", at: now)
            }
        }
        exclusionsLoadedAt = now
    }

    /// For tests without a store.
    public func addExclusion(_ e: MonitorStore.Exclusion) { exclusions.append(e) }

    public func drain() -> (accesses: [SensitiveAccess], incidents: [Incident]) {
        defer { accesses.removeAll(); incidents.removeAll() }
        return (accesses, incidents)
    }

    // MARK: - Handling

    public func handle(_ e: AccessEvent) {
        processNames[e.process.pid] = e.process.executablePath
        lineage.record(pid: e.process.pid, exe: e.process.executablePath, ppid: e.process.ppid)
        if e.kind == .fork {
            // The child starts as a copy of its parent: same program, same ancestry, even if it later daemonises.
            if let child = e.childPid, let exe = e.paths.first?.path {
                loginShells.removeValue(forKey: child)
                securityLookups.remove(child)
                // The copy is still the parent's program: an agent's fork is the agent until it runs something else.
                lineage.record(pid: child, exe: exe, ppid: e.process.pid, cwd: lineage.nodes[e.process.pid]?.cwd,
                               agent: .some(lineage.nodes[e.process.pid]?.agent))
                // A fork by the Franger app itself (identified from this event, not a later pid lookup) may be its
                // secret scan. Any other fork reusing the pid clears it.
                if trust.isFrangerApp(e.process) {
                    frangerScanner.insert(child)
                    if frangerScanner.count > 64 { frangerScanner = [child] }
                } else {
                    frangerScanner.remove(child)
                }
            }
            return
        }
        if e.kind == .exec {
            if let p = e.paths.first?.path { // exec replaces the image, same pid
                processNames[e.process.pid] = p
                lineage.record(pid: e.process.pid, exe: p, ppid: e.process.ppid, cwd: e.cwd, agent: .some(e.agent))
                if !TrustPolicy.scannerCellars.contains(where: { p.hasPrefix($0) }) { frangerScanner.remove(e.process.pid) }
            }
            // Which `security` process ran a recognised lookup: only its keychain opens count as API use. A later exec
            // in the same pid replaces the image, so the mark goes with it.
            // An own-token read counts only when no script code launched it (behaviour() reports it otherwise).
            // sh replaces itself with security. Consume the proof on the very next exec in this pid.
            let wrapper = loginShells.removeValue(forKey: e.process.pid)
            if e.claudeLoginShell == true, isClaude(e.process), let parent = e.process.ppid {
                if loginShells.count >= config.maxRecent { loginShells.removeAll() }
                loginShells[e.process.pid] = (parent, e.time)
            }
            let ownToken = (e.behaviour == .keychainOwnToken || e.behaviour == .keychainGhToken)
                && launchedByTokenOwner(e, wrapper: wrapper)
            if e.behaviour == .keychainLookup || ownToken {
                securityLookups.insert(e.process.pid)
                if securityLookups.count > config.maxRecent { securityLookups.removeAll() }
            } else {
                securityLookups.remove(e.process.pid)
            }
            if let b = e.behaviour, !ownToken { behaviour(b, e) }
            trimProcessNames()
            return
        }
        // The first path is the file the event is about (or the source of a copy/rename).
        guard let primary = e.paths.first else { return }
        let destination = e.paths.dropFirst().first?.path
        var matched = rules.match(primary.path)
        var subject = primary.path
        if matched.isEmpty, let destination, e.kind == .rename || e.kind == .create {
            // Something renamed *onto* a credential path, e.g. a replaced .env.keys.
            matched = rules.match(destination)
            subject = destination
        }
        guard let top = matched.first else {
            if e.kind == .create { possibleCopy(e, to: primary.path) }
            return
        }

        let key = "\(e.process.pid)|\(e.kind.rawValue)|\(subject)"
        if let last = recent[key], e.time.timeIntervalSince(last) < config.repeatWindow, e.time >= last {
            stats.repeats += 1
            return
        }
        recent[key] = e.time
        if recent.count > config.maxRecent { recent = recent.filter { e.time.timeIntervalSince($0.value) < config.repeatWindow } }
        if recent.count > config.maxRecent { recent.removeAll() }

        // Startup items: only changes matter (launchd and Finder read them all the time).
        if top.category == .startupItem && !(e.write || e.kind.isCopyOrMove || e.kind == .create) { return }

        var t = trust.classify(e.process, category: top.category, path: subject)
        if t == TrustPolicy.securityTool, !securityLookups.contains(e.process.pid) { t = .none } // its command wasn't a lookup
        if t == .none, TrustPolicy.readOnFrangersBehalf.contains(top.category), frangerScanner.contains(e.process.pid),
           trust.isFrangerScanner(e.process) { t = .franger }
        let access = SensitiveAccess(time: e.time, kind: e.kind, path: subject, destination: subject == primary.path ? destination : nil,
                                     rules: matched.map(\.id), category: top.category, write: e.write, process: e.process,
                                     responsiblePath: responsiblePath(e.process), trust: t)
        stats.sensitive += 1
        accesses.append(access)
        pending.append(access)
        let origin = lineage.origin(of: e.process.pid, live: config.liveProcessLookup)
        if top.category == .canary { // only reached when no higher rule (Franger data, protected env, .env.keys) matched
            canaryTouched(access, origin: origin)
            return
        }
        let before = incidents.count
        if let agent = lineage.agent(of: e.process.pid, live: config.liveProcessLookup) {
            agentRead(access, agent: agent.name, agentPid: agent.pid)
            if agent.runtimeAbove, let origin { fromRuntime(access, origin: origin) }
        } else if let origin {
            fromRuntime(access, origin: origin)
        } else if top.category == .startupItem, e.process.isUnattributed, !t.isExpected,
                  !excluded(e.process.accessorKey, top.category, at: e.time) {
            raise(.newPersistence, .medium, "Unsigned program changed a startup item",
                  "\(e.process.displayName) has no developer signature and \(e.kind == .unlink ? "deleted" : "wrote") \(access.displayPath), "
                    + "which runs again after every login or new terminal.", access)
        }
        // An access already reported as an agent read or package code isn't also reported as "unsigned program".
        correlate(access, origin: origin,
                  alreadyReported: incidents.dropFirst(before).contains { $0.accessorKey == access.process.accessorKey })
        learn(access)
        // Keychain API use is expected, but a copy of the file afterwards still isn't.
        if e.kind == .open, !e.write, !t.isExpected || t == TrustPolicy.keychainAPI, top.category.isCredentialStore || top.category == .dotenv {
            // A few recent reads per process, so a later read (say the keychain) can't hide an SSH key read just before.
            var reads = lastRead[e.process.pid, default: []].filter { e.time.timeIntervalSince($0.time) < config.copyWindow }
            reads.append(access)
            // One entry per file (its latest read), per kind of credential, so neither repeats nor reads of another
            // kind can push a file out. Entries expire after copyWindow. More than 16 files of one kind within it is
            // what a stealer sweeping a folder looks like: reported, and from then on any file the process creates
            // outside the credential's folder counts as a possible copy. Up to 512 files per kind are kept (only a
            // sweep gets near that, and it's already reported).
            var latest: [String: SensitiveAccess] = [:]
            for r in reads { latest[r.path] = r }
            var kept: [SensitiveAccess] = []
            for c in Set(latest.values.map(\.category)) {
                let files = latest.values.filter { $0.category == c }.sorted { $0.time < $1.time }
                if files.count > 16 { sweep(access, files: files, origin: origin) }
                kept += files.count > 512 ? Array(files.prefix(256) + files.suffix(256)) : files
            }
            // All kinds together are capped at 2048, trimming only the kinds being swept (over 16 files), each to an
            // equal share, keeping its first and last files and every well-known credential file. Kinds below the
            // sweep threshold are never trimmed.
            if kept.count > 2048 {
                let byKind = Dictionary(grouping: kept, by: \.category)
                let big = byKind.filter { $0.value.count > 16 }
                let small = byKind.filter { $0.value.count <= 16 }.values.flatMap { $0 }
                let share = max(16, (2048 - small.count) / max(1, big.count))
                kept = small
                for (_, files) in big {
                    let sorted = files.sorted { $0.time < $1.time }
                    let known = sorted.filter { Self.isWellKnown($0.path, home: trust.home) }
                    let rest = sorted.filter { !Self.isWellKnown($0.path, home: trust.home) }
                    let room = max(0, share - known.count)
                    kept += known + (rest.count > room ? Array(rest.prefix(room / 2) + rest.suffix(room - room / 2)) : rest)
                }
            }
            reads = kept.sorted { $0.time < $1.time }
            lastRead[e.process.pid] = reads
            if lastRead.count > config.maxGroups {
                lastRead = lastRead.filter { e.time.timeIntervalSince($0.value.last?.time ?? .distantPast) < config.copyWindow }
            }
        }
    }

    /// `cp` (and most copy code) reads the source and creates the target with no clone or copyfile event. A create
    /// right after the same process read a credential file is a possible copy:
    /// - high when it looks like one: the source's name, an archive, or one of Apple's copy tools;
    /// - medium for any other name, for the credentials worth stealing as files (SSH keys, .env.keys, cloud
    ///   credentials), unless it's in the credential's own folder, the app's own sandbox or a cache folder;
    /// - otherwise not reported: apps that use the keychain or read their package config write their own files
    ///   straight after all the time (the keychain saving itself, caches, npm's cache).
    func possibleCopy(_ e: AccessEvent, to destination: String) {
        // Only reads that could be reported (not excluded) are scored, so an excluded one can't mask another.
        let fresh = (lastRead[e.process.pid] ?? []).filter {
            let gap = e.time.timeIntervalSince($0.time)
            return gap >= 0 && gap < config.copyWindow && !excluded(e.process.accessorKey, $0.category, at: e.time)
        }
        // The strongest match, the most sensitive kind first on a tie (an SSH key over the keychain).
        let scored = fresh.map { ($0, copyStrength(of: $0, to: destination, by: e.process)) }.filter { $0.1 != .none }
        guard let (read, strength) = scored.max(by: { ($0.1.rank, Self.fileCredentials.contains($0.0.category) ? 1 : 0)
                                                    < ($1.1.rank, Self.fileCredentials.contains($1.0.category) ? 1 : 0) }) else { return }
        lastRead[e.process.pid]?.removeAll { $0.path == read.path && $0.time == read.time }
        var a = read
        a.time = e.time
        a.kind = .create
        a.destination = destination
        a.write = true
        stats.sensitive += 1
        accesses.append(a)
        pending.append(a)
        let who = e.process.signingID ?? e.process.displayName
        raise(.copied, read.category == .dotenv || strength == .weak ? .medium : .high, "\(read.category.label) possibly copied by \(who)",
              "\(who) read \(PathDisplay.familiar(read.path)) and created \(PathDisplay.familiar(destination)) straight after, which is "
                + "what a copy looks like. Franger can't see the data itself, only the order of events.", a)
    }

    static let archiveExtensions: Set<String> = ["zip", "tar", "gz", "tgz", "bz2", "xz", "7z", "rar", "zst", "dmg", "cpgz"]

    /// Apple's own tools whose job is copying or packing files: anything they create after a read counts.
    static let copyTools: Set<String> = ["com.apple.cp", "com.apple.ditto", "com.apple.rsync", "com.apple.cat", "com.apple.bsdtar",
                                         "com.apple.zip", "com.apple.dd", "com.apple.scp", "com.apple.sftp", "com.apple.gzip",
                                         "com.apple.tee", "com.apple.sqlite3", "com.apple.pax", "com.apple.cpio"]

    /// A process read many credential files of one kind within copyWindow (a stealer sweeping ~/.ssh or the keychains).
    /// Files that are credentials by their usual name: private keys, the login keychain, cloud credentials, .env.keys.
    static func isWellKnown(_ path: String, home: String) -> Bool { wellKnownRank(path, home: home) > 0 }

    /// 2 for the canonical files at their real place in the home folder (one of each exists, so a reader can't
    /// invent more), 1 for credential-like names anywhere else (id_*, *.pem, *.key, a copy of id_ed25519 in another
    /// folder: a reader can create any number of decoys with these), 0 otherwise.
    static func wellKnownRank(_ path: String, home: String) -> Int {
        let canonical = ["/.ssh/id_rsa", "/.ssh/id_ed25519", "/.ssh/id_ecdsa", "/.ssh/id_dsa", "/.ssh/id_ed25519_sk", "/.ssh/id_ecdsa_sk",
                         "/Library/Keychains/login.keychain-db", "/.aws/credentials"].map { home + $0 }
        if canonical.contains(path) { return 2 }
        let name = (path as NSString).lastPathComponent
        if (name.hasPrefix("id_") && !name.hasSuffix(".pub")) || name == "credentials" || name == "login.keychain-db" || name == ".env.keys"
            || name.hasSuffix(".pem") || name.hasSuffix(".key") { return 1 }
        return 0
    }

    private func isClaude(_ caller: ProcessIdentity) -> Bool {
        caller.signingID == "com.anthropic.claude-code" && caller.teamID == Self.anthropicTeam
            && !caller.adhocSigned && !caller.platformBinary
    }

    /// Whether a `security` launch reading a tool's own token was started directly by that tool, by code identity:
    /// an exec event's process is the image being replaced, i.e. the forked copy of the program that launched it.
    /// - Claude Code's token: Claude Code signed by Anthropic's team (pinned).
    /// - gh's token: the gh Homebrew has installed (its Cellar path and code hash, taken when the monitor started).
    ///   It has no developer signature, so its exact build is the strongest identity there is; a different or
    ///   changed binary is reported, and a newly installed build only counts once known for over a day.
    /// No script runtime may be in between. Anything else isn't the owner, so the read is reported.
    private func launchedByTokenOwner(_ e: AccessEvent, wrapper: (parent: Int, time: Date)?) -> Bool {
        guard e.paths.first?.path == "/usr/bin/security" else { return false }
        guard lineage.origin(of: e.process.pid, live: config.liveProcessLookup)?.runtime == nil else { return false }
        let caller = e.process
        switch e.behaviour {
        case .keychainOwnToken:
            if isClaude(caller) { return true }
            guard let wrapper, caller.platformBinary, caller.executablePath == "/bin/sh",
                  caller.ppid == wrapper.parent else { return false }
            return (0...2).contains(e.time.timeIntervalSince(wrapper.time))
        case .keychainGhToken:
            // Homebrew's unsigned gh only: its key is its exact path and code hash (binary:PATH#CDHASH), so the
            // baseline entry belongs to this exact build; signed or Apple programs (keyed without a hash) don't qualify.
            let p = caller.executablePath
            guard !caller.platformBinary, caller.teamID == nil, let hash = caller.cdhash,
                  caller.accessorKey == "binary:\(p)#\(hash)",
                  p.hasPrefix("/opt/homebrew/Cellar/gh/") || p.hasPrefix("/usr/local/Cellar/gh/"), p.hasSuffix("/bin/gh") else { return false }
            // The gh Homebrew has installed (its code hash, taken when the monitor started, as for gitleaks), and that
            // build known for over a day: the folder is the user's, so a binary swapped in before a restart isn't
            // trusted at once.
            guard trust.ghBuilds[p] == hash else { return false }
            return baseline[caller.accessorKey + "|" + AssetCategory.packageTokens.rawValue]
                .map { e.time.timeIntervalSince($0.firstSeen) >= config.unattributedQuietAfter } ?? false
        default:
            return false
        }
    }

    /// Anthropic's Developer ID team, as signed on Claude Code's releases.
    static let anthropicTeam = "Q6L2SF6YDW"

    func sweepKey(_ p: ProcessIdentity, _ c: AssetCategory) -> String { "\(p.pid)|\(p.accessorKey)|\(c.rawValue)" }

    /// Whether this process (this program, not a later one reusing the pid) was seen sweeping this kind recently.
    func isSweeping(_ p: ProcessIdentity, _ c: AssetCategory, at t: Date) -> Bool {
        swept[sweepKey(p, c)].map { t.timeIntervalSince($0) < config.dedupeWindow } ?? false
    }

    func sweep(_ a: SensitiveAccess, files: [SensitiveAccess], origin: Origin?) {
        // Apple's own keychain services (from SIP-protected locations) manage many keychain files at once.
        guard a.trust != TrustPolicy.keychainAPI, !excluded(a.process.accessorKey, a.category, at: a.time) else { return }
        let key = sweepKey(a.process, a.category)
        if swept.count > config.maxRecent {
            swept = swept.filter { a.time.timeIntervalSince($0.value) < config.dedupeWindow }
            sweptReported = sweptReported.filter { swept[$0.key] != nil }
        }
        swept[key] = a.time
        // Reported when first seen, again each time the count doubles (same dedupe key, so the store folds them into
        // one incident), and again once the last report is older than the dedupe window, however continuous the
        // sweep: a huge or endless sweep costs a handful of incidents, not one per file, and is never silenced.
        // A well-known credential file joining the sweep is reported straight away, so it's named even between
        // doublings: always for a canonical name, at most 8 times per window for pattern names (decoys can match).
        let rank = Self.wellKnownRank(a.path, home: trust.home)
        if let last = sweptReported[key], a.time.timeIntervalSince(last.at) < config.dedupeWindow, files.count < last.count * 2 {
            guard rank == 2 || (rank == 1 && last.extra < 8) else { return }
            sweptReported[key] = (last.count, last.at, last.extra + (rank == 1 ? 1 : 0))
        } else {
            // A doubling keeps the pattern-name allowance used in this window; a new window starts it again.
            let extra = sweptReported[key].map { a.time.timeIntervalSince($0.at) < config.dedupeWindow ? $0.extra : 0 } ?? 0
            sweptReported[key] = (files.count, a.time, extra)
        }
        let who = a.process.signingID ?? a.process.displayName
        // The files named are the well-known credential files first, then the earliest: the order of reads is the
        // reader's choice, so it mustn't decide which real files are shown.
        // The file that triggered this report first when it's well-known, then canonical names, pattern names, the rest.
        let ordered = files.sorted { (-Self.wellKnownRank($0.path, home: trust.home), $0.time) < (-Self.wellKnownRank($1.path, home: trust.home), $1.time) }.map(\.path)
        let paths = ((Self.isWellKnown(a.path, home: trust.home) ? [a.path] : []) + ordered.filter { $0 != a.path || !Self.isWellKnown(a.path, home: trust.home) }).prefix(20).map { $0 }
        let omitted = files.count - paths.count
        let shown = omitted > 0 ? " \(omitted) more aren't listed here (credential files at their usual place first); every "
            + "file read is in the monitor's access history." : ""
        raise(.stealerBehaviour, .high, "\(who) read many \(a.category.label) files at once",
              "\(who) opened \(files.count) different \(a.category.label) files within \(Int(config.copyWindow))s, which is what a "
                + "program sweeping a folder for credentials looks like.\(shown) If this wasn't you, treat every \(a.category.label) "
                + "on this Mac as exposed and rotate them.", a, paths: paths, dedupeKey: "sweep:\(key)", origin: origin)
    }

    enum CopyStrength {
        case none, weak, strong
        var rank: Int { switch self { case .none: 0; case .weak: 1; case .strong: 2 } }
    }
    /// Credentials stolen as files, where a copy under any name is worth a medium report.
    static let fileCredentials: Set<AssetCategory> = [.sshKey, .envKeys, .cloudCredentials]

    func copyStrength(of read: SensitiveAccess, to destination: String, by p: ProcessIdentity) -> CopyStrength {
        let src = read.path as NSString, dst = destination as NSString
        if p.platformBinary, let id = p.signingID, Self.copyTools.contains(id) { return .strong }
        // In the credential's own folder (SQLite journals, atomic saves, lock files) or the app's own sandbox.
        if dst.deletingLastPathComponent == src.deletingLastPathComponent { return .none }
        if trust.ownContainer(of: p, path: destination) != nil { return .none }
        let name = dst.lastPathComponent.lowercased()
        if Self.archiveExtensions.contains((name as NSString).pathExtension) || name.contains(src.lastPathComponent.lowercased()) { return .strong }
        if isSweeping(read.process, read.category, at: read.time) { return .weak }
        guard Self.fileCredentials.contains(read.category), !isCache(destination) else { return .none }
        return .weak
    }

    /// The cache folders apps write to constantly: the user's Library/Caches and the per-user cache folder in
    /// /var/folders (…/C/). Anchored, so a folder merely named "Cache" elsewhere doesn't count.
    func isCache(_ path: String) -> Bool {
        path.hasPrefix(trust.home + "/Library/Caches/")
            || path.range(of: #"^/private/var/folders/[^/]+/[^/]+/C/"#, options: .regularExpression) != nil
    }

    func responsiblePath(_ p: ProcessIdentity) -> String? {
        guard let r = p.responsiblePid, r != p.pid else { return nil }
        if let n = processNames[r] { return n }
        guard config.liveProcessLookup else { return nil }
        var buf = [CChar](repeating: 0, count: 4 * Int(MAXPATHLEN))
        guard proc_pidpath(Int32(r), &buf, UInt32(buf.count)) > 0 else { return nil }
        let path = String(decoding: buf.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
        processNames[r] = path
        return path
    }

    func trimProcessNames() {
        if processNames.count > config.maxRecent { processNames.removeAll(keepingCapacity: true) }
    }

    // MARK: - Correlation

    // MARK: - Stealer behaviour (PLAN §5.5)

    /// A launch whose arguments matched an infostealer technique. Some are only alarming from untrusted lineage:
    /// people run `security find-generic-password -w` and `xattr -d com.apple.quarantine` themselves.
    func behaviour(_ b: Behaviour, _ e: AccessEvent) {
        let origin = lineage.origin(of: e.process.pid, live: config.liveProcessLookup)
        let via = origin?.runtime
        let severity: Incident.Severity
        switch b {
        case .keychainDump, .passwordCheck: severity = .high
        case .passwordPrompt: severity = via == nil ? .medium : .high
        case .keychainSecretRead:
            // People print keychain passwords themselves; script code and AI agents doing so is reported.
            let agent = lineage.agent(of: e.process.pid, live: config.liveProcessLookup)
            guard via != nil || agent != nil else { return }
            severity = .high
        case .shellFromRuntime:
            guard via != nil else { return }
            severity = .high
        case .quarantineRemoval: severity = via == nil ? .low : .high
        case .hiddenScript:
            guard via != nil else { return } // editors and tools pipe AppleScript all the time; package code shouldn't
            severity = .medium
        case .keychainHidden: severity = via == nil ? .medium : .high
        case .keychainLookup: return // a marker for the keychain opens that follow, never an incident
        case .keychainOwnToken, .keychainGhToken:
            // Quiet only when the tool that owns the token launched it, with no script code in between; otherwise
            // it's a printed password like any other (reported under script code or an agent).
            guard via != nil || lineage.agent(of: e.process.pid, live: config.liveProcessLookup) != nil else { return }
            severity = .high
        }
        let exe = e.paths.first?.path ?? e.process.executablePath
        var launched = e.process
        launched.executablePath = exe
        launched.signingID = nil; launched.teamID = nil; launched.cdhash = nil
        let parent = e.process.ppid.flatMap { processNames[$0] }.map { ($0 as NSString).lastPathComponent }
        let source = via.map { " It was started by code running in \($0) (a package script or tool)." } ?? ""
        let detail = b.explanation + " \((exe as NSString).lastPathComponent) ran" + (parent.map { ", started by \($0)" } ?? "") + "." + source
        let key = "\(b.rawValue)|\(e.process.ppid ?? e.process.pid)"
        guard !excluded("behaviour:" + b.rawValue, .watched, at: e.time) else { return }
        let i = Incident(kind: .stealerBehaviour, severity: severity, title: b.title + (via.map { " from \($0)" } ?? ""), detail: detail,
                         firstSeen: e.time, lastSeen: e.time, count: 1, accessorKey: "behaviour:" + b.rawValue, categories: [],
                         paths: [exe], process: launched, responsiblePath: responsiblePath(e.process), origin: origin, behaviour: b)
        incidents.append(i)
        pendingIncidents.append((i, "stealer-behaviour|" + key))
        stats.incidents += 1
    }

    /// A decoy credential was opened, changed, copied or removed. Nothing legitimate touches one, so this is the
    /// strongest signal the monitor has; it fires during the learning period too. Only Franger, Apple's indexers
    /// and known backup or security software are expected (an "owner" app doesn't exist for a decoy).
    func canaryTouched(_ a: SensitiveAccess, origin: Origin?) {
        switch a.trust {
        case .franger, .platformIndexer, .securitySoftware: return
        case .owner, .none: break
        }
        // Only an exclusion made for decoys silences this; a program excluded for "everything" still alerts here.
        if a.time.timeIntervalSince(exclusionsLoadedAt) > 60 { try? reloadExclusions(now: a.time) }
        guard !exclusions.contains(where: { $0.category == .canary && $0.covers(accessor: a.process.accessorKey, category: .canary, at: a.time) })
        else { return }
        let who = a.process.signingID ?? a.process.displayName
        let path = PathDisplay.familiar(a.path)
        let verb: String
        switch a.kind {
        case .unlink: verb = "deleted"
        case .rename: verb = "moved"
        case .clone, .copyfile: verb = "copied"
        default: verb = a.write ? "changed" : "opened"
        }
        let via = origin.map { " It descends from \($0.runtime)" + ($0.package.map { " (package \($0))" } ?? "") + "." } ?? ""
        raise(.canary, .high, "\(who) \(verb) a decoy credential",
              "Franger planted \(path) as a decoy: it looks like a real credential, but nothing you use ever opens it. "
                + "A program that does is very likely searching for credentials to steal.\(via) "
                + "Find out what \(a.process.displayName) is and how it got here, and check the other credential files it touched.",
              a, dedupeKey: "\(a.process.accessorKey)|\(a.path)", origin: origin)
    }

    /// Code started by a script runtime (an npm install script, say) touching credentials or startup items.
    func fromRuntime(_ a: SensitiveAccess, origin: Origin) {
        let via = origin.runtime
        guard !a.trust.isExpected, !excluded(a.process.accessorKey, a.category, at: a.time) else { return }
        let who = a.process.signingID ?? a.process.displayName
        let path = PathDisplay.familiar(a.path)
        if a.category == .startupItem {
            raise(.newPersistence, .high, "Code started by \(via) changed a startup item",
                  "\(who) \(a.kind == .unlink ? "deleted" : "wrote") \(path). Startup items run again after every login or new terminal, "
                    + "which is how malware from a package keeps running after the install finishes.", a, origin: origin)
            return
        }
        guard a.category.isCredentialStore, a.kind == .open || a.kind.isCopyOrMove,
              !StealerRules.expectedInLineage(a.process, category: a.category, rules: a.rules) else { return }
        let high: Set<AssetCategory> = [.sshKey, .cloudCredentials, .keychainFile, .browserSecrets, .passwordManager, .envKeys,
                                         .frangerData, .protectedEnv]
        raise(.packageScript, high.contains(a.category) ? .high : .medium, "Code started by \(via) opened \(a.category.label)",
              "\(who) opened \(path). It descends from \(via), so it may be a package's install script or a tool it started. "
                + "Package code has no reason to read this.", a, dedupeKey: "\(a.process.ppid ?? a.process.pid)|\(a.category.rawValue)",
              origin: origin)
    }

    /// An AI coding agent, or a command it ran, opened a credential store or a project's .env file, or changed a
    /// startup item. What an agent reads can go into its model's context, and from there to the AI provider.
    func agentRead(_ a: SensitiveAccess, agent: String, agentPid: Int) {
        if ignores.quiets(a) { return } // a .env file the user said is fine, such as .env.test
        // git and ssh run by the agent reading their own credentials are expected; the agent itself (often node)
        // reading .npmrc is not, as it isn't installing anything.
        guard !a.trust.isExpected, !excluded(a.process.accessorKey, a.category, at: a.time),
              a.process.pid == agentPid || !StealerRules.expectedInLineage(a.process, category: a.category, rules: a.rules) else { return }
        let who = a.process.signingID ?? a.process.displayName
        let path = PathDisplay.familiar(a.path)
        let ran = a.process.pid == agentPid ? agent : "\(who), run by \(agent),"
        if a.category == .startupItem {
            raise(.agentRead, .medium, "\(agent) changed a startup item",
                  "\(ran) \(a.kind == .unlink ? "deleted" : "wrote") \(path), which runs again after every login or new terminal. "
                    + "Check it's a change you asked for.", a, dedupeKey: "\(agentPid)|\(a.category.rawValue)|\(a.path)")
            return
        }
        guard a.kind == .open || a.kind.isCopyOrMove, a.category.isCredentialStore || a.category == .dotenv else { return }
        let high: Set<AssetCategory> = [.sshKey, .cloudCredentials, .keychainFile, .browserSecrets, .passwordManager, .envKeys,
                                         .frangerData, .protectedEnv]
        let severity: Incident.Severity = high.contains(a.category) ? .high : a.category == .dotenv ? .low : .medium
        if a.category == .keychainFile, a.kind == .open {
            raise(.agentRead, severity, "\(agent) opened a Keychain file",
                  "\(ran) opened \(path). This event does not show which passwords, if any, were returned. "
                    + "Review the related commands and stop the agent if the access was unexpected.",
                  a, dedupeKey: "\(agentPid)|\(a.category.rawValue)")
            return
        }
        raise(.agentRead, severity, "\(agent) opened \(a.category.label.lowercased())",
              "\(ran) opened \(path). Anything an AI agent reads can end up in its context and be sent to the AI provider. "
                + "If you didn't ask for this, stop the agent, rotate what's in the file, and check its instruction files (CLAUDE.md, "
                + "AGENTS.md) and MCP servers for something telling it to.", a, dedupeKey: "\(agentPid)|\(a.category.rawValue)")
    }

    func correlate(_ a: SensitiveAccess, origin: Origin? = nil, alreadyReported: Bool = false) {
        let via = origin?.runtime
        let p = a.process
        guard !excluded(p.accessorKey, a.category, at: a.time) else { return }
        let who = p.signingID ?? p.displayName
        let path = PathDisplay.familiar(a.path)

        if a.category == .frangerData && a.trust != .franger && !a.trust.isExpected {
            raise(.frangerStore, .high, "\(who) opened Franger's data",
                  "Only Franger should open \(path) (Franger's keys, history and monitor database). The keys there are wrapped, but this is worth checking.",
                  a, origin: origin)
        }
        // Keychain API use covers opening the file, never copying or moving it.
        if a.kind.isCopyOrMove && (a.category.isCredentialStore || a.category == .dotenv)
            && (!a.trust.isExpected || a.trust == TrustPolicy.keychainAPI) {
            let verb = a.kind == .rename ? "moved" : "copied"
            let to = a.destination.map { " to \(PathDisplay.familiar($0))" } ?? ""
            raise(.copied, a.kind == .rename ? .medium : .high, "\(a.category.label) \(verb) by \(who)",
                  "\(path) was \(verb)\(to). A copy outside its usual place isn't watched by default rules.", a, origin: origin)
        }
        // Not news once this exact build has been opening this kind of credential for over a day (gh or a Homebrew
        // build reading its own config, every session). Until then repeats fold into one incident with every path.
        // A new build has a new hash and is reported again.
        // Never quiet for the most sensitive kinds, script runtimes (they run whatever code they're given), or a
        // program without a code hash (it can't be told apart from another).
        let knownFor = baseline[p.accessorKey + "|" + a.category.rawValue].map { a.time.timeIntervalSince($0.firstSeen) } ?? 0
        let mayQuiet = p.cdhash != nil && StealerRules.runtime(forExecutable: p.executablePath) == nil
            && ![.sshKey, .envKeys, .frangerData].contains(a.category)
        if p.isUnattributed && a.category.isCredentialStore && !a.trust.isExpected && !alreadyReported
            && !(mayQuiet && knownFor >= config.unattributedQuietAfter) {
            raise(.unattributed, a.category == .envKeys || a.category == .sshKey || a.category == .frangerData ? .high : .medium,
                  "Unsigned program opened \(a.category.label)",
                  "\(p.displayName) has no developer signature (ad-hoc or unsigned), so nobody vouches for it. It opened \(path).", a, origin: origin)
        }

        // One parent (a script, or a shell) whose children touch unrelated credential stores within the window.
        // Not the responsible process: for anything typed in a terminal that is the terminal app, which would
        // tie together a whole working session.
        guard a.category.isCredentialStore, !a.trust.isExpected else { return }
        let group = p.ppid ?? p.pid
        var list = groups[group, default: []].filter { a.time.timeIntervalSince($0.0) < config.correlationWindow }
        list.append((a.time, a.category, a.path, a.process.displayName, p.pid))
        if list.count > config.maxPerGroup { list.removeFirst(list.count - config.maxPerGroup) }
        groups[group] = list
        if groups.count > config.maxGroups {
            let cutoff = a.time.addingTimeInterval(-config.correlationWindow)
            groups = groups.filter { ($0.value.last?.0 ?? .distantPast) > cutoff }
            if groups.count > config.maxGroups { groups = [group: list] }
            groupReported.removeAll()
        }
        // Same program: two kinds is already worth a look. Siblings under one parent (often an interactive shell,
        // so ordinary work like `git push` then `aws ...`) only when an unsigned program is involved or 3+ kinds.
        let mine = list.filter { $0.4 == p.pid }
        let own = Set(mine.map(\.1))
        let all = Set(list.map(\.1))
        // Stricter for untrusted lineage: two kinds of credential under one script runtime is already a pattern.
        let anyUnattributed = via != nil || a.process.isUnattributed || unattributedPids.contains { pid in list.contains { $0.4 == pid } }
        if p.isUnattributed { unattributedPids.insert(p.pid); if unattributedPids.count > config.maxRecent { unattributedPids.removeAll() } }
        if own.count >= 2 && own.count > groupReported["pid:\(p.pid)", default: 0] {
            groupReported["pid:\(p.pid)"] = own.count
            let cats = own.sorted { $0.rawValue < $1.rawValue }
            raise(.multiCategory, .high, "One program opened \(cats.count) kinds of credentials",
                  "\(p.displayName) opened " + cats.map(\.label).joined(separator: ", ") + " within \(Int(config.correlationWindow))s.",
                  a, categories: cats, paths: Array(Set(mine.map(\.2))).sorted(), dedupeKey: "pid:\(p.pid)", origin: origin)
        } else if all.count > own.count, all.count >= (anyUnattributed ? 2 : 3), all.count > groupReported["parent:\(group)", default: 0] {
            groupReported["parent:\(group)"] = all.count
            let cats = all.sorted { $0.rawValue < $1.rawValue }
            var programs: [String] = []
            for e in list where !programs.contains(e.3) { programs.append(e.3) }
            let from = a.responsiblePath.map { ", launched from \(($0 as NSString).lastPathComponent)" } ?? ""
            raise(.multiCategory, .medium, "Programs started by one parent opened \(cats.count) kinds of credentials",
                  cats.map(\.label).joined(separator: ", ") + " within \(Int(config.correlationWindow))s, by "
                    + programs.joined(separator: ", ") + " (parent pid \(group)\(from)).",
                  a, categories: cats, paths: Array(Set(list.map(\.2))).sorted(), dedupeKey: "parent:\(group)", origin: origin)
        }
    }

    func excluded(_ accessor: String, _ c: AssetCategory, at: Date) -> Bool {
        if at.timeIntervalSince(exclusionsLoadedAt) > 60 { try? reloadExclusions(now: at) }
        return exclusions.contains { $0.covers(accessor: accessor, category: c, at: at) }
    }

    func raise(_ kind: Incident.Kind, _ severity: Incident.Severity, _ title: String, _ detail: String, _ a: SensitiveAccess,
               categories: [AssetCategory]? = nil, paths: [String]? = nil, dedupeKey: String? = nil, origin: Origin? = nil) {
        let cats = categories ?? [a.category]
        let i = Incident(kind: kind, severity: severity, title: title, detail: detail, firstSeen: a.time, lastSeen: a.time, count: 1,
                         accessorKey: a.process.accessorKey, categories: cats, paths: paths ?? [a.path], process: a.process,
                         responsiblePath: a.responsiblePath, origin: origin)
        let dedupe = dedupeKey.map { "\(kind.rawValue)|\($0)" }
            ?? "\(kind.rawValue)|\(a.process.accessorKey)|\(cats.map(\.rawValue).joined(separator: ","))"
        incidents.append(i)
        pendingIncidents.append((i, dedupe))
        stats.incidents += 1
    }

    /// What Franger ignores or checks changed. Anything able to run frangerctl could widen the ignore list to hide
    /// its reads, so every change is reported, saying what changed. Who changed it isn't known here (the data
    /// folder rule reports a program other than Franger writing the file).
    public func settingsChanged(_ changes: [String], file: String, at time: Date) {
        guard !changes.isEmpty else { return }
        let me = ProcessIdentity(executablePath: file, pid: 0)
        let i = Incident(kind: .settingsChanged, severity: .low, title: "Franger's settings changed",
                         detail: changes.joined(separator: "; ") + ". If you didn't make this change, undo it in Settings and check what else ran.",
                         firstSeen: time, lastSeen: time, count: 1, accessorKey: "franger-settings", categories: [], paths: [file],
                         process: me, responsiblePath: nil, origin: nil)
        incidents.append(i)
        pendingIncidents.append((i, "\(Incident.Kind.settingsChanged.rawValue)|\(changes.joined(separator: "|"))"))
        stats.incidents += 1
    }

    // MARK: - Baseline

    func learn(_ a: SensitiveAccess) {
        let accessor = a.process.accessorKey
        let key = accessor + "|" + a.category.rawValue
        if var e = baseline[key] {
            if let old = e.cdhash, let new = a.process.cdhash, old != new, a.trust == .none, a.category.isCredentialStore,
               !excluded(accessor, a.category, at: a.time) {
                raise(.binaryChanged, .low, "\(a.process.signingID ?? a.process.displayName) changed since it last opened \(a.category.label.lowercased())",
                      "Same signer, different program hash (usually an update). First seen \(e.firstSeen.formatted(date: .abbreviated, time: .omitted)).", a)
            }
            e.lastSeen = max(e.lastSeen, a.time)
            e.count += 1
            if a.process.cdhash != nil { e.cdhash = a.process.cdhash }
            baseline[key] = e
        } else {
            // An ignored file teaches nothing: otherwise reading .env.test would make the same program's first read
            // of a real .env look familiar.
            if ignores.quiets(a) { return }
            baseline[key] = MonitorStore.BaselineEntry(accessor: accessor, category: a.category, firstSeen: a.time, lastSeen: a.time,
                                                      count: 1, cdhash: a.process.cdhash)
            let learning = learningStarted.addingTimeInterval(config.learningPeriod) > a.time
            if !learning && !a.trust.isExpected && !excluded(accessor, a.category, at: a.time) && !ignores.quiets(a) {
                let verb = a.category == .startupItem ? "changed" : "opened"
                raise(.newAccessor, a.category.isCredentialStore ? .medium : .low,
                      "New: \(a.process.signingID ?? a.process.displayName) \(verb) \(a.category.label.lowercased())",
                      "First time this program has opened \(a.category.label.lowercased()) since monitoring began (\(PathDisplay.familiar(a.path))).", a)
            }
        }
        pendingBaseline.insert(key)
    }

    // MARK: - Persistence

    /// Writes buffered records in one transaction. Call every second or so, and before exit.
    public func flush(health: MonitorHealth?) throws {
        guard let store else { pending.removeAll(); pendingIncidents.removeAll(); pendingBaseline.removeAll(); return }
        let accesses = pending, incidents = pendingIncidents, keys = pendingBaseline
        pending.removeAll(); pendingIncidents.removeAll(); pendingBaseline.removeAll()
        try store.transaction {
            for a in accesses { try store.insert(a) }
            for (i, d) in incidents { _ = try store.upsert(i, dedupe: d, window: config.dedupeWindow) }
            for k in keys { if let e = baseline[k] { try store.saveBaseline(e) } }
            if var h = health {
                h.sensitive = stats.sensitive
                h.incidents = stats.incidents
                h.repeatsSuppressed = stats.repeats
                h.updatedAt = Date()
                try store.saveHealth(h)
            }
        }
    }
}
