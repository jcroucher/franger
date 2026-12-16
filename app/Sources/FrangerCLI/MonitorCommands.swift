import Foundation
import FrangerCore
import FrangerMonitor
import FrangerSecrets

// frangerctl monitor --stdin [options]        read eslogger JSON from stdin (pipe from `sudo /usr/bin/eslogger ...`)
// frangerctl monitor --native-stdin [options] read Franger's native client from stdin (pipe from `sudo franger-es stream ...`)
// frangerctl monitor --native [options]       read from Franger's system extension (signed release; no sudo)
// frangerctl monitor replay FILE [options]    the same, from a saved eslogger capture
//     --watch DIR          also watch a folder (repeatable)
//     --sim-home DIR       also apply the home-folder rules to DIR (live check with synthetic files)
//     --learning-hours N   baseline learning before "new accessor" alerts (default 168 = 7 days)
//     --duration SECS      stop after SECS
//     --quiet              print incidents only
//     --exit-with-parent   stop when the program that started it exits (the app uses this)
// frangerctl monitor status                   health, coverage gaps, recent incidents
// frangerctl monitor exclude ACCESSOR [--category C] [--days N] [--note TEXT]
// frangerctl monitor command [--native]       print the pipeline to run (eslogger, or franger-es)
//
// The monitor runs as you. Only eslogger needs sudo; frangerctl refuses to run as root.

let monitorUsage = """
      frangerctl monitor --native | --stdin | --native-stdin | replay FILE [--watch DIR]... [--sim-home DIR] [--learning-hours N] [--duration SECS] [--quiet]
      frangerctl monitor status [--all] | clear | command [--native] | exclude ACCESSOR [--category C] [--days N] [--note TEXT]
      frangerctl monitor respond [INCIDENT_ID] [--export FILE]   incident mode: what to do after an alert
    """

func runMonitorCommand(_ args: [String]) -> Int32? {
    guard args.first == "monitor" else { return nil }
    var a = Array(args.dropFirst())
    do {
        switch a.first {
        case "--stdin": try monitorRun(input: nil, options: Array(a.dropFirst()))
        case "--native-stdin": try monitorRun(input: nil, native: true, options: Array(a.dropFirst()))
        case "--native": try monitorRun(input: nil, native: true, viaExtension: true, options: Array(a.dropFirst()))
        case "replay":
            a.removeFirst()
            guard let file = a.first else { throw CLIError("replay needs a file") }
            try monitorRun(input: file, options: Array(a.dropFirst()))
        case "status": return try monitorStatus(all: a.dropFirst().contains("--all"))
        case "clear":
            let store = try MonitorStore()
            // Where it was run from: the program that started frangerctl, by its real path. Not proof of who asked
            // (anything can start frangerctl), so it's labelled unverified.
            let parent = Int(getppid())
            var buf = [CChar](repeating: 0, count: 4 * Int(MAXPATHLEN))
            let path = proc_pidpath(Int32(parent), &buf, UInt32(buf.count)) > 0
                ? String(decoding: buf.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self) : "an unknown program"
            try store.clearIncidents(by: IncidentResponse.visible("frangerctl, run from \(path) (pid \(parent); not verified)"))
            print("Alerts cleared. They're kept, not deleted: `frangerctl monitor status --all` lists them.")
            return 0
        case "respond": return try monitorRespond(Array(a.dropFirst()))
        case "exclude": return try monitorExclude(Array(a.dropFirst()))
        case "command":
            print(a.dropFirst().first == "--native" ? nativePipeline() : Coverage.command(frangerctl: frangerctlInvocation()))
            return 0
        default:
            print("usage:\n" + monitorUsage)
            return 2
        }
    } catch {
        return fail("\(error)")
    }
}

/// The native-client pipeline. Uses only the root-owned installed copy; if there is none, says how to install the
/// franger-es next to this frangerctl first (never suggests sudo on a file the user can write).
func nativePipeline() -> String {
    let stream = Coverage.nativeCommand(frangerctl: frangerctlInvocation())
    if NativeClientInstall.installed != nil { return stream }
    let me = PathDisplay.canonical(CommandLine.arguments[0])
    let built = (me as NSString).deletingLastPathComponent + "/franger-es"
    let install = FileManager.default.isExecutableFile(atPath: built)
        ? NativeClientInstall.installCommand(from: built)
        : "# build Franger, then: " + NativeClientInstall.installCommand(from: "path/to/franger-es")
    return "# once: install franger-es where only root can change it (use a build you made)\n\(install)\n\(stream)"
}

func frangerctlInvocation() -> String {
    let me = PathDisplay.canonical(CommandLine.arguments[0])
    return me.hasPrefix("/") ? shellQuoted(me) : "frangerctl"
}

struct MonitorOptions {
    var watch: [String] = []
    var simHome: String?
    var learningHours: Double = 168
    var duration: Double?
    var quiet = false
    var exitWithParent = false

    init(_ args: [String]) throws {
        var i = 0
        func value() throws -> String {
            i += 1
            guard i < args.count else { throw CLIError("\(args[i - 1]) needs a value") }
            return args[i]
        }
        while i < args.count {
            switch args[i] {
            case "--watch": watch.append(PathDisplay.canonical(try value()))
            case "--sim-home": simHome = PathDisplay.canonical(try value())
            case "--learning-hours":
                guard let h = Double(try value()), h >= 0 else { throw CLIError("--learning-hours needs a number") }
                learningHours = h
            case "--duration":
                guard let d = Double(try value()), d > 0 else { throw CLIError("--duration needs a number of seconds") }
                duration = d
            case "--quiet": quiet = true
            case "--exit-with-parent": exitWithParent = true
            default: throw CLIError("unknown option \(args[i])")
            }
            i += 1
        }
    }
}

/// The monitor's rules, and the extra paths (watched folders, protected env files, decoys) the extension's
/// pre-filter must also pass on.
func monitorRules(_ o: MonitorOptions) -> (rules: RuleSet, extraPaths: [String]) {
    let protected = KeyStore.heldEntries().map { PathDisplay.canonical($0.projectPath) + "/" + $0.fileName }
    let decoys = monitorDecoys().map(PathDisplay.canonical)
    var rules = RuleSet.defaults(frangerData: PathDisplay.canonical(MonitorStore.defaultDirectory), protectedEnvFiles: protected,
                                 watched: o.watch, canaries: decoys)
    if let sim = o.simHome { rules = rules.merged(with: .defaults(home: sim, frangerData: nil)) }
    return (rules, o.watch + protected + decoys + (o.simHome.map { [$0] } ?? []))
}

/// Decoys to watch: only those still holding exactly what Franger wrote. A damaged list is reported, not read as empty.
func monitorDecoys() -> [String] {
    do {
        _ = try Canaries.loadChecked()
    } catch {
        FileHandle.standardError.write(Data("frangerctl monitor: \(error) Decoys are not being watched.\n".utf8))
        return []
    }
    let intact = Canaries.intactPaths()
    let all = Canaries.load()
    for e in all where !intact.contains(e.path) {
        FileHandle.standardError.write(Data("frangerctl monitor: decoy \(e.path) is missing or changed; not watching it (`frangerctl canary list`).\n".utf8))
    }
    return all.map(\.path).filter { intact.contains($0) }
}

func monitorTrust() -> TrustPolicy {
    var t = TrustPolicy()
    let teams = ContainerTeams()
    t.containerTeam = { teams.team(of: $0) }
    if let exe = Bundle.main.executablePath {
        // Hashes are taken now: a Franger binary replaced while the monitor runs is no longer trusted.
        t.frangerBinaries = TrustPolicy.frangerBinaries(inFolder: (PathDisplay.canonical(exe) as NSString).deletingLastPathComponent)
        t.scannerHashes = TrustPolicy.homebrewScannerHashes()
        t.ghBuilds = TrustPolicy.homebrewGhBuilds()
    }
    return t
}

/// Live (stdin) or replay.
func monitorRun(input: String?, native: Bool = false, viaExtension: Bool = false, options: [String]) throws -> Never {
    let o = try MonitorOptions(options)
    let store = try MonitorStore()
    if input == nil { try MonitorLock.acquire(directory: (store.path as NSString).deletingLastPathComponent) }
    let (rules, extraPaths) = monitorRules(o)
    var config = MonitorEngine.Config()
    config.learningPeriod = o.learningHours * 3600
    config.liveProcessLookup = input == nil // pids in a saved capture belong to processes long gone
    let engine = try MonitorEngine(rules: rules, trust: monitorTrust(), store: store, config: config)

    let fd: Int32
    if viaExtension {
        fd = try ExtensionFeed.connect(home: PathDisplay.canonical(NSHomeDirectory()),
                                       data: PathDisplay.canonical(MonitorStore.defaultDirectory), watch: extraPaths)
    } else if let input {
        fd = open(input, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { throw CLIError("cannot open \(input): \(String(cString: strerror(errno)))") }
    } else {
        fd = STDIN_FILENO
        if isatty(fd) != 0 {
            let example = native ? nativePipeline() : Coverage.command(frangerctl: frangerctlInvocation())
            throw CLIError("pipe \(native ? "franger-es" : "eslogger") into this, e.g.\n  \(example)")
        }
    }
    let provider: EventProvider = native
        ? NativeStreamProvider(fileDescriptor: fd, interest: rules.isInteresting, lock: NSLock())
        : EsloggerProvider(fileDescriptor: fd, interest: rules.isInteresting, lock: NSLock(), label: input == nil ? "eslogger" : "replay")
    let session = MonitorSession(options: o, live: input == nil, store: store, engine: engine, provider: provider)
    FileHandle.standardError.write(Data(("Franger monitor: \(rules.rules.count) rules, data in \(PathDisplay.familiar(MonitorStore.defaultDirectory))"
        + (engine.isLearning ? ", learning the baseline" : "") + ". Values and command lines are never recorded.\n").utf8))
    session.start()
}

/// One lock guards the parser and engine: the reader thread holds it per line, the main thread per flush.
final class MonitorSession: @unchecked Sendable {
    let o: MonitorOptions
    let live: Bool
    let store: MonitorStore
    let engine: MonitorEngine
    let provider: EventProvider
    let lock: NSLock
    let started = Date()
    var lastReport = Date()
    var sources: [DispatchSourceSignal] = []
    var timer: DispatchSourceTimer?
    var parentWatch: DispatchSourceProcess?
    /// Live only: a replay of a saved capture is judged without today's settings.
    var settingsWatch: MonitorSettingsWatch?

    init(options: MonitorOptions, live: Bool, store: MonitorStore, engine: MonitorEngine, provider: EventProvider) {
        o = options
        self.live = live
        self.store = store
        self.engine = engine
        self.provider = provider
        lock = provider.lock!
        if live {
            let w = MonitorSettingsWatch(directory: (store.path as NSString).deletingLastPathComponent)
            let (ignores, changes) = w.start()
            engine.ignores = ignores
            engine.settingsChanged(changes, file: ScanSettings.file(in: w.directory), at: Date())
            settingsWatch = w
        }
    }

    func start() -> Never {
        signal(SIGPIPE, SIG_IGN)
        if o.exitWithParent {
            // Started by the app: if it quits or crashes, stop cleanly instead of running on unseen.
            let parent = getppid()
            let s = DispatchSource.makeProcessSource(identifier: parent, eventMask: .exit, queue: .main)
            s.setEventHandler { self.finish("Franger quit") }
            s.resume()
            parentWatch = s
            if parent == 1 || kill(parent, 0) != 0 { finish("Franger quit") }
        }
        for sig in [SIGINT, SIGTERM, SIGHUP] {
            signal(sig, SIG_IGN)
            let s = DispatchSource.makeSignalSource(signal: sig, queue: .main)
            s.setEventHandler { self.finish("stopped by signal") }
            s.resume()
            sources.append(s)
        }
        let t = DispatchSource.makeTimerSource(queue: .main)
        t.schedule(deadline: .now() + 1, repeating: 1)
        t.setEventHandler { self.tick() }
        t.resume()
        timer = t
        Thread {
            self.provider.run(self.engine.handle)
            DispatchQueue.main.async { self.finish(self.live ? "\(self.provider.name) stream ended" : nil) }
        }.start()
        dispatchMain()
    }

    func emitOutput() { // caller holds the lock
        let (accesses, incidents) = engine.drain()
        if !o.quiet {
            for a in accesses where !a.trust.isExpected { print(describe(a)) }
        }
        for i in incidents { print(describe(i)) }
        fflush(stdout)
    }

    func tick() {
        let update = settingsWatch?.poll() // file reads outside the lock
        lock.lock()
        if let (ignores, changes) = update, let w = settingsWatch {
            engine.ignores = ignores
            engine.settingsChanged(changes, file: ScanSettings.file(in: w.directory), at: Date())
        }
        emitOutput()
        provider.touch()
        do { try engine.flush(health: provider.health) } catch {
            FileHandle.standardError.write(Data("frangerctl: could not save: \(error)\n".utf8))
        }
        // Built under the lock: the engine's counters are the live ones (the provider's health only has them after a flush copy).
        let report = Date().timeIntervalSince(lastReport) >= 10 ? summary(provider.health, engine: engine) : nil
        lock.unlock()
        if let report {
            lastReport = Date()
            FileHandle.standardError.write(Data((report + "\n").utf8))
        }
        if let d = o.duration, Date().timeIntervalSince(started) >= d { finish("duration reached") }
    }

    func finish(_ note: String?) -> Never {
        lock.lock()
        emitOutput()
        if provider.health.lines == 0 && live {
            provider.markEnded(error: "\(provider.name) produced no events (it needs sudo, and the terminal needs Full Disk Access)")
        } else {
            provider.markEnded(error: nil)
        }
        try? engine.flush(health: provider.health)
        try? store.prune()
        let h = provider.health
        FileHandle.standardError.write(Data((summary(h, engine: engine) + (note.map { "\n" + $0 } ?? "") + "\n").utf8))
        exit(h.state == .failed ? 1 : 0)
    }
}

func describe(_ a: SensitiveAccess) -> String {
    let p = a.process
    let who = [p.signingID ?? p.displayName, p.teamID.map { "team \($0)" } ?? (p.platformBinary ? "Apple" : "unsigned/ad-hoc"),
               "pid \(p.pid)"].joined(separator: ", ")
    let from = a.responsiblePath.map { ", launched from \(($0 as NSString).lastPathComponent)" } ?? ""
    let dest = a.destination.map { " → \(PathDisplay.familiar($0))" } ?? ""
    return IncidentResponse.visible("\(time(a.time))  \(a.kind.rawValue)\(a.write ? "(w)" : "")  [\(a.category.rawValue)] \(a.displayPath)\(dest)  ← \(who)\(from)")
}

func describe(_ i: Incident) -> String {
    IncidentResponse.visible("\(time(i.lastSeen))  !! \(i.severity.label.uppercased()): \(i.title) — \(i.detail)")
}

/// The accessor to pass to `monitor exclude`. A name with hidden characters isn't offered for pasting.
func accessorLine(_ key: String) -> String {
    let shown = IncidentResponse.visible(key)
    return shown == key ? "accessor (pass to exclude as is): \(shellQuoted(key))"
        : "accessor: \(shown) (contains hidden characters: not offered for pasting; exclude by incident ID in the app)"
}

func time(_ d: Date) -> String { d.formatted(date: .omitted, time: .standard) }

func summary(_ h: MonitorHealth, engine: MonitorEngine?) -> String {
    var s = String(format: "monitor: %d events (%.0f/s), %d sensitive, %d incidents, dropped %d, parse failures %d",
                   h.lines, h.eventsPerSecond, engine?.stats.sensitive ?? h.sensitive, engine?.stats.incidents ?? h.incidents,
                   h.dropped, h.parseFailures)
    if !h.schemaVersions.isEmpty { s += ", " + h.schemaVersions.joined(separator: "; ") }
    if !h.unknownShape.isEmpty { s += ", unknown shapes " + h.unknownShape.map { "\($0.key)=\($0.value)" }.sorted().joined(separator: " ") }
    if let e = h.lastError { s += "\n  " + e }
    return s
}

func monitorStatus(all: Bool = false) throws -> Int32 {
    guard let store = MonitorStore(readOnlyDirectory: MonitorStore.defaultDirectory) else {
        print("The monitor has never run. Start it from a terminal with Full Disk Access:\n  \(Coverage.command(frangerctl: frangerctlInvocation()))")
        return 0
    }
    let h = try store.health()
    if let h {
        let state = h.isStale() ? "stale (no report since \(h.updatedAt.formatted()))" : h.state.rawValue
        print("State: \(state) · provider \(h.provider) · started \(h.startedAt.formatted())")
        print(summary(h, engine: nil))
    }
    print("\nCoverage")
    for g in Coverage.gaps(h) { print("  \(["·", "!", "✗"][g.level.rawValue]) \(g.text)") }
    let baseline = try store.baseline()
    print("\nBaseline: \(baseline.count) known (program, asset kind) pairs; learning began \(try store.meta("learning_started").flatMap(Double.init).map { Date(timeIntervalSince1970: $0).formatted() } ?? "—")")
    let excl = try store.exclusions()
    if !excl.isEmpty {
        print("Exclusions:")
        for e in excl { print("  " + IncidentResponse.visible("\(e.accessor) \(e.category?.rawValue ?? "all") until \(e.expiresAt.formatted()) — \(e.note)")) }
    }
    let incidents = try store.incidents(limit: 20, includeCleared: all)
    let cleared = try store.clearedAt().map { " (cleared \($0.formatted()); --all shows earlier ones)" } ?? ""
    print("\nIncidents\(all ? "" : cleared): \(incidents.isEmpty ? "none" : "")")
    for i in incidents {
        let p = i.process
        print("  [\(i.severity.label)] \(IncidentResponse.visible(i.title)) ×\(i.count) (last \(i.lastSeen.formatted()))")
        print("      \(IncidentResponse.visible(i.detail))")
        print("      " + IncidentResponse.visible("\(p.executablePath) · \(p.signingID ?? "no signing ID") · \(p.teamID.map { "team \($0)" } ?? (p.platformBinary ? "Apple" : "unsigned/ad-hoc")) · pid \(p.pid)"
              + (i.responsiblePath.map { " · launched from \($0)" } ?? "")) + "\n      " + accessorLine(i.accessorKey))
    }
    return 0
}

func monitorExclude(_ args: [String]) throws -> Int32 {
    guard let accessor = args.first, !accessor.hasPrefix("--") else { throw CLIError("exclude needs an accessor (see `monitor status`)") }
    var category: AssetCategory?
    var days = 30.0
    var note = ""
    var i = 1
    while i < args.count {
        guard i + 1 < args.count else { throw CLIError("\(args[i]) needs a value") }
        switch args[i] {
        case "--category":
            guard let c = AssetCategory(rawValue: args[i + 1]) else {
                throw CLIError("unknown category; one of: \(AssetCategory.allCases.map(\.rawValue).joined(separator: ", "))")
            }
            category = c
        case "--days": guard let d = Double(args[i + 1]) else { throw CLIError("--days needs a number") }; days = d
        case "--note": note = args[i + 1]
        default: throw CLIError("unknown option \(args[i])")
        }
        i += 2
    }
    let store = try MonitorStore()
    try store.addExclusion(accessor: accessor, category: category, days: days, note: note)
    print("Excluded \(accessor) (\(category?.label ?? "all assets")) for \(days.formatted()) days. Accesses are still recorded; only alerts are quiet.")
    return 0
}

/// Incident mode (PLAN §5.6): the action list for one incident and everything related to it.
func monitorRespond(_ args: [String]) throws -> Int32 {
    guard let store = MonitorStore(readOnlyDirectory: MonitorStore.defaultDirectory) else {
        print("The monitor has never run, so there are no incidents.")
        return 0
    }
    let all = try store.incidents(limit: 1000)
    var export: String?
    var id: Int64?
    var i = 0
    while i < args.count {
        if args[i] == "--export", i + 1 < args.count { export = args[i + 1]; i += 2; continue }
        guard let n = Int64(args[i]) else { throw CLIError("unknown argument \(args[i])") }
        id = n
        i += 1
    }
    // Default: the most recent high-severity incident, else the most recent one.
    guard let incident = id.map({ n in all.first { $0.id == n } }) ?? all.first(where: { $0.severity == .high }) ?? all.first else {
        print(id == nil ? "No incidents recorded." : "No incident with that ID.")
        return id == nil ? 0 : 1
    }
    let plan = IncidentResponse.plan(for: incident, all: all)
    if let export {
        let path = (export as NSString).expandingTildeInPath
        guard !FileManager.default.fileExists(atPath: path) else { throw CLIError("\(path) already exists; choose another name") }
        try IncidentResponse.markdown(plan).write(toFile: path, atomically: true, encoding: .utf8)
        print("Wrote \(path)")
        return 0
    }
    print(plan.headline + "\n" + plan.summary)
    for (n, s) in plan.steps.enumerated() {
        print("\n\(n + 1). \(s.title)\n   \(s.detail)")
        for item in s.items { print("     · \(item)") }
        for c in s.commands { print("     $ \(c)") }
        for l in s.links { print("     → \(l.title): \(l.url)") }
    }
    print("\n" + plan.limits)
    return 0
}

/// One live monitor per data folder: two would write the same database and double every alert.
enum MonitorLock {
    nonisolated(unsafe) static var fd: Int32 = -1 // held until the process exits

    static func acquire(directory: String) throws {
        let path = directory + "/monitor.lock"
        let f = open(path, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard f >= 0 else { throw CLIError("cannot open \(path): \(String(cString: strerror(errno)))") }
        guard flock(f, LOCK_EX | LOCK_NB) == 0 else {
            close(f)
            throw CLIError("another Franger monitor is already running for \(PathDisplay.familiar(directory)) (Franger's app may have started it)")
        }
        fd = f
    }
}
