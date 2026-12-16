import Foundation
import FrangerES
import FrangerMonitor

// franger-es: Franger's native Endpoint Security client (PLAN §7.1). Runs as root; has no UI and no keys.
//
//   franger-es probe                    can this Mac run it? (exit 0 = yes). Prints one JSON line.
//   franger-es stream --home DIR [--data DIR] [--watch DIR]...
//                                       stream pre-filtered events to stdout, for `frangerctl monitor --native-stdin`
//
// It writes nothing to disk. The monitor, running as the user, keeps the database.


func fail(_ s: String, code: Int32 = 1) -> Never {
    FileHandle.standardError.write(Data(("franger-es: " + s + "\n").utf8))
    exit(code)
}

func sipEnabled() -> Bool? {
    let p = Process()
    p.executableURL = URL(fileURLWithPath: "/usr/bin/csrutil")
    p.arguments = ["status"]
    let out = Pipe()
    p.standardOutput = out
    p.standardError = FileHandle.nullDevice
    guard (try? p.run()) != nil else { return nil }
    p.waitUntilExit()
    let s = String(decoding: out.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
    return s.contains("status: enabled") ? true : s.contains("disabled") ? false : nil
}

/// As root, run only from a location nobody but root can change (see NativeClientInstall).
func refuseUnsafeRoot() {
    guard geteuid() == 0, let me = Bundle.main.executablePath.map(PathDisplay.canonical),
          !NativeClientInstall.isRootOnly(me) else { return }
    fail("refusing to run as root from \(me): it (or a folder above it) can be changed without admin rights.\n"
         + "Install it first:  " + NativeClientInstall.installCommand(from: me) + "\nthen run \(NativeClientInstall.path) instead.")
}

func probe() -> Never {
    refuseUnsafeRoot()
    let status = NativeClient.probe()
    let sip = sipEnabled()
    let line: [String: Any] = [
        "status": status.code,
        "explanation": status.explanation,
        "root": geteuid() == 0,
        "sip": sip.map { $0 ? "enabled" : "disabled" } ?? "unknown",
    ]
    let data = try! JSONSerialization.data(withJSONObject: line, options: [.sortedKeys, .withoutEscapingSlashes])
    print(String(decoding: data, as: UTF8.self))
    exit(status == .available ? 0 : 3)
}

func stream(_ args: [String]) -> Never {
    var home: String?
    var data: String?
    var watch: [String] = []
    var i = 0
    while i < args.count {
        let a = args[i]
        guard i + 1 < args.count else { fail("\(a) needs a value") }
        switch a {
        case "--home": home = args[i + 1]
        case "--data": data = args[i + 1]
        case "--watch": watch.append(args[i + 1])
        default: fail("unknown option \(a)")
        }
        i += 2
    }
    guard let home else { fail("--home is required: whose credentials to watch (e.g. --home \"$HOME\")") }
    refuseUnsafeRoot()
    if isatty(STDOUT_FILENO) != 0 { fail("pipe this into `frangerctl monitor --native-stdin`") }

    // The same default rules the monitor uses, as a cheap pre-filter. The monitor re-checks everything.
    let rules = RuleSet.defaults(home: PathDisplay.canonical(home), frangerData: data.map(PathDisplay.canonical),
                                 watched: watch.map(PathDisplay.canonical))
    let mode: RunMode = sipEnabled() == false ? .developer : .full
    let client = NativeClient()
    let queue = DispatchQueue(label: "franger-es.out")
    let status = client.start(mode: mode, interest: { rules.isInteresting($0) }) { event, _ in
        let d = NativeStream.encode(.init(event: event))
        queue.async { emit(d, client) }
    }
    guard status == .available else {
        var c = NativeStream.Counters()
        c.stopped = status.explanation
        emit(NativeStream.encode(.init(counters: c)), nil)
        fail(status.explanation, code: 3)
    }
    FileHandle.standardError.write(Data("franger-es: running (\(mode.title.lowercased())), watching \(home)\n".utf8))

    // Health every 2 s; a clean report on SIGINT/SIGTERM or when the reader goes away.
    signal(SIGPIPE, SIG_IGN)
    let timer = DispatchSource.makeTimerSource(queue: queue)
    timer.schedule(deadline: .now() + 2, repeating: 2)
    timer.setEventHandler { emit(NativeStream.encode(.init(counters: client.snapshot())), client) }
    timer.resume()
    for sig in [SIGINT, SIGTERM] {
        signal(sig, SIG_IGN)
        let s = DispatchSource.makeSignalSource(signal: sig, queue: queue)
        s.setEventHandler {
            client.stop()
            var c = client.snapshot()
            c.stopped = "stopped"
            emit(NativeStream.encode(.init(counters: c)), nil)
            exit(0)
        }
        s.resume()
        signalSources.append(s)
    }
    dispatchMain()
}

nonisolated(unsafe) var signalSources: [DispatchSourceSignal] = []
nonisolated(unsafe) var extensionServer: ExtensionServer?

/// Writes a line to stdout. When the monitor goes away (EPIPE), stops the client and exits quietly.
func emit(_ d: Data, _ client: NativeClient?) {
    let ok = d.withUnsafeBytes { buf -> Bool in
        var off = 0
        while off < buf.count {
            let n = Darwin.write(STDOUT_FILENO, buf.baseAddress! + off, buf.count - off)
            if n < 0 { if errno == EINTR { continue }; return false }
            off += n
        }
        return true
    }
    if !ok {
        client?.stop()
        exit(0)
    }
}

let args = Array(CommandLine.arguments.dropFirst())
// Started by macOS as a system extension (full mode): serve Franger over XPC until macOS stops it.
if args.isEmpty, Bundle.main.bundlePath.hasSuffix(".systemextension") {
    refuseUnsafeRoot()
    // Held for the life of the process: the XPC listener's delegate reference is weak.
    extensionServer = ExtensionServer(mode: sipEnabled() == false ? .developer : .full)
    extensionServer!.run()
}
switch args.first {
case "probe": probe()
case "stream": stream(Array(args.dropFirst()))
default:
    print("""
    usage:
      franger-es probe
      sudo \(NativeClientInstall.path) stream --home DIR [--data DIR] [--watch DIR]... | frangerctl monitor --native-stdin
    (as root it only runs from a root-owned location; install with:
      \(NativeClientInstall.installCommand(from: "path/to/franger-es")))
    """)
    exit(2)
}
