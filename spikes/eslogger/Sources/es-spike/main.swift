// M0 eslogger feasibility spike.
//
// Reads eslogger's newline-delimited JSON on stdin, so the only privileged process is
// Apple's signed /usr/bin/eslogger; this parser runs as the normal user:
//
//   sudo /usr/bin/eslogger open exec --format json | es-spike [--watch PATH]... [--duration SECS]
//
// Filters in memory, prints redacted matches as JSON lines on stdout, and prints health
// stats (rate, per-type counts, sequence gaps = dropped events, schema versions, parse
// failures) to stderr. Exec arguments are counted but never printed: they may hold secrets.

import Foundation

// MARK: - config

let home = FileManager.default.homeDirectoryForCurrentUser.path

/// (rule id, matcher). Substring / suffix matching is deliberately simple for the spike.
var rules: [(String, (String) -> Bool)] = [
    ("ssh-key", { $0.hasPrefix(home + "/.ssh/") && !$0.hasSuffix("known_hosts") && !$0.hasSuffix(".pub") }),
    ("aws-credentials", { $0.hasPrefix(home + "/.aws/") }),
    ("gcloud", { $0.hasPrefix(home + "/.config/gcloud/") }),
    ("azure", { $0.hasPrefix(home + "/.azure/") }),
    ("kube-config", { $0.hasPrefix(home + "/.kube/") }),
    ("docker-config", { $0 == home + "/.docker/config.json" }),
    ("gh-cli", { $0 == home + "/.config/gh/hosts.yml" }),
    ("netrc", { $0 == home + "/.netrc" }),
    ("npmrc", { $0 == home + "/.npmrc" }),
    ("gem-credentials", { $0 == home + "/.gem/credentials" }),
    ("dotenv", { p in
        let name = (p as NSString).lastPathComponent
        return name == ".env" || (name.hasPrefix(".env.") && !name.hasSuffix(".example") && !name.hasSuffix(".sample"))
    }),
    ("dotenv-keys", { ($0 as NSString).lastPathComponent == ".env.keys" }),
    ("keychain-file", { $0.hasPrefix(home + "/Library/Keychains/") }),
    ("chromium-secrets", { p in
        (p.contains("/Google/Chrome/") || p.contains("/BraveSoftware/") || p.contains("/Microsoft Edge/")
            || p.contains("/Arc/User Data/") || p.contains("/Chromium/"))
            && (p.hasSuffix("/Login Data") || p.hasSuffix("/Cookies") || p.hasSuffix("/Web Data") || p.hasSuffix("/Local State"))
    }),
    ("firefox-secrets", { p in
        p.contains("/Firefox/Profiles/") && (p.hasSuffix("/logins.json") || p.hasSuffix("/key4.db") || p.hasSuffix("/cookies.sqlite"))
    }),
    ("safari-cookies", { $0.contains("/Cookies/Cookies.binarycookies") }),
    ("password-manager", { p in
        p.contains("/Group Containers/2BUA8C4S2C.com.1password") || p.contains("/Application Support/Bitwarden/")
            || p.contains("/Application Support/KeePassXC/")
    }),
]

var duration: Double? = nil
var verbose = false
var argv = Array(CommandLine.arguments.dropFirst())
while !argv.isEmpty {
    let a = argv.removeFirst()
    switch a {
    case "--watch":
        let root = argv.removeFirst()
        rules.append(("watch:" + root, { $0.hasPrefix(root) }))
    case "--duration": duration = Double(argv.removeFirst())
    case "--verbose": verbose = true
    default:
        FileHandle.standardError.write("usage: es-spike [--watch PATH]... [--duration SECS] [--verbose]\n".data(using: .utf8)!)
        exit(2)
    }
}

// MARK: - stats

struct Stats {
    var lines = 0
    var parseFailures = 0
    var byType: [String: Int] = [:]
    var lastSeq: [String: Int] = [:]
    var gaps: [String: Int] = [:] // events dropped per type, from seq_num discontinuities
    var lastGlobalSeq: Int? = nil
    var globalGaps = 0
    var schemaVersions: Set<String> = []
    var matches: [String: Int] = [:]
    var pathTruncated = 0
    var unknownShape = 0
    var execArgsSeen = 0
    var selfEvents = 0
}
var stats = Stats()
let start = Date()
let myPid = Int(getpid())

func report(final: Bool = false) {
    let elapsed = Date().timeIntervalSince(start)
    var s = final ? "\n=== final ===\n" : "\n--- \(Int(elapsed))s ---\n"
    s += String(format: "events: %d  (%.0f/s)  parse failures: %d  unknown shape: %d\n",
                stats.lines, Double(stats.lines) / max(elapsed, 0.001), stats.parseFailures, stats.unknownShape)
    s += "by type: " + stats.byType.sorted { $0.key < $1.key }.map { "\($0.key)=\($0.value)" }.joined(separator: " ") + "\n"
    s += "dropped (seq gaps): " + (stats.gaps.isEmpty ? "none" : stats.gaps.map { "\($0.key)=\($0.value)" }.joined(separator: " "))
    s += "  global gaps: \(stats.globalGaps)\n"
    s += "schema versions: \(stats.schemaVersions.sorted().joined(separator: ", "))  truncated paths: \(stats.pathTruncated)\n"
    s += "own-process events: \(stats.selfEvents)  exec events with args (never printed): \(stats.execArgsSeen)\n"
    s += "sensitive matches: " + (stats.matches.isEmpty ? "none" : stats.matches.sorted { $0.key < $1.key }.map { "\($0.key)=\($0.value)" }.joined(separator: " ")) + "\n"
    FileHandle.standardError.write(s.data(using: .utf8)!)
}

signal(SIGINT, SIG_IGN)
let sigint = DispatchSource.makeSignalSource(signal: SIGINT, queue: .main)
sigint.setEventHandler { report(final: true); exit(0) }
sigint.resume()

// MARK: - parsing

func int(_ v: Any?) -> Int? { (v as? NSNumber)?.intValue }

func processInfo(_ p: [String: Any]?) -> [String: Any] {
    guard let p else { return [:] }
    var out: [String: Any] = [:]
    out["path"] = (p["executable"] as? [String: Any])?["path"]
    out["signing_id"] = p["signing_id"]
    out["team_id"] = p["team_id"]
    out["platform_binary"] = p["is_platform_binary"]
    out["pid"] = int((p["audit_token"] as? [String: Any])?["pid"])
    out["ppid"] = p["ppid"]
    out["responsible_pid"] = int((p["responsible_audit_token"] as? [String: Any])?["pid"])
    out["cdhash"] = p["cdhash"]
    return out
}

func handle(_ line: String) {
    stats.lines += 1
    guard let data = line.data(using: .utf8),
          let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
        stats.parseFailures += 1
        return
    }
    if let v = obj["schema_version"] { stats.schemaVersions.insert("schema=\(v) version=\(obj["version"] ?? "?")") }
    guard let event = obj["event"] as? [String: Any], let (type, body) = event.first.map({ ($0.key, $0.value) }),
          let body = body as? [String: Any] else {
        stats.unknownShape += 1
        return
    }
    stats.byType[type, default: 0] += 1
    if let seq = int(obj["seq_num"]) {
        if let last = stats.lastSeq[type], seq > last + 1 { stats.gaps[type, default: 0] += seq - last - 1 }
        stats.lastSeq[type] = seq
    }
    if let g = int(obj["global_seq_num"]) {
        if let last = stats.lastGlobalSeq, g > last + 1 { stats.globalGaps += g - last - 1 }
        stats.lastGlobalSeq = g
    }
    let proc = obj["process"] as? [String: Any]
    if int((proc?["audit_token"] as? [String: Any])?["pid"]) == myPid { stats.selfEvents += 1; return }

    var path: String?
    switch type {
    case "open":
        let file = body["file"] as? [String: Any]
        path = file?["path"] as? String
        if (file?["path_truncated"] as? Bool) == true { stats.pathTruncated += 1 }
    case "exec":
        if let args = body["args"] as? [Any], !args.isEmpty { stats.execArgsSeen += 1 }
        path = ((body["target"] as? [String: Any])?["executable"] as? [String: Any])?["path"] as? String
    default:
        if verbose { FileHandle.standardError.write("unhandled type \(type)\n".data(using: .utf8)!) }
    }
    guard let path, type == "open" else { return }
    guard let rule = rules.first(where: { $0.1(path) }) else { return }
    stats.matches[rule.0, default: 0] += 1

    // Redacted record: who opened what, never file contents or exec args.
    var rec: [String: Any] = [
        "rule": rule.0,
        "event": type,
        "path": path,
        "time": obj["time"] ?? NSNull(),
        "process": processInfo(proc),
    ]
    // ES open.fflag uses kernel FFLAGs (FREAD=0x1, FWRITE=0x2), not O_* open(2) flags.
    if let fflag = int(body["fflag"]) { rec["write"] = (fflag & 0x2) != 0 }
    if let out = try? JSONSerialization.data(withJSONObject: rec, options: [.sortedKeys]) {
        FileHandle.standardOutput.write(out + Data([0x0A]))
    }
}

// MARK: - main loop

let reader = Thread {
    var lastReport = Date()
    while let line = readLine(strippingNewline: true) {
        let l = line
        DispatchQueue.main.sync { handle(l) }
        if Date().timeIntervalSince(lastReport) >= 10 {
            DispatchQueue.main.sync { report() }
            lastReport = Date()
        }
        if let duration, Date().timeIntervalSince(start) >= duration { break }
    }
    DispatchQueue.main.async { report(final: true); exit(0) }
}
reader.start()
dispatchMain()
