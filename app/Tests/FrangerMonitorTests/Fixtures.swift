import Foundation
@testable import FrangerMonitor

/// Synthetic eslogger lines, shaped like eslogger's `--format json` output (schema 1 / version 11, as seen in
/// the M0 live run for open and exec; other event bodies follow the Endpoint Security header field names).
/// All paths are fake: a pretend home under /fixture, never the real one.
enum Fixture {
    static let home = "/fixture/home"

    struct Proc {
        var path = "/bin/cat"
        var signingID: String? = "com.apple.cat"
        var teamID: String? = nil
        var platform = true
        var flags = 0x2600_0001 // CS_VALID | platform-ish flags; tests set 0x2 for ad-hoc
        var pid = 4242
        var ppid = 100
        var responsible = 90
        var cdhash = String(repeating: "A1", count: 20)
    }

    static func stat(_ ino: Int) -> String {
        #"{"st_dev":16777234,"st_ino":\#(ino),"st_mode":33188,"st_nlink":1,"st_uid":501,"st_gid":20,"st_rdev":0,"st_atimespec":"2026-12-11T04:18:53.000000000Z","st_mtimespec":"2026-12-11T04:18:53.000000000Z","st_ctimespec":"2026-12-11T04:18:53.000000000Z","st_birthtimespec":"2026-12-11T04:18:53.000000000Z","st_size":120,"st_blocks":8,"st_blksize":4096,"st_flags":0,"st_gen":0}"#
    }

    static func file(_ path: String, truncated: Bool = false) -> String {
        let escaped = path.replacingOccurrences(of: "/", with: "\\/")
        return #"{"path":"\#(escaped)","path_truncated":\#(truncated),"stat":\#(stat(path.count))}"#
    }

    static func json(_ s: String?) -> String { s.map { "\"\($0)\"" } ?? "null" }

    static func process(_ p: Proc) -> String {
        """
        {"audit_token":{"asid":100006,"auid":501,"euid":501,"egid":20,"ruid":501,"rgid":20,"pid":\(p.pid),"pidversion":1},\
        "parent_audit_token":{"pid":\(p.ppid),"pidversion":1},"responsible_audit_token":{"pid":\(p.responsible),"pidversion":1},\
        "ppid":\(p.ppid),"original_ppid":\(p.ppid),"group_id":\(p.pid),"session_id":90,"codesigning_flags":\(p.flags),\
        "is_platform_binary":\(p.platform),"is_es_client":false,"cdhash":"\(p.cdhash)",\
        "signing_id":\(json(p.signingID)),"team_id":\(json(p.teamID)),"executable":\(file(p.path)),"tty":null,\
        "start_time":"2026-12-11T04:18:50.000000Z"}
        """
    }

    static func line(_ type: String, body: String, proc: Proc = Proc(), seq: Int, global: Int,
                     time: String = "2026-12-11T04:18:53.383008914Z", version: Int = 11) -> String {
        #"{"schema_version":1,"version":\#(version),"time":"\#(time)","mach_time":123456789,"event_type":10,"thread":{"thread_id":5},"process":\#(process(proc)),"seq_num":\#(seq),"global_seq_num":\#(global),"action_type":1,"action":{"result":{"result_type":0,"result":{"auth":0}}},"event":{"\#(type)":\#(body)}}"#
    }

    static func open(_ path: String, proc: Proc = Proc(), seq: Int, global: Int, write: Bool = false,
                     time: String = "2026-12-11T04:18:53.383008914Z") -> String {
        line("open", body: #"{"fflag":\#(write ? 3 : 1),"file":\#(file(path))}"#, proc: proc, seq: seq, global: global, time: time)
    }

    static func exec(_ target: String, args: [String], proc: Proc, seq: Int, global: Int) -> String {
        let a = args.map { "\"\($0)\"" }.joined(separator: ",")
        return line("exec", body: #"{"target":\#(process(Proc(path: target, pid: proc.pid))),"args":[\#(a)],"cwd":\#(file("/fixture"))}"#,
                    proc: proc, seq: seq, global: global)
    }

    static func clone(_ source: String, toDir: String, name: String, proc: Proc = Proc(), seq: Int, global: Int) -> String {
        line("clone", body: #"{"source":\#(file(source)),"target_dir":\#(file(toDir)),"target_name":"\#(name)"}"#,
             proc: proc, seq: seq, global: global)
    }

    static func rename(_ source: String, toDir: String, name: String, proc: Proc = Proc(), seq: Int, global: Int) -> String {
        line("rename", body: #"{"source":\#(file(source)),"destination_type":1,"destination":{"new_path":{"dir":\#(file(toDir)),"filename":"\#(name)"}}}"#,
             proc: proc, seq: seq, global: global)
    }

    static func create(_ dir: String, name: String, proc: Proc = Proc(), seq: Int, global: Int,
                       time: String = "2026-12-11T04:18:53.383008914Z") -> String {
        line("create", body: #"{"destination_type":1,"destination":{"new_path":{"dir":\#(file(dir)),"filename":"\#(name)","mode":420}}}"#,
             proc: proc, seq: seq, global: global, time: time)
    }

    static let rules = RuleSet.defaults(home: home, frangerData: "/fixture/franger-data", protectedEnvFiles: ["/fixture/app/.env"])

    /// Runs lines through the eslogger provider via a pipe-like file and the engine. Returns both.
    static func run(_ lines: [String], engine: MonitorEngine? = nil, config: MonitorEngine.Config = quick) throws
        -> (EsloggerProvider, MonitorEngine) {
        let engine = try engine ?? MonitorEngine(rules: rules, store: nil, config: config)
        let path = FileManager.default.temporaryDirectory.appendingPathComponent("franger-monitor-\(UUID().uuidString).jsonl").path
        try (lines.joined(separator: "\n") + "\n").write(toFile: path, atomically: true, encoding: .utf8)
        defer { try? FileManager.default.removeItem(atPath: path) }
        let fd = Darwin.open(path, O_RDONLY)
        defer { close(fd) }
        let provider = EsloggerProvider(fileDescriptor: fd, interest: rules.isInteresting)
        provider.run(engine.handle)
        return (provider, engine)
    }

    static var quick: MonitorEngine.Config {
        var c = MonitorEngine.Config()
        c.learningPeriod = 0
        return c
    }
}
