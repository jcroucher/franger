import Foundation
import Testing
@testable import FrangerCore

/// Code-pattern checks (plan B2). The end-to-end tests need Opengrep: set FRANGER_OPENGREP to a copy you trust
/// (the app bundles one); without it they're skipped.
@Suite struct CodePatternScanTests {
    let root = "/private/tmp/proj"

    func run(_ json: String, status: Int32 = 0) -> CodePatternScan.Scan {
        CodePatternScan.interpret(CommandResult(status: status, stdout: json, stderr: "", timedOut: false), root: root)
    }

    func result(_ id: String = "rails-sql-interpolation", path: String? = nil, severity: String = "ERROR") -> String {
        #"{"check_id":"\#(id)","path":"\#(path ?? root + "/app/x.rb")","start":{"line":7},"extra":{"severity":"\#(severity)","lines":"User.where(\"a = #{b}\") \u001b[31m"}}"#
    }

    @Test func failsClosed() {
        let ok = run(#"{"results":[\#(result())],"errors":[]}"#)
        #expect(ok.state == .done && ok.matches.first?.severity == .high && ok.matches.first?.relativePath == "app/x.rb")
        #expect(ok.matches.first?.snippet?.unicodeScalars.contains { $0.value == 0x1B } == false) // cleaned
        #expect(run(#"{"results":[\#(result("not-ours"))],"errors":[]}"#).state != .done)
        #expect(run(#"{"results":[\#(result(path: "/etc/x.rb"))],"errors":[]}"#).state != .done)
        #expect(run(#"{"results":[\#(result(path: root + "x/y.rb"))],"errors":[]}"#).state != .done) // sibling folder
        #expect(run(#"{"results":[],"errors":[{"level":"error","type":"Timeout"}]}"#).state != .done)
        #expect(run("garbage").state != .done)
        #expect(run(#"{"results":[],"errors":[]}"#, status: 2).state != .done)
        #expect(run(#"{"results":[\#(result(severity: "WARNING"))]}"#).matches.first?.severity == .medium)
    }

    @Test func everyRuleIsDescribed() {
        #expect(CodePatternScan.ruleIDs.count >= 38)
        for id in CodePatternScan.ruleIDs {
            let info = CodePatternScan.ruleInfo[id]
            #expect(info?.message.isEmpty == false, "\(id)")
            #expect(CodePatternScan.titles[info?.category ?? ""] != nil, "\(id): \(info?.category ?? "")")
        }
        let p = CodePatternScan.profile(tool: "/Applications/Franger.app/Contents/MacOS/opengrep", workspace: "/private/tmp/ws", home: "/Users/someone")
        #expect(p.contains("(deny network*)") && p.contains("(deny process-exec)") && p.contains(#"(subpath "/Users/someone/.aws")"#))
    }

    /// Opengrep's own test mode: each fixture line marked `ruleid:` must match and each `ok:` must not.
    @Test(.enabled(if: CodePatternScan.locate() != nil))
    func rulesPassTheirFixtures() throws {
        let tool = try #require(CodePatternScan.locate())
        let fm = FileManager.default
        let dir = fm.temporaryDirectory.appendingPathComponent("franger-rules-\(UUID().uuidString)").path
        try fm.createDirectory(atPath: dir, withIntermediateDirectories: true)
        defer { try? fm.removeItem(atPath: dir) }
        let fixtures = URL(fileURLWithPath: #filePath).deletingLastPathComponent().appendingPathComponent("CodeRuleFixtures").path
        for name in try fm.contentsOfDirectory(atPath: fixtures) { try fm.copyItem(atPath: fixtures + "/" + name, toPath: dir + "/" + name) }
        try CodePatternScan.rules.write(toFile: dir + "/franger.yml", atomically: false, encoding: .utf8)
        let r = Subprocess.run(tool.path, ["scan", "--test", dir], timeout: 120, maxOutput: 1 << 20,
                               environment: ["PATH": "/usr/bin:/bin", "HOME": dir, "LANG": "C"])
        #expect(r.stdout.contains("All tests passed"), "\(r.stdout)\n\(r.stderr)")
    }

    /// A project can't hide matches with nosemgrep comments or a .semgrepignore, and links out of it aren't followed.
    @Test(.enabled(if: CodePatternScan.locate() != nil))
    func projectCantHideOrRedirectTheScan() throws {
        let tool = try #require(CodePatternScan.locate())
        let fm = FileManager.default
        let base = fm.temporaryDirectory.appendingPathComponent("franger-code-\(UUID().uuidString)").path
        let proj = base + "/build/Tests/proj" // folders above the project named like excluded ones don't hide it
        try fm.createDirectory(atPath: proj + "/app", withIntermediateDirectories: true)
        try fm.createDirectory(atPath: base + "/outside", withIntermediateDirectories: true)
        defer { try? fm.removeItem(atPath: base) }
        try "import os\nos.system(\"rm \" + name)  # nosemgrep\n".write(toFile: proj + "/app/a.py", atomically: false, encoding: .utf8)
        try "app/\n".write(toFile: proj + "/.semgrepignore", atomically: false, encoding: .utf8)
        try "eval(input())\n".write(toFile: base + "/outside/b.py", atomically: false, encoding: .utf8)
        try fm.createSymbolicLink(atPath: proj + "/app/link.py", withDestinationPath: base + "/outside/b.py")
        try fm.createDirectory(atPath: proj + "/node_modules/pkg", withIntermediateDirectories: true)
        try "os.system(\"rm \" + x)\n".write(toFile: proj + "/node_modules/pkg/c.py", atomically: false, encoding: .utf8)
        let s = CodePatternScan.scan(project: proj, tool: tool)
        #expect(s.state == .done)
        #expect(s.matches.map(\.relativePath) == ["app/a.py"])
        #expect(s.matches.first?.rule == "python-os-system")
        let f = CodePatternScan.findings(project: proj, scan: s)
        #expect(f.map(\.rule) == ["code.python-os-system"])
    }
}
