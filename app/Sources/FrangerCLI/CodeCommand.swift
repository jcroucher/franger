import Foundation
import FrangerCore

let codeUsage = "  frangerctl check-code REPO ...       risky code patterns (injection, unsafe deserialisation, TLS off, ...) with Opengrep and Franger's rules"

/// frangerctl check-code REPO ... — exit 3 if anything is high, 1 if medium, 4 if a check failed, 0 otherwise.
func runCodeCommand(_ args: [String]) -> Int32 {
    guard !args.isEmpty, !args.contains(where: { $0.hasPrefix("-") }) else {
        FileHandle.standardError.write(Data("usage:\n\(codeUsage)\n".utf8))
        return 2
    }
    guard let tool = CodePatternScan.locate() else {
        FileHandle.standardError.write(Data("Opengrep isn't available: use the app (which bundles it), or set FRANGER_OPENGREP to a copy you trust.\n".utf8))
        return 2
    }
    var status: Int32 = 0
    for repo in args {
        let s = CodePatternScan.scan(project: repo, tool: tool)
        switch s.state {
        case .done: print("\(repo): \(s.matches.isEmpty ? "nothing risky matched" : "\(s.matches.count) match(es)")")
        case .partial(let why): print("\(repo): \(s.matches.count) match(es); partial: \(why)")
        case .failed(let why): print("\(repo): FAILED: \(why)"); status = max(status, 4)
        }
        for m in s.matches {
            let info = CodePatternScan.ruleInfo[m.rule]
            print("  [\(m.severity.label)] \(m.relativePath):\(m.line)  \(m.rule)\n      \(info?.message ?? "")" + (m.snippet.map { "\n      > \($0)" } ?? ""))
        }
        print("")
        if let worst = s.matches.map(\.severity).max() { status = max(status, worst >= .high ? 3 : worst >= .medium ? 1 : 0) }
    }
    return status
}
