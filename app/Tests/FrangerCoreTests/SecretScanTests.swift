@testable import FrangerCore
import Testing

struct SecretScanTests {
    let root = "/fixture/proj"

    func finding(file: String = "/fixture/proj/src/a.js", secret: String = "REDACTED", match: String = "REDACTED",
                 rule: String = "generic-api-key", tags: String = "[]") -> String {
        """
        {"RuleID":"\(rule)","Description":"d","StartLine":3,"EndLine":3,"StartColumn":1,"EndColumn":9,
         "Match":"\(match)","Secret":"\(secret)","File":"\(file)","SymlinkFile":"","Commit":"","Entropy":3.1,
         "Author":"","Email":"","Date":"","Message":"","Tags":\(tags),"Fingerprint":"x"}
        """
    }

    func run(_ status: Int32, _ out: String, timedOut: Bool = false, truncated: Bool = false) -> CodeScan {
        SecretScan.interpret(CommandResult(status: status, stdout: out, stderr: "", timedOut: timedOut, truncated: truncated), root: root)
    }

    @Test func cleanAndFound() {
        #expect(run(0, "[]\n").state == .clean)
        let s = run(2, "[\(finding(match: "API_KEY = \\\"REDACTED\\\"", tags: "[\"decoded:base64\"]"))]")
        #expect(s.state == .found)
        #expect(s.secrets == [CodeSecret(relativePath: "src/a.js", rule: "generic-api-key", line: 3, keyName: "API_KEY", decoded: true)])
    }

    @Test func unredactedOutputIsDiscarded() {
        let s = run(2, "[\(finding()),\(finding(secret: "AKIAFAKEFAKEFAKE"))]")
        #expect(s.secrets.isEmpty)
        guard case .incomplete = s.state else { Issue.record("expected incomplete"); return }
    }

    @Test func pathsOutsideTheProjectAreDiscarded() {
        for bad in ["/fixture/other/x.js", "/fixture/proj-evil/x.js", "/fixture/projx"] {
            let s = run(2, "[\(finding(file: bad))]")
            #expect(s.secrets.isEmpty)
            guard case .incomplete = s.state else { Issue.record("expected incomplete for \(bad)"); return }
        }
    }

    @Test func anythingUnexpectedIsIncompleteNotClean() {
        let cases: [CodeScan] = [
            run(1, "[]"),                          // error exit
            run(126, ""),                          // unknown flag
            run(0, ""),                            // no report
            run(0, "not json"),
            run(2, "[]"),                          // says findings, reports none
            run(0, "[\(finding())]"),              // says clean, reports some
            run(2, "[\(finding())]", timedOut: true),
            run(2, "[\(finding())]", truncated: true),
        ]
        for c in cases {
            guard case .incomplete = c.state else { Issue.record("expected incomplete, got \(c.state)"); continue }
            #expect(c.secrets.isEmpty)
        }
    }

    @Test func envFilesAreLeftToTheEnvScan() {
        let s = run(2, "[\(finding(file: "/fixture/proj/.env")),\(finding(file: "/fixture/proj/config/.env.keys")),\(finding(file: "/fixture/proj/.env.example"))]")
        #expect(s.secrets.map(\.relativePath) == [".env.example"])
    }

    @Test func keyNameKeepsOnlyTheName() {
        #expect(SecretScan.keyName(fromRedactedMatch: "API_KEY=REDACTED") == "API_KEY")
        #expect(SecretScan.keyName(fromRedactedMatch: "\"token\": \"REDACTED") == "token")
        #expect(SecretScan.keyName(fromRedactedMatch: "postgres://app:REDACTED@db.internal") == nil)
        #expect(SecretScan.keyName(fromRedactedMatch: "REDACTED") == nil)
        #expect(SecretScan.keyName(fromRedactedMatch: "x = foo + REDACTED") == nil)
    }

    @Test func ruleIDsAreSanitised() {
        #expect(SecretScan.safeRuleID("aws-access-token") == "aws-access-token")
        #expect(SecretScan.safeRuleID("**bold** [x](y)") == "unknown-rule")
    }
}
