import Foundation
import Testing
@testable import FrangerCore

/// History scrubbing, on files in a temporary folder with made-up tokens only.
@Suite struct HistoryScrubTests {
    let fakeGitHub = "ghp_" + String(repeating: "a", count: 36)
    func dir() throws -> String {
        let d = FileManager.default.temporaryDirectory.appendingPathComponent("frhs-\(UUID().uuidString.prefix(8))").path
        try FileManager.default.createDirectory(atPath: d, withIntermediateDirectories: true)
        return d
    }

    @Test func removesWholeEntriesAndKeepsTheRest() throws {
        let d = try dir()
        let path = d + "/.zsh_history"
        // zsh extended history; one command continues onto a second line; one line has non-UTF-8 bytes.
        var bytes = Array(": 1700000000:0;ls -la\n".utf8)
        bytes += Array(": 1700000001:0;curl -H 'Authorization: Bearer \\\n".utf8) + Array("\(fakeGitHub)' https://api.github.com\n".utf8)
        bytes += Array(": 1700000002:0;echo ".utf8) + [0x83, 0xA0] + Array("\n".utf8)
        bytes += Array(": 1700000003:0;export GITHUB_TOKEN=\(fakeGitHub)\n".utf8)
        bytes += Array(": 1700000004:0;git status".utf8) // no final newline
        try Data(bytes).write(to: URL(fileURLWithPath: path))
        chmod(path, 0o600)

        let plan = try #require(HistoryScrub.plan(path: path))
        #expect(plan.entries == 2 && plan.lines == [2, 5]) // first lines; the second entry spans lines 2–3
        #expect(HistoryScrub.remove(path: path) == .removed(entries: 2))
        let after = try [UInt8](Data(contentsOf: URL(fileURLWithPath: path)))
        let expected = Array(": 1700000000:0;ls -la\n: 1700000002:0;echo ".utf8) + [0x83, 0xA0] + Array("\n: 1700000004:0;git status".utf8)
        #expect(after == expected)
        var st = stat(); lstat(path, &st)
        #expect(st.st_mode & 0o777 == 0o600)
        #expect(HistoryScrub.remove(path: path) == .nothingToRemove)
        // No copy of the old file is left behind.
        #expect(try FileManager.default.contentsOfDirectory(atPath: d) == [".zsh_history"])
    }

    @Test func fishEntriesSpanLines() throws {
        let d = try dir()
        let path = d + "/fish_history"
        try "- cmd: gh auth status\n  when: 1700000000\n- cmd: export TOKEN=\(fakeGitHub)\n  when: 1700000001\n  paths:\n    - x\n- cmd: ls\n  when: 1700000002\n"
            .write(toFile: path, atomically: true, encoding: .utf8)
        #expect(HistoryScrub.remove(path: path) == .removed(entries: 1))
        #expect(try String(contentsOfFile: path, encoding: .utf8) == "- cmd: gh auth status\n  when: 1700000000\n- cmd: ls\n  when: 1700000002\n")
    }

    @Test func privateKeysBashTimestampsAndLongLines() throws {
        let d = try dir()
        let path = d + "/.bash_history"
        // A multi-line command with timestamps, and a private key pasted over several lines.
        let fakeKeyBody = String(repeating: "QUJD", count: 16)
        try "#1700000000\nls\n#1700000001\nfor f in *; do\n  echo $f\ndone\n#1700000002\ncat > k <<EOF\n-----BEGIN OPENSSH PRIVATE KEY-----\n\(fakeKeyBody)\n\(fakeKeyBody)\n-----END OPENSSH PRIVATE KEY-----\nEOF\n#1700000003\npwd\n"
            .write(toFile: path, atomically: true, encoding: .utf8)
        #expect(HistoryScrub.remove(path: path) == .removed(entries: 1))
        #expect(try String(contentsOfFile: path, encoding: .utf8) == "#1700000000\nls\n#1700000001\nfor f in *; do\n  echo $f\ndone\n#1700000003\npwd\n")

        // Without timestamps, the key's lines are still removed up to its END line.
        try "ls\necho '-----BEGIN RSA PRIVATE KEY-----\n\(fakeKeyBody)\n-----END RSA PRIVATE KEY-----' > k\npwd\n".write(toFile: path, atomically: true, encoding: .utf8)
        #expect(HistoryScrub.remove(path: path) == .removed(entries: 1))
        #expect(try String(contentsOfFile: path, encoding: .utf8) == "ls\npwd\n")

        // One key ends and another begins in the same entry: the second is followed to its own END line.
        try "ls\necho '-----BEGIN RSA PRIVATE KEY-----\n\(fakeKeyBody)\n-----END RSA PRIVATE KEY----- -----BEGIN EC PRIVATE KEY-----\n\(fakeKeyBody)\n-----END EC PRIVATE KEY-----'\npwd\n"
            .write(toFile: path, atomically: true, encoding: .utf8)
        #expect(HistoryScrub.remove(path: path) == .removed(entries: 1))
        #expect(try String(contentsOfFile: path, encoding: .utf8) == "ls\npwd\n")

        // A key with no END line: nothing changes.
        try "ls\necho '-----BEGIN RSA PRIVATE KEY-----\n\(fakeKeyBody)\npwd\n".write(toFile: path, atomically: true, encoding: .utf8)
        #expect(HistoryScrub.plan(path: path)?.problem != nil)
        if case .refused = HistoryScrub.remove(path: path) {} else { Issue.record("an unterminated key must be refused") }
        #expect(try String(contentsOfFile: path, encoding: .utf8).contains("BEGIN RSA"))

        // A token past the first 16 KB of a very long line is still found.
        try "ls\necho \(String(repeating: "x", count: 40_000)) \(fakeGitHub)\npwd\n".write(toFile: path, atomically: true, encoding: .utf8)
        #expect(HistoryScrub.remove(path: path) == .removed(entries: 1))
        #expect(try String(contentsOfFile: path, encoding: .utf8) == "ls\npwd\n")
    }

    @Test func refusesLinks() throws {
        let d = try dir()
        try "export GITHUB_TOKEN=\(fakeGitHub)\n".write(toFile: d + "/real", atomically: true, encoding: .utf8)
        try FileManager.default.createSymbolicLink(atPath: d + "/.bash_history", withDestinationPath: d + "/real")
        #expect(HistoryScrub.plan(path: d + "/.bash_history") == nil)
        if case .refused = HistoryScrub.remove(path: d + "/.bash_history") {} else { Issue.record("a link must be refused") }
        #expect(try String(contentsOfFile: d + "/real", encoding: .utf8).contains("GITHUB_TOKEN"))
    }
}
