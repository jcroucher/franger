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

    @Test func refusesLinks() throws {
        let d = try dir()
        try "export GITHUB_TOKEN=\(fakeGitHub)\n".write(toFile: d + "/real", atomically: true, encoding: .utf8)
        try FileManager.default.createSymbolicLink(atPath: d + "/.bash_history", withDestinationPath: d + "/real")
        #expect(HistoryScrub.plan(path: d + "/.bash_history") == nil)
        if case .refused = HistoryScrub.remove(path: d + "/.bash_history") {} else { Issue.record("a link must be refused") }
        #expect(try String(contentsOfFile: d + "/real", encoding: .utf8).contains("GITHUB_TOKEN"))
    }
}
