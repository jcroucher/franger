import Foundation
import Testing
@testable import FrangerCore

/// Fake values only. The Trash is replaced by a folder inside the test's own temporary folder.
struct EnvFileActionsTests {
    let root = FileManager.default.temporaryDirectory.appendingPathComponent("franger-envact-\(UUID().uuidString)").path

    func setUp(_ text: String, name: String = ".env") throws -> (path: String, trashed: String) {
        try FileManager.default.createDirectory(atPath: root + "/trash", withIntermediateDirectories: true)
        let path = root + "/" + name
        try text.write(toFile: path, atomically: true, encoding: .utf8)
        return (path, root + "/trash/" + name)
    }
    func fakeTrash(_ dest: String) -> (String) throws -> Void { { try FileManager.default.moveItem(atPath: $0, toPath: dest) } }

    static let sample = """
        # Database
        DATABASE_URL=postgres://u:FRGCANARYdb@db.invalid/x
        export STRIPE_SECRET_KEY="sk_live_FRGCANARYstripe"  # live key
        # OLD_TOKEN=FRGCANARYold
        PORT=
        API_KEY=changeme
        SECRET=encrypted:BASE64DATA
        DOTENV_PUBLIC_KEY=03abc
        PRIVATE_KEY="-----BEGIN KEY-----
        FRGCANARYline2
        -----END KEY-----"
        not an assignment FRGCANARYstray
          INDENTED=FRGCANARYindented

        """

    @Test func previewDescribesValuesWithoutShowingThem() throws {
        defer { try? FileManager.default.removeItem(atPath: root) }
        let (path, _) = try setUp(Self.sample)
        let lines = try EnvFileActions.preview(path: path).get()
        #expect(!String(describing: lines).contains("FRGCANARY"))
        func value(_ n: String) -> EnvFileActions.Value? {
            for l in lines { if case .variable(n, let v, _) = l.kind { return v } }
            return nil
        }
        #expect(value("STRIPE_SECRET_KEY") == .plaintext(characters: 23))
        #expect(value("OLD_TOKEN") == .plaintext(characters: 12))
        #expect(value("PORT") == .empty)
        #expect(value("API_KEY") == .placeholder)
        #expect(value("SECRET") == .encrypted)
        #expect(value("DOTENV_PUBLIC_KEY") == .publicKey)
        let key = lines.first { if case .variable("PRIVATE_KEY", _, _) = $0.kind { true } else { false } }
        #expect(key?.first == 9 && key?.last == 11)
        #expect(lines.contains { $0.kind == .unrecognised })
        #expect(lines.first?.kind == .comment)
    }

    @Test func cleanRemovesEveryPlaintextValueAndKeepsTheRest() throws {
        defer { try? FileManager.default.removeItem(atPath: root) }
        let (path, trashed) = try setUp(Self.sample)
        #expect(EnvFileActions.plaintextCount(path: path) == 5)
        #expect(EnvFileActions.clean(path: path, trash: fakeTrash(trashed)) == .cleaned(values: 5))
        let after = try String(contentsOfFile: path, encoding: .utf8)
        #expect(after == """
            # Database
            DATABASE_URL=
            export STRIPE_SECRET_KEY=
            # OLD_TOKEN=
            PORT=
            API_KEY=changeme
            SECRET=encrypted:BASE64DATA
            DOTENV_PUBLIC_KEY=03abc
            PRIVATE_KEY=
            not an assignment FRGCANARYstray
              INDENTED=

            """)
        #expect(EnvParser.summarise(after).plaintext == 0)
        #expect(try String(contentsOfFile: trashed, encoding: .utf8) == Self.sample) // recoverable from the Trash
        #expect(EnvFileActions.clean(path: path, trash: fakeTrash(trashed + "2")) == .nothingToDo("There are no plaintext values left in this file."))
        let mode = try FileManager.default.attributesOfItem(atPath: path)[.posixPermissions] as? Int
        #expect(mode.map { $0 & 0o077 } == 0)
    }

    @Test func cleanKeepsWindowsLineEndings() throws {
        defer { try? FileManager.default.removeItem(atPath: root) }
        let (path, trashed) = try setUp("A=FRGCANARYa\r\nB=\r\n")
        #expect(EnvFileActions.clean(path: path, trash: fakeTrash(trashed)) == .cleaned(values: 1))
        #expect(try String(contentsOfFile: path, encoding: .utf8) == "A=\r\nB=\r\n")
    }

    @Test func linksAreRefusedAndNothingIsTrashed() throws {
        defer { try? FileManager.default.removeItem(atPath: root) }
        let (target, trashed) = try setUp("A=FRGCANARYa\n", name: "real.env")
        let link = root + "/.env"
        try FileManager.default.createSymbolicLink(atPath: link, withDestinationPath: target)
        var called = false
        let trash: (String) throws -> Void = { _ in called = true }
        if case .refused = EnvFileActions.clean(path: link, trash: trash) {} else { Issue.record("clean followed a link") }
        if case .refused = EnvFileActions.trash(path: link, trash: trash) {} else { Issue.record("trash followed a link") }
        #expect(!called)
        #expect(throws: (any Error).self) { try EnvFileActions.preview(path: link).get() }
        #expect(!FileManager.default.fileExists(atPath: trashed))
    }

    @Test func hardLinksAreRefused() throws {
        defer { try? FileManager.default.removeItem(atPath: root) }
        let (other, trashed) = try setUp("A=FRGCANARYa\n", name: "startup.txt")
        try FileManager.default.linkItem(atPath: other, toPath: root + "/.gitignore")
        if case .refused = EnvFileActions.addToGitignore(relativePath: ".env", projectRoot: root) {} else { Issue.record("appended through a hard link") }
        #expect(try String(contentsOfFile: other, encoding: .utf8) == "A=FRGCANARYa\n")
        try FileManager.default.linkItem(atPath: other, toPath: root + "/.env")
        if case .refused = EnvFileActions.clean(path: root + "/.env", trash: fakeTrash(trashed)) {} else { Issue.record("cleaned a hard link") }
    }

    @Test func trashMovesTheFile() throws {
        defer { try? FileManager.default.removeItem(atPath: root) }
        let (path, trashed) = try setUp("A=FRGCANARYa\n")
        #expect(EnvFileActions.trash(path: path, trash: fakeTrash(trashed)) == .trashed)
        #expect(!FileManager.default.fileExists(atPath: path) && FileManager.default.fileExists(atPath: trashed))
    }

    @Test func gitignoreEntryIsAddedOnceAndEscaped() throws {
        defer { try? FileManager.default.removeItem(atPath: root) }
        _ = try setUp("A=1\n")
        try "node_modules".write(toFile: root + "/.gitignore", atomically: true, encoding: .utf8)
        #expect(EnvFileActions.addToGitignore(relativePath: "config/.env", projectRoot: root) == .addedToGitignore)
        #expect(EnvFileActions.addToGitignore(relativePath: "config/.env", projectRoot: root) == .nothingToDo("It's already in .gitignore."))
        #expect(EnvFileActions.addToGitignore(relativePath: "!odd[1].env", projectRoot: root) == .addedToGitignore)
        let text = try String(contentsOfFile: root + "/.gitignore", encoding: .utf8)
        #expect(text.hasPrefix("node_modules\n# Added by Franger"))
        #expect(text.contains("\n/config/.env\n") && text.contains("\n/\\!odd\\[1].env\n"))
        #expect(GitFacts.isIgnored(fileName: ".env", relativePath: "config/.env", repoRoot: root) == true)
        if case .refused = EnvFileActions.addToGitignore(relativePath: "../x", projectRoot: root) {} else { Issue.record("allowed ..") }
        if case .refused = EnvFileActions.addToGitignore(relativePath: "a\n!b", projectRoot: root) {} else { Issue.record("allowed a newline") }
    }

    @Test func untrackKeepsLocalFileAndOtherIndexEntries() throws {
        let name = "it's [a].env"
        let (path, _) = try setUp("A=fixture", name: name)
        defer { try? FileManager.default.removeItem(atPath: root) }
        let dir = (root as NSString).resolvingSymlinksInPath
        let git = try #require(SecretHistoryScan.locateGit())
        func run(_ args: [String]) -> CommandResult {
            Subprocess.run(git, args, environment: ["HOME": dir, "GIT_CONFIG_NOSYSTEM": "1"], currentDirectory: dir)
        }
        try "B=another".write(toFile: dir + "/it's a.env", atomically: true, encoding: .utf8)
        #expect(run(["init", "-q"]).status == 0)
        #expect(run(["add", "."]).status == 0)
        #expect(run(["-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-qm", "fixture"]).status == 0)
        let outcome = EnvFileActions.untrack(relativePath: name, projectRoot: dir)
        #expect(outcome == .untracked(project: dir))
        #expect(try String(contentsOfFile: path, encoding: .utf8) == "A=fixture")
        #expect(run(["ls-files"]).stdout == "it's a.env\n")
    }
}

extension EnvFileActionsTests {
    @Test func bulkReviewRejectsChangedFiles() throws {
        let (original, dest) = try setUp(Self.sample)
        defer { try? FileManager.default.removeItem(atPath: root) }
        let path = (original as NSString).resolvingSymlinksInPath
        let review = try #require(EnvFileActions.Review(path: path))
        #expect(review.count == EnvFileActions.plaintextCount(path: path))
        try "NAME=replaced".write(toFile: path, atomically: true, encoding: .utf8)
        for cleaning in [true, false] {
            guard case .refused = review.perform(cleaning: cleaning, move: fakeTrash(dest)) else {
                Issue.record("A replaced file passed review")
                return
            }
        }
        let fresh = try #require(EnvFileActions.Review(path: path))
        #expect(fresh.perform(cleaning: true, move: fakeTrash(dest)) == .cleaned(values: 1))
    }
}
