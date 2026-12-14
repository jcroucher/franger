import Foundation
import Testing
@testable import FrangerMonitor

@Suite struct NativeStreamTests {
    /// Writes lines into a pipe and reads them back through the provider, as `frangerctl monitor --native-stdin` does.
    func feed(_ lines: [NativeStream.Line], extra: [Data] = []) -> (NativeStreamProvider, [AccessEvent]) {
        var fds: [Int32] = [0, 0]
        pipe(&fds)
        for l in lines { NativeStream.encode(l).withUnsafeBytes { _ = write(fds[1], $0.baseAddress, $0.count) } }
        for d in extra { d.withUnsafeBytes { _ = write(fds[1], $0.baseAddress, $0.count) } }
        close(fds[1])
        let p = NativeStreamProvider(fileDescriptor: fds[0], interest: { $0.contains("/.ssh/") }, lock: NSLock())
        var got: [AccessEvent] = []
        p.run { got.append($0) }
        close(fds[0])
        return (p, got)
    }

    let proc = ProcessIdentity(executablePath: "/tmp/evil", pid: 42)

    @Test func eventsAndHealthRoundTrip() {
        let key = AccessEvent(kind: .open, time: Date(timeIntervalSince1970: 1_000), process: proc,
                              paths: [EventPath(role: .file, path: "/Users/u/.ssh/id_ed25519")], write: false)
        let boring = AccessEvent(kind: .open, time: Date(), process: proc,
                                 paths: [EventPath(role: .file, path: "/Users/u/notes.txt")], write: false)
        var c = NativeStream.Counters()
        c.events = 9_000
        c.byType = ["open": 8_000, "exec": 1_000]
        c.dropped = 3
        let (p, got) = feed([.init(event: key), .init(event: boring), .init(counters: c)], extra: [Data("not json\n".utf8)])
        #expect(got == [key]) // the user's rules re-check what the client sent
        #expect(p.health.isNative)
        #expect(p.health.lines == 9_000)
        #expect(p.health.dropped == 3)
        #expect(p.health.parseFailures == 1)
        #expect(p.health.schemaDrift.isEmpty)
    }

    @Test func clientFailureIsReported() {
        var c = NativeStream.Counters()
        c.stopped = "not entitled"
        let (p, _) = feed([.init(counters: c)])
        #expect(p.health.state == .failed)
        #expect(p.health.lastError == "not entitled")

        var s = NativeStream.Counters()
        s.stopped = "stopped"
        #expect(feed([.init(counters: s)]).0.health.state == .stopped)
    }
}

@Suite struct RunModeTests {
    func health(native: Bool, state: MonitorHealth.State = .running, age: TimeInterval = 0) -> MonitorHealth {
        var h = MonitorHealth()
        h.provider = native ? MonitorHealth.nativeProvider : "eslogger"
        h.state = state
        h.updatedAt = Date().addingTimeInterval(-age)
        return h
    }

    @Test func modeFollowsWhatIsActuallyRunning() {
        #expect(RunMode.evaluate(health: health(native: true), sipEnabled: true) == .full)
        #expect(RunMode.evaluate(health: health(native: true), sipEnabled: false) == .developer)
        // eslogger, nothing, stopped or stale native client: reduced.
        #expect(RunMode.evaluate(health: health(native: false), sipEnabled: true) == .reduced)
        #expect(RunMode.evaluate(health: nil, sipEnabled: false) == .reduced)
        #expect(RunMode.evaluate(health: health(native: true, state: .stopped), sipEnabled: true) == .reduced)
        #expect(RunMode.evaluate(health: health(native: true, age: 600), sipEnabled: true) == .reduced)
    }

    @Test func everyFeatureSaysWhatEachModeDoes() {
        for f in ModeFeature.all {
            for m in RunMode.allCases { #expect(!f.support(in: m).text.isEmpty) }
            // Native modes never do less than reduced mode.
            #expect(f.support(in: .full).level >= f.support(in: .reduced).level)
            #expect(f.support(in: .developer).level == f.support(in: .full).level)
        }
    }
}

@Suite struct NativeClientInstallTests {
    @Test func onlyRootOwnedChainsAreSafeForSudo() throws {
        #expect(NativeClientInstall.isRootOnly("/usr/bin/true"))
        #expect(!NativeClientInstall.isRootOnly("relative/franger-es"))
        #expect(!NativeClientInstall.isRootOnly("/nonexistent/franger-es"))

        // A file the user owns, as in a build folder or Franger.app in the user's folder.
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("franger-root-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let mine = dir.appendingPathComponent("franger-es").path
        FileManager.default.createFile(atPath: mine, contents: Data())
        #expect(!NativeClientInstall.isRootOnly(PathDisplay.canonical(mine)))

        // A symlink to a root-owned binary is still refused: the link itself could be re-pointed.
        let link = dir.appendingPathComponent("link").path
        try FileManager.default.createSymbolicLink(atPath: link, withDestinationPath: "/usr/bin/true")
        #expect(!NativeClientInstall.isRootOnly(link))
    }

    @Test func commandsNeverSudoAUserWritableClient() {
        #expect(Coverage.nativeCommand().contains("sudo \(NativeClientInstall.path) stream"))
        #expect(NativeClientInstall.installCommand(from: "/Users/me/x/franger-es")
                == "sudo /usr/bin/install -o root -g wheel -m 755 /Users/me/x/franger-es \(NativeClientInstall.path)")
    }

    @Test func installPinsTheCodeHashSeenWhenShown() throws {
        // A tiny single-architecture program, built and ad-hoc signed in a temp folder, stands in for franger-es.
        // Nothing is installed: the script is only syntax-checked, and its codesign check is run as the user.
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("frri-\(UUID().uuidString.prefix(6))").path
        try FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(atPath: dir) }
        func run(_ exe: String, _ args: [String], stdin: String? = nil) throws -> Int32 {
            let p = Process(); p.executableURL = URL(fileURLWithPath: exe); p.arguments = args
            p.standardOutput = FileHandle.nullDevice; p.standardError = FileHandle.nullDevice
            let pipe = Pipe(); if stdin != nil { p.standardInput = pipe }
            try p.run()
            if let stdin { pipe.fileHandleForWriting.write(Data(stdin.utf8)); try pipe.fileHandleForWriting.close() }
            p.waitUntilExit(); return p.terminationStatus
        }
        let bin = dir + "/franger-es", other = dir + "/other"
        for (out, code) in [(bin, 0), (other, 1)] {
            #expect(try run("/usr/bin/cc", ["-x", "c", "-o", out, "-"], stdin: "int main(void){return \(code);}") == 0)
            #expect(try run("/usr/bin/codesign", ["-s", "-", "-f", out]) == 0)
        }
        let hash = try #require(NativeClientInstall.codeHash(bin))
        let script = try #require(NativeClientInstall.installScript(from: bin))
        #expect(script.contains(hash) && script.contains("/usr/bin/codesign -v -R=") && script.hasSuffix("/bin/mv -f \"$t\" \(NativeClientInstall.path)"))
        #expect(NativeClientInstall.installCommand(from: bin).hasPrefix("sudo /bin/sh -c '"))
        #expect(try run("/bin/sh", ["-n", "-c", script]) == 0)                                   // valid shell
        #expect(try run("/usr/bin/codesign", ["-v", "-R=" + NativeClientInstall.pinnedRequirement(hash), bin]) == 0)
        #expect(try run("/usr/bin/codesign", ["-v", "-R=" + NativeClientInstall.pinnedRequirement(hash), other]) != 0)
    }
}
