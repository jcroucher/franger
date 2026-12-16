import CryptoKit
import Foundation
import Security
import Testing
@testable import FrangerMonitor

/// The system extension's checks: who may subscribe to what, and who gets which event. Synthetic paths and
/// accounts only; nothing here touches the file system.
struct ExtensionLinkTests {
    let me: uid_t = 501
    let other: uid_t = 502
    let homes: [uid_t: String] = [501: "/Users/me", 502: "/Users/other"]
    /// Symlinks, as realpath would resolve them.
    let links = ["/Users/me/link-out": "/Users/other/.ssh", "/home/me": "/Users/me", "/tmp/mine": "/private/tmp/mine"]
    let key = SymmetricKey(data: Data(repeating: 7, count: 32))
    let owners: [String: uid_t] = ["/private/tmp/mine": 501, "/private/tmp/theirs": 502, "/Volumes/Work/proj": 501]

    func validate(uid: uid_t? = nil, home: String = "/Users/me", data: String? = "/Users/me/Library/Application Support/Franger",
                  watch: [String] = []) throws -> ExtensionSubscription {
        try ExtensionSubscription.validate(uid: uid ?? me, home: home, data: data, watch: watch,
                                           userHome: { homes[$0] }, owner: { owners[$0] },
                                           canonical: { links[$0] ?? $0 })
    }

    @Test func homeMustBeTheCallers() throws {
        #expect(throws: ExtensionSubscription.Refusal.root) { try validate(uid: 0, home: "/var/root") }
        #expect(throws: ExtensionSubscription.Refusal.unknownUser) { try validate(uid: 777) }
        #expect(throws: ExtensionSubscription.Refusal.notYourHome) { try validate(home: "/Users/other") }
        #expect(throws: ExtensionSubscription.Refusal.notYourHome) { try validate(home: "/") }
        // A path that resolves to the caller's home is theirs.
        #expect(try validate(home: "/home/me").home == "/Users/me")
    }

    @Test func dataFolderMustBeTheirs() throws {
        #expect(throws: ExtensionSubscription.Refusal.dataNotYours) { try validate(data: "/Users/other/Library/Application Support/Franger") }
        #expect(throws: ExtensionSubscription.Refusal.dataNotYours) { try validate(data: "/private/tmp/theirs") }
        #expect(throws: ExtensionSubscription.Refusal.dataNotYours) { try validate(data: "relative/path") }
        // A sandbox data folder outside home that the caller owns is fine.
        #expect(try validate(data: "/tmp/mine").data == "/private/tmp/mine")
    }

    @Test func watchPathsOfOthersAreLeftOut() throws {
        let s = try validate(watch: ["/Users/me/Projects/shop/.env", "/tmp/mine", "/Volumes/Work/proj",
                                     "/Users/other/.ssh", "/Users/me/link-out", "/private/tmp/theirs", "relative", "/Users/me/Projects/shop/.env"])
        #expect(s.watch == ["/Users/me/Projects/shop/.env", "/private/tmp/mine", "/Volumes/Work/proj"])
        // Including a symlink inside home that points at someone else's folder.
        #expect(s.ignored == ["/Users/other/.ssh", "/Users/me/link-out", "/private/tmp/theirs", "relative"])
        #expect(throws: ExtensionSubscription.Refusal.tooMany) {
            try validate(watch: Array(repeating: "/Users/me/x", count: ExtensionSubscription.maxWatch + 1))
        }
        // `/Users/meeting` is not inside `/Users/me`.
        #expect(try validate(watch: ["/Users/meeting/x"]).ignored == ["/Users/meeting/x"])
    }

    func event(_ kind: EventKind, _ path: String) -> AccessEvent {
        AccessEvent(kind: kind, time: Date(timeIntervalSince1970: 0), process: ProcessIdentity(executablePath: "/usr/bin/x", pid: 10),
                    paths: [EventPath(role: .file, path: path)], write: false)
    }

    func delivers(_ e: AccessEvent, euid: uid_t, ruid: uid_t? = nil, to s: ExtensionSubscription,
                  owners: [String: uid_t] = [:]) -> Bool {
        ExtensionRouting.deliver(e, euid: euid, ruid: ruid ?? euid, owners: owners, to: s, rules: s.rules, key: key) != nil
    }

    @Test func eventsGoOnlyToTheUserTheyConcern() throws {
        let mine = try validate(watch: ["/Volumes/Work/proj"])
        // Someone else's process opening my SSH key, or an env file in a folder I watch: mine to know.
        #expect(delivers(event(.open, "/Users/me/.ssh/id_ed25519"), euid: other, to: mine))
        #expect(delivers(event(.open, "/Volumes/Work/proj/.env"), euid: other, to: mine))
        // A new launch daemon affects every account.
        #expect(delivers(event(.create, "/Library/LaunchDaemons/com.evil.plist"), euid: other, to: mine))
        // Their process with their own files, even ones my rules match by name anywhere: not mine to see.
        for p in ["/Users/other/.ssh/id_ed25519", "/Users/other/proj/.env", "/Users/other/proj/.env.keys",
                  "/Users/other/vault.kdbx", "/private/tmp/theirs/.env"] {
            #expect(!delivers(event(.open, p), euid: other, to: mine, owners: [p: other]), "\(p)")
        }
        // Unless the event says the file is mine, wherever it is.
        #expect(delivers(event(.open, "/srv/shared/.env"), euid: other, to: mine, owners: ["/srv/shared/.env": me]))
        #expect(!delivers(event(.open, "/srv/shared/.env"), euid: other, to: mine, owners: ["/srv/shared/.env": other]))
        // Their lineage and copies stay theirs.
        #expect(!delivers(event(.exec, "/usr/bin/curl"), euid: other, to: mine))
        #expect(!delivers(event(.create, "/private/tmp/x"), euid: other, to: mine))
        // My own processes' lineage, copies and name matches anywhere are mine.
        #expect(delivers(event(.exec, "/usr/bin/curl"), euid: me, to: mine))
        #expect(delivers(event(.fork, "/bin/zsh"), euid: 0, ruid: me, to: mine)) // sudo
        #expect(delivers(event(.create, "/private/tmp/x"), euid: me, to: mine))
        #expect(delivers(event(.open, "/private/tmp/theirs/.env"), euid: me, to: mine))
        // An uninteresting open by me isn't passed on.
        #expect(!delivers(event(.open, "/Users/me/Documents/notes.txt"), euid: me, to: mine))
    }

    @Test func anotherAccountsPathsAreHiddenInMovesAndCopies() throws {
        let mine = try validate()
        for kind in [EventKind.rename, .clone, .copyfile] {
            // Another account's process copies my key into its own home: I learn that it happened, not where to.
            let out = AccessEvent(kind: kind, time: Date(timeIntervalSince1970: 0), process: ProcessIdentity(executablePath: "/usr/bin/x", pid: 10),
                                  paths: [EventPath(role: .source, path: "/Users/me/.ssh/id_ed25519"),
                                          EventPath(role: .destination, path: "/Users/other/loot/id_ed25519")], write: true)
            let got = try #require(ExtensionRouting.deliver(out, euid: other, ruid: other, owners: ["/Users/other/loot/id_ed25519": other],
                                                           to: mine, rules: mine.rules, key: key))
            #expect(got.paths == [EventPath(role: .source, path: "/Users/me/.ssh/id_ed25519"),
                                  EventPath(role: .destination, path: ExtensionRouting.hidden)], "\(kind)")
            // The other way round (their key into my folder): the destination is mine, their source stays hidden.
            let into = AccessEvent(kind: kind, time: Date(timeIntervalSince1970: 0), process: ProcessIdentity(executablePath: "/usr/bin/x", pid: 10),
                                   paths: [EventPath(role: .source, path: "/Users/other/.ssh/id_ed25519"),
                                           EventPath(role: .destination, path: "/Users/me/.ssh/id_other")], write: true)
            let got2 = try #require(ExtensionRouting.deliver(into, euid: other, ruid: other, owners: [:], to: mine, rules: mine.rules, key: key))
            #expect(got2.paths.map(\.path) == [ExtensionRouting.hidden, "/Users/me/.ssh/id_other"], "\(kind)")
            // My own process copying out: I see everything.
            #expect(ExtensionRouting.deliver(out, euid: me, ruid: me, owners: [:], to: mine, rules: mine.rules, key: key) == out)
        }
        #expect(!ExtensionRouting.hidden.hasPrefix("/"))
    }

    @Test func anotherAccountsDetailsAreLeftOut() throws {
        let mine = try validate()
        // Another account runs its own program, from its own folder, that opens my key.
        let proc = ProcessIdentity(executablePath: "/Users/other/tools/grab", signingID: "grab", teamID: "ABCDE12345", cdhash: "ab12", pid: 10, ppid: 9)
        let e = AccessEvent(kind: .open, time: Date(timeIntervalSince1970: 0), process: proc,
                            paths: [EventPath(role: .file, path: "/Users/me/.ssh/id_ed25519")], write: false,
                            behaviour: .keychainDump, cwd: "/Users/other/secret-project", childPid: 11, agent: "Claude Code")
        let got = try #require(ExtensionRouting.deliver(e, euid: other, ruid: other, owners: [:], to: mine, rules: mine.rules, key: key))
        #expect(got.process.executablePath == ExtensionRouting.hiddenProgram("/Users/other/tools/grab", key: key))
        #expect(got.process.executablePath.hasPrefix("(another account's program ") && !got.process.executablePath.contains("grab"))
        #expect(got.process.signingID == "grab" && got.process.teamID == "ABCDE12345" && got.process.cdhash == "ab12" && got.process.pid == 10)
        #expect(got.cwd == nil && got.behaviour == nil && got.agent == nil && got.childPid == nil)
        #expect(got.paths == e.paths)
        // A system program keeps its path; a working folder of mine stays.
        var sys = e
        sys.process.executablePath = "/usr/bin/scp"
        sys.cwd = "/Users/me/Projects"
        let got2 = try #require(ExtensionRouting.deliver(sys, euid: other, ruid: other, owners: [:], to: mine, rules: mine.rules, key: key))
        #expect(got2.process.executablePath == "/usr/bin/scp" && got2.cwd == "/Users/me/Projects")
        // Different programs stay different (baselines and exclusions don't merge them); the same one stays the same.
        let a = ExtensionRouting.hiddenProgram("/Users/other/tools/a", key: key)
        #expect(a == ExtensionRouting.hiddenProgram("/Users/other/tools/a", key: key))
        #expect(a != ExtensionRouting.hiddenProgram("/Users/other/tools/b", key: key))
        #expect(a != ExtensionRouting.hiddenProgram("/Users/other/tools/a", key: SymmetricKey(size: .bits256)))
        // A script runtime keeps its name, so lineage rules still see it.
        let node = ExtensionRouting.hiddenProgram("/Users/other/.nvm/versions/node/v22/bin/node", key: key)
        #expect(StealerRules.runtime(forExecutable: node) == "node" && !node.contains("nvm"))
        #expect(!node.hasPrefix("/"))
        // My own events are passed on whole.
        #expect(ExtensionRouting.deliver(e, euid: me, ruid: me, owners: [:], to: mine, rules: mine.rules, key: key) == e)
    }

    @Test func requirementsAreValidAndPinTheTeam() throws {
        for (text, ids) in [(ExtensionLink.clientRequirement, [ExtensionLink.appID, ExtensionLink.frangerctlID]),
                            (ExtensionLink.extensionRequirement, [ExtensionLink.extensionID])] {
            var req: SecRequirement?
            #expect(SecRequirementCreateWithString(text as CFString, [], &req) == errSecSuccess)
            #expect(text.contains("certificate leaf[subject.OU] = \"W6G9R6W5R8\""))
            #expect(text.contains("anchor apple generic"))
            for id in ids { #expect(text.contains("identifier \"\(id)\"")) }
        }
        #expect(!ExtensionLink.extensionRequirement.contains(ExtensionLink.appID + "\""))
        #expect(ExtensionLink.machService.hasPrefix(ExtensionLink.teamID + "."))
    }
}
