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

    @Test func eventsGoOnlyToTheUserTheyConcern() throws {
        let mine = try validate().rules
        // Someone else's process opening my SSH key: mine to know.
        #expect(ExtensionRouting.delivers(event(.open, "/Users/me/.ssh/id_ed25519"), euid: other, ruid: other, to: me, rules: mine))
        // Their process opening their own files, or running something: not mine to see.
        #expect(!ExtensionRouting.delivers(event(.open, "/Users/other/.ssh/id_ed25519"), euid: other, ruid: other, to: me, rules: mine))
        #expect(!ExtensionRouting.delivers(event(.exec, "/usr/bin/curl"), euid: other, ruid: other, to: me, rules: mine))
        #expect(!ExtensionRouting.delivers(event(.create, "/private/tmp/x"), euid: other, ruid: other, to: me, rules: mine))
        // My own processes' lineage and possible copies are mine.
        #expect(ExtensionRouting.delivers(event(.exec, "/usr/bin/curl"), euid: me, ruid: me, to: me, rules: mine))
        #expect(ExtensionRouting.delivers(event(.fork, "/bin/zsh"), euid: 0, ruid: me, to: me, rules: mine)) // sudo
        #expect(ExtensionRouting.delivers(event(.create, "/private/tmp/x"), euid: me, ruid: me, to: me, rules: mine))
        // An uninteresting open by me isn't passed on.
        #expect(!ExtensionRouting.delivers(event(.open, "/Users/me/Documents/notes.txt"), euid: me, ruid: me, to: me, rules: mine))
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
