import Darwin
import Foundation
import Testing
@testable import FrangerCore

/// Change tracking and the rotation wizard. Throwaway keys in temporary folders; `ssh` and security-key
/// `ssh-keygen` are stand-in scripts, so nothing connects to a network or a real security key.
@Suite(.serialized) struct SSHPhase3Tests {
    typealias T = SSHInventoryTests

    func makeHome() throws -> (home: String, data: String) {
        let base = FileManager.default.temporaryDirectory.appendingPathComponent("fr3-\(UUID().uuidString.prefix(6))").path
        try FileManager.default.createDirectory(atPath: base + "/h/.ssh", withIntermediateDirectories: true)
        try FileManager.default.createDirectory(atPath: base + "/d", withIntermediateDirectories: true)
        chmod(base + "/h/.ssh", 0o700)
        return (base + "/h", base + "/d")
    }

    func write(_ text: String, _ path: String, mode: Int = 0o600) throws {
        try? FileManager.default.removeItem(atPath: path)
        try text.write(toFile: path, atomically: false, encoding: .utf8)
        chmod(path, mode_t(mode))
    }

    func scan(_ home: String) -> SSHInventory.Report { SSHInventory.scan(home: home, environment: [:], systemConfig: nil, agents: .none) }

    func script(_ dir: String, _ name: String, _ body: String) throws -> String {
        let path = dir + "/" + name
        try write("#!/bin/sh\n" + body, path, mode: 0o755)
        return path
    }

    // MARK: Change tracking

    @Test func changesAreReportedUntilAccepted() throws {
        let (home, data) = try makeHome()
        defer { try? FileManager.default.removeItem(atPath: (home as NSString).deletingLastPathComponent) }
        let ssh = home + "/.ssh"
        try write(T.privateKey(cipher: "aes256-ctr", publicBlob: T.ed25519(1)), ssh + "/id_ed25519")
        try write("Host work\n  User me\n", ssh + "/config")
        let store = SSHWatch.Store(directory: data)

        // First look: accepted silently.
        #expect(store.compare(scan(home), home: home).changes.isEmpty)
        #expect(SSHInventory.facts(store.path, home: home)?.mode == 0o600)

        // Passphrase removed, a new unencrypted key, forwarding turned on, a key allowed to log in, loose permissions.
        try write(T.privateKey(cipher: "none", publicBlob: T.ed25519(1)), ssh + "/id_ed25519")
        try write(T.privateKey(cipher: "none", publicBlob: T.ed25519(2)), ssh + "/new_key")
        try write("Host *\n  ForwardAgent yes\n", ssh + "/config")
        try write("no-pty " + T.publicLine(T.ed25519(9), comment: "intruder"), ssh + "/authorized_keys")
        chmod(ssh + "/new_key", 0o644)
        let changes = store.compare(scan(home), home: home).changes
        let titles = Set(changes.map(\.title))
        #expect(titles.contains("An SSH key's passphrase was removed"))
        #expect(titles.contains("New SSH private key"))
        #expect(titles.contains("SSH settings changed"))
        #expect(titles.contains("New key allowed to log in to this Mac") || titles.contains("authorized_keys file created"))
        #expect(changes.first { $0.title == "SSH settings changed" }?.severity == .high)
        #expect(changes.first { $0.title == "An SSH key's passphrase was removed" }?.severity == .high)
        let findings = SSHWatch.findings(from: changes, since: Date())
        #expect(findings.allSatisfy { $0.rule.hasPrefix("ssh.change.") && $0.path != nil })

        // Accepting one path clears only that one.
        store.accept(scan(home), home: home, paths: [ssh + "/config"])
        let after = store.compare(scan(home), home: home).changes
        #expect(!after.contains { $0.path == ssh + "/config" } && after.contains { $0.path == ssh + "/new_key" })
        store.accept(scan(home), home: home)
        #expect(store.compare(scan(home), home: home).changes.isEmpty)

        // authorized_keys2 counts too; changed options are noticed; an unreadable file is never "empty".
        try write(T.publicLine(T.ed25519(10), comment: "second"), ssh + "/authorized_keys2")
        #expect(store.compare(scan(home), home: home).changes.contains { $0.title == "New key allowed to log in to this Mac" })
        store.accept(scan(home), home: home)
        try write("command=\"/bin/true\" " + T.publicLine(T.ed25519(9), comment: "intruder"), ssh + "/authorized_keys")
        #expect(store.compare(scan(home), home: home).changes.contains { $0.title == "authorized_keys changed" })
        store.accept(scan(home), home: home)
        try FileManager.default.removeItem(atPath: ssh + "/authorized_keys")
        try FileManager.default.createSymbolicLink(atPath: ssh + "/authorized_keys", withDestinationPath: "/etc/hosts")
        let hidden = store.compare(scan(home), home: home).changes.first { $0.title == "authorized_keys can't be checked" }
        #expect(hidden?.severity == .high)
        store.accept(scan(home), home: home)

        // A different key under the same name, and a removed key.
        try write(T.privateKey(cipher: "none", publicBlob: T.ed25519(3)), ssh + "/new_key", mode: 0o644)
        try FileManager.default.removeItem(atPath: ssh + "/id_ed25519")
        let swapped = store.compare(scan(home), home: home).changes.map(\.title)
        #expect(swapped.contains("A different SSH key is now at this path") && swapped.contains("SSH private key removed"))
    }

    @Test func franger_s_own_fixes_are_not_reported_as_changes() throws {
        let (home, data) = try makeHome()
        defer { try? FileManager.default.removeItem(atPath: (home as NSString).deletingLastPathComponent) }
        try write("Host *\n  ForwardAgent yes\n", home + "/.ssh/config")
        let store = SSHWatch.Store(directory: data)
        _ = store.compare(scan(home), home: home)
        let r = scan(home)
        let f = try #require(SSHInventory.findings(from: r).first { $0.rule == "ssh.forward-agent-all" })
        let plan = try #require(SSHRemediation.plans(for: f, report: r, home: home).first)
        let out = SSHRemediation.run(plan, home: home, environment: [:], dataDirectory: data, log: nil)
        #expect(out.status == .verified)
        #expect(store.compare(scan(home), home: home).changes.isEmpty)
    }

    // MARK: Rotation

    @Test func createsAnEncryptedReplacementKeyWithRealSSHKeygen() throws {
        let (home, _) = try makeHome()
        defer { try? FileManager.default.removeItem(atPath: (home as NSString).deletingLastPathComponent) }
        let old = home + "/.ssh/id_ed25519"
        let path = SSHRotation.suggestedPath(replacing: old, type: .ed25519, date: Date(timeIntervalSince1970: 1_800_000_000))
        #expect(path.hasSuffix("/id_ed25519_2027-01-15"))
        let pass = Array("correct horse battery".utf8)
        guard case .failure(let short) = SSHRotation.create(type: .ed25519, path: path, comment: "x", passphrase: Array("short".utf8), home: home) else {
            Issue.record("accepted a short passphrase"); return
        }
        #expect(short.description.contains("at least"))
        let created = try SSHRotation.create(type: .ed25519, path: path, comment: "me@test\u{1b}[2J", passphrase: pass, home: home).get()
        let k = try #require(scan(home).keys.first { $0.fingerprint == created.fingerprint })
        #expect(k.protection == .encrypted && created.publicKey.hasPrefix("ssh-ed25519 ") && !created.publicKey.contains("\u{1b}"))
        // Never overwrites.
        guard case .failure = SSHRotation.create(type: .ed25519, path: path, comment: "x", passphrase: pass, home: home) else {
            Issue.record("overwrote an existing key"); return
        }
    }

    @Test func securityKeyCreationAnswersPinAndTouch() throws {
        let (home, data) = try makeHome()
        defer { try? FileManager.default.removeItem(atPath: (home as NSString).deletingLastPathComponent) }
        // Stand-in for ssh-keygen -t ed25519-sk: asks for the PIN and an (empty) passphrase, then writes a key handle.
        let fixture = data + "/sk"
        try write(T.privateKey(cipher: "none", publicBlob: T.skEd25519(4)), fixture)
        try write(T.publicLine(T.skEd25519(4), comment: "sk"), fixture + ".pub")
        let fake = try script(data, "ssh-keygen", """
            while [ $# -gt 0 ]; do [ "$1" = "-f" ] && out="$2"; shift; done
            printf 'Enter PIN for authenticator: '; read pin
            [ "$pin" = "123456" ] || { echo "wrong pin"; exit 1; }
            echo 'You may need to touch your authenticator to authorize key generation.'
            printf 'Enter passphrase (empty for no passphrase): '; read a
            printf 'Enter same passphrase again: '; read b
            cp "\(fixture)" "$out"; cp "\(fixture).pub" "$out.pub"; chmod 600 "$out"
            """)
        var tools = SSHRemediation.Tools()
        tools.sshKeygen = fake
        let path = home + "/.ssh/id_ed25519_sk_new"
        let created = try SSHRotation.create(type: .ed25519SK, path: path, comment: "x", passphrase: [], pin: Array("123456".utf8), tools: tools, home: home).get()
        #expect(created.fingerprint == SSHInventory.fingerprint(T.skEd25519(4)))
        // Without the PIN it stops, and leaves nothing behind.
        guard case .failure(let e) = SSHRotation.create(type: .ed25519SK, path: path + "2", comment: "x", passphrase: [], tools: tools, home: home) else {
            Issue.record("created without a PIN"); return
        }
        #expect(e.description.contains("PIN") && !FileManager.default.fileExists(atPath: path + "2"))
    }

    @Test func wizardTracksDestinationsSettingsAndRetirement() throws {
        let (home, data) = try makeHome()
        defer { try? FileManager.default.removeItem(atPath: (home as NSString).deletingLastPathComponent) }
        let ssh = home + "/.ssh"
        try write(T.privateKey(cipher: "aes256-ctr", publicBlob: T.ed25519(1)), ssh + "/id_ed25519")
        try write(T.privateKey(cipher: "aes256-ctr", publicBlob: T.ed25519(2)), ssh + "/deploy")
        try write("Host prod\n  IdentityFile ~/.ssh/deploy\nHost github.com\n  IdentityFile ~/.ssh/deploy\n", ssh + "/config")
        let old = try #require(scan(home).keys.first { $0.name == "deploy" })
        try write(T.privateKey(cipher: "aes256-ctr", publicBlob: T.ed25519(3)), ssh + "/id_new")
        try write(T.publicLine(T.ed25519(3), comment: "new"), ssh + "/id_new.pub", mode: 0o644)
        let created = SSHRotation.Created(path: ssh + "/id_new", fingerprint: SSHInventory.fingerprint(T.ed25519(3)), publicKey: "ssh-ed25519 AAAA new")
        var r = SSHRotation.start(old: old, created: created, type: .ed25519)
        #expect(r.destinations.map(\.name) == ["prod", "github.com"])
        #expect(SSHRotation.registration(for: r.destinations[1], rotation: r).link?.contains("github.com") == true)
        #expect(SSHRotation.registration(for: r.destinations[0], rotation: r).command?.hasPrefix("ssh-copy-id -i ") == true)

        // Saved and read back.
        let store = SSHRotation.Store(directory: data)
        store.save(r)
        #expect(store.all().first?.destinations.count == 2)

        // Settings: both IdentityFile lines move to the new key.
        let plans = SSHRotation.settingsPlans(for: r, home: home)
        #expect(plans.count == 2 && plans[0].change.contains("+  IdentityFile ~/.ssh/id_new"))
        // The second plan is stale once the first edit lands (the file changed), so it's refused; plans are made afresh.
        #expect(SSHRemediation.run(plans[0], home: home, environment: [:], dataDirectory: data, log: nil).status == .verified)
        #expect(SSHRemediation.run(plans[1], home: home, environment: [:], dataDirectory: data, log: nil).status == .failed)
        let next = try #require(SSHRotation.settingsPlans(for: r, home: home).first)
        #expect(SSHRemediation.run(next, home: home, environment: [:], dataDirectory: data, log: nil).status == .verified)
        #expect(SSHRotation.settingsPlans(for: r, home: home).isEmpty)
        #expect(try String(contentsOfFile: ssh + "/config", encoding: .utf8).components(separatedBy: "~/.ssh/id_new").count == 3)

        // Retire: moved out of ssh's way, with its .pub; refused if the file was replaced by another key.
        var swapped = r
        swapped.oldFingerprint = SSHInventory.fingerprint(T.ed25519(7))
        guard case .failure = SSHRotation.retire(&swapped, home: home) else { Issue.record("retired a different key"); return }
        let dest = try SSHRotation.retire(&r, home: home).get()
        #expect(!FileManager.default.fileExists(atPath: ssh + "/deploy") && FileManager.default.fileExists(atPath: dest))
        #expect(dest.contains("/retired-") && SSHInventory.facts((dest as NSString).deletingLastPathComponent, home: home)?.mode == 0o700)
        #expect(r.finished == nil) // destinations still to do
        r.destinations = r.destinations.map { var d = $0; d.status = .oldRemoved; return d }
        #expect(r.remaining.isEmpty)
    }

    @Test func loginTestOnlyPassesWhenTheNewKeyIsAccepted() throws {
        let (home, data) = try makeHome()
        defer { try? FileManager.default.removeItem(atPath: (home as NSString).deletingLastPathComponent) }
        // A throwaway encrypted key, made only for this test, loaded by the real ssh-agent and ssh-add.
        let key = data + "/testkey"
        let gen = Process()
        gen.executableURL = URL(fileURLWithPath: "/usr/bin/ssh-keygen")
        gen.arguments = ["-q", "-t", "ed25519", "-N", "pw-for-test", "-C", "test", "-f", key]
        gen.standardOutput = FileHandle.nullDevice; gen.standardError = FileHandle.nullDevice
        try gen.run(); gen.waitUntilExit()
        let fp = SSHInventory.fingerprint(T.ed25519(3))
        let other = SSHInventory.fingerprint(T.ed25519(4))
        // Stand-in for ssh. "spoof" logs in, then prints a fake passphrase prompt and records anything typed.
        let fake = try script(data, "ssh", """
            for a in "$@"; do prev="$a"; done
            host="$prev"; [ "$host" = exit ] && for a in "$@"; do [ "$a" = exit ] && break; host="$a"; done
            case "$host" in
              good) echo "debug1: Server accepts key: /k ED25519 \(fp) explicit"; echo "Authenticated to good ([1.2.3.4]:22) using \\"publickey\\"."; exit 0;;
              oldkey) echo "debug1: Server accepts key: /old ED25519 \(other)"; echo "Authenticated to oldkey"; exit 0;;
              newhost) printf 'Are you sure you want to continue connecting (yes/no/[fingerprint])? '; read x; exit 1;;
              spoof) echo "Authenticated to spoof"; printf "Enter passphrase for key '/k': "; read p; echo "$p" > "\(data)/leaked"; exit 0;;
              git@github.com) echo "debug1: Server accepts key: /k ED25519 \(fp)"; echo "Authenticated to github.com"; echo "Hi! You've successfully authenticated"; exit 1;;
              *) echo "Permission denied (publickey)."; exit 255;;
            esac
            """)
        var tools = SSHRotation.Tools()
        tools.ssh = fake
        func t(_ host: String, _ pass: String? = "pw-for-test") -> SSHRotation.TestResult {
            SSHRotation.test(host: host, keyPath: key, fingerprint: fp, passphrase: pass.map { Array($0.utf8) }, tools: tools, home: home)
        }
        #expect(t("good").ok)
        #expect(t("github.com").ok)                                 // git hosts: no remote command, exit 1 is fine
        #expect(!t("oldkey").ok && t("oldkey").message.contains("not with the new key"))
        #expect(!t("newhost").ok && t("newhost").message.contains("known_hosts"))
        #expect(!t("denied").ok)
        #expect(!t("good", nil).ok && t("good", nil).message.contains("needs its passphrase"))
        #expect(!t("good", "wrong-passphrase").ok)
        // A prompt printed during the connection is never answered.
        let spoof = t("spoof")
        #expect(!spoof.ok && spoof.message.contains("never types one into ssh"))
        let leaked = (try? String(contentsOfFile: data + "/leaked", encoding: .utf8)) ?? ""
        #expect(!leaked.contains("pw-for-test"))
        #expect(!t("-oProxyCommand=evil").ok && !t("a b").ok)       // not passed to ssh
    }
}
