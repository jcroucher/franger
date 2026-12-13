import Foundation
import Testing
@testable import FrangerCore

/// Synthetic credentials only. Token-shaped strings are assembled at runtime so none appears in the source.
@Suite struct CredentialInventoryTests {
    static let fakeGitHub = "gh" + "p_" + String(repeating: "A1b2", count: 9)
    static let fakeNpm = "np" + "m_" + String(repeating: "Zz9", count: 12)
    static let fakeAWSID = "AK" + "IA" + String(repeating: "Q", count: 16)
    static let fakeSecret = String(repeating: "s3cr3t", count: 6)

    func makeHome() throws -> String {
        let home = FileManager.default.temporaryDirectory.appendingPathComponent("franger-inv-\(UUID().uuidString)").path
        for dir in [".aws", ".ssh", ".docker", ".kube", ".config/gh"] {
            try FileManager.default.createDirectory(atPath: home + "/" + dir, withIntermediateDirectories: true)
        }
        return home
    }

    func write(_ text: String, _ home: String, _ rel: String, mode: Int = 0o600) throws {
        try text.write(toFile: home + "/" + rel, atomically: true, encoding: .utf8)
        chmod(home + "/" + rel, mode_t(mode))
    }

    func item(_ items: [CredentialItem], _ suffix: String) throws -> CredentialItem {
        try #require(items.first { $0.path.hasSuffix(suffix) })
    }

    /// Builds an openssh-key-v1 private key with the given cipher and key type (no real key material).
    static func opensshKey(cipher: String, type: String) -> String {
        func u32(_ n: Int) -> [UInt8] { [UInt8(n >> 24 & 0xff), UInt8(n >> 16 & 0xff), UInt8(n >> 8 & 0xff), UInt8(n & 0xff)] }
        func str(_ b: [UInt8]) -> [UInt8] { u32(b.count) + b }
        let pub = str(Array(type.utf8)) + str([UInt8](repeating: 7, count: 32))
        let bytes = Array("openssh-key-v1".utf8) + [0] + str(Array(cipher.utf8)) + str(Array((cipher == "none" ? "none" : "bcrypt").utf8))
            + str([]) + u32(1) + str(pub) + str([UInt8](repeating: 1, count: 64))
        return "-----BEGIN OPENSSH PRIVATE KEY-----\n" + Data(bytes).base64EncodedString(options: .lineLength64Characters)
            + "\n-----END OPENSSH PRIVATE KEY-----\n"
    }

    @Test func findsPlaintextTokensWithoutKeepingValues() throws {
        let home = try makeHome()
        defer { try? FileManager.default.removeItem(atPath: home) }
        try write("registry=https://registry.npmjs.org/\n//registry.npmjs.org/:_authToken=\(Self.fakeNpm)\n", home, ".npmrc")
        try write("[default]\naws_access_key_id = \(Self.fakeAWSID)\naws_secret_access_key = \(Self.fakeSecret)\n[temp]\naws_access_key_id=x\naws_secret_access_key=y\naws_session_token=z\n", home, ".aws/credentials")
        try write("https://alice:\(Self.fakeGitHub)@github.com\n", home, ".git-credentials")
        try write("[credential]\n\thelper = store\n", home, ".gitconfig")
        try write("github.com:\n    user: alice\n    oauth_token: \(Self.fakeGitHub)\n    git_protocol: https\n", home, ".config/gh/hosts.yml")
        try write("machine api.heroku.com\n  login a@b.c\n  password \(Self.fakeSecret)\n", home, ".netrc")

        let items = CredentialInventory.scan(home: home)
        let npm = try item(items, ".npmrc")
        #expect(npm.state == .plaintext && npm.detail.contains("1 credential"))
        let aws = try item(items, ".aws/credentials")
        #expect(aws.state == .plaintext && aws.detail.contains("default") && !aws.detail.contains("temp"))
        let git = try item(items, ".git-credentials")
        #expect(git.state == .plaintext && git.detail.contains("github.com") && git.detail.contains("credential.helper=store"))
        #expect(!git.detail.contains("alice"))
        #expect(try item(items, "hosts.yml").state == .plaintext)
        #expect(try item(items, ".netrc").detail.contains("api.heroku.com"))

        let findings = CredentialInventory.findings(from: items)
        #expect(findings.count == 5)
        #expect(findings.allSatisfy { $0.category == .credentials && $0.rule == "credentials.plaintext-token" })
        // No value ever reaches an item or a finding.
        let everything = items.map { "\($0.detail) \($0.displayPath)" }.joined() + findings.map { "\($0.evidence) \($0.asset) \($0.title)" }.joined()
        for value in [Self.fakeGitHub, Self.fakeNpm, Self.fakeAWSID, Self.fakeSecret] { #expect(!everything.contains(value)) }
    }

    @Test func helpersAndReferencesAreNotExposed() throws {
        let home = try makeHome()
        defer { try? FileManager.default.removeItem(atPath: home) }
        try write("//registry.npmjs.org/:_authToken=${NPM_TOKEN}\n", home, ".npmrc")
        try write(#"{"auths":{"ghcr.io":{}},"credsStore":"osxkeychain"}"#, home, ".docker/config.json")
        try write("users:\n- name: dev\n  user:\n    exec:\n      command: aws\n", home, ".kube/config")
        try write("[sso]\nsso_start_url = https://x\n[p]\ncredential_process = /usr/local/bin/helper\n", home, ".aws/credentials")
        let items = CredentialInventory.scan(home: home)
        for suffix in [".npmrc", "config.json", ".kube/config", ".aws/credentials"] {
            #expect(try item(items, suffix).state == .helper, "\(suffix)")
        }
        #expect(CredentialInventory.findings(from: items).isEmpty)
    }

    @Test func dockerAndKubeEmbeddedCredentials() throws {
        let home = try makeHome()
        defer { try? FileManager.default.removeItem(atPath: home) }
        try write(#"{"auths":{"registry.example.com":{"auth":"dXNlcjpwYXNz"}}}"#, home, ".docker/config.json")
        // A base64 value containing '=' must still be read as `token: …`.
        try write("users:\n- name: dev\n  user:\n    token: abc123def456==\n", home, ".kube/config")
        let items = CredentialInventory.scan(home: home)
        #expect(try item(items, "config.json").state == .plaintext)
        #expect(try item(items, ".kube/config").state == .plaintext)
    }

    @Test func shellHistoryReportsKindsAndLinesOnly() throws {
        let home = try makeHome()
        defer { try? FileManager.default.removeItem(atPath: home) }
        let history = [": 1700000000:0;ls -la", ": 1700000001:0;export GITHUB_TOKEN=\(Self.fakeGitHub)",
                       ": 1700000002:0;mysql --password=\(Self.fakeSecret) db", ": 1700000003:0;export TOKEN=$OTHER_TOKEN",
                       ": 1700000004:0;git clone https://bob:\(Self.fakeSecret)@example.com/r.git"].joined(separator: "\n")
        try write(history, home, ".zsh_history")
        try write("echo hello\ncd ~/src\n", home, ".bash_history")
        let items = CredentialInventory.scan(home: home)
        let zsh = try item(items, ".zsh_history")
        #expect(zsh.state == .plaintext && zsh.severity == .high)
        #expect(zsh.detail.contains("GitHub token") && zsh.detail.contains("lines: 2, 3, 5"))
        #expect(!zsh.detail.contains(Self.fakeGitHub) && !zsh.detail.contains(Self.fakeSecret))
        #expect(try item(items, ".bash_history").state == .clean)
    }

    @Test func sshKeyProtectionFromHeaders() throws {
        let home = try makeHome()
        defer { try? FileManager.default.removeItem(atPath: home) }
        try write(Self.opensshKey(cipher: "none", type: "ssh-ed25519"), home, ".ssh/id_ed25519")
        try write(Self.opensshKey(cipher: "aes256-ctr", type: "ssh-ed25519"), home, ".ssh/id_work")
        try write(Self.opensshKey(cipher: "none", type: "sk-ssh-ed25519@openssh.com"), home, ".ssh/id_ed25519_sk")
        try write("-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\nAAAA\n-----END RSA PRIVATE KEY-----\n", home, ".ssh/id_rsa")
        try write("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n", home, ".ssh/legacy.pem", mode: 0o644)
        try write("ssh-ed25519 AAAA test", home, ".ssh/id_ed25519.pub")
        try write("Host *\n  AddKeysToAgent yes\n", home, ".ssh/config")

        let items = CredentialInventory.scan(home: home).filter { $0.kind == .sshKey }
        #expect(items.count == 5)
        #expect(try item(items, "id_ed25519").state == .plaintext)
        #expect(try item(items, "id_work").state == .passphrase)
        #expect(try item(items, "id_ed25519_sk").state == .hardware)
        #expect(try item(items, "id_rsa").state == .passphrase)
        let pem = try item(items, "legacy.pem")
        #expect(pem.state == .plaintext && pem.severity == .high && pem.detail.contains("mode 644"))
        let findings = CredentialInventory.findings(from: items)
        #expect(Set(findings.map(\.asset)) == ["~/.ssh/id_ed25519", "~/.ssh/legacy.pem"])
    }

    @Test func symlinksAreNotFollowed() throws {
        let home = try makeHome()
        defer { try? FileManager.default.removeItem(atPath: home) }
        try write("//r/:_authToken=\(Self.fakeNpm)\n", home, "elsewhere")
        try FileManager.default.createSymbolicLink(atPath: home + "/.npmrc", withDestinationPath: home + "/elsewhere")
        let npm = try item(CredentialInventory.scan(home: home), ".npmrc")
        #expect(npm.state == .unknown)
        #expect(CredentialInventory.findings(from: [npm]).first?.severity == .info)
    }
}
