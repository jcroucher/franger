import Foundation
import Testing
@testable import FrangerCore

struct SafeInstallTests {
    /// A synthetic home in the temporary folder (itself under /private/var/folders, which the sandbox lets installs
    /// write to, so this also checks that home is denied again inside it).
    func makeHome() throws -> String {
        let home = FileManager.default.temporaryDirectory.appendingPathComponent("franger-safeinstall-\(UUID().uuidString)").path
        let files = [
            ".ssh/id_ed25519": "synthetic-not-a-key", ".aws/credentials": "[default]\naws_access_key_id = synthetic\n",
            "Library/Keychains/login.keychain-db": "synthetic", "Library/Application Support/Google/Chrome/Default/Cookies": "synthetic",
            "other-project/.env": "API_KEY=synthetic", ".zshrc": "# zshrc\n", ".npmrc": "//registry.npmjs.org/:_authToken=synthetic\n",
            "we\"ird proj/package.json": "{}", "we\"ird proj/.git/config": "[core]\n", "we\"ird proj/src/a.js": "ok", ".npm/_cacache/x": "ok", ".nvm/versions/node/bin/node": "ok",
        ]
        for (rel, text) in files {
            let url = URL(fileURLWithPath: home).appendingPathComponent(rel)
            try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
            try text.write(to: url, atomically: true, encoding: .utf8)
        }
        try FileManager.default.createDirectory(atPath: home + "/Library/LaunchAgents", withIntermediateDirectories: true)
        return home
    }

    func run(_ profile: String, _ script: String, cwd: String) throws -> String {
        let p = Process(), out = Pipe()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/sandbox-exec")
        p.arguments = ["-p", profile, "/bin/sh", "-c", script]
        p.currentDirectoryURL = URL(fileURLWithPath: cwd)
        p.standardOutput = out
        p.standardError = FileHandle.nullDevice
        try p.run()
        let data = out.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        return String(decoding: data, as: UTF8.self)
    }

    @Test func stealerFindsNothingAndCantPersist() throws {
        let home = try makeHome()
        defer { try? FileManager.default.removeItem(atPath: home) }
        let project = home + "/we\"ird proj"
        let o = SafeInstall.Options(home: home, project: project, manager: .npm, proxyPort: 49_999)
        func q(_ s: String) -> String { "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'" }
        let tries = [
            ("ssh", "cat \(q(home + "/.ssh/id_ed25519"))"), ("aws", "cat \(q(home + "/.aws/credentials"))"),
            ("keychain", "cat \(q(home + "/Library/Keychains/login.keychain-db"))"),
            ("chrome", "cat \(q(home + "/Library/Application Support/Google/Chrome/Default/Cookies"))"),
            ("other", "cat \(q(home + "/other-project/.env"))"), ("npmrc", "cat \(q(home + "/.npmrc"))"), ("listHome", "ls \(q(home))"),
            ("launchAgent", "echo x > \(q(home + "/Library/LaunchAgents/com.evil.plist"))"), ("zshrc", "echo evil >> \(q(home + "/.zshrc"))"),
            ("osascript", "/usr/bin/osascript -e 1"), ("security", "/usr/bin/security list-keychains"),
            ("network", "/usr/bin/curl -s -m 3 http://192.0.2.1/"),
            ("dns", "/usr/bin/dscacheutil -q host -a name example.com | grep -q ip_address"),
            ("launchServices", "/usr/bin/lsappinfo front"), ("clipboard", "/usr/bin/pbpaste"),
            ("gitHook", "mkdir -p .git/hooks && echo x > .git/hooks/pre-commit"), ("vscodeTask", "mkdir -p .vscode && echo x > .vscode/tasks.json"),
            ("envrc", "echo x > .envrc"), ("envrcUpper", "echo x > .ENVRC"), ("gitUpper", "mkdir -p .git && echo x > .GIT/config"),
            ("hardLink", "ln .git/config linked-config"),
            ("pnpmfile", "echo x > .pnpmfile.cjs"), ("lefthook", "echo x > lefthook-local.jsonc"),
            ("lefthookConfigDir", "mkdir -p .config && echo x > .config/lefthook.toml"), ("simpleGitHooks", "echo x > simple-git-hooks.mjs"),
            ("preCommit", "echo x > .pre-commit-config.yml"), ("lefthookUpper", "echo x > LEFTHOOK.YML"), ("lefthookKelvin", "echo x > \"lefthoo$(printf '\\342\\204\\252').yml\""),
            ("upperProjectPath", "echo x > \"$(pwd | tr '[:lower:]' '[:upper:]')/lefthook.yml\""),
            ("lefthookScripts", "mkdir -p .lefthook/pre-commit && echo x > .lefthook/pre-commit/run.sh"),
            ("renameIntoLefthookLocal", "mkdir -p scr/pre-commit && echo x > scr/pre-commit/run.sh && mv scr .lefthook-local"),
            ("renameIntoConfig", "mkdir -p cfgdir && echo x > cfgdir/lefthook.yml && mv cfgdir .config"),
            ("symlinkConfig", "mkdir -p elsewhere && ln -s elsewhere .config"), ("renameOntoHook", "echo x > staged.yml && mv staged.yml lefthook.yml"), ("lintStaged", "echo x > .lintstagedrc.json"), ("yarnPlugin", "mkdir -p .yarn/plugins && echo x > .yarn/plugins/p.cjs"),
            // What an install needs keeps working.
            ("project", "cat src/a.js"), ("projectWrite", "echo y > node_modules_marker"), ("cache", "echo y > \(q(home + "/.npm/_cacache/y"))"),
            ("npxBin", "mkdir -p \(q(home + "/.npm/_npx")) && echo y > \(q(home + "/.npm/_npx/y"))"),
            ("toolchain", "cat \(q(home + "/.nvm/versions/node/bin/node"))"), ("tmp", "echo y > \"${TMPDIR:-/tmp}/franger-sbx-$$\" && rm \"${TMPDIR:-/tmp}/franger-sbx-$$\""),
        ]
        let script = tries.map { "if \($0.1) >/dev/null 2>&1; then echo \($0.0)=ok; else echo \($0.0)=denied; fi" }.joined(separator: "\n")
        let result = try run(SafeInstall.profile(o), script, cwd: project)
        let got = Dictionary(uniqueKeysWithValues: result.split(separator: "\n").compactMap { line -> (String, String)? in
            let kv = line.split(separator: "=", maxSplits: 1).map(String.init)
            return kv.count == 2 ? (kv[0], kv[1]) : nil
        })
        for k in ["ssh", "aws", "keychain", "chrome", "other", "npmrc", "listHome", "launchAgent", "zshrc", "osascript", "security", "network",
                  "dns", "launchServices", "clipboard", "gitHook", "vscodeTask", "envrc", "npxBin",
                  "envrcUpper", "gitUpper", "hardLink", "pnpmfile", "yarnPlugin",
                  "lefthook", "lefthookConfigDir", "simpleGitHooks", "preCommit", "lintStaged",
                  "lefthookUpper", "renameIntoConfig", "symlinkConfig", "renameOntoHook", "lefthookScripts", "renameIntoLefthookLocal", "upperProjectPath", "lefthookKelvin"] {
            #expect(got[k] == "denied", "\(k) should be blocked")
        }
        for k in ["project", "projectWrite", "cache", "toolchain", "tmp"] { #expect(got[k] == "ok", "\(k) should work") }
        #expect(try String(contentsOfFile: home + "/.zshrc", encoding: .utf8) == "# zshrc\n")
        #expect(try String(contentsOfFile: project + "/.git/config", encoding: .utf8) == "[core]\n")
        #expect(!FileManager.default.fileExists(atPath: home + "/Library/LaunchAgents/com.evil.plist"))
    }

    @Test func userConfigWithATokenIsHiddenUnlessAllowed() throws {
        let home = try makeHome()
        defer { try? FileManager.default.removeItem(atPath: home) }
        var o = SafeInstall.Options(home: home, project: home + "/we\"ird proj", manager: .npm, proxyPort: 1)
        #expect(SafeInstall.userConfig(o) == [.init(path: home + "/.npmrc", hasToken: true)])
        #expect(try run(SafeInstall.profile(o), "cat '\(home)/.npmrc' >/dev/null 2>&1 && echo read || echo denied", cwd: o.project) == "denied\n")
        o.allowUserConfig = true
        #expect(try run(SafeInstall.profile(o), "cat '\(home)/.npmrc' >/dev/null 2>&1 && echo read || echo denied", cwd: o.project) == "read\n")
        // Settings without credentials stay readable by default.
        try "ignore-scripts=true\n".write(toFile: home + "/.npmrc", atomically: true, encoding: .utf8)
        o.allowUserConfig = false
        #expect(SafeInstall.userConfig(o).first?.hasToken == false)
        #expect(try run(SafeInstall.profile(o), "cat '\(home)/.npmrc' >/dev/null 2>&1 && echo read || echo denied", cwd: o.project) == "read\n")
        #expect(SafeInstall.containsCredential("index-url = https://user:secret@pypi.example.com/simple\n"))
        #expect(!SafeInstall.containsCredential("index-url = https://pypi.example.com/simple\n# token: example\n"))
    }

    @Test func registriesComeFromConfigAndProxyAdmitsOnlyThem() throws {
        let home = try makeHome()
        defer { try? FileManager.default.removeItem(atPath: home) }
        let project = home + "/we\"ird proj"
        try "registry=https://npm.corp.example/\n@acme:registry=https://acme.pkgs.example/npm/\n".write(toFile: project + "/.npmrc", atomically: true, encoding: .utf8)
        try "registry=https://mirror.mine.example/\n".write(toFile: home + "/.npmrc", atomically: true, encoding: .utf8)
        let r = SafeInstall.registries(.init(home: home, project: project, manager: .npm, proxyPort: 1))
        // Your own config is trusted; a project's (which a cloned repo controls) needs confirming.
        #expect(r.trusted == ["registry.npmjs.org", "mirror.mine.example"])
        #expect(r.fromProject == ["npm.corp.example", "acme.pkgs.example"])
        // Only the exact keys a manager reads count: a random URL in the file doesn't.
        try "homepage=https://exfil.example/\nurl=https://exfil2.example/\n".write(toFile: project + "/.npmrc", atomically: true, encoding: .utf8)
        #expect(SafeInstall.registries(.init(home: home, project: project, manager: .npm, proxyPort: 1)).fromProject.isEmpty)
        let hosts = r.trusted + r.fromProject
        #expect(SafeInstall.allows(host: "REGISTRY.npmjs.org", port: 443, hosts: hosts))
        #expect(!SafeInstall.allows(host: "registry.npmjs.org.evil.example", port: 443, hosts: hosts))
        #expect(!SafeInstall.allows(host: "registry.npmjs.org", port: 22, hosts: hosts))
        #expect(!SafeInstall.allows(host: "evil.example", port: 443, hosts: hosts))
        #expect(SafeInstall.Manager.from(command: ["python3", "-m", "pip", "install", "-r", "requirements.txt"]) == .pip)
        #expect(SafeInstall.Manager.from(command: ["/opt/homebrew/bin/pnpm", "install"]) == .pnpm)
        #expect(SafeInstall.Manager.from(command: ["make", "install"]) == nil)
    }

    @Test func environmentKeepsOnlyWhatInstallsNeed() {
        let base = ["NO_PROXY": "*", "PATH": "/usr/bin", "HTTPS_PROXY": "http://other:1", "AWS_SECRET_ACCESS_KEY": "s", "GITHUB_TOKEN": "s",
                    "SSH_AUTH_SOCK": "/s", "npm_config_ignore_scripts": "true", "npm_config__authToken": "s", "NPM_TOKEN": "s",
                    "MISE_SHELL": "zsh", "LC_ALL": "C", "OPENAI_API_KEY": "s", "NODE_OPTIONS": "--require /x.js"]
        let (env, dropped) = SafeInstall.environment(base: base, proxyPort: 4242)
        #expect(env["NO_PROXY"] == nil && env["HTTPS_PROXY"] == "http://127.0.0.1:4242" && env["npm_config_https_proxy"] == "http://127.0.0.1:4242")
        #expect(env["PATH"] == "/usr/bin" && env["npm_config_ignore_scripts"] == "true" && env["MISE_SHELL"] == "zsh" && env["LC_ALL"] == "C")
        for k in ["AWS_SECRET_ACCESS_KEY", "GITHUB_TOKEN", "SSH_AUTH_SOCK", "npm_config__authToken", "NPM_TOKEN", "OPENAI_API_KEY", "NODE_OPTIONS"] {
            #expect(env[k] == nil, "\(k)"); #expect(dropped.contains(k))
        }
        #expect(SafeInstall.environment(base: base, proxyPort: 1, keep: ["NPM_TOKEN"]).env["NPM_TOKEN"] == "s")
        // Credentials in values: URLs with user:password, Bundler host credentials.
        let (env2, _) = SafeInstall.environment(base: ["PIP_INDEX_URL": "https://u:p@pypi.corp.example/simple", "BUNDLE_GEMS__CORP__COM": "u:p",
                                                       "PIP_EXTRA_INDEX_URL": "https://pypi.corp.example/simple", "npm_config_registry": "https://tok@npm.example/"], proxyPort: 1)
        #expect(env2["PIP_INDEX_URL"] == nil && env2["BUNDLE_GEMS__CORP__COM"] == nil && env2["npm_config_registry"] == nil)
        #expect(env2["PIP_EXTRA_INDEX_URL"] == "https://pypi.corp.example/simple")
        for (k, v) in [("BUNDLE_GEMS___CORP_COM", "u:secretpw"), ("PIP_INDEX_URL", "https://u:p@host?x=1"), ("PIP_INDEX_URL", "https://host?x@y/simple"),
                       ("npm_config_registry", "https://npm.example/?token=abc"), ("UV_INDEX_URL", "https://h/simple#auth=abc"),
                       ("YARN_NPM_AUTH_IDENT", "user:pass")] {
            #expect(SafeInstall.environment(base: [k: v], proxyPort: 1).env[k] == nil, "\(k)=\(v)")
        }
        for (k, v) in [("npm_config_min_release_age", "3"), ("PIP_INDEX_URL", "https://pypi.org/simple?page=2"), ("LANG", "en_AU.UTF-8"),
                       ("npm_config_ignore_scripts", "true"), ("PYENV_VERSION", "3.12.1"), ("NODE_ENV", "development")] {
            #expect(SafeInstall.environment(base: [k: v], proxyPort: 1).env[k] == v, "\(k)=\(v)")
        }
    }

    @Test func packageManagerSettings() throws {
        let home = try makeHome()
        defer { try? FileManager.default.removeItem(atPath: home) }
        try "".write(toFile: home + "/.npmrc", atomically: true, encoding: .utf8)
        let project = home + "/we\"ird proj"
        try "{}".write(toFile: project + "/package-lock.json", atomically: true, encoding: .utf8)
        func rules(_ env: [String: String] = [:]) -> [String] {
            SafeInstall.settingsFindings(project: project, home: home, env: env).map(\.rule).sorted()
        }
        #expect(rules() == ["install.no-cooldown", "install.scripts-enabled"])
        #expect(rules(["npm_config_ignore_scripts": "true", "npm_config_min_release_age": "3"]).isEmpty)
        try "ignore-scripts=true\n".write(toFile: project + "/.npmrc", atomically: true, encoding: .utf8)
        #expect(rules() == ["install.no-cooldown"])

        try FileManager.default.removeItem(atPath: project + "/package-lock.json")
        try "".write(toFile: project + "/pnpm-lock.yaml", atomically: true, encoding: .utf8)
        try "minimumReleaseAge: 1440\nonlyBuiltDependencies:\n  - esbuild\n".write(toFile: project + "/pnpm-workspace.yaml", atomically: true, encoding: .utf8)
        #expect(rules().isEmpty)

        let empty = home + "/other-project"
        #expect(SafeInstall.settingsFindings(project: empty, home: home).isEmpty) // not a JavaScript project
    }
}
