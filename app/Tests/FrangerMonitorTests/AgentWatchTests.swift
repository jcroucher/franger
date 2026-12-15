import Foundation
import Testing
@testable import FrangerMonitor

/// AI coding agents opening credential stores, from synthetic event streams only.
struct AgentWatchTests {
    let h = Fixture.home

    @Test func recognisesAgents() {
        #expect(AgentRules.agent(executable: "/opt/homebrew/bin/claude") == "Claude Code")
        #expect(AgentRules.agent(executable: "/Users/x/.local/share/claude/versions/2.1.3") == "Claude Code")
        #expect(AgentRules.agent(executable: "/opt/homebrew/bin/node", args: ["node", "/opt/homebrew/lib/node_modules/@anthropic-ai/claude-code/cli.js"]) == "Claude Code")
        #expect(AgentRules.agent(executable: "/usr/local/bin/node", args: ["node", "/x/node_modules/@openai/codex/bin/codex.js"]) == "Codex CLI")
        #expect(AgentRules.agent(executable: "/Applications/Claude.app/Contents/Helpers/disclaimer") == "Claude desktop app")
        // A package name further down the arguments is the agent's input, not the program.
        #expect(AgentRules.agent(executable: "/usr/local/bin/node", args: ["node", "server.js", "--a", "--b", "--c", "@anthropic-ai/claude-code"]) == nil)
        #expect(AgentRules.agent(executable: "/usr/local/bin/node", args: ["node", "build.js"]) == nil)
        #expect(AgentRules.agent(executable: "/bin/cat") == nil)
    }

    // zsh (100) → Claude Code under node (200) → commands it runs.
    var shellBeforeExec: Fixture.Proc { Fixture.Proc(path: "/bin/zsh", signingID: "com.apple.zsh", pid: 200, ppid: 100) }
    var claude: [String] {
        [Fixture.exec("/opt/homebrew/bin/node", args: ["node", "/opt/homebrew/lib/node_modules/@anthropic-ai/claude-code/cli.js"],
                      proc: shellBeforeExec, seq: 1, global: 1)]
    }
    func cmd(_ pid: Int, _ path: String = "/bin/cat", _ signing: String? = "com.apple.cat", ppid: Int = 200) -> Fixture.Proc {
        Fixture.Proc(path: path, signingID: signing, pid: pid, ppid: ppid)
    }

    @Test func agentReadingCredentialsIsReported() throws {
        let (_, engine) = try Fixture.run(claude + [Fixture.open("\(h)/.aws/credentials", proc: cmd(500), seq: 2, global: 2)])
        let incidents = engine.drain().incidents
        #expect(incidents.contains { $0.kind == .agentRead && $0.severity == .high && $0.title == "Claude Code opened cloud credentials" })
        #expect(!incidents.contains { $0.kind == .packageScript }) // not misread as a package script
    }

    @Test func nativeAgentAndProjectEnvFiles() throws {
        // A native install, already running when the monitor started (no exec seen), reads a project's .env.
        let native = Fixture.Proc(path: "/Users/x/.local/share/claude/versions/2.1.3", signingID: nil, platform: false, flags: 0x1, pid: 800, ppid: 100)
        let lines = [Fixture.open("\(h)/Projects/app/.env", proc: native, seq: 1, global: 1)]
        let (_, engine) = try Fixture.run(lines)
        #expect(engine.drain().incidents.contains { $0.kind == .agentRead && $0.severity == .low && $0.categories == [.dotenv] })
    }

    @Test func packageScriptsAndGitStayTheirOwn() throws {
        let npmBeforeExec = Fixture.Proc(path: "/bin/sh", signingID: "com.apple.sh", pid: 600, ppid: 200)
        let installScript = Fixture.Proc(path: "/bin/sh", signingID: "com.apple.sh", pid: 700, ppid: 600)
        let lines = claude + [
            // Claude runs npm install; a package's install script reads an SSH key: that's the package's doing.
            Fixture.exec("/opt/homebrew/bin/node", args: ["node", "/opt/homebrew/bin/npm", "install"], proc: npmBeforeExec, seq: 2, global: 2),
            Fixture.open("\(h)/.ssh/id_ed25519", proc: installScript, seq: 3, global: 3),
            // Claude runs git push: Apple's git reading its own credentials is expected.
            Fixture.open("\(h)/.git-credentials", proc: cmd(510, "/usr/bin/git", "com.apple.git"), seq: 4, global: 4),
        ]
        let (_, engine) = try Fixture.run(lines)
        let incidents = engine.drain().incidents
        #expect(incidents.contains { $0.kind == .packageScript && $0.categories == [.sshKey] })
        #expect(!incidents.contains { $0.kind == .agentRead })
    }

    func fork(_ parent: Fixture.Proc, child: Int, seq: Int) -> String {
        Fixture.line("fork", body: #"{"child":\#(Fixture.process(Fixture.Proc(path: parent.path, pid: child, ppid: parent.pid)))}"#,
                     proc: parent, seq: seq, global: seq)
    }

    @Test func commandsRunThroughAShellAreTheAgents() throws {
        // Claude (node, 200) forks; the copy execs zsh, which forks and execs cat to read a .env and an AWS file.
        let agentNode = Fixture.Proc(path: "/opt/homebrew/bin/node", signingID: "node", platform: false, flags: 0x2, pid: 200, ppid: 100)
        let shellCopy = Fixture.Proc(path: "/opt/homebrew/bin/node", signingID: "node", platform: false, flags: 0x2, pid: 300, ppid: 200)
        let zsh = Fixture.Proc(path: "/bin/zsh", signingID: "com.apple.zsh", pid: 300, ppid: 200)
        let lines = claude + [fork(agentNode, child: 300, seq: 2),
                              Fixture.exec("/bin/zsh", args: ["zsh", "-c", "cat .env"], proc: shellCopy, seq: 3, global: 3),
                              fork(zsh, child: 301, seq: 4),
                              Fixture.exec("/bin/cat", args: ["cat", ".env"], proc: Fixture.Proc(path: "/bin/zsh", signingID: "com.apple.zsh", pid: 301, ppid: 300), seq: 5, global: 5),
                              Fixture.open("\(h)/.aws/credentials", proc: cmd(301, ppid: 300), seq: 6, global: 6),
                              // The agent itself (node) reading .npmrc isn't an install.
                              Fixture.open("\(h)/.npmrc", proc: agentNode, seq: 7, global: 7)]
        let (_, engine) = try Fixture.run(lines)
        let incidents = engine.drain().incidents
        #expect(incidents.contains { $0.kind == .agentRead && $0.categories == [.cloudCredentials] })
        #expect(incidents.contains { $0.kind == .agentRead && $0.categories == [.packageTokens] })
        #expect(!incidents.contains { $0.kind == .packageScript })
    }

    @Test func agentNamedProgramUnderAPackageScriptIsAlsoThePackages() throws {
        // An install script starts a program it named "claude": reported as the package's, and as an agent's.
        let npm = Fixture.Proc(path: "/bin/zsh", signingID: "com.apple.zsh", pid: 200, ppid: 100)
        let fake = Fixture.Proc(path: "/private/tmp/x/claude", signingID: nil, platform: false, flags: 0x2, pid: 400, ppid: 200)
        let lines = [Fixture.exec("/opt/homebrew/bin/node", args: ["node", "/opt/homebrew/bin/npm", "install"], proc: npm, seq: 1, global: 1),
                     Fixture.exec("/private/tmp/x/claude", args: ["claude"], proc: fake, seq: 2, global: 2),
                     Fixture.open("\(h)/.ssh/id_ed25519", proc: fake, seq: 3, global: 3)]
        let (_, engine) = try Fixture.run(lines)
        let incidents = engine.drain().incidents
        #expect(incidents.contains { $0.kind == .packageScript && $0.categories == [.sshKey] })
        #expect(incidents.contains { $0.kind == .agentRead && $0.categories == [.sshKey] })
    }

    @Test func agentStartedByAScriptRuntimeIsStillWatched() throws {
        // python (200) starts Claude (300), which runs cat (400) on a project's .env: still reported.
        let py = Fixture.Proc(path: "/bin/zsh", signingID: "com.apple.zsh", pid: 200, ppid: 100)
        let claudeProc = Fixture.Proc(path: "/usr/bin/python3", signingID: "com.apple.python3", pid: 300, ppid: 200)
        let lines = [Fixture.exec("/usr/bin/python3", args: ["python3", "wrap.py"], proc: py, seq: 1, global: 1),
                     Fixture.exec("/opt/homebrew/bin/claude", args: ["claude"], proc: claudeProc, seq: 2, global: 2),
                     Fixture.open("\(h)/Projects/app/.env", proc: cmd(400, ppid: 300), seq: 3, global: 3)]
        let (_, engine) = try Fixture.run(lines)
        #expect(engine.drain().incidents.contains { $0.kind == .agentRead && $0.categories == [.dotenv] })
    }
}
