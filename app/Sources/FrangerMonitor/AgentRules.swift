import Foundation

/// AI coding agents, recognised at launch from the program and its arguments (which are then dropped, as for
/// stealer behaviour). The monitor reports credential stores opened by an agent or by a command it ran: whatever an
/// agent reads can end up in its model's context, and from there with the AI provider.
public enum AgentRules {
    /// Agents that run as their own program, by file name.
    static let byName: [String: String] = [
        "claude": "Claude Code", "codex": "Codex CLI", "gemini": "Gemini CLI", "cursor-agent": "Cursor agent",
        "opencode": "opencode", "goose": "Goose", "amp": "Amp", "copilot": "GitHub Copilot CLI", "aider": "Aider",
        "qwen": "Qwen Code", "crush": "Crush",
    ]
    /// Agents that run under node, bun or python: a path segment in the arguments names the package.
    static let byPackage: [(String, String)] = [
        ("@anthropic-ai/claude-code", "Claude Code"), ("@openai/codex", "Codex CLI"), ("@google/gemini-cli", "Gemini CLI"),
        ("@github/copilot", "GitHub Copilot CLI"), ("@sourcegraph/amp", "Amp"), ("@qwen-code/qwen-code", "Qwen Code"),
        ("opencode-ai", "opencode"), ("/aider/", "Aider"), ("aider-chat", "Aider"),
    ]
    /// Apps whose child processes are their tools (MCP servers, agent commands).
    static let byApp: [(String, String)] = [("/Claude.app/", "Claude desktop app"), ("/ChatGPT.app/", "ChatGPT desktop app")]

    public static func agent(executable path: String, args: [String] = []) -> String? {
        let name = (path as NSString).lastPathComponent
        if let a = byName[name] { return a }
        // Claude Code's native install names each version's binary by its version number.
        if path.contains("/.local/share/claude/versions/") || path.contains("/claude-code/") && name.first?.isNumber == true { return "Claude Code" }
        if let a = byApp.first(where: { path.contains($0.0) }) { return a.1 }
        if StealerRules.runtime(forExecutable: path) != nil {
            for arg in args.prefix(4) { // the script comes first; later arguments are the agent's own input
                if let a = byPackage.first(where: { arg.contains($0.0) }) { return a.1 }
            }
        }
        return nil
    }
}
