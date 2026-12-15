import Testing
@testable import FrangerCore

@Suite struct ShortLivedCoachTests {
    func item(_ tool: String, _ path: String, _ state: CredentialItem.State, kind: CredentialItem.Kind = .tokenFile) -> CredentialItem {
        CredentialItem(path: "/h/" + path, displayPath: "~/" + path, tool: tool, kind: kind, state: state, detail: "",
                       permissions: 0o600, severity: .high, fix: "")
    }

    @Test func onlyLongLivedPlaintextGetsAdvice() {
        let a = ShortLivedCoach.advice(for: [
            item("AWS", ".aws/credentials", .plaintext),
            item("Git", ".git-credentials", .plaintext),
            item("Git", ".config/git/credentials", .plaintext),
            item("Kubernetes", ".kube/config", .helper),          // already uses a plugin
            item("Google Cloud", "adc.json", .temporary),          // already short-lived
            item("Stripe CLI", ".config/stripe/config.toml", .plaintext), // no recipe: nothing invented
            item("Shell history", ".zsh_history", .plaintext, kind: .shellHistory),
        ])
        #expect(a.map(\.tool) == ["AWS", "Git"])
        #expect(a.last?.paths == ["~/.config/git/credentials", "~/.git-credentials"])
        #expect(a.allSatisfy { !$0.steps.isEmpty && !$0.lasts.isEmpty })
    }
}
