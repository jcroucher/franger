import Foundation

/// For each long-lived credential found in plain text, the short-lived way to get the same access, with the steps
/// (PLAN track D2). A stolen short-lived credential stops working within hours; a long-lived one works until
/// someone notices. Built from the credential inventory: adds no findings of its own (those exist already).
public enum ShortLivedCoach {
    public struct Advice: Sendable, Hashable, Identifiable {
        public var id: String { tool + "|" + paths.joined() }
        public let tool: String
        public let paths: [String]      // display paths of the files holding the long-lived credential
        public let instead: String      // the short-lived alternative, in a few words
        public let steps: [String]      // Markdown (Franger's own wording only)
        public let lasts: String        // how long the replacement lasts
    }

    struct Recipe { let instead: String; let lasts: String; let steps: [String] }

    static let recipes: [String: Recipe] = [
        "AWS": Recipe(instead: "IAM Identity Center (AWS SSO) sign-in", lasts: "1 to 12 hours, set by your administrator", steps: [
            "Run `aws configure sso` and pick the account and role you use.",
            "Use `aws sso login --profile NAME` when a session expires; tools pick up the cached session.",
            "In the IAM console, deactivate the access keys this file holds, check nothing broke, then delete them.",
            "Remove the `aws_access_key_id` and `aws_secret_access_key` lines from ~/.aws/credentials.",
        ]),
        "GitHub CLI": Recipe(instead: "GitHub CLI login kept in the Keychain", lasts: "until you sign out; never in a file", steps: [
            "Run `gh auth logout`, then `gh auth login` (recent versions store the token in the Keychain).",
            "For scripts, create a fine-grained token with an expiry date and only the repositories it needs.",
            "Revoke the old token in GitHub › Settings › Applications.",
        ]),
        "Git": Recipe(instead: "Git Credential Manager or the Keychain helper", lasts: "OAuth tokens that refresh; nothing in a file", steps: [
            "Run `git config --global credential.helper osxkeychain` (or install Git Credential Manager for OAuth sign-in).",
            "Delete ~/.git-credentials.",
            "Revoke the tokens it held on each host (GitHub, GitLab, Bitbucket).",
        ]),
        "npm": Recipe(instead: "Trusted publishing from CI, or web login with 2FA", lasts: "minutes (CI) or a session", steps: [
            "For publishing, set up trusted publishing (OIDC) from your CI so no token exists at all.",
            "For your own machine, use `npm login --auth-type=web`; for installs from private packages, a read-only granular token with an expiry date.",
            "Revoke the token in this file on npmjs.com › Access Tokens.",
        ]),
        "Kubernetes": Recipe(instead: "An exec credential plugin", lasts: "15 minutes to 1 hour per token", steps: [
            "Use your provider's plugin: `aws eks update-kubeconfig`, `gke-gcloud-auth-plugin`, or kubelogin for Azure and OIDC.",
            "Remove the embedded `token`, `client-key-data` and `password` entries from ~/.kube/config.",
            "Ask your cluster administrator to revoke the old static token or client certificate.",
        ]),
        "Google Cloud": Recipe(instead: "Service-account impersonation", lasts: "1 hour per token", steps: [
            "Run `gcloud auth application-default login --impersonate-service-account=SA_EMAIL` instead of using downloaded keys.",
            "Delete downloaded service-account key files, and disable the keys in IAM › Service accounts.",
            "Run `gcloud auth revoke` for accounts you no longer use.",
        ]),
        "Docker": Recipe(instead: "The Keychain credential store", lasts: "the registry's own token lifetime; nothing in a file", steps: [
            "Set `\"credsStore\": \"osxkeychain\"` in ~/.docker/config.json.",
            "Run `docker logout` then `docker login` for each registry.",
            "For cloud registries, use their short-lived login (`aws ecr get-login-password`, `gcloud auth configure-docker`).",
        ]),
        "PyPI": Recipe(instead: "Trusted publishing from CI", lasts: "15 minutes", steps: [
            "Set up a trusted publisher for the project on pypi.org, and publish from CI.",
            "Remove the password or token from ~/.pypirc and revoke it on pypi.org.",
        ]),
        "RubyGems": Recipe(instead: "Trusted publishing from CI", lasts: "15 minutes", steps: [
            "Set up a trusted publisher for the gem on rubygems.org, and publish from CI.",
            "Revoke the API key in this file on rubygems.org, and require MFA for any key you keep.",
        ]),
        "Terraform": Recipe(instead: "Dynamic provider credentials", lasts: "one run", steps: [
            "Use HCP Terraform's dynamic credentials (OIDC) for cloud providers, so runs get short-lived access.",
            "Load the HCP token from Franger (`frangerctl run`) or a credentials helper, and rotate the one in this file.",
        ]),
        "netrc": Recipe(instead: "Each tool's own Keychain-backed login", lasts: "a session", steps: [
            "Log in again with each tool's own sign-in (most store the result in the Keychain).",
            "Remove the entries from ~/.netrc and change those passwords.",
        ]),
    ]

    /// Advice for every long-lived credential stored in plain text (temporary ones are already short-lived).
    public static func advice(for items: [CredentialItem]) -> [Advice] {
        var byTool: [String: [String]] = [:]
        for i in items where i.kind == .tokenFile && i.state == .plaintext && recipes[i.tool] != nil {
            byTool[i.tool, default: []].append(i.displayPath)
        }
        return byTool.keys.sorted().map { tool in
            let r = recipes[tool]!
            return Advice(tool: tool, paths: byTool[tool]!.sorted(), instead: r.instead, steps: r.steps, lasts: r.lasts)
        }
    }
}
