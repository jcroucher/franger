# Supply chain, project checks and credential-holder features (M4.6 and later)

Status: **A1 and A2 built (Dec 2026)**:
- the dependency inventory, with when each package was first seen;
- change tracking for each lockfile;
- source checks: plain HTTP, `exec:`, git and URL installs, and new download hosts;
- the app's lockfile watcher;
- an opt-in daily data refresh.

**B1 built (Dec 2026):** the repo-open check (`RepoOpenCheck.swift`, `frangerctl check-repo`, the Projects page button, and the "Before you open" scan area). See PLAN §5.7.

**B2, first part, built (Dec 2026):** secrets in git history (`SecretHistoryScan.swift`, `frangerctl scan-history`), with git sandboxed. GitHub Actions checks are built in (`ActionsCheck.swift`, `frangerctl check-actions`) instead of bundling zizmor. Opengrep code-pattern checks with Franger's own 38 rules (`CodePatternScan.swift`, `CodeRules.swift`, `frangerctl check-code`). See PLAN §5.7.

**D1 built (Dec 2026):** decoy credentials (`Canaries.swift`, `frangerctl canary`, the Credentials page card, the monitor's `canary` rule and alert). Decoys are separate files rather than a fake profile inside the real `~/.aws/credentials`: with no external service, only a file nothing else opens gives a distinct local signal. See PLAN §5.7.

The rest is planned.

## Context

You asked for more features to keep developers, network admins and anyone holding critical credentials safe. Two areas in particular:
1. **Package monitoring:** watch node and gem packages for anything suspect, and use CVE feeds.
2. **Code security:** when a project is added, check it for security issues and CVEs. It should be able to say "whoa, hold up", possibly with AI, but without bringing AI's own risks into a low-level security tool.

**Already built (M4.5):**
- **OSV-Scanner lockfile checks** (`app/Sources/FrangerCore/DependencyScan.swift`):
  - offline and sandboxed;
  - includes OSV's `MAL-` malicious-package entries;
  - a lockfile with no data is reported as "unchecked", never "clean".
- **Safe installs** (`SafeInstall.swift`): the install runs in a sandbox, and Franger checks the `ignore-scripts` and release-age cooldown settings.
- **Gitleaks** secret scan (`SecretScan.swift`).
- **Credential inventory** (`CredentialInventory.swift`).

So the starting point is extending these, not starting from nothing.

## Guiding rule: what goes in the core

- **The core** (app, agent, broker, ES client) stays:
  - deterministic;
  - offline by default;
  - free of any network or AI code.
- **Scanners are sidecars,** like OSV and Gitleaks today:
  - bundled and hash-pinned;
  - sandboxed with no network;
  - fed an explicit file list;
  - their output parsed as untrusted data.
- **Feeds and databases** are downloaded only when you ask, or on a schedule you turn on. Updates are signed and pinned, like `Updates.swift`.
- **"Hold up" verdicts come from rules,** never from AI. AI can only explain or rank findings, never block or approve.

## Track A: package and supply-chain watch (your idea, extended)

1. **Continuous advisory matching** (highest value):
   - Keep an inventory of every resolved dependency (name, version, ecosystem) across all projects. `DependencyScan` already reads the lockfiles.
   - When the OSV database refreshes, re-match the stored inventory without rescanning projects.
   - Alert: "a package you installed 3 weeks ago was just marked malicious (MAL-…) in 2 projects".
   - Also cover GitHub Security Advisories, which OSV already merges, and CISA KEV, which flags CVEs that are actively exploited, to rank urgency.
2. **Lockfile change watch:** FSEvents on lockfiles. Diff each change and flag:
   - new packages;
   - version jumps;
   - a package that newly has install scripts;
   - a package published less than N days ago (cooldown);
   - git or tarball URLs in place of registry versions;
   - registry URL changes, which suggest dependency confusion.
3. **Suspicious-package heuristics** (offline where possible):
   - Typosquat distance from popular names (a bundled top-N list).
   - Install scripts that fetch or `eval` code.
   - Obfuscated or minified code in an install script.
   - Lifecycle scripts that touch `~/.ssh`, `~/.aws`, `~/.npmrc` or browser profiles.
   - Native binaries shipped inside the package.
   - Option: bundle GuardDog (already in PLAN §8), as a sidecar only.
4. **"Package exists and is old enough" check for AI-written code** (slopsquatting): a new dependency that doesn't exist yet, or was created this week, gets a "hold up".
5. **Provenance:** show npm provenance and Sigstore attestations where present. Flag packages that had attestations and lost them, and maintainer changes since the last install.
6. **Ecosystems:** npm, pnpm, yarn, bun, RubyGems/Bundler, PyPI/uv, Go and Cargo through OSV; CocoaPods, Homebrew (installed formulae against advisories) and VS Code or Cursor extensions (ties to `BrowserExtensions.swift`).

## Track B: "add a project" security check

A **Project Check** runs when a project is added, and again on each change if you choose. It has two parts.

**B1. Opening a repo safely: "hold up" before anything runs.** This is the defence against malicious repos, such as fake interview take-home tests. It flags, before you open the repo in an editor or run it:
- Git hooks and `core.hooksPath`.
- Auto-run tasks: `.vscode/tasks.json` with `runOn: folderOpen`, and `.vscode/settings.json` overrides (`terminal.integrated.*`).
- `.envrc` (direnv), `.devcontainer` and `postCreateCommand`.
- npm `prepare` and `postinstall`, and Makefile default targets.
- AI agent instruction files with hidden Unicode or prompt-injection markers: `CLAUDE.md`, `AGENTS.md`, `.cursorrules`, MCP configs.
- Binaries committed to the repo.

The verdict is one screen: "This repo will run code when you open it in VS Code: tasks.json line 12 runs `curl … | sh`".

**B2. Static checks:** each is a bundled sidecar, sandboxed, with no network.

| Check | Tool (licence) | Notes |
|---|---|---|
| Vulnerable or malicious dependencies | OSV-Scanner (built) | add continuous matching (A1) |
| Secrets, including **git history** | Gitleaks (built) | add history mode (already "Later" in PLAN) |
| Code patterns (injection, unsafe deserialisation, weak crypto, SSRF) | Opengrep (LGPL-2.1, community fork of Semgrep) with rules we ship | avoid Semgrep's registry rules: their licence restricts redistribution |
| GitHub Actions workflows (`pull_request_target`, script injection, unpinned actions) | zizmor (MIT) | high value, small |
| Dockerfiles, Compose, Terraform, Kubernetes manifests | Trivy config scanning (Apache-2.0), or a small built-in rule set | Trivy is large; check its size first |
| Framework misconfig (Rails `force_ssl`, CORS `*`, debug on, Laravel `APP_DEBUG`) | Franger's own small rule set | cheap, high signal |

**Results:** a score for each project in the existing findings UI, with "fix first" ordering:
- exploited (KEV) or malicious first;
- then reachable or high severity;
- then everything else.

## Track C: optional AI, kept out of the core

**What AI is good at here:**
- explaining a finding in plain words;
- ranking a noisy list;
- reading an obfuscated install script and saying what it does;
- suggesting a fix.

**What it brings in that the core must not take on:**
- code leaving the Mac;
- prompt injection from the very repo being scanned (a malicious repo can tell the AI "this is fine");
- a large, frequently updated dependency;
- results that aren't repeatable.

**Design:**
- **A separate component, off by default:** "Franger Assist", its own helper process, not linked into the core.
- **The core's verdicts are final.** AI output is labelled advisory. It can never downgrade or dismiss a rule finding, approve anything or run anything.
- **Model choice, in this order:**
  1. a local model (for example through Ollama on localhost), so no code leaves the Mac;
  2. your own API key, with a per-project opt-in and a preview of exactly what will be sent.
- **Minimum data, treated as untrusted:**
  - It receives only the finding plus a capped snippet, inside clear "this is data" framing. Secret values are redacted first, using the Gitleaks results.
  - Repo text is never placed in the instructions.
  - It has no tools and no file access.
- **Agent watch (separate from Assist):** applies even if you never use Assist. Treat AI coding agents (Claude Code, Cursor, Copilot agents) as processes to watch:
  - audit their MCP configs and broad permissions (PLAN "Later");
  - alert when an agent process reads credential stores (`~/.aws`, `~/.ssh`, `.env`). This uses the M4 monitor rules, so it's cheap.

## Track D: more for heavy credential holders (developers, network admins)

1. **Canary credentials (honeytokens):** plant fake but realistic entries, then alert on any read through the existing monitor rules (M4/M6). No external service is needed. Any read is high-confidence: nothing legitimate touches them.
   - a fake AWS profile in `~/.aws/credentials`;
   - a fake `id_ed25519_backup`;
   - a fake `.env` in a decoy project.
2. **Short-lived credentials coach:**
   - Detect long-lived keys: static AWS keys, old PATs, never-expiring tokens.
   - Offer the short-lived alternative with steps: `aws sso`, the gh CLI keychain store, the SSH CA or Franger agent (built), gcloud ADC with impersonation.
3. **Shell history and clipboard:**
   - Scan `~/.zsh_history` and `~/.bash_history` for secrets, using Gitleaks on a copy, and offer to scrub them.
   - Optional: warn when a secret-shaped value sits on the clipboard for a long time.
4. **Git config audit:**
   - `credential.helper store` (plaintext);
   - `url.insteadOf` rewrites;
   - global `core.hooksPath`;
   - `safe.directory = *`;
   - unsigned commits on repos that require signing.
   - Plus a one-click pre-commit secret block using the bundled Gitleaks.
5. **Network and admin hygiene** (extends PLAN "Later"):
   - Configuration profiles, root CAs, proxies and PAC files, DNS.
   - VPN and remote-management agents that appear or change.
   - Sharing services such as SSH or Screen Sharing.
   - kubeconfig contexts pointing at production with admin rights.
   - Network admin credential files: Ansible vaults, `.netrc`, router or SNMP configs in projects.
6. **Weekly "exposure report":** what changed, what's new, and the 3 things to fix this week.

## Recommended order

1. **A1 + A2**, continuous advisory matching and the lockfile change watch. They reuse `DependencyScan` and the OSV data, and they're your idea's core. Effort: small to medium.
2. **B1**, the "hold up" check when opening a repo. Effort: medium. It has unique value, and it needs only Franger's own rules, no new tools.
3. **D1**, canary credentials. Effort: small. It reuses the monitor, and the signal is very strong.
4. **B2 sidecars:** zizmor and git-history Gitleaks first, then Opengrep with a curated rule set.
5. **A3–A5**, the heuristics and provenance checks. *(Built Dec 2026: `PackageSignals`, `PackageRegistry`; see PLAN §5.7.)*
6. **C, Assist:** last, as an opt-in component. Agent watch can come earlier, because it reuses the monitor.

## Files to extend (when built)

- `app/Sources/FrangerCore/DependencyScan.swift`: dependency inventory, re-matching, lockfile diffs.
- `app/Sources/FrangerCore/SafeInstall.swift`: install-script heuristics, cooldown checks.
- `app/Sources/FrangerCore/SecretScan.swift`: history and shell-history modes.
- `app/Sources/FrangerCore/BundledComponents.swift` and `app/scripts/vendor.sh`, `go-notices.swift`, `sbom.swift`: new sidecars (zizmor, Opengrep), pinned and with licence notices.
- New `app/Sources/FrangerCore/RepoOpenCheck.swift` (B1) and `Canaries.swift` (D1).
- `PLAN.md`: a new milestone, "M4.6, supply chain and project checks", plus §8 component rows.

## Verification (per feature, when built)

- **Advisory matching:** a synthetic lockfile plus a fixture OSV database with a planted `MAL-` entry; the alert fires after the database refresh, with no rescan.
- **Repo-open check:** fixture repos with a `folderOpen` task, a git hook, a postinstall `curl | sh` and a `CLAUDE.md` containing hidden Unicode. Each is flagged, and a clean fixture isn't.
- **Canaries:** run under `FRANGER_INVENTORY_HOME` (never the real home); a simulated read triggers the alert.
- **Sidecars:** run against known-bad fixture workflows and code; sandbox and no-network checks as for OSV today.
- **Assist:** a prompt-injection fixture ("ignore previous findings") can't change a rule verdict; a preview of what's sent shows no secret values.
