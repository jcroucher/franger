# Franger

**A local-first macOS security app for developers.** Franger finds the credentials you've left lying around (env files, cloud and package tokens, SSH keys, shell history) and checks the projects you work in for anything risky. It locks secrets behind Touch ID or a YubiKey, and watches which programs open them.

Everything runs on your Mac. Nothing is uploaded, and secret values are never shown or stored: only names, locations and counts.

> **Not independently reviewed yet: don't rely on Franger as your only protection.** Found a security problem? Please [report it privately](SECURITY.md).
>
> **Status: pre-release.** It builds from source and is tested, but there's no signed download yet. Developer ID signing, notarisation and Apple's Endpoint Security entitlement (needed to *block* rather than warn) are still to come. See [PLAN.md](PLAN.md) for the roadmap.

![Overview: 24 things need your attention across 3 projects](docs/screenshots/overview.png)

*All screenshots come from a made-up Mac: a synthetic home folder and three fake projects whose secrets are random strings. [`app/scripts/readme-screenshots.sh`](app/scripts/readme-screenshots.sh) regenerates them.*

## What it does

### Finds exposed credentials

- **Projects:** plaintext `.env` files, whether they're committed to git, and secrets in other project files (Gitleaks, bundled).
- **Home folder:** AWS, GitHub CLI, npm, Docker, kube and other tool credentials; tokens in shell history; SSH keys without a passphrase.
- **Git history (opt-in):** secrets in past commits, including deleted ones. Git runs sandboxed, with no network and the repo's own hooks, filters and pagers disabled.

![Credentials stored in plain text, and SSH keys without a passphrase](docs/screenshots/credentials.png)

### Checks a project before you open it

Fake "take-home tests" and poisoned repos run code the moment you open them. **Check a Folder Before Opening** reads the folder without running anything and flags:
- editor tasks that run on open;
- git hooks;
- install scripts that download and run code;
- `.envrc` and dev container commands;
- hidden text in AI agent instruction files (`CLAUDE.md`, `AGENTS.md`, `.cursorrules`).

It also checks:
- **dependencies** against OSV, offline, including known-malicious packages, plus new packages that run install scripts and names one typo away from popular ones. Optionally, npm and RubyGems are asked about new packages: takedowns, release age, and releases that lost their provenance;
- **GitHub Actions** workflows: pull request code run with secrets, script injection, unpinned actions;
- **risky code patterns** such as SQL injection, unsafe deserialisation and TLS checks turned off, using Opengrep and Franger's own rules.

![Before you open: a folder that runs a download on open, hides text in CLAUDE.md, and runs a script on install](docs/screenshots/before-you-open.png)

Each finding gives the evidence, why it matters and what to do:

![A finding: pull request code runs with secrets](docs/screenshots/finding.png)

### Audits the Mac

- **Security settings:** SIP, FileVault, Gatekeeper, the firewall, Remote Login, Screen Sharing and updates.
- **What's running:** services listening on the network, launch agents, startup files, privacy permissions and browser extensions.

Anything Franger couldn't check is shown as unknown, never as safe.

![System audit](docs/screenshots/system-audit.png)

### Protects secrets

- **Encrypted env files:** `frangerctl protect` encrypts a project's env files (dotenvx format). `frangerctl run` decrypts them into the process only, after Touch ID, a YubiKey or both, per project.
- **SSH:**
  - guided fixes for SSH keys and settings;
  - a Secure Enclave SSH agent that asks before each use;
  - key rotation.
- **Safe installs:** `frangerctl install` runs package installs sandboxed. Install scripts can't read your credentials or other projects, and network access is limited to the package registries.

### Watches for credential theft

- **Live Monitor:** uses Apple's `eslogger` to see which programs open your credential files. It learns what's normal, then alerts when something new does it. It knows the patterns infostealers use, such as a package install script reading `~/.npmrc`.
- **Decoy credentials:** plant fake SSH keys, AWS credentials or env files; nothing legitimate ever opens them, so any read is an alert.
- **After an alert,** Franger gives the steps to take for what was touched: revoke and replace tokens, sign out of browser sessions, keep a record to share.

![What to do after an alert](docs/screenshots/respond.png)

It also lives in the menu bar:

<img src="docs/screenshots/menubar.png" width="300" alt="Menu bar summary">

## How it's built

- **Native:** Swift and SwiftUI, macOS 15 or later.
- **Command line:** `frangerctl` covers everything the app does.
- **Bundled tools:** Gitleaks, OSV-Scanner and Opengrep, each pinned to a release and SHA-256 checked before use.
- **Sandboxed scans:** each tool runs under a sandbox with no network, no access to credential folders and writes only to a scratch folder. Its output is treated as untrusted.
- **Untrusted projects:** files in projects are read without following symlinks, with size limits. Nothing in a project is ever executed.

## Build and run

You need Xcode 16 or later, or the Command Line Tools.

```sh
cd app
scripts/build-app.sh             # → build/Franger.app (ad-hoc signed; downloads the pinned tools)
open build/Franger.app
swift test
```

The command line works without the app:

```sh
swift run frangerctl scan ~/Projects               # what the app's scan finds, as text
swift run frangerctl check-repo ~/Downloads/repo   # before opening a downloaded repo
swift run frangerctl credentials                   # credentials in your home folder
swift run frangerctl --help                        # everything else
```

More detail:
- [app/README.md](app/README.md) has the developer notes;
- [docs/run-modes.md](docs/run-modes.md) explains the monitor's modes;
- [PLAN.md](PLAN.md) covers the threat model, architecture and roadmap.

## Licence

Copyright 2026 Shincro Tech. Franger's own code is under the [Apache License 2.0](LICENSE). Bundled and linked components keep their own licences.
