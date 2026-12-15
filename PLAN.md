# Franger: project plan

**What it is:** a local-first macOS security app for developers. It finds exposed credentials, protects them with Touch ID and YubiKey, audits the Mac and watches for credential theft.
**Audience:** developers and technical professionals.
**Principles:** local-first, secure by default, minimal setup, honest about coverage, transparent dependencies.
**Status (12 Dec 2026):** M0–M4 are built and tested. The Endpoint Security entitlement was requested on 12 Dec 2026 (`docs/entitlement-request.md`) and granted to the CCFuse team on 16 Dec 2026. Everything still keeps working without it (§7.1), for builds that don't carry it. Next: M4.5 (infostealer defence that needs no entitlement), M5 (signed release), and the native client (M6, started).

## 1. Vision

Developers keep their most valuable credentials in plain files: env files, cloud and package-manager tokens, SSH keys and browser sessions. Malicious packages and infostealers take them in seconds, often unnoticed by antivirus. Franger:

- shows what is exposed;
- encrypts what can be encrypted, released only through Touch ID or a YubiKey;
- watches, and eventually blocks, unexpected access;
- tells the user exactly what to do when something goes wrong.

It complements antivirus (e.g. Intego); it is not one. It favours carefully chosen open-source components over reinventing security mechanisms, and adds one coherent app, a policy engine and hardware-backed approval.

## 2. Goals and non-goals

**Goals:**

- One install with nothing else to set up: third-party components ship inside the app (§8).
- Find plaintext secrets and credentials, in projects and across the home folder, and risky system settings.
- Encrypt env files and any other file or folder the user chooses; release them only under the user's Touch ID or YubiKey policy, with nothing decrypted left on disk.
- Detect, and with native Endpoint Security block, credential theft by unexpected processes.
- Make every finding actionable: evidence, why it matters, the fix, and what isn't covered.
- Keep everything local; nothing is uploaded without explicit, informed consent.

**Non-goals (for now):** signature-based antivirus, enterprise fleet management, automatic credential rotation, and any claim of complete infostealer prevention.

## 3. Threat model

| Threat | Mitigation | Residual risk |
|---|---|---|
| Infostealer or malicious package copies credential files | Leave less to steal (credential inventory, encryption); safe installs; detect, then block, unexpected reads (§5.2–5.5) | Secrets already in memory, in an approved process or elsewhere can still be stolen |
| Malicious package phishes the login password to unlock the Keychain | Detect, then block, fake password dialogs, `security`/`dscl` abuse and Keychain file copies (§5.5) | A password typed into an unblocked dialog unlocks the Keychain file |
| Malicious dependency or coding agent reads project secrets | Encrypted env files; secrets released only to an approved launch (§5.3) | Code running inside an approved app can read the secrets injected into it |
| A user-level process tries to obtain keys | Keys wrapped to hardware factors; authenticated broker; policy per file (§6) | Same-user compromise can abuse approved workflows or change project code |
| Accidental disclosure (commits, pasted tokens) | Secret scanning, redaction (§5.2) | Detection is probabilistic; copies may already exist elsewhere |
| Compromise of Franger itself or its components | Pinned, hash-checked components; signed, notarised releases; least privilege (§8) | Review and signing can't guarantee the absence of malicious code |
| Malicious update | Signed metadata, protected signing keys, rollback protection (§8) | Compromised release infrastructure |
| Root or kernel compromise | Minimal privileged code; keep macOS protections on | Not a boundary Franger can defend |

## 4. Rules for every feature

- **Untrusted input:** paths, file names, process arguments, scanner output and repository contents are untrusted. Never run commands found in scanned content. Never run `git` or project scripts in a project being scanned.
- **No secret values anywhere they could leak:** not in logs, the database, crash reports, exports, command arguments or routine UI. Store redacted evidence only. Where deduplication needs a fingerprint, use a locally keyed HMAC, never a plain hash.
- **Honest coverage:** a file-open event doesn't prove a secret was read or stolen. Unknown is never shown as safe. Every page states what it doesn't cover.
- **Read-only by default:** changes (encrypting, fixing settings) need explicit review and approval under the user's policy. Franger never weakens a macOS protection itself. Developer mode (§7.1) asks the user to turn SIP off knowingly, says plainly what that costs, and the System Audit keeps reporting it.
- **Least privilege:** the UI never runs as root; privileged parts are small and separate (§7). Features that don't need root or Full Disk Access don't ask for them.
- **No runtime downloads:** nothing is downloaded, updated or installed on the user's Mac except by a new Franger release (§8).

## 5. Features

Organised by what the user is doing. Each feature has one home here; milestones are in §10.

### 5.1 Overview and findings

A dashboard showing what needs attention, protected projects and files, monitoring health and recent changes. Each finding includes evidence, the affected item, why it matters, the fix, first and last seen, and coverage limits. Findings can be acknowledged, suppressed with an expiry, or exported (redacted). No overall "security score". *Built (M1); extended by each module.*

### 5.2 Discover

**Projects and env files** *(built, M1)*. Find projects (Git repositories, framework manifests) in folders the user chooses. List `.env` files and their variants, telling examples apart from real secrets, and flag Git tracking, ignore rules, `$(…)` substitution and loose permissions.

**Secrets in project files** *(built, M1)*. Gitleaks, bundled and hash-checked, runs with a pinned config, redaction, no symlink following, its own limits, and a clean environment. Results are discarded if any value comes back unredacted. Known gap: the upstream build always honours a project's `.gitleaksignore`, so Franger flags that file. **Git history** is scanned later, once it can be done without running `git` in an untrusted repository.

**Credential inventory** *(built, M4.5)*. The home folder, not just projects (`CredentialInventory`, the Credentials page, `frangerctl credentials`):

- plaintext token files: `~/.npmrc`, `~/.aws/credentials`, `~/.kube/config`, `~/.docker/config.json`, `~/.git-credentials`, `~/.config/gh`, `~/.netrc`, AI and dev-tool configs;
- shell history containing tokens;
- SSH keys without a passphrase.

Each finding offers a fix:

- protect the file (§5.3);
- move the secret to the Keychain or a credential helper;
- switch to short-lived credentials (`aws sso`, `gh auth` with the Keychain);
- move SSH keys to the Secure Enclave (Secretive) or a hardware key (`sk-ed25519`).

**SSH credentials** *(phase 1 built, Dec 2026; plan in `docs/ssh/plan.md`)*. A fuller treatment of SSH than the inventory's key list. Each property is reported on its own: an encrypted key can still be loaded in an agent and usable now.

- **Built (phase 1, read-only):**
  - `SSHInventory`, the SSH section of the Credentials page, and `frangerctl ssh`.
  - Keys in `~/.ssh` and in identity files the settings name. Each shows its algorithm, size and SHA-256 fingerprint, read from the OpenSSH container without decrypting it; PEM keys borrow the fingerprint from their `.pub`. Also its storage (file, FIDO2, Secretive, 1Password, agent only), on-disk protection, file mode, owner, ACL and links, certificates (key ID, principals, validity), and configured hosts.
  - The settings parser follows `Include` and applies first-value-wins. It never runs `ssh -G` or evaluates `Match`.
  - Agents: Franger asks `SSH_AUTH_SOCK`, `IdentityAgent` sockets and Secretive for their key list over the agent protocol, natively and time-limited. The socket must belong to the user. It's the only request it makes. 1Password is only asked on "Check now", because it may prompt.
  - Findings: key, folder and config permissions; ACLs; DSA and short RSA keys; a mismatched `.pub`; expired or expiring certificates; agent forwarding to every host or to named hosts; `UseKeychain`; `Match exec`; and agents holding keys whose confirmation and expiry can't be known. The no-passphrase finding is now high.
- **Built (phase 2, guided fixes):**
  - `SSHRemediation`, with a Fix button on findings, key actions in the key sheet, and `frangerctl ssh fixes` / `ssh fix N` / `ssh log`.
  - Every fix shows the exact command or diff, re-checks the target (same inode, size, time and hash; no links; owned by the user), acts, then verifies independently. Each run is written to `ssh-actions.jsonl` in the data folder, without secrets.
  - **Add a passphrase:** Apple's `ssh-keygen -p` runs on a private copy next to the key. It's in a PTY with its own session and a minimal environment, and the passphrase goes only into its prompts. Franger checks the copy is encrypted with the same fingerprint, renames it over the original only if the original is unchanged, then wipes the working copy. If the key is still loaded in an agent, Franger offers to remove it.
  - **Permissions:** `fchmod` on a file opened with `O_NOFOLLOW`; hard links are refused.
  - **Agents:** removing a key uses the agent protocol. Reloading uses `ssh-add -t`; `-c` isn't offered, because macOS has no confirmation helper.
  - **Settings:** one-line edits to `ForwardAgent`/`UseKeychain` in the user's own config files, never `/etc/ssh`. The old file is kept in the data folder, and the write is atomic and aborts if the file changed.
  - Tested in `SSHRemediationTests` with throwaway keys from `ssh-keygen` and a throwaway `ssh-agent`.
  - Not yet: cancelling a fix while it runs, Keychain entry removal, and a rotation wizard (phase 3).
- **Built (phase 3, change tracking and rotation):**
  - **`SSHWatch`:** compares each scan, and each FSEvents change in `~/.ssh` (`SSHLiveRefresh`, plus a five-minute refresh for agents), with the accepted state in `ssh-baseline.json`. That file holds fingerprints, modes and hashes of settings and public files only, never of private keys.
    - High: a passphrase removed, forwarding turned on for every host, a new `authorized_keys` key, loosened permissions on keys.
    - Lower: new, swapped or removed keys and settings edits.
    - Findings stay until accepted ("Accept Changes", or `frangerctl ssh changes --accept`). Franger's own fixes accept only the files they changed.
  - **`SSHRotation` (the wizard, from "Replace This Key"):**
    - Creates an Ed25519 key with a passphrase, or a FIDO2 key (PIN and touch through `ssh-keygen`'s prompts), and never overwrites.
    - Lists destinations from the settings (marked incomplete; users add others) and shows how to add the key at GitHub, GitLab, Bitbucket and servers (`ssh-copy-id`).
    - Tests a login only on request. It passes only if ssh's own debug output shows the server accepted the new key's fingerprint; unknown host keys and password prompts stop it.
    - Repoints `IdentityFile` lines through the reviewed config edit, and retires the old key into `~/.ssh/retired-<date>`.
    - Progress is saved in `ssh-rotations.json`, and incident mode points to it.
- **Built (phase 4, Franger's own signing agent, `FrangerAgent`):**
  - A separate agent on its own socket (`agent/ssh-agent.sock` in Franger's data folder, folder 700, socket 600, same-user connections only). Messages are capped at 256 KB, with timeouts and at most 16 connections.
  - It lists and signs. Adding, removing and locking keys, smartcards and unknown extensions are refused.
  - `session-bind@openssh.com` is parsed, and the server's signature over the session is checked (Ed25519, ECDSA, RSA-SHA2). A binding that doesn't verify is refused, and a login signature must be for the bound session.
  - Policies per key:
    - approve every use, or once for a time window (per key and program);
    - forwarded requests are denied unless allowed;
    - optional allowed server host keys, where every hop must match and a missing destination means no;
    - optional allowed programs, which need a verified code signature.
  - Approvals are revoked on request (the app will tie this to screen lock and sleep) and by lockdown.
  - The peer is identified by kernel audit token and code signature.
  - The signing log records key, program, purpose (login as user, or file signature with namespace), server and decision, never the signed data.
  - Opt-in routing: `frangerctl agent use HOST…` puts a reviewed block at the top of `~/.ssh/config`, with a backup, and `Host *` keeps global settings global.
  - End-to-end tests drive it with the real `ssh-add` and `ssh-keygen -Y sign/verify`. Keys come from providers: none ship until phase 5, and the software provider exists only in tests.
- **Built (phase 5, keys that can't be copied):**
  - **`SecureEnclaveProvider`:** P-256 keys made in the Secure Enclave (CryptoKit). Only the Enclave's wrapped handle is stored, in a 600 file, and works on this Mac alone. The protection is chosen when the key is made:
    - "Touch ID every use", enforced by the Enclave (`.userPresence`);
    - "Franger asks", where Franger's policy decides and approves with Touch ID or the password (LocalAuthentication, which another program can't click through), so approval windows work.
  - **The app hosts the agent** when turned on (Credentials → SSH → Franger SSH agent). The card offers keys, policies (approval, forwarding, servers by name looked up in `known_hosts` including hashed entries, programs), "Use for Hosts…" (the reviewed config block), Lock Down, and recent requests. Approvals are revoked on screen lock, screen sleep, system sleep and user switch.
  - **CLI:** `frangerctl agent keys|create`.
  - **Inventory:** recognises Franger's agent; removal fixes aren't offered for it.
  - **Recovery:** spare keys and recovery are in `docs/ssh/recovery.md`. FIDO2 keys were already in the rotation wizard.
  - **Tested:** an Enclave key signs through the socket, and `ssh-keygen -Y verify` accepts it.
- **Prototyped (phase 6, approval on a paired device; disabled):**
  - `RemoteSigning`: the paired companion holds the key and signs only data it has checked itself (server signature, session, purpose).
  - Pairing uses a one-time QR code proven by both sides.
  - Envelopes are end-to-end encrypted and signed.
  - Every request carries a nonce, an expiry, replay protection, payload binding and cancellation, and fails closed.
  - Tested against a simulated companion. Not wired into the app.
  - Design and what's left (companion app, transport, waking the device): `docs/ssh/remote-approval.md`.
  - Blocking key reads waits for the ES entitlement (M6) and enforcement (M8).

### 5.3 Protect

**Encrypted env files and launcher** *(built, M2–M3)*.

- **Format:** Dotenvx-compatible env files, implemented natively (Dotenvx's CLI isn't used).
- **Keys:** each file's key is wrapped to the factors its policy allows: Touch ID (Secure Enclave), YubiKey (FIDO2 hmac-secret), either, both, or deny. A recovery code can always open it. No `.env.keys` file and no key in the Keychain that another tool could use.
- **Launching:** `frangerctl run --project P -- <command>` decrypts in Franger's process and starts the command with an explicit environment. No shell; Franger's own and Dotenvx key variables are stripped.
- **Safety:** a key works only for the project and file it was created for, so a planted env file can't borrow another project's key.
- **Migration:** previews first, proves the key unwraps before changing anything, and warns that snapshots, backups and Git history may keep old copies.
- **Still to do:** per-session approval through the background broker (M5); re-linking moved projects; compatibility tests across Rails, Laravel, Next.js, Docker Compose and background workers.

**Protected files and folders** *(M7; needs native Endpoint Security)*. "Encrypt with Franger" works on any file or folder: in the app, from a Finder action, or with `frangerctl protect-file PATH`. The item is encrypted at rest, the apps that use it keep working unchanged, and every access is checked.

- **Storage:** encrypted APFS disk images (AES-256), one per policy. Each image's password is a random key wrapped by Franger's key store, so §6's factors control access. Apps see a normal filesystem, where SQLite, `mmap`, locks and atomic saves all work. No custom filesystem: FSKit would add decryption in our own code but no protection the gatekeeper doesn't already give, at a much higher compatibility risk.
- **File mode:** the file moves into the vault (copied, verified by hash, then the original removed), and a symlink is left in its place. Suits files edited in place: config files, keys, most data files.
- **Folder mode:** the vault is mounted directly on the folder (e.g. an app's `Application Support` folder). Needed for apps that save by writing a temporary file and renaming it over the original. In file mode, that rename would leave plaintext outside the vault. When Franger sees it, it moves the file straight back (plaintext was on disk for milliseconds) and recommends folder mode.
- **Access:** the gatekeeper (§7) allows only approved processes, using approvals that belong to one running process. When the vault is locked, an allowed app's launch or first access brings up the unlock prompt. Files can't be created at a locked path, so an app can't start against an empty folder and write fresh plaintext.
- **Protected-items list:** each item's path, mode, vault, policy, allowed apps, use and blocked attempts. It is the gatekeeper's policy, so only the system extension can write it. It is signed with a key from Franger's key store, and every change needs approval with the item's factors.
- **Lifecycle:** pre-flight checks (not open in any app, local APFS, not a system path; warn for iCloud-synced or Git-tracked files); lock when the last approved process exits, on screen lock, on sleep or after idle; restore by copying back and removing the symlink or mount.
- **Limits:** old plaintext may remain in free space (FileVault is required, and the System Audit checks it) and in Time Machine snapshots and backups (warn; offer to delete local snapshots with admin approval). An approved app can do what it likes with the data, and can pass an open file on. A few apps won't follow symlinks; folder mode works for them.

**Safe installs** *(built, M4.5)*. `frangerctl install -- npm install` (also pnpm, yarn, bun, pip, uv, bundler) runs the install in a sandbox:

- no reads of `~/.ssh`, `~/.aws`, browser profiles, Keychain files or other projects;
- network access only to the configured registries.

A malicious install script runs and finds nothing. Franger also checks package-manager settings: npm `ignore-scripts`, and a release-age cooldown (pnpm `minimumReleaseAge`, Yarn `npmMinimalAgeGate`). Compatibility with native-module builds (node-gyp) must be measured.

How it's built: a `sandbox-exec` profile.
- **Reads:** home, /Volumes and /Users/Shared are unreadable except the project, the manager's own cache and toolchains. Known credential files inside those (uv credentials, a Hugging Face token) stay hidden, and so does any per-user or mise config that holds a token, unless `--allow-user-config`.
- **Writes:** only the project and the manager's cache, never folders holding programs that run later. Inside the project, `.git`, `.github`, `.husky`, editor and agent folders (`.vscode`, `.idea`, `.cursor`, `.claude`), `.envrc`, mise files, package-manager config and `.env` stay read-only, because they run code later outside the sandbox.
- **Escapes:** Launch Services, Apple Events, the window server (so no fake password dialogs), the clipboard, the Keychain services and DNS are unreachable. `osascript`, `security`, `launchctl`, `open`, `ssh` and the like can't run; copies elsewhere are killed by macOS launch constraints (checked).
- **Environment:** only basics, toolchain and package-manager settings pass through. Anything that looks like a credential (tokens, cloud keys, `SSH_AUTH_SOCK`, `NODE_OPTIONS`) is left out unless `--keep-env NAME`.
- **Network:** one local port, a CONNECT proxy in `frangerctl` admitting the registry hosts. Those are the defaults plus the ones in your own config; hosts named by the project's config need confirming (or `--allow-host`), since a cloned repo controls them.

Checked with a simulated stealer (14 behaviours, all blocked) and escape probes. Gaps:
- Exfiltration through an allowed registry is possible, e.g. publishing with a readable token.
- Denied reads aren't reported (the unified log doesn't show them to the user).
- Programs that talk to launchd's XPC directly (not via launchctl) haven't been tested.
- Git hooks via husky's `prepare` script can't be installed inside the sandbox (run it yourself).
- Tools that run their own proxy (Socket's `sfw`) can't reach the network inside it.
- Installs that write outside the project, such as a global gem dir, need `--allow-write`.
- pip, bundler and node-gyp builds haven't been measured yet.
- `frangerctl install --check` reports the settings, including npm_config_… environment variables. They aren't in the app's scan yet, because the app can't see the shell's environment.

### 5.4 Audit

Snapshots of the Mac's security state, compared over time. Changes are reported as findings, telling first observation apart from when a change actually happened. Checks run on demand and on a schedule (daily or weekly summaries), with expiring exclusions. Native checks are preferred; osquery only if it clearly reduces complexity.

| Area | Checks | Status |
|---|---|---|
| System settings | SIP, FileVault, Gatekeeper, firewall and stealth mode, updates, SSH and Screen Sharing | Built (M1) |
| Network services | Services listening on all interfaces; exposed development databases | Built (M1) |
| Persistence | LaunchAgents and LaunchDaemons; shell startup files (suspicious lines, and secrets via the credential inventory), cron, SSH `authorized_keys`, `sudoers.d` names, configuration profiles and MDM enrollment. Still to do: login and background items (`sfltool dumpbtm` needs root, so the broker, M5) | Built (M4.5), except login items |
| Privacy permissions (TCC) | Apps with Full Disk Access, Accessibility, Screen Recording, Input Monitoring, Automation; terminals with Full Disk Access (install scripts inherit it); path grants to user-writable programs. Needs Full Disk Access to read; reported as unchecked without it | Built (M4.5) |
| Browsers | Chromium-family and Firefox extensions per profile: wallets, sideloaded and recently added broad-access extensions. Still to do: Safari, profiles that sync passwords | Built (M4.5), except Safari and sync |
| Dependencies | Lockfiles in each project checked for known-vulnerable or malicious (MAL-) versions with OSV-Scanner, offline: Franger downloads OSV's public per-ecosystem databases only when asked (only ecosystem names are sent), and runs the bundled, hash-pinned scanner sandboxed with no network, its own config (a project's `osv-scanner.toml` can't hide results) and an explicit lockfile list, so lockfiles without data are reported as unchecked, never clean. Still to do: optional malicious-package heuristics (GuardDog), CocoaPods | Built (M4.5) |
| Apps and certificates | Signing, quarantine and provenance of apps; unexpected executable changes; trusted root certificates, proxies, DNS, VPN, sharing | Later |
| AI agents | MCP configurations and overly broad agent permissions | Later |

### 5.5 Watch

**Credential-access monitoring** *(built, M4)*.

- **What it watches:** which programs open credential files: SSH keys, cloud and package-manager credentials, Kubernetes and Docker config, env files, Keychain files, browser password and cookie stores, password-manager vaults, Franger's own key store and protected files.
- **What it records:** process identity, signature and team, ancestry, file, event type and time.
- **What counts as expected:** decided by code-signing identity, never by path.
- **How it reports:** events are correlated into incidents (e.g. one unfamiliar process reading several stores; a read followed by a possible copy). Only matching, redacted events are stored.
- **Health:** shown in the app (event rate, drops, schema drift, coverage gaps).
- **Backends:** behind an `EventProvider` interface. Today it uses Apple's `eslogger` (root and Full Disk Access; notifications only; measured at about 9,000 events/s). The native Endpoint Security extension replaces it in M6.

**Stealer-behaviour rules** *(alerts built, M4.5; M6 as blocking)*. Exec arguments are classified the moment an event is parsed (in `franger-es` for native mode) and only a behaviour label is kept, never the arguments. Rules are stricter when the process descends from a script runtime (`node`, `bun`, `deno`, Python, Ruby: "untrusted lineage"); lineage comes from exec events, with a live lookup for processes started before monitoring. Known gaps: `osascript` running a script file rather than `-e`, and anything done in-process without launching a tool. The rules:

- `osascript` showing a password dialog (`display dialog … hidden answer`);
- `security dump-keychain` / `find-generic-password -w` / `export`;
- `dscl . -authonly` (checking a phished password);
- reads or copies of `login.keychain-db` by anything but Apple's security services;
- new persistence created by untrusted processes;
- quarantine removed from downloaded executables.

**Credential firewall** *(M8)*. Blocking mode for well-known credential stores, using the same gatekeeper as protected files, with deny-by-default presets:

| Store | Allowed |
|---|---|
| Chrome, Brave, Edge cookies and login data | that browser only |
| Firefox `cookies.sqlite`, `logins.json` | Firefox only |
| `login.keychain-db` | Apple's security services only |
| `~/.ssh/id_*` | `ssh`, `ssh-agent`, `ssh-add` |
| `~/.aws/credentials` | the AWS CLI and tools the user approves |

The user can approve other tools "Always" or "Just this time".

**Network correlation** *(later)*. A Network Extension links a credential read to the outbound connection that follows it, the strongest sign of theft.

**Limits:** before native Endpoint Security, monitoring only tells you afterwards. No backend sees every Keychain Services request, memory read or exfiltration.

### 5.6 Respond

**Incident mode** *(built, M4.5)*. After an alert, what the monitor recorded becomes an action list ("What to do" on an alert in the Live Monitor; `frangerctl monitor respond`). Alerts are grouped by the install run they came from (the top script-runtime process), and the package and project come from the install script's working folder. Suggested commands only ever contain validated package names and quoted paths, and `kill` is offered only while process IDs are fresh. The list covers:

- tokens to rotate, with direct links (npm, GitHub, AWS and others);
- browser sessions to sign out if a cookie store was touched (stolen cookies bypass passwords and 2FA);
- change the login password if a password dialog appeared;
- rotate SSH keys;
- remove persistence added since the incident;
- the suspected package, its project and anywhere else it's installed.

The timeline is kept, redacted, for export.

### 5.7 Supply chain and project checks *(M4.6, started)*

Full plan: `docs/supply-chain/plan.md`. The rule for all of it: the core stays deterministic and offline. Scanners are bundled, sandboxed sidecars without network access. "Hold up" verdicts come from rules; optional AI may explain or rank them, never decide.

- **Built (Dec 2026):**
  - **Dependency inventory:** every package of every checked lockfile, with when Franger first saw it, from OSV-Scanner `--all-packages`. A malicious report against a package you've had for a while says so.
  - **What changed since the last check:** packages added, updated and removed, for each lockfile.
  - **Source checks:** read from npm, Yarn (v1 and Berry), pnpm and Bundler lockfiles. They flag:
    - plain-HTTP downloads (high);
    - Yarn `exec:` (high);
    - a download host that's new since the last check (medium: the dependency-confusion and tampered-PR sign);
    - git and URL installs (low).
  - **Lockfile watcher:** the app re-checks dependencies when a lockfile changes.
  - **Optional daily refresh** of the OSV data (off by default; sends ecosystem names only).
  - **Before you open (repo-open check):** `RepoOpenCheck`, `frangerctl check-repo`, the Projects page's "Check a Folder Before Opening…", and a "Before you open" area in every scan. It reads the folder without running anything: no git, no package manager, every read through `openat` with O_NOFOLLOW, regular files only, bounded. It reports what would run, grouped by when:
    - editor: `folderOpen` tasks, settings that point extensions at a program, Workspace Trust and agent auto-approve settings, `.code-workspace` files;
    - AI agents: MCP servers (`.mcp.json`, `.vscode`, `.cursor`, `.gemini`), Claude Code hooks, status line, helpers, redirected `ANTHROPIC_*` or proxy settings, skipped permissions; hidden Unicode (tag characters, variation-selector runs, zero-width, bidi) and override phrases in agent instruction files;
    - git: hooks, and config that runs programs (`core.fsmonitor`, `sshCommand`, pager, filters other than LFS, `include`), embedded bare repositories;
    - cd, containers and installs: `.envrc` and mise hooks, devcontainer `initializeCommand` (runs on the Mac), mounts of the Docker socket or home, npm lifecycle scripts, Yarn `yarnPath`, `.pnpmfile.cjs`, Gradle and Maven wrapper download hosts;
    - worth knowing: committed compiled programs (from git's index, read directly), links pointing at credentials, Trojan Source characters in code.
    Risky command text (download-and-run, credential paths, drop sites, base64 decoding, quarantine removal) raises severity. Snippets are cleaned and token-like runs redacted.
  - **Decoy credentials (canaries):** `Canaries`, `frangerctl canary list|plant|remove`, a card on the Credentials page, and a "Decoy credentials" area in every scan. Three decoys: an SSH key (`~/.ssh/id_ed25519_backup`), AWS credentials (`~/.aws/credentials.bak`) and a project `.env` (`~/payments-api-archive/.env`). The contents are made up and fresh each time; the SSH key's check numbers differ on purpose, so OpenSSH rejects it as corrupt. Planting never overwrites anything or follows a link and stays inside the home folder. Removal deletes only a file that still holds exactly what Franger wrote, and only folders it made that are empty. The monitor watches only decoys that are still intact, each with its own rule (`canary`, priority 70: below Franger's data, protected env files and `.env.keys`, so a doctored decoy list can't take over their rules). A decoy list that can't be read is reported rather than treated as empty. Any access by a program other than Franger, Apple's indexers or known backup or security software raises one high alert, even during learning. Only an exclusion made for decoys silences it. Decoys always sit where the built-in rules already look, because `franger-es` pre-filters with those and never reads the decoy list. The credential and SSH inventories hide a decoy key only if it still matches and is itself unusable (unencrypted, mismatched check numbers). The list sits in the user's folder, and anyone who can edit it can hash a file, so a matching hash alone would let a doctored list hide a real key. Detection is local only: a stealer that already knows the exact paths it wants (`~/.aws/credentials`) never touches a decoy, and the existing rules cover those paths.
  - **Secrets in git history:** `SecretHistoryScan`, `frangerctl scan-history REPO`, opt-in (not part of every scan). Uses Gitleaks' `git` mode, which runs `git log -p`. Testing showed plain `gitleaks git` runs a program a hostile repo's config names, through a textconv driver. Each of these layers stops that on its own:
    - `sandbox-exec`: no network, writes only to a private folder, no reads of credential folders, and nothing may start except Gitleaks and Apple's git;
    - git with no system or global config, and command-line overrides for fsmonitor, the pager, hooks and protocols;
    - `--no-textconv --no-ext-diff`;
    - any stderr output makes the result incomplete (Gitleaks exits 0 when git fails).
    Matches still in the current files are left to the folder scan. The re-check scans just those files, because a folder scan can time out on a build folder.
  - **GitHub Actions:** `ActionsCheck`, `frangerctl check-actions REPO`, and a "GitHub Actions" area in every scan. These are Franger's own rules (chosen over bundling zizmor: no new download or licence set). They cover:
    - pull request code checked out or fetched in `pull_request_target` or `workflow_run` workflows (critical);
    - outsider-written `${{ }}` text (titles, bodies, branch names, commit messages) in `run:` or `github-script` (high under privileged triggers, otherwise medium);
    - actions not pinned to a commit (medium for third-party or branch refs, low for first-party tags);
    - `write-all` or unset token permissions, `secrets: inherit`, `ACTIONS_ALLOW_UNSECURE_COMMANDS`, and self-hosted runners on pull requests.
    Workflows are read with O_NOFOLLOW, plain files only, bounded. A small line reader handles keys, list items, block scalars, CRLF and comments, and YAML it doesn't follow is skipped.
  - **Code patterns:** `CodePatternScan`, `frangerctl check-code REPO`, and a "Code patterns" area in every scan. It runs Opengrep 2.1.0 (LGPL-2.1, bundled unmodified by `scripts/vendor.sh`, SHA-256 pinned, about 170 MB) with 38 rules of Franger's own, compiled in. They cover command, code and SQL injection, unsafe deserialisation, TLS checks turned off, CSRF off, mass assignment, open redirects, unsigned JWTs, CORS with credentials, weak ciphers and debug mode, for Ruby/Rails, Python, JS/TS, PHP and Go. Each rule is checked by `opengrep --test` against annotated fixtures (`Tests/FrangerCoreTests/CodeRuleFixtures`).
    - It runs under `sandbox-exec` (no network, private writes, no credential reads, starts nothing).
    - The project can't steer it: `nosemgrep` comments and `.semgrepignore` are ignored, git isn't used, and links aren't followed.
    - Vendored, build and test folders are skipped.
    - The report is discarded if it names an unknown rule or a path outside the project.
  - **Package signals (offline):** `PackageSignals`, part of every dependency check.
    - New dependencies that run install scripts (`hasInstallScript` in package-lock v2/v3, `requiresBuild` in pnpm v6–v8 lockfiles; Yarn and Bundler don't record it).
    - Direct dependencies (package.json, the Gemfile.lock DEPENDENCIES section) whose names are one edit, or only punctuation, away from a built-in list of about 270 npm and 170 RubyGems names (`crossenv`, `expres`, `rials`). Names on the list are exempt, so `preact` isn't a lookalike of `react`.
  - **Registry checks (opt-in, A4–A5):** `PackageRegistry`, `frangerctl deps --registry`, and a checkbox under the vulnerability data bar (off by default). It asks registry.npmjs.org and rubygems.org about packages added or updated since the last check, lookalikes and direct dependencies: package names only, at most 300 a check, answers cached for three days. It fails closed: only names whose download URL in the lockfile is a public default registry over HTTPS are sent (aliases resolve to the real name), nothing from a lockfile that also uses another registry, and nothing from formats that don't record where packages come from (Yarn Berry, pnpm v9, bun, package-lock v1). Names must pass each registry's naming rules before they go into a URL, and responses are size-capped JSON. It reports:
    - a package npm took down (security placeholder or unpublished; critical);
    - a locked version that isn't on the registry (high);
    - a release without provenance when the previous release in the same major line had it (high: the stolen-token sign);
    - a release by an account that hadn't published or maintained any earlier release, only when the package had been dormant for a year or the release runs an install script (medium);
    - versions released in the last week (medium under 48 hours, else low) and packages created in the last 30 days (medium);
    - a lookalike name becomes high when the registry says the package is new.
    Offline, package-lock entries are also checked against their download: a different package, a different version, an undeclared alias (package.json is the authority for direct dependencies; transitive aliases count only when every entry that resolves to the folder under node's lookup asks for the same alias, though those entries are still the lockfile's own) or a registry address npm would read differently are reported as high (`deps.tarball-mismatch`). A live check against the real registries found `crossenv` (the 2017 typosquat) taken down. A first version of the publisher check flagged express 4.21.2, a new maintainer's first release, which is why it now needs a dormant package or an install script.
- **Next:**
  - zizmor later if the built-in Actions rules prove too narrow.
  - Registry checks for PyPI, crates.io and Go; RubyGems attestations.
  - An optional, separate AI helper ("Assist") that can't change a verdict.
  - Credential-holder features: a short-lived credentials coach, shell-history secrets, a git config audit, network and admin settings.

## 6. Approval and policy engine

Extra authentication, including a physical YubiKey, is part of how keys are released, not a UI confirmation a CLI could skip.

**Factors (built, M3):**

- **Touch ID:** a Secure Enclave key with biometry required and no password fallback.
- **YubiKey:** FIDO2 hmac-secret via libfido2. Several keys can be enrolled as backups, with an optional PIN.
- **Combined:** Touch ID and YubiKey together derive a single unwrapping key.
- **Recovery:** an offline recovery code, which always works (and is labelled as such).

USB presence, serial numbers and static OTPs are never treated as authorisation. No home-made cryptography.

**Policies:** per protected file today (touch-id, yubikey, either, both, deny). Changing a policy, enrolling or revoking a key, or locking a file needs the current factors. The enrolled-key list is authenticated.

| Action | Default | Stronger option |
|---|---|---|
| View redacted findings | No prompt | Touch ID |
| Encrypt a project, file or folder | Confirmation | Touch ID or YubiKey |
| Launch with development secrets / open a protected file | The item's policy | YubiKey per launch or short session |
| Launch with production secrets | Fresh strong approval | YubiKey with PIN |
| Reveal or export a plaintext secret | Fresh strong approval | YubiKey; or export disabled |
| Change a policy; enrol or revoke a key | Existing factor | Existing YubiKey with PIN |
| Trust an app for a protected item or credential store | Confirmation | YubiKey for high-risk stores |
| Turn off monitoring, remove protection, unlock everything | Fresh strong approval | YubiKey; no global unlock |

Defaults are proposals. Policies may be set per project, file, credential group and action, with "always", "per session", a time limit, or "deny". A missing hardware key never silently falls back to a weaker factor.

**Broker core built (Dec 2026):** `FrangerBroker` issues challenges bound to the exact action (secrets, project, executable code hash), the caller and the scope. Grants are single-use or session-scoped per action, redeemed only for the same action by the same caller, revoked on lock. Evidence is redacted. Design and what's left: `docs/m5/broker.md`.

**Still to build (M5):** the broker's XPC service, then moving approvals onto it. A request names the exact action, item and executable. The broker checks the caller's code signature (never a PID or path alone), issues a fresh challenge bound to that action, and returns a single-use or tightly scoped grant. It releases secrets only to the approved launch, and records redacted evidence. This adds per-session approval, and approval for revealing secrets and for turning monitoring off.

**Boundaries:** a YubiKey can't stop approved code from reading secrets after they're injected. Interpreters, mutable scripts, plugins and dependencies weaken any executable allow-list, so approvals pin the script where possible and are labelled weaker. Root can bypass software policy. Prefer short-lived, scoped credentials for high-value secrets.

## 7. Architecture

```mermaid
flowchart TD
    UI[Franger.app - SwiftUI] --> CORE[Core: findings, audit, history]
    CLI[frangerctl] --> BROKER
    UI --> BROKER[Session agent and broker: approvals, keys, launcher, vault mounting]
    BROKER --> FACTORS[Touch ID / YubiKey]
    BROKER --> KEYS[Key store: wrapped keys only]
    BROKER --> VAULTS[Encrypted APFS images]
    CORE --> SCAN[Scanners: Gitleaks, OSV, ...]
    EXT[ES system extension: monitor + gatekeeper] <--> BROKER
    ESL[eslogger, until M6] --> RULES
    EXT --> RULES[Rules and correlation]
    RULES --> CORE
    CORE --> DB[(Local SQLite)]
```

| Part | Runs as | Holds | Notes |
|---|---|---|---|
| Franger.app | user | nothing secret | UI, setup, findings |
| `frangerctl` | user | nothing at rest | the same policies as the app, via the broker (direct today) |
| Session agent / broker (M5) | user, in the login session | keys, briefly | prompts, key release, launcher, mounting and unmounting vaults |
| Native ES client (`franger-es`; system extension in full mode) | root | no keys, no UI | monitoring, stealer rules, the gatekeeper for protected files and credential stores; its policy lists are writable only by itself. Notification client built (M6, started) |
| Scanners | user, constrained | no keys | bundled binaries run without a shell, with explicit arguments, environment and limits |

Swift throughout; another language only where a component or a measured need requires it. Parts talk over mutually authenticated XPC with narrow message types. Storage is SQLite with owner-only permissions.

### 7.1 Run modes

Franger must work for three groups: users of the signed release once Apple grants the entitlement, people building from source who want everything, and anyone who wants nothing to set up. The mode is decided by what is actually running, shown in the app (Settings), and explained per feature. Setup steps: `docs/run-modes.md`.

| Mode | How macOS allows it | Monitoring | Blocking (§5.5, §5.3) | Everything else |
|---|---|---|---|---|
| **Full** | CCFuse-signed release; Apple's ES entitlement via a provisioning profile; SIP on | Native client, in the background (system extension) | Yes | Yes |
| **Developer** | Built from source with `build-app.sh --developer-mode`, which claims the entitlement without a profile. macOS accepts that only with **SIP off** (with SIP on, it kills the binary at launch, as checked on 12 Dec 2026). Test Macs and VMs only. | Native client (`franger-es`), started from Terminal; a launch daemon later | Yes | Yes |
| **Reduced** | Nothing special | Apple's `eslogger`, started from Terminal with sudo | No: warns after the fact. Protected files are encrypted while locked, but readable by any app while unlocked | Yes |

**One native client for both native modes:** `FrangerES` (the client) and `franger-es` (its host) are the same code; only packaging differs (a system extension in full mode, a root process or launch daemon in developer mode). It runs as root, holds no keys and has no UI. As root it runs only from a root-owned location (installed by macOS as a system extension in full mode; copied once to `/Library/PrivilegedHelperTools` in developer mode): it refuses to start as root from a path the user can write, and Franger never suggests `sudo` on such a path, since any user-level program could swap the file and get root. It pre-filters events with Franger's rules and streams them to the user-side monitor (`frangerctl monitor --native-stdin`), which keeps the database, as with eslogger. AUTH decisions (M6–M8) are made in the client itself, from policy lists only it can write.

**Detection:** a running, fresh native client with SIP on means full mode; with SIP off, developer mode; anything else is reduced mode. `franger-es probe` explains why the native client can't run on a given Mac (not root, no Full Disk Access, not entitled).

**Rules:** features never silently degrade. Every page that depends on the mode says what it does in the current one. Nothing claims blocking in reduced mode.

## 8. Components and supply chain

**Bundled today** (`scripts/vendor.sh`, listed in the app's Trusted Components page):

- **Gitleaks 8.30.1** (MIT): the official release, SHA-256 pinned.
- **Opengrep 2.1.0** (LGPL-2.1): the official release, SHA-256 pinned and unmodified, with a pointer to its source tag. It's about 170 MB; `FRANGER_SKIP_OPENGREP=1` leaves it out of development bundles. Before release, the licences of the libraries compiled into it (OCaml runtime, tree-sitter grammars, PCRE) still need collecting into notices, as `go-notices.swift` does for the Go tools.
- **libfido2** (BSD-2-Clause), **libcbor** (MIT) and **OpenSSL libcrypto** (Apache-2.0): currently Homebrew builds, relinked into the app.
- **swift-secp256k1** (MIT): pinned exactly.

Every bundled file's hash is recorded at build time and checked before use; licence texts ship in the app.

**Candidates:**

| Component | Licence | Use | Approach |
|---|---|---|---|
| OSV-Scanner | Apache-2.0 | Vulnerable or malicious versions in lockfiles | Bundle |
| GuardDog | Apache-2.0 | Malicious npm/PyPI package heuristics | Bundle if the Python runtime cost is acceptable |
| YARA-X | BSD-3-Clause | Scan suspicious files and new persistence items; rules reviewed before shipping | Bundle the engine |
| Santa | Apache-2.0 | Binary and file-access authorisation over ES | Reference; recommend alongside |
| Secretive | MIT | SSH keys in the Secure Enclave | Recommend as a fix |
| TruffleHog | AGPL-3.0 | Checks whether a found secret is still live | Don't bundle; use only if the user installs it |
| Objective-See tools (KnockKnock, LuLu, BlockBlock) | GPL-3.0 | Persistence, firewall | Reference only; implement natively |
| osquery | Apache-2.0 / GPL-2.0 | System inventory | Only if native checks prove harder |

Bundling GPL or AGPL code would impose its terms on Franger, so every licence is checked before adoption. Small tasks are implemented natively rather than adding dependencies. The UI never claims a component was reviewed until it has been.

**Release pipeline (M5):**

- Pin source commits, toolchains and dependencies; build the libraries from pinned sources rather than Homebrew.
  - **Built (Dec 2026):** `scripts/build-deps.sh` builds OpenSSL 4.1.1 (libcrypto only, `no-legacy`), libcbor 0.15.1 and libfido2 1.17.0. Each tarball is pinned by SHA-256; the pins were cross-checked against Homebrew's formulae, and OpenSSL's against its published `.sha256` on every build. It builds for macOS 15 with pkg-config limited to its own prefix, and fails if anything links to Homebrew. `vendor.sh` bundles these builds when present and falls back to Homebrew only for development. `components.json` says which.
- Review upstream diffs before upgrading.
- Build on isolated machines with no production secrets.
- Generate an SBOM, licence notices (including Gitleaks' own Go dependencies), a vulnerability report and build provenance; pursue reproducible builds.
  - **Built (Dec 2026):** `scripts/go-notices.swift` reads the module list Go embeds in the Gitleaks and OSV-Scanner binaries, downloads each module from the Go proxy at build time, checks it against the binary's own `h1:` checksum, and collects every top-level licence file (65 + 187 modules). It fails on any mismatch or missing licence. `scripts/sbom.swift` writes an SPDX 2.3 SBOM (`Contents/Resources/sbom.spdx.json`) covering bundled components with their shipped SHA-256, Swift packages and those Go modules. The swift-secp256k1, libsecp256k1 and swift-crypto licences are now bundled. Both run from `vendor.sh`.
- Sign everything with Developer ID (CCFuse team), with the hardened runtime and notarisation.
- Updates: authenticated metadata, expiry and anti-rollback. **Checks built (Dec 2026):** `Updates.verify` (threshold Ed25519 signatures, product and channel, expiry and maximum validity, anti-rollback and anti-freeze), `checkDownload` (exact size and SHA-256) and `checkSignature` (Developer ID team requirement). The fetcher and installer wait for the signed release. Design: `docs/m5/updates.md`.
- No test switches in shipped builds. Several environment variables exist for tests and development, and anything that can set Franger's environment (`launchctl setenv`, a LaunchAgent, a shell profile) could use them against the user:
  - `FRANGER_DATA_DIR` moves the data folder, including the key store (`KeyStore`), scan history and the monitor database;
  - `FRANGER_INVENTORY_HOME` points the credential, SSH and startup checks at another folder, so a scan reports a clean home;
  - `FRANGER_SSH_AUTH_SOCK` changes which SSH agent is checked;
  - `FRANGER_OPENGREP` swaps in another Opengrep binary (already restricted: owned by root or the user, not writable by others, version-checked);
  - `FRANGER_SNAPSHOT_DIR` renders screens to PNGs.

  Before the signed release, compile these out of shipped builds the way demo mode already is (`FRANGER_DEMO` exists only in `build-app.sh --screenshots` builds), or ignore them unless the binary is an unsigned development build. Tests keep them through a test-only flag.
- Watch upstream advisories and ship patch releases for security fixes. Bundling makes Franger responsible for its components' updates.

## 9. User experience

**Where it lives:** the menu bar, with no Dock icon (`LSUIElement`). The icon changes when a critical or high finding or a monitor alert needs attention; its panel shows the counts, the monitor's state, Scan Now and Open Franger. Closing the window leaves Franger running there. Starting at login waits for the signed build (M5).

**Onboarding:**

1. Choose project folders.
2. Read-only audit.
3. Review findings.
4. Protect a project.
5. Enrol hardware factors.
6. Optionally turn on monitoring.

Explain each macOS permission at the moment it's needed.

**Navigation:** Overview · Projects · Secrets · Credentials · Protected Files · Live Monitor · System Audit · History · Trusted Components · Authentication & Policies · Settings.

**Key workflows:**

- protect a project and run it;
- fix plaintext credentials;
- encrypt a file or folder, and approve the apps that use it;
- install packages safely;
- review a finding;
- approve a sensitive action with a YubiKey;
- investigate an incident and work through its action list;
- review system changes;
- manage components;
- recover or revoke a hardware key.

## 10. Roadmap

| Milestone | Scope | Exit criteria | Status |
|---|---|---|---|
| M0 — feasibility | Dotenvx, Gitleaks, eslogger, Touch ID and YubiKey spikes; entitlement request | Capabilities and boundaries documented; approach chosen | Done (`docs/m0`) |
| M1 — read-only MVP | App shell, project discovery, secret scan, system audit, history | Useful redacted audit on a real Mac | Done |
| M2 — protected projects | Native Dotenvx format, key custody, migration, launcher, CLI | Test projects run with no plaintext env files or keys on disk | Done, stage 1 (`docs/m2`) |
| M3 — strong approval | YubiKey and Touch ID policies, combined factors, revocation, recovery | Policies enforced by key wrapping; bypass and recovery tests pass | Done; real YubiKey check passed (`docs/m3`) |
| M4 — monitoring | eslogger provider, asset rules, correlation, baseline, Live Monitor | Simulated access detected with provenance; resource limits met | Done; live run passed (`docs/m4`) |
| M4.5 — infostealer defence, no entitlement | Credential inventory, safe installs, stealer rules as alerts, incident mode, the M4.5 audit areas (§5.4) | A simulated npm stealer finds nothing in a safe install; each behaviour is alerted; incident mode lists the right actions | Built (Dec 2026). Login items wait for M5 (root) |
| SSH — credential security (`docs/ssh/plan.md`) | Phases 1–6: inventory, guided fixes, monitoring and rotation, signing agent, hardware keys, remote approval | MVP: an unencrypted key is found, fixed with a passphrase through a safe prompt, verified, and its agent state shown, with no terminal | Phases 1–5 built, phase 6 prototyped (Dec 2026) |
| M4.6 — supply chain and project checks | Dependency inventory and change tracking, lockfile sources, live re-checks; then repo-open checks, canaries, Actions, history and code checks (§5.7) | A tampered lockfile (new host, HTTP, exec:, malicious package) is flagged on change; a hostile repo is flagged before it runs code | Started (Dec 2026): inventory, sources, watcher, daily refresh, the repo-open check, decoy credentials, the git history secret scan, GitHub Actions checks and Opengrep code checks built |
| M5 — release hardening | Developer ID signing and notarisation, broker and session agent, libraries built from source, licence notices, updates, security review | Signed, notarised release; independent review of privileged boundaries | Started (Dec 2026). Built:<br>• verified licence notices and an SBOM;<br>• libraries from pinned sources;<br>• update checks;<br>• the broker core;<br>• a first security review with fixes (`docs/m5/security-review.md`).<br>Waiting on certificates: Developer ID signing, notarisation, the broker's XPC service, the update installer. Waiting on an outside reviewer: the independent review. |
| M6 — native Endpoint Security | Native client in all three modes' terms (§7.1): notifications first, then AUTH; system-extension packaging; stealer rules become blocking | Stable native monitoring in full and developer mode; tested blocking and safe failure; reduced mode unchanged | Started: notification client, `franger-es`, mode detection and UI built. Developer mode to be verified in a SIP-off VM; full mode needs the entitlement |
| M7 — protected files | Vaults, file and folder modes, gatekeeper, protected-items list, Finder action | Real apps run unchanged on protected data; unapproved access denied and reported; lock, restore and crash recovery tested | After M6 |
| M8 — credential firewall | Gatekeeper presets for browser, Keychain, SSH and cloud stores | A simulated stealer is denied every preset store, without breaking normal browser, SSH or CLI use | After M7 |
| Later | Network correlation, Git history scanning, app and certificate audit, AI-agent audit | — | — |

**Spikes due before M6/M7,** run in a disposable VM with SIP off until the entitlement arrives:

- an encrypted image mounted on an app's data folder, round-tripping a real app (SQLite, atomic saves), and unmounting with files open;
- file mode's symlink, and moving a file back after a save by rename;
- holding an app's launch during a Touch ID prompt, and measuring response deadlines;
- answering vault opens without the result being cached;
- denying raw device reads and `get_task`.

The source can be public before M5, marked as pre-release and not independently reviewed. No signed release or download before M5. Nothing is advertised as YubiKey-protected beyond what's enforced and tested.

## 11. Testing and release acceptance

- **Test data:** synthetic credentials and fixtures only. Never real malware on the primary workstation. Stealer tests use synthetic packages that reproduce known behaviour (file grabbing, a fake password dialog, `security`/`dscl` calls, a Keychain copy, a LaunchAgent, exfiltration to a local sink).
- **Leaks:** secrets never appear in logs, the database, arguments, crash reports or exports.
- **Factors:** key absent, wrong key, cancelled touch, wrong PIN, replayed assertion, expired grant, revoked key, policy downgrade, backup-key and recovery-code recovery.
- **Bypass:** a direct upstream CLI, other IPC callers, modified project scripts, environment inheritance, Keychain access.
- **Protected files:** unapproved apps, injected or debugged approved apps, raw device reads, rename and link tricks, writes while locked, tampering with the list, crash and power loss during encrypt and restore.
- **Compatibility:** Rails, Laravel, Next.js, Docker Compose and background workers; failed launches and migration rollback; safe installs with native modules.
- **Components:** tampered components, unsigned or downgraded updates, malicious scanner output, interrupted installs.
- **Performance and failure:** CPU, memory and event loss under real developer workloads, with budgets set from measurements. Correct reporting when a permission is denied, the monitor stops, storage fills or a schema changes.
- **Review:** an independent review of privilege boundaries, signing and update trust before the first signed release.

## 12. Open decisions

- Commercial model; Intel support. The minimum is macOS 15.
- Bundle IDs for the app and extensions (choose once the entitlement is approved).
- How safe installs are sandboxed: `sandbox-exec` profiles (deprecated, but they work), a container or a VM.
- Default allow-lists for the credential firewall.
- Whether to bundle GuardDog (it needs Python).
- Protected files: idle-lock defaults; whether "Just this time" survives an app relaunch; apps that refuse symlinks or never close their files.
- Recovery UX and fallback policies for development versus production secrets.
- Performance budgets and false-positive tolerance, from real workloads.
- Distribution, update infrastructure and security review budget.

**Settled:**

- the name (Franger);
- the licence for Franger's own code: Apache-2.0, copyright Shincro Tech; signed releases are published through CCFuse;
- the Dotenvx format, implemented natively rather than using its CLI;
- YubiKey via FIDO2 hmac-secret rather than PIV;
- hardware-bound key wrapping rather than approval-only;
- the ES entitlement was requested through the CCFuse team on 12 Dec 2026;
- three run modes (full, developer, reduced) sharing one native client (§7.1);
- components bundled at build time, never downloaded at runtime.

## 13. References

**Apple:**

- Endpoint Security: https://developer.apple.com/documentation/endpointsecurity
- ES entitlement: https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.endpoint-security.client
- System extension entitlement request form: https://developer.apple.com/contact/request/system-extension/
- LocalAuthentication: https://developer.apple.com/documentation/localauthentication
- Security framework: https://developer.apple.com/documentation/security

**Components:**

- Dotenvx: https://github.com/dotenvx/dotenvx
- Gitleaks: https://github.com/gitleaks/gitleaks
- OSV and OSV-Scanner: https://osv.dev/, https://github.com/google/osv-scanner
- GuardDog: https://github.com/DataDog/guarddog
- YARA-X: https://github.com/VirusTotal/yara-x
- Santa: https://github.com/northpolesec/santa
- Secretive: https://github.com/maxgoedjen/secretive
- Objective-See: https://objective-see.org/
- osquery: https://github.com/osquery/osquery

**Standards:**

- Yubico developer resources: https://developers.yubico.com/
- FIDO Alliance specifications: https://fidoalliance.org/specifications/
- SLSA: https://slsa.dev/
